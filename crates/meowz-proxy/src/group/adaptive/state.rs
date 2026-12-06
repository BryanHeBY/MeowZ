//! Per-path measurements, stability estimator, scoring math, and flow handles.
//!
//! # Lock & Concurrency Invariants
//! - `AdaptiveBalancer::runtime` is NEVER held while locking `PathEntry::state`.
//!   `candidates()` clones `Arc<PathEntry>` and releases the runtime lock first.
//! - `Transport::revision` fences in-flight `Trial`, `AdaptiveProbe`, and
//!   `AdaptiveFlow` callbacks: entering cooldown bumps `revision`, so delayed
//!   callbacks from before the failure cannot clear cooldown, cascade
//!   `cooldown_level`, or corrupt a recovered path.
//! - `Transport::available` and `Candidate::claim_emergency` use `pending == 0`
//!   as a single-flight concurrency gate while `cooldown_until` is `Some(...)`.

use meowz_common::{Network, Proxy};
use parking_lot::Mutex;
use std::io::ErrorKind;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

pub(super) const SAMPLE_TTL: Duration = Duration::from_secs(900);
pub(super) const FAILURE_WINDOW: Duration = Duration::from_secs(10);
const STABILITY_HALF_LIFE_SECS: f64 = 180.0;
const STABILITY_PRIOR_OK: f64 = 3.0;
const STABILITY_MAX_WEIGHT: f64 = 20.0;
const MIN_RELIABILITY: f64 = 0.05;
const JITTER_PENALTY_FACTOR: f64 = 0.5;
const ACTIVE_FLOW_DAMPING: f64 = 0.1;
pub(super) const EARLY_FAILURE_COOLDOWN_THRESHOLD: u8 = 3;
const MAX_TTFB_SAMPLE: Duration = Duration::from_secs(5);
const MIN_SAMPLE_BYTES: u64 = 256 * 1024;
const MIN_SAMPLE_TIME: Duration = Duration::from_millis(200);
pub(super) const MIN_BACKUP_DELAY: Duration = Duration::from_millis(250);
pub(super) const MAX_BACKUP_DELAY: Duration = Duration::from_millis(1500);

#[derive(Debug, Default)]
pub(super) struct PathEntry {
    state: Mutex<Path>,
    active_flows: AtomicU32,
}

impl PathEntry {
    pub(super) fn lock(&self) -> parking_lot::MutexGuard<'_, Path> {
        self.state.lock()
    }

    pub(super) fn active_flows(&self) -> u32 {
        self.active_flows.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Default)]
pub(super) struct Path {
    pub(super) tcp: Transport,
    pub(super) udp: Transport,
    pub(super) throughput: Option<Sample>,
    pub(super) probe_delay: Option<Sample>,
    pub(super) last_probe: Option<Instant>,
}

impl Path {
    pub(super) fn transport(&self, network: Network) -> &Transport {
        match network {
            Network::Tcp => &self.tcp,
            Network::Udp => &self.udp,
        }
    }

    pub(super) fn transport_mut(&mut self, network: Network) -> &mut Transport {
        match network {
            Network::Tcp => &mut self.tcp,
            Network::Udp => &mut self.udp,
        }
    }
}

/// Event counter that resets automatically once `FAILURE_WINDOW` elapses.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct WindowedCounter {
    count: u8,
    last_at: Option<Instant>,
}

impl WindowedCounter {
    pub(super) fn record(&mut self, now: Instant) -> u8 {
        if self
            .last_at
            .is_some_and(|at| now.saturating_duration_since(at) > FAILURE_WINDOW)
        {
            self.count = 0;
        }
        self.last_at = Some(now);
        self.count = self.count.saturating_add(1);
        self.count
    }

    pub(super) fn active(&self, now: Instant) -> u8 {
        if self
            .last_at
            .is_some_and(|at| now.saturating_duration_since(at) <= FAILURE_WINDOW)
        {
            self.count
        } else {
            0
        }
    }

    pub(super) fn clear(&mut self) {
        self.count = 0;
    }

    #[cfg(test)]
    pub(super) fn raw_count(&self) -> u8 {
        self.count
    }
}

/// Time-decayed Bayesian reliability estimator.
///
/// Tracks exponentially decaying success and error weights (3-minute half-life)
/// capped at `STABILITY_MAX_WEIGHT` so heavily used paths still react quickly
/// when they begin flapping, while freshly cooled paths ramp back up via slow
/// start instead of jumping immediately to full weight on a single probe.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Stability {
    ok_weight: f64,
    err_weight: f64,
    updated_at: Option<Instant>,
}

impl Stability {
    fn decayed(&self, now: Instant) -> (f64, f64) {
        let Some(at) = self.updated_at else {
            return (0.0, 0.0);
        };
        let dt = now.saturating_duration_since(at).as_secs_f64();
        if dt <= 0.0 {
            return (self.ok_weight, self.err_weight);
        }
        let factor = 0.5_f64.powf(dt / STABILITY_HALF_LIFE_SECS);
        (self.ok_weight * factor, self.err_weight * factor)
    }

    pub(super) fn reliability(&self, now: Instant) -> f64 {
        let (ok, err) = self.decayed(now);
        if err <= 1e-6 {
            return 1.0;
        }
        ((STABILITY_PRIOR_OK + ok) / (STABILITY_PRIOR_OK + ok + err)).clamp(MIN_RELIABILITY, 1.0)
    }

    fn update(&mut self, now: Instant, ok_delta: f64, err_delta: f64) {
        let (mut ok, mut err) = self.decayed(now);
        ok += ok_delta;
        err += err_delta;
        let total = ok + err;
        if total > STABILITY_MAX_WEIGHT {
            let scale = STABILITY_MAX_WEIGHT / total;
            ok *= scale;
            err *= scale;
        }
        self.ok_weight = ok;
        self.err_weight = err;
        self.updated_at = Some(now);
    }

    pub(super) fn record_ok(&mut self, now: Instant, weight: f64) {
        self.update(now, weight, 0.0);
    }

    pub(super) fn record_err(&mut self, now: Instant, weight: f64) {
        self.update(now, 0.0, weight);
    }
}

#[derive(Debug, Default)]
pub(super) struct Transport {
    pub(super) latency: Option<Sample>,
    pub(super) latency_dev: Option<Sample>,
    pub(super) slow_setup: Option<Sample>,
    pub(super) stability: Stability,
    pub(super) pending: u32,
    pub(super) failures: WindowedCounter,
    early_failures: WindowedCounter,
    pub(super) cooldown_until: Option<Instant>,
    cooldown_level: u8,
    pub(super) revision: u64,
}

impl Transport {
    /// Available if not in cooldown, or if cooldown has expired and no single-flight
    /// recovery trial is already in progress (`pending == 0`).
    pub(super) fn available(&self, now: Instant) -> bool {
        self.cooldown_until
            .is_none_or(|until| now >= until && self.pending == 0)
    }

    fn record_latency_sample(&mut self, now: Instant, ms: f64) {
        let ms = ms.max(1.0);
        if let Some(prior) = self.latency.and_then(|s| s.fresh(now)) {
            let dev = (ms - prior).abs();
            Sample::update(&mut self.latency_dev, dev, now, 0.25);
        }
        Sample::update(&mut self.latency, ms, now, 0.2);
    }

    pub(super) fn effective_latency_ms(
        &self,
        probe_delay: Option<Sample>,
        now: Instant,
    ) -> Option<f64> {
        if let Some(ms) = self.latency.and_then(|s| s.fresh(now)) {
            let jitter = self.latency_dev.and_then(|s| s.fresh(now)).unwrap_or(0.0);
            Some(ms + JITTER_PENALTY_FACTOR * jitter)
        } else {
            probe_delay.and_then(|s| s.fresh(now))
        }
    }

    pub(super) fn success(&mut self, now: Instant, elapsed: Duration, cold: bool) {
        self.failures.clear();
        self.cooldown_until = None;
        self.cooldown_level = self.cooldown_level.saturating_sub(1);
        // A warm multiplexed stream open (e.g. Hysteria2 fast-open) completes
        // locally in <1ms without probing the network. Do not overwrite real
        // setup/TTFB latency with that local queue time, and award only partial
        // reliability credit until real reply bytes arrive.
        self.stability.record_ok(now, if cold { 1.0 } else { 0.25 });
        let ms = elapsed.as_secs_f64() * 1000.0;
        if cold {
            self.record_latency_sample(now, ms);
            Sample::update(&mut self.slow_setup, ms, now, 0.2);
        }
    }

    pub(super) fn probe_success(&mut self, now: Instant) {
        self.failures.clear();
        self.early_failures.clear();
        self.cooldown_until = None;
        self.cooldown_level = self.cooldown_level.saturating_sub(1);
        self.stability.record_ok(now, 0.5);
    }

    pub(super) fn verified_reply(&mut self, now: Instant, ttfb: Option<Duration>) {
        self.early_failures.clear();
        self.stability.record_ok(now, 0.75);
        if let Some(ttfb) = ttfb.filter(|d| !d.is_zero() && *d <= MAX_TTFB_SAMPLE) {
            self.record_latency_sample(now, ttfb.as_secs_f64() * 1000.0);
        }
    }

    pub(super) fn early_failure(&mut self, now: Instant) {
        self.stability.record_err(now, 1.25);
        // Require consecutive zero-reply relay failures within the short window
        // before entering cooldown so a single remote-site RST cannot penalize
        // a healthy proxy, while a blackholed fast-open carrier cools quickly.
        if self.early_failures.record(now) >= EARLY_FAILURE_COOLDOWN_THRESHOLD {
            self.early_failures.clear();
            self.enter_cooldown(now);
        }
    }

    pub(super) fn failure(&mut self, now: Instant, definitive: bool) {
        self.stability
            .record_err(now, if definitive { 2.0 } else { 1.0 });
        let count = self.failures.record(now);
        if definitive || count >= 2 || self.cooldown_until.is_some() {
            self.enter_cooldown(now);
        }
    }

    fn enter_cooldown(&mut self, now: Instant) {
        self.cooldown_level = (self.cooldown_level + 1).min(5);
        let delay = Duration::from_secs(1 << self.cooldown_level);
        self.cooldown_until = Some(now + delay);
        self.revision = self.revision.wrapping_add(1);
    }

    pub(super) fn recent_failures(&self, now: Instant) -> u8 {
        self.failures.active(now)
    }

    pub(super) fn cooldown_remaining_ms(&self, now: Instant) -> u64 {
        self.cooldown_until.map_or(0, |until| {
            until.saturating_duration_since(now).as_millis() as u64
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Sample {
    pub(super) value: f64,
    pub(super) at: Instant,
}

impl Sample {
    pub(super) fn fresh(self, now: Instant) -> Option<f64> {
        (now.saturating_duration_since(self.at) <= SAMPLE_TTL).then_some(self.value)
    }

    pub(super) fn fresh_with_age_ms(self, now: Instant) -> Option<(f64, u64)> {
        let age = now.saturating_duration_since(self.at);
        (age <= SAMPLE_TTL).then_some((self.value, age.as_millis() as u64))
    }

    pub(super) fn update(slot: &mut Option<Self>, value: f64, now: Instant, gain: f64) {
        let value = slot
            .and_then(|s| s.fresh(now))
            .map_or(value, |prior| prior + gain * (value - prior));
        *slot = Some(Self { value, at: now });
    }
}

/// Compact hot-path inputs extracted under a single `PathEntry` lock per
/// candidate, shared by `pick()`, `dial_probe()`, and `snapshot()`.
#[derive(Debug, Clone, Copy)]
pub(super) struct ScoreFactors {
    pub(super) weight: u16,
    pub(super) available: bool,
    pub(super) effective_latency_ms: Option<f64>,
    pub(super) throughput_mbps: Option<f64>,
    pub(super) reliability: f64,
    pub(super) failures: u8,
    pub(super) pending: u32,
    pub(super) active_flows: u32,
}

fn median(values: &mut [f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        Some(values[mid])
    } else {
        Some((values[mid - 1] + values[mid]) * 0.5)
    }
}

/// Single source of truth for adaptive candidate scoring.
///
/// Normalizes latency and throughput against the median of currently measured
/// available members so cross-ocean groups retain resolution instead of
/// saturating at the 0.25 floor, while unmeasured members keep a neutral 1.0.
pub(super) fn score_all(inputs: &[ScoreFactors], alpha: f64) -> Vec<f64> {
    let mut latencies = Vec::with_capacity(inputs.len());
    let mut throughputs = Vec::with_capacity(inputs.len());
    for factor in inputs {
        if factor.available {
            if let Some(ms) = factor.effective_latency_ms {
                latencies.push(ms);
            }
            if let Some(mbps) = factor.throughput_mbps {
                throughputs.push(mbps);
            }
        }
    }
    let ref_latency = median(&mut latencies).unwrap_or(100.0).max(1.0);
    let ref_throughput = median(&mut throughputs).unwrap_or(100.0).max(0.1);

    inputs
        .iter()
        .map(|factor| {
            if factor.available {
                let delay = factor
                    .effective_latency_ms
                    .map_or(1.0, |ms| (ref_latency / ms).clamp(0.25, 4.0));
                let throughput = factor
                    .throughput_mbps
                    .map_or(1.0, |mbps| (mbps / ref_throughput).clamp(0.25, 4.0));
                let stability = factor.reliability * factor.reliability;
                let load = (1.0 + f64::from(factor.pending))
                    * (1.0 + ACTIVE_FLOW_DAMPING * f64::from(factor.active_flows));
                let recent_failure = 1.0 + f64::from(factor.failures);
                f64::from(factor.weight)
                    * stability
                    * delay.powf(alpha)
                    * throughput.powf(1.0 - alpha)
                    / (recent_failure * load)
            } else {
                0.0
            }
        })
        .collect()
}

#[derive(Clone)]
pub(in crate::group) struct Candidate {
    pub(in crate::group) proxy: Arc<dyn Proxy>,
    pub(super) path: Arc<PathEntry>,
    /// Effective member weight captured atomically with the candidate snapshot
    /// under `AdaptiveBalancer::runtime` so a dial (and its retries/hedges) or
    /// status read sees one consistent weight vector.
    pub(super) weight: u16,
}

impl Candidate {
    pub(super) fn score_factors(&self, network: Network, now: Instant) -> ScoreFactors {
        let active_flows = self.path.active_flows();
        let path = self.path.lock();
        let state = path.transport(network);
        ScoreFactors {
            weight: self.weight,
            available: state.available(now),
            effective_latency_ms: state.effective_latency_ms(path.probe_delay, now),
            throughput_mbps: path.throughput.and_then(|s| s.fresh(now)),
            reliability: state.stability.reliability(now),
            failures: state.recent_failures(now),
            pending: state.pending,
            active_flows,
        }
    }

    pub(super) fn backup_delay(&self) -> Duration {
        self.path
            .lock()
            .tcp
            .slow_setup
            .and_then(|s| s.fresh(Instant::now()))
            .map_or(MIN_BACKUP_DELAY, |ms| {
                Duration::from_secs_f64((ms * 1.75 + 80.0) / 1000.0)
                    .clamp(MIN_BACKUP_DELAY, MAX_BACKUP_DELAY)
            })
    }

    pub(super) fn claim(&self, network: Network) -> Option<Trial> {
        let mut path = self.path.lock();
        let state = path.transport_mut(network);
        let now = Instant::now();
        if !state.available(now) {
            return None;
        }
        state.pending += 1;
        Some(Trial {
            path: Arc::clone(&self.path),
            network,
            revision: state.revision,
            started: now,
        })
    }

    /// Admit a single in-flight recovery trial (`pending == 0`) even while
    /// `cooldown_until` has not elapsed; used only when every candidate is cooled.
    pub(super) fn claim_emergency(&self, network: Network) -> Option<Trial> {
        let mut path = self.path.lock();
        let state = path.transport_mut(network);
        if state.pending != 0 {
            return None;
        }
        let now = Instant::now();
        state.pending += 1;
        Some(Trial {
            path: Arc::clone(&self.path),
            network,
            revision: state.revision,
            started: now,
        })
    }
}

pub(super) struct Trial {
    pub(super) path: Arc<PathEntry>,
    network: Network,
    pub(super) revision: u64,
    started: Instant,
}

impl Trial {
    pub(super) fn success(&self, cold: bool) {
        let now = Instant::now();
        let mut path = self.path.lock();
        let state = path.transport_mut(self.network);
        if state.revision == self.revision {
            state.success(now, now.saturating_duration_since(self.started), cold);
        }
    }

    pub(super) fn failure(&self, definitive: bool) {
        let mut path = self.path.lock();
        let state = path.transport_mut(self.network);
        if state.revision == self.revision {
            state.failure(Instant::now(), definitive);
        }
    }

    pub(super) fn flow(&self, blamable: bool) -> AdaptiveFlow {
        self.path.active_flows.fetch_add(1, Ordering::Relaxed);
        AdaptiveFlow {
            path: Arc::clone(&self.path),
            counted: true,
            blamable,
            revision: Some(self.revision),
        }
    }
}

/// Unconditionally releases the `pending` slot on completion or hedge
/// cancellation without charging a cancelled dial as a failure.
impl Drop for Trial {
    fn drop(&mut self) {
        self.path.lock().transport_mut(self.network).pending -= 1;
    }
}

/// A committed path, carried outside the dial so the tunnel can submit
/// existing relay counters without wrapping sockets or disabling splice.
///
/// - `counted`: `true` for real flows created by `Trial::flow()` (paired with
///   `active_flows` inc/dec); `false` for manual speed tests from `measurement()`.
/// - `blamable`: `false` for `Direct`/`Compatible` outbounds so target-side
///   resets never degrade direct paths.
/// - `revision`: fences post-dial health updates against cooldown transitions so
///   a burst of pre-cooldown flows cannot cascade `cooldown_level` or corrupt a
///   freshly recovered path.
pub struct AdaptiveFlow {
    pub(super) path: Arc<PathEntry>,
    pub(super) counted: bool,
    pub(super) blamable: bool,
    pub(super) revision: Option<u64>,
}

impl AdaptiveFlow {
    pub fn record_transfer(&self, upload: u64, download: u64, elapsed: Duration) -> bool {
        let bytes = upload.max(download);
        if bytes < MIN_SAMPLE_BYTES || elapsed < MIN_SAMPLE_TIME {
            return false;
        }
        let rate = bytes as f64 * 8.0 / elapsed.as_secs_f64() / 1_000_000.0;
        let now = Instant::now();
        let mut path = self.path.lock();
        // A slow application transfer weakly informs the estimate; a
        // sustained faster sample is stronger evidence of path capacity.
        let gain = if path.throughput.is_some_and(|old| old.value > rate) {
            0.05
        } else {
            0.25
        };
        Sample::update(&mut path.throughput, rate, now, gain);
        true
    }

    /// Confirm that this TCP flow received real application bytes from the
    /// remote peer, optionally updating latency/jitter with its first-byte RTT.
    pub fn record_verified_reply(&self, ttfb: Option<Duration>) {
        let now = Instant::now();
        let mut path = self.path.lock();
        if self.revision.is_some_and(|rev| path.tcp.revision != rev) {
            return;
        }
        path.tcp.verified_reply(now, ttfb);
    }

    /// Report a proxy-side transport fault observed after dial before any reply
    /// bytes arrived (typical of blackholed fast-open carriers or silent drops).
    pub fn record_early_relay_error(&self, err: &std::io::Error) -> bool {
        if !self.blamable {
            return false;
        }
        let transport_fault = matches!(
            err.kind(),
            ErrorKind::TimedOut
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::UnexpectedEof
                | ErrorKind::BrokenPipe
        );
        if !transport_fault {
            return false;
        }
        let now = Instant::now();
        let mut path = self.path.lock();
        if self.revision.is_some_and(|rev| path.tcp.revision != rev) {
            return false;
        }
        path.tcp.early_failure(now);
        true
    }
}

impl Drop for AdaptiveFlow {
    fn drop(&mut self) {
        if self.counted {
            self.path.active_flows.fetch_sub(1, Ordering::Relaxed);
        }
    }
}
