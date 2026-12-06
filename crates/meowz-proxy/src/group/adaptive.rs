//! Connection-level adaptive selection. Samples belong to a concrete member
//! instance and a network epoch. A provider refresh or outbound reset cannot
//! carry an old member's measurements into a replacement with the same name.

use meowz_common::{AdapterType, MeowZError, Network, Proxy};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::ErrorKind;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::time::Instant;

const SAMPLE_TTL: Duration = Duration::from_secs(900);
const FAILURE_WINDOW: Duration = Duration::from_secs(10);
const MIN_SAMPLE_BYTES: u64 = 256 * 1024;
const MIN_SAMPLE_TIME: Duration = Duration::from_millis(200);
const MIN_BACKUP_DELAY: Duration = Duration::from_millis(250);
const MAX_BACKUP_DELAY: Duration = Duration::from_secs(1);
static BACKUP_DIALS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AdaptiveNetwork {
    #[default]
    Unknown,
    Unmetered,
    Metered,
    Suspended,
}

pub struct AdaptiveProbe {
    pub member: Arc<dyn Proxy>,
    /// Dropping the callback cancels a reserved probe without a verdict.
    pub complete: Box<dyn FnOnce(Option<u16>) + Send>,
}

#[derive(Debug, Clone)]
pub struct AdaptiveOptions {
    pub member_weights: BTreeMap<String, u16>,
    pub latency_weight: u16,
    pub bandwidth_weight: u16,
    pub max_attempts: u8,
    pub hedge: bool,
    pub metered_probes: bool,
}

impl Default for AdaptiveOptions {
    fn default() -> Self {
        Self {
            member_weights: BTreeMap::new(),
            latency_weight: 60,
            bandwidth_weight: 40,
            max_attempts: 2,
            hedge: true,
            metered_probes: false,
        }
    }
}

impl AdaptiveOptions {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.member_weights.values().any(|weight| *weight == 0) {
            return Err("adaptive.member-weights must contain positive integers");
        }
        if self.latency_weight == 0 && self.bandwidth_weight == 0 {
            return Err("adaptive latency-weight and bandwidth-weight cannot both be zero");
        }
        if !(1..=4).contains(&self.max_attempts) {
            return Err("adaptive.max-attempts must be between 1 and 4");
        }
        Ok(())
    }

    fn delay_share(&self) -> f64 {
        let latency = f64::from(self.latency_weight);
        latency / (latency + f64::from(self.bandwidth_weight))
    }
}

#[derive(Debug)]
pub struct AdaptiveBalancer {
    pub(super) options: AdaptiveOptions,
    runtime: Mutex<Runtime>,
}

#[derive(Debug, Default)]
struct Runtime {
    paths: HashMap<usize, Member>,
    network: AdaptiveNetwork,
    manual: Option<Weak<tokio::sync::watch::Sender<bool>>>,
}

struct Member {
    proxy: Weak<dyn Proxy>,
    path: Arc<Mutex<Path>>,
}

impl std::fmt::Debug for Member {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Member")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct Path {
    tcp: Transport,
    udp: Transport,
    throughput: Option<Sample>,
    probe_delay: Option<Sample>,
    last_probe: Option<Instant>,
}

impl Path {
    fn transport(&self, network: Network) -> &Transport {
        match network {
            Network::Tcp => &self.tcp,
            Network::Udp => &self.udp,
        }
    }

    fn transport_mut(&mut self, network: Network) -> &mut Transport {
        match network {
            Network::Tcp => &mut self.tcp,
            Network::Udp => &mut self.udp,
        }
    }
}

#[derive(Debug, Default)]
struct Transport {
    latency: Option<Sample>,
    slow_setup: Option<Sample>,
    pending: u32,
    failures: u8,
    failed_at: Option<Instant>,
    cooldown_until: Option<Instant>,
    cooldown_level: u8,
    revision: u64,
}

impl Transport {
    fn available(&self, now: Instant) -> bool {
        self.cooldown_until
            .is_none_or(|until| now >= until && self.pending == 0)
    }

    fn success(&mut self, now: Instant, elapsed: Duration, cold: bool) {
        self.failures = 0;
        self.cooldown_until = None;
        self.cooldown_level = self.cooldown_level.saturating_sub(1);
        let ms = elapsed.as_secs_f64() * 1000.0;
        Sample::update(&mut self.latency, ms.max(1.0), now, 0.2);
        // A warm stream can be much faster to open than its carrier.
        if cold {
            Sample::update(&mut self.slow_setup, ms, now, 0.2);
        }
    }

    fn failure(&mut self, now: Instant, definitive: bool) {
        if self
            .failed_at
            .is_some_and(|t| now.duration_since(t) > FAILURE_WINDOW)
        {
            self.failures = 0;
        }
        self.failed_at = Some(now);
        self.failures = self.failures.saturating_add(1);
        if definitive || self.failures >= 2 || self.cooldown_until.is_some() {
            self.cooldown_level = (self.cooldown_level + 1).min(5);
            let delay = Duration::from_secs(1 << self.cooldown_level);
            self.cooldown_until = Some(now + delay);
            self.revision = self.revision.wrapping_add(1);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    value: f64,
    at: Instant,
}

impl Sample {
    fn fresh(self, now: Instant) -> Option<f64> {
        (now.duration_since(self.at) <= SAMPLE_TTL).then_some(self.value)
    }

    fn update(slot: &mut Option<Self>, value: f64, now: Instant, gain: f64) {
        let value = slot
            .and_then(|s| s.fresh(now))
            .map_or(value, |prior| prior + gain * (value - prior));
        *slot = Some(Self { value, at: now });
    }
}

#[derive(Clone)]
pub(super) struct Candidate {
    pub(super) proxy: Arc<dyn Proxy>,
    path: Arc<Mutex<Path>>,
}

impl AdaptiveBalancer {
    pub fn new(options: AdaptiveOptions) -> Result<Self, &'static str> {
        options.validate()?;
        Ok(Self {
            options,
            runtime: Mutex::default(),
        })
    }

    pub(super) fn candidates(&self, mut members: Vec<Arc<dyn Proxy>>) -> Vec<Candidate> {
        members.retain(|member| is_transport_path(member.as_ref()));
        let mut runtime = self.runtime.lock();
        // Weak references keep removed subscription nodes out of the
        // scheduler without holding on to their transport pools.
        runtime.paths.retain(|_, m| m.proxy.strong_count() != 0);
        let mut seen = HashSet::with_capacity(members.len());
        members
            .into_iter()
            .filter_map(|proxy| {
                let key = Arc::as_ptr(&proxy).cast::<()>() as usize;
                if !seen.insert(key) {
                    return None;
                }
                let member = runtime.paths.entry(key).or_insert_with(|| Member {
                    proxy: Arc::downgrade(&proxy),
                    path: Arc::default(),
                });
                Some(Candidate {
                    proxy,
                    path: Arc::clone(&member.path),
                })
            })
            .collect()
    }

    pub(super) fn pick(
        &self,
        candidates: &[Candidate],
        network: Network,
        draw: f64,
    ) -> Option<usize> {
        let now = Instant::now();
        let scores: Vec<_> = candidates
            .iter()
            .map(|candidate| {
                let path = candidate.path.lock();
                let state = path.transport(network);
                if !state.available(now) {
                    return 0.0;
                }
                let delay = state
                    .latency
                    .and_then(|s| s.fresh(now))
                    .or_else(|| path.probe_delay.and_then(|s| s.fresh(now)));
                let delay = delay.map_or(1.0, |ms| (100.0 / ms).clamp(0.25, 4.0));
                let throughput = path
                    .throughput
                    .and_then(|s| s.fresh(now))
                    .map_or(1.0, |mbps| (mbps / 100.0).clamp(0.25, 4.0));
                let weight = f64::from(
                    *self
                        .options
                        .member_weights
                        .get(candidate.proxy.name())
                        .unwrap_or(&1),
                );
                let failures = if state
                    .failed_at
                    .is_some_and(|at| now.duration_since(at) <= FAILURE_WINDOW)
                {
                    state.failures
                } else {
                    0
                };
                let alpha = self.options.delay_share();
                weight * delay.powf(alpha) * throughput.powf(1.0 - alpha)
                    / ((1.0 + f64::from(failures)) * (1.0 + f64::from(state.pending)))
            })
            .collect();
        let mut target = draw * scores.iter().sum::<f64>();
        for (index, score) in scores.into_iter().enumerate() {
            if score > 0.0 && target < score {
                return Some(index);
            }
            target -= score;
        }
        None
    }

    pub(super) fn network(&self) -> AdaptiveNetwork {
        self.runtime.lock().network
    }

    pub fn set_network(&self, network: AdaptiveNetwork) {
        self.runtime.lock().network = network;
    }

    pub(super) fn reset(&self) {
        // In-flight trials and flow samples retain only their detached Path.
        let mut runtime = self.runtime.lock();
        runtime.paths.clear();
        if let Some(test) = runtime.manual.as_ref().and_then(Weak::upgrade) {
            test.send_replace(true);
        }
    }

    pub fn begin_speed_test(&self) -> Option<ManualTest> {
        let mut runtime = self.runtime.lock();
        if runtime.manual.as_ref().and_then(Weak::upgrade).is_some() {
            return None;
        }
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let stop = Arc::new(stop);
        runtime.manual = Some(Arc::downgrade(&stop));
        Some(ManualTest {
            _stop: stop,
            stopped,
        })
    }

    pub fn cancel_speed_test(&self) -> bool {
        let Some(test) = self.runtime.lock().manual.as_ref().and_then(Weak::upgrade) else {
            return false;
        };
        test.send_replace(true);
        true
    }

    pub(super) fn probe(
        &self,
        members: Vec<Arc<dyn Proxy>>,
        interval: Duration,
    ) -> Option<AdaptiveProbe> {
        match self.network() {
            AdaptiveNetwork::Suspended => return None,
            AdaptiveNetwork::Metered if !self.options.metered_probes => return None,
            AdaptiveNetwork::Unknown if cfg!(any(target_os = "android", target_os = "ios")) => {
                return None
            }
            _ => {}
        }
        let now = Instant::now();
        let mut candidates = self.candidates(members);
        candidates.retain(|candidate| {
            let path = candidate.path.lock();
            let last = path.tcp.latency.map(|s| s.at).max(path.last_probe);
            path.tcp.available(now)
                && path.tcp.pending == 0
                && last.is_none_or(|at| now.duration_since(at) >= interval)
        });
        candidates.sort_by_key(|candidate| {
            let path = candidate.path.lock();
            (path.tcp.cooldown_until.is_none(), path.last_probe)
        });
        for candidate in candidates {
            let Some(trial) = candidate.claim(Network::Tcp) else {
                continue;
            };
            let revision = trial.revision;
            candidate.path.lock().last_probe = Some(now);
            return Some(AdaptiveProbe {
                member: candidate.proxy,
                complete: Box::new(move |delay| {
                    let mut path = trial.path.lock();
                    if path.tcp.revision != revision {
                        return;
                    }
                    let now = Instant::now();
                    match delay {
                        Some(ms) => {
                            Sample::update(&mut path.probe_delay, f64::from(ms), now, 0.2);
                            path.tcp.failures = 0;
                            path.tcp.cooldown_until = None;
                            path.tcp.cooldown_level = path.tcp.cooldown_level.saturating_sub(1);
                        }
                        None => path.tcp.failure(now, false),
                    }
                }),
            });
        }
        None
    }

    pub fn measurement(&self, proxy: Arc<dyn Proxy>) -> Option<AdaptiveFlow> {
        self.candidates(vec![proxy])
            .pop()
            .map(|candidate| AdaptiveFlow {
                path: candidate.path,
            })
    }
}

impl Candidate {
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
}

pub(super) struct Trial {
    path: Arc<Mutex<Path>>,
    network: Network,
    revision: u64,
    started: Instant,
}

impl Trial {
    pub(super) fn success(&self, cold: bool) {
        let now = Instant::now();
        let mut path = self.path.lock();
        let state = path.transport_mut(self.network);
        if state.revision == self.revision {
            state.success(now, now.duration_since(self.started), cold);
        }
    }

    pub(super) fn failure(&self, definitive: bool) {
        let mut path = self.path.lock();
        let state = path.transport_mut(self.network);
        if state.revision == self.revision {
            state.failure(Instant::now(), definitive);
        }
    }

    pub(super) fn flow(&self) -> AdaptiveFlow {
        AdaptiveFlow {
            path: Arc::clone(&self.path),
        }
    }
}

impl Drop for Trial {
    fn drop(&mut self) {
        self.path.lock().transport_mut(self.network).pending -= 1;
    }
}

pub struct ManualTest {
    // Keep the test registered until its response future exits, including
    // cancellation or a dropped controller request.
    _stop: Arc<tokio::sync::watch::Sender<bool>>,
    stopped: tokio::sync::watch::Receiver<bool>,
}

impl ManualTest {
    pub async fn cancelled(&mut self) {
        let _ = self.stopped.wait_for(|cancelled| *cancelled).await;
    }
}

/// A committed path, carried outside the dial so the tunnel can submit
/// existing relay counters without wrapping sockets or disabling splice.
pub struct AdaptiveFlow {
    path: Arc<Mutex<Path>>,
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
}

fn is_transport(kind: AdapterType) -> bool {
    !matches!(
        kind,
        AdapterType::Reject
            | AdapterType::RejectDrop
            | AdapterType::Pass
            | AdapterType::PassRule
            | AdapterType::Rematch
            | AdapterType::Dns
    )
}

/// A scheduler may retry a transport before forwarding data. Control and
/// resolver leaves must be resolved by routing, before any speculative dial.
pub fn is_transport_path(proxy: &dyn Proxy) -> bool {
    if !is_transport(proxy.adapter_type()) {
        return false;
    }
    let mut pending = proxy.member_proxies().unwrap_or_default();
    let mut seen = HashSet::new();
    while let Some(member) = pending.pop() {
        if !seen.insert(Arc::as_ptr(&member).cast::<()>()) {
            continue;
        }
        if !is_transport(member.adapter_type()) {
            return false;
        }
        pending.extend(member.member_proxies().unwrap_or_default());
    }
    true
}

pub(super) fn retryable(member: &dyn Proxy, error: &MeowZError) -> bool {
    is_transport(member.adapter_type()) && !error.is_local_resource_error()
}

pub(super) fn blame(member: &dyn Proxy, error: &MeowZError) -> Option<bool> {
    if matches!(
        member.adapter_type(),
        AdapterType::Direct | AdapterType::Compatible
    ) || !retryable(member, error)
        || error.is_capability_error()
    {
        return None;
    }
    match error {
        MeowZError::Io(err) => match err.kind() {
            ErrorKind::ConnectionRefused
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable => Some(true),
            ErrorKind::TimedOut
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::UnexpectedEof => Some(false),
            _ => None,
        },
        MeowZError::ProxyAuthFailed | MeowZError::NoAcceptableMethod => Some(true),
        MeowZError::RelayHopFailed { source, .. } => blame(member, source),
        _ => None,
    }
}

impl AdaptiveBalancer {
    /// Try each candidate at most once within the enclosing dial deadline.
    /// Each attempt owns its own task-local observations so a losing hedge
    /// cannot replace the actual connection's traffic attribution.
    pub(super) async fn dial<T, F, Fut>(
        &self,
        mut candidates: Vec<Candidate>,
        network: Network,
        open: F,
    ) -> meowz_common::Result<T>
    where
        F: Fn(Arc<dyn Proxy>) -> Fut,
        Fut: std::future::Future<Output = meowz_common::Result<T>>,
    {
        use futures::stream::{FuturesUnordered, StreamExt};

        let deadline = meowz_common::dial::dial_deadline()
            .unwrap_or_else(|| Instant::now() + meowz_common::dial::DIAL_TIMEOUT);
        let mut attempts = usize::from(self.options.max_attempts).min(candidates.len());
        let hedge = self.options.hedge
            && network == Network::Tcp
            && self.network() == AdaptiveNetwork::Unmetered;
        let mut pending = FuturesUnordered::new();
        let mut last_error = MeowZError::NoProxyAvailable;
        let mut can_hedge = hedge;

        loop {
            let mut hedge_at = None;
            if pending.is_empty() {
                if attempts == 0 || Instant::now() >= deadline {
                    return Err(last_error);
                }
                let Some((candidate, trial)) = self.take(&mut candidates, network) else {
                    return Err(last_error);
                };
                let now = Instant::now();
                let remaining = deadline.saturating_duration_since(now);
                let reserve_backup = attempts > 1
                    && candidates
                        .iter()
                        .any(|candidate| candidate.path.lock().transport(network).available(now));
                let attempt_deadline = if reserve_backup {
                    now + remaining / 2
                } else {
                    deadline
                };
                if can_hedge && reserve_backup && candidate.proxy.uses_default_outbound_path() {
                    let when = now + candidate.backup_delay();
                    if when < attempt_deadline {
                        hedge_at = Some(when);
                    }
                }
                pending.push(run_attempt(candidate, trial, attempt_deadline, &open, None));
                attempts -= 1;
            }

            let finished = if let Some(when) = hedge_at {
                tokio::select! {
                    biased;
                    finished = pending.next() => finished,
                    () = tokio::time::sleep_until(when) => {
                        // The host can change its metered/idle policy while a dial waits.
                        let slot = BACKUP_DIALS.try_acquire().ok()
                            .filter(|_| self.network() == AdaptiveNetwork::Unmetered);
                        if let Some(slot) = slot {
                            let mut same_network = Vec::new();
                            let mut i = 0;
                            while i < candidates.len() {
                                if candidates[i].proxy.uses_default_outbound_path() {
                                    same_network.push(candidates.swap_remove(i));
                                } else {
                                    i += 1;
                                }
                            }
                            if let Some((backup, trial)) = self.take(&mut same_network, network) {
                                pending.push(run_attempt(backup, trial, deadline, &open, Some(slot)));
                                attempts -= 1;
                            }
                            candidates.extend(same_network);
                        }
                        can_hedge = false;
                        continue;
                    }
                }
            } else {
                pending.next().await
            };
            let Some((member, observation, trial, cold, result)) = finished else {
                return Err(last_error);
            };
            match result {
                Ok(connection) => {
                    trial.success(cold);
                    super::commit_adaptive_pick(member, observation, Some(trial.flow()));
                    return Ok(connection);
                }
                Err(error) => {
                    let leaf = observation.member.as_deref().unwrap_or(member.as_ref());
                    if let Some(definitive) = blame(leaf, &error) {
                        trial.failure(definitive);
                    }
                    let retry = retryable(leaf, &error);
                    super::commit_adaptive_pick(member, observation, None);
                    if !retry {
                        return Err(error);
                    }
                    last_error = error;
                }
            }
        }
    }

    fn take(
        &self,
        candidates: &mut Vec<Candidate>,
        network: Network,
    ) -> Option<(Candidate, Trial)> {
        while let Some(index) = self.pick(candidates, network, rand::random::<f64>()) {
            let candidate = candidates.swap_remove(index);
            if let Some(trial) = candidate.claim(network) {
                return Some((candidate, trial));
            }
        }
        None
    }
}

async fn run_attempt<T, F, Fut>(
    candidate: Candidate,
    trial: Trial,
    deadline: Instant,
    open: &F,
    _slot: Option<tokio::sync::SemaphorePermit<'static>>,
) -> (
    Arc<dyn Proxy>,
    super::DialObservation,
    Trial,
    bool,
    meowz_common::Result<T>,
)
where
    F: Fn(Arc<dyn Proxy>) -> Fut,
    Fut: std::future::Future<Output = meowz_common::Result<T>>,
{
    let ((result, cold), observation) =
        super::observe_connection_dial(meowz_common::dial::observe_fresh_socket(async {
            tokio::time::timeout_at(deadline, open(Arc::clone(&candidate.proxy)))
                .await
                .unwrap_or_else(|_| {
                    Err(
                        std::io::Error::new(ErrorKind::TimedOut, "adaptive dial attempt elapsed")
                            .into(),
                    )
                })
        }))
        .await;
    (candidate.proxy, observation, trial, cold, result)
}

#[cfg(test)]
mod tests {
    use super::super::test_support::MockProxy;
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn leaf(name: &str) -> Arc<dyn Proxy> {
        MockProxy::new_failing(name, AdapterType::Shadowsocks, "fixture")
    }

    #[test]
    fn weights_are_proportional_and_preferences_change_selection() {
        let mut options = AdaptiveOptions::default();
        options.member_weights.insert("A".into(), 2);
        let balance = AdaptiveBalancer::new(options).unwrap();
        let paths = balance.candidates(vec![leaf("A"), leaf("B")]);
        let count_a = (0..300)
            .filter(|i| {
                balance.pick(&paths, Network::Tcp, (f64::from(*i) + 0.5) / 300.0) == Some(0)
            })
            .count();
        assert_eq!(count_a, 200);
        let paths = vec![Arc::clone(&paths[0].proxy), Arc::clone(&paths[1].proxy)];
        for (latency, bandwidth, expected) in [(70, 30, 0), (30, 70, 1)] {
            let balance = AdaptiveBalancer::new(AdaptiveOptions {
                latency_weight: latency,
                bandwidth_weight: bandwidth,
                ..Default::default()
            })
            .unwrap();
            let routes = balance.candidates(paths.clone());
            let now = Instant::now();
            for (route, (ms, mbps)) in routes.iter().zip([(30, 60.), (90, 240.)]) {
                let mut path = route.path.lock();
                path.tcp.success(now, Duration::from_millis(ms), true);
                path.throughput = Some(Sample {
                    value: mbps,
                    at: now,
                });
            }
            assert_eq!(balance.pick(&routes, Network::Tcp, 0.5), Some(expected));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cooling_is_per_path_and_transport_and_has_one_recovery_trial() {
        let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
        let paths = balance.candidates(vec![leaf("A"), leaf("B")]);
        let concurrent = paths[0].claim(Network::Tcp).unwrap();
        let failed = paths[0].claim(Network::Tcp).unwrap();
        failed.failure(true);
        concurrent.success(true); // A dial started before cooling cannot retire it.
        drop((failed, concurrent));
        assert_eq!(balance.pick(&paths, Network::Tcp, 0.0), Some(1));
        assert_eq!(balance.pick(&paths, Network::Udp, 0.0), Some(0));
        tokio::time::advance(Duration::from_secs(2)).await;
        let trial = paths[0].claim(Network::Tcp).unwrap();
        assert!(paths[0].claim(Network::Tcp).is_none());
        trial.success(true);
        drop(trial);
        assert_eq!(balance.pick(&paths, Network::Tcp, 0.0), Some(0));
    }

    #[tokio::test(start_paused = true)]
    async fn blackhole_falls_back_within_the_same_dial_budget() {
        let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
        let paths = balance.candidates(vec![leaf("A"), leaf("B")]);
        let attempts = AtomicUsize::new(0);
        let started = Instant::now();
        let winner = balance
            .dial(paths, Network::Tcp, |member| {
                let attempts = &attempts;
                async move {
                    if attempts.fetch_add(1, Ordering::Relaxed) == 0 {
                        std::future::pending::<()>().await;
                    }
                    Ok(member.name().to_owned())
                }
            })
            .await
            .unwrap();
        assert!(matches!(winner.as_str(), "A" | "B"));
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        assert_eq!(started.elapsed(), meowz_common::dial::DIAL_TIMEOUT / 2);
    }

    #[tokio::test(start_paused = true)]
    async fn refused_path_is_replaced_without_waiting_and_duplicates_are_not_retried() {
        let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
        let first = leaf("A");
        let paths = balance.candidates(vec![Arc::clone(&first), first, leaf("B")]);
        assert_eq!(paths.len(), 2);
        let attempts = Mutex::new(Vec::new());
        let started = Instant::now();
        let selected = balance
            .dial(paths.clone(), Network::Tcp, |member| {
                let attempts = &attempts;
                async move {
                    let mut calls = attempts.lock();
                    calls.push(member.name().to_owned());
                    if calls.len() == 1 {
                        return Err(std::io::Error::from(ErrorKind::ConnectionRefused).into());
                    }
                    Ok(member.name().to_owned())
                }
            })
            .await
            .unwrap();
        let calls = attempts.lock();
        assert_eq!(calls.len(), 2);
        assert_ne!(calls[0], calls[1]);
        assert_eq!(calls[1], selected);
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(
            paths[balance.pick(&paths, Network::Tcp, 0.0).unwrap()]
                .proxy
                .name(),
            selected
        );
    }

    #[tokio::test(start_paused = true)]
    async fn warm_pool_samples_leave_the_cold_backup_delay_intact() {
        let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
        let route = balance.candidates(vec![leaf("A")]).pop().unwrap();
        let now = Instant::now();
        route
            .path
            .lock()
            .tcp
            .success(now, Duration::from_millis(450), true);
        let delay = route.backup_delay();
        for _ in 0..30 {
            route
                .path
                .lock()
                .tcp
                .success(now, Duration::from_millis(1), false);
        }
        assert_eq!(route.backup_delay(), delay);
        tokio::time::advance(SAMPLE_TTL + Duration::from_secs(1)).await;
        assert_eq!(route.backup_delay(), MIN_BACKUP_DELAY);
    }

    #[tokio::test(start_paused = true)]
    async fn unmetered_hedge_wins_early_without_charging_the_cancelled_dial() {
        let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
        balance.set_network(AdaptiveNetwork::Unmetered);
        let paths = balance.candidates(vec![leaf("A"), leaf("B")]);
        let attempts = AtomicUsize::new(0);
        let started = Instant::now();
        let (result, observed) = crate::group::observe_connection_dial(balance.dial(
            paths.clone(),
            Network::Tcp,
            |member| {
                let attempts = &attempts;
                async move {
                    if attempts.fetch_add(1, Ordering::Relaxed) == 0 {
                        std::future::pending::<()>().await;
                    }
                    Ok(member.name().to_owned())
                }
            },
        ))
        .await;
        assert_eq!(observed.member.unwrap().name(), result.unwrap());
        assert_eq!(started.elapsed(), MIN_BACKUP_DELAY);
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        for route in paths {
            assert_eq!(route.path.lock().tcp.pending, 0);
            assert_eq!(route.path.lock().tcp.failures, 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failure_and_cancellation_stay_bounded() {
        let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
        let paths = balance.candidates(vec![leaf("A"), leaf("B")]);
        let started = Instant::now();
        assert!(balance
            .dial(paths.clone(), Network::Udp, |_| {
                std::future::pending::<meowz_common::Result<()>>()
            })
            .await
            .is_err());
        assert_eq!(started.elapsed(), meowz_common::dial::DIAL_TIMEOUT);
        assert!(paths.iter().all(|path| path.path.lock().udp.pending == 0));
        assert!(paths.iter().all(|path| path.path.lock().tcp.failures == 0));
    }

    #[tokio::test(start_paused = true)]
    async fn meter_policy_and_cancelled_light_probes() {
        let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
        let members = vec![leaf("A"), leaf("B")];
        let period = Duration::from_secs(600);
        balance.set_network(AdaptiveNetwork::Metered);
        assert!(balance.probe(members.clone(), period).is_none());
        balance.set_network(AdaptiveNetwork::Suspended);
        assert!(balance.probe(members.clone(), period).is_none());
        balance.set_network(AdaptiveNetwork::Unmetered);
        let first = balance.probe(members.clone(), period).unwrap();
        assert_eq!(first.member.name(), "A");
        drop(first);
        let second = balance.probe(members.clone(), period).unwrap();
        assert_eq!(second.member.name(), "B");
        (second.complete)(Some(42));
        assert!(balance.probe(members, period).is_none());
    }

    #[test]
    fn late_throughput_cannot_reach_replaced_or_reset_path() {
        let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
        let old = leaf("same");
        let retired = balance.measurement(Arc::clone(&old)).unwrap();
        let replacement = balance.candidates(vec![leaf("same")]).pop().unwrap();
        assert!(!retired.record_transfer(200, 200, Duration::from_secs(1)));
        assert!(retired.record_transfer(0, 2_000_000, Duration::from_secs(1)));
        assert!(replacement.path.lock().throughput.is_none());
        balance.reset();
        let fresh = balance.candidates(vec![old]).pop().unwrap();
        assert!(retired.record_transfer(0, 2_000_000, Duration::from_secs(1)));
        assert!(fresh.path.lock().throughput.is_none());
    }

    #[tokio::test]
    async fn speed_test_cancels_and_releases_its_slot() {
        let balance = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
        let mut test = balance.begin_speed_test().unwrap();
        assert!(balance.begin_speed_test().is_none());
        balance.reset();
        test.cancelled().await;
        drop(test);
        assert!(!balance.cancel_speed_test());
        assert!(balance.begin_speed_test().is_some());
    }
}
