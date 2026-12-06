//! Connection-level adaptive selection. Samples belong to a concrete member
//! instance and a network epoch. A provider refresh or outbound reset cannot
//! carry an old member's measurements into a replacement with the same name.

mod dial;
mod state;
#[cfg(test)]
mod tests;

pub use dial::is_transport_path;
pub use state::AdaptiveFlow;
pub(in crate::group) use state::Candidate;

use meowz_common::{Network, Proxy};
use parking_lot::Mutex;
use state::{score_all, PathEntry, Sample, ScoreFactors};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::time::Instant;

pub(super) const MAX_ATTEMPTS: usize = 4;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AdaptiveNetwork {
    #[default]
    Unknown,
    Unmetered,
    Metered,
    Suspended,
}

impl AdaptiveNetwork {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Unmetered => "unmetered",
            Self::Metered => "metered",
            Self::Suspended => "suspended",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdaptiveSnapshot {
    pub network: AdaptiveNetwork,
    pub latency_weight: u16,
    pub bandwidth_weight: u16,
    pub max_attempts: u8,
    pub hedge: bool,
    pub metered_probes: bool,
    pub members: Vec<AdaptiveMemberSnapshot>,
}

#[derive(Debug, Clone)]
pub struct AdaptiveMemberSnapshot {
    pub name: String,
    pub weight: u16,
    pub available: bool,
    pub score: f64,
    pub share: f64,
    pub latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub probe_delay_ms: Option<f64>,
    pub throughput_mbps: Option<f64>,
    pub reliability: f64,
    pub failures: u8,
    pub pending: u32,
    pub active_flows: u32,
    pub cooldown_remaining_ms: u64,
    pub udp_available: bool,
    pub udp_reliability: f64,
    pub udp_cooldown_remaining_ms: u64,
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
        if !(1..=MAX_ATTEMPTS).contains(&usize::from(self.max_attempts)) {
            return Err("adaptive.max-attempts must be between 1 and 4");
        }
        Ok(())
    }

    pub(super) fn delay_share(&self) -> f64 {
        let latency = f64::from(self.latency_weight);
        latency / (latency + f64::from(self.bandwidth_weight))
    }
}

#[derive(Debug)]
pub struct AdaptiveBalancer {
    pub(in crate::group) options: AdaptiveOptions,
    /// Lock ordering: NEVER lock a `PathEntry` while holding `runtime`.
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
    path: Arc<PathEntry>,
}

impl std::fmt::Debug for Member {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Member")
            .field("path", &self.path)
            .finish_non_exhaustive()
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

impl AdaptiveBalancer {
    pub fn new(options: AdaptiveOptions) -> Result<Self, &'static str> {
        options.validate()?;
        Ok(Self {
            options,
            runtime: Mutex::default(),
        })
    }

    pub(super) fn member_weight(&self, name: &str) -> u16 {
        *self.options.member_weights.get(name).unwrap_or(&1)
    }

    pub(in crate::group) fn candidates(&self, mut members: Vec<Arc<dyn Proxy>>) -> Vec<Candidate> {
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

    pub(in crate::group) fn pick(
        &self,
        candidates: &[Candidate],
        network: Network,
        draw: f64,
    ) -> Option<usize> {
        let now = Instant::now();
        let factors: Vec<ScoreFactors> = candidates
            .iter()
            .map(|c| c.score_factors(self.member_weight(c.proxy.name()), network, now))
            .collect();
        let scores = score_all(&factors, self.options.delay_share());
        let total: f64 = scores.iter().sum();
        if total <= 0.0 {
            return None;
        }
        let mut target = draw * total;
        let mut last_positive = None;
        for (index, score) in scores.into_iter().enumerate() {
            if score > 0.0 {
                last_positive = Some(index);
                if target < score {
                    return Some(index);
                }
            }
            target -= score;
        }
        // Floating-point rounding near draw=1.0 can leave a tiny positive residual;
        // fall back to the last positive candidate instead of returning None.
        last_positive
    }

    pub fn snapshot(&self, members: Vec<Arc<dyn Proxy>>) -> AdaptiveSnapshot {
        let now = Instant::now();
        let candidates = self.candidates(members);
        let mut factors = Vec::with_capacity(candidates.len());
        let mut snapshots = Vec::with_capacity(candidates.len());
        for candidate in &candidates {
            let weight = self.member_weight(candidate.proxy.name());
            let active_flows = candidate.path.active_flows();
            let supports_udp = candidate.proxy.support_udp();
            let path = candidate.path.lock();
            let tcp = &path.tcp;
            let available = tcp.available(now);
            let latency_ms = tcp.latency.and_then(|s| s.fresh(now));
            let jitter_ms = tcp.latency_dev.and_then(|s| s.fresh(now));
            let probe_delay_ms = path.probe_delay.and_then(|s| s.fresh(now));
            let effective_latency_ms = tcp.effective_latency_ms(path.probe_delay, now);
            let throughput_mbps = path.throughput.and_then(|s| s.fresh(now));
            let reliability = tcp.stability.reliability(now);
            let failures = tcp.recent_failures(now);
            let pending = tcp.pending;
            let cooldown_remaining_ms = tcp.cooldown_remaining_ms(now);
            let udp_available = supports_udp && path.udp.available(now);
            let udp_reliability = path.udp.stability.reliability(now);
            let udp_cooldown_remaining_ms = path.udp.cooldown_remaining_ms(now);
            drop(path);

            factors.push(ScoreFactors {
                weight,
                available,
                effective_latency_ms,
                throughput_mbps,
                reliability,
                failures,
                pending,
                active_flows,
            });
            snapshots.push(AdaptiveMemberSnapshot {
                name: candidate.proxy.name().to_owned(),
                weight,
                available,
                score: 0.0,
                share: 0.0,
                latency_ms,
                jitter_ms,
                probe_delay_ms,
                throughput_mbps,
                reliability,
                failures,
                pending,
                active_flows,
                cooldown_remaining_ms,
                udp_available,
                udp_reliability,
                udp_cooldown_remaining_ms,
            });
        }
        let scores = score_all(&factors, self.options.delay_share());
        let total: f64 = scores.iter().sum();
        for (member, score) in snapshots.iter_mut().zip(scores) {
            member.score = score;
            member.share = if total > 0.0 { score / total } else { 0.0 };
        }
        AdaptiveSnapshot {
            network: self.network(),
            latency_weight: self.options.latency_weight,
            bandwidth_weight: self.options.bandwidth_weight,
            max_attempts: self.options.max_attempts,
            hedge: self.options.hedge,
            metered_probes: self.options.metered_probes,
            members: snapshots,
        }
    }

    pub(super) fn network(&self) -> AdaptiveNetwork {
        self.runtime.lock().network
    }

    pub fn set_network(&self, network: AdaptiveNetwork) {
        self.runtime.lock().network = network;
    }

    pub(in crate::group) fn reset(&self) {
        // In-flight trials and flow samples retain only their detached PathEntry.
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

    pub(in crate::group) fn probe(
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
                && last.is_none_or(|at| now.saturating_duration_since(at) >= interval)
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
                            Sample::update(&mut path.probe_delay, f64::from(ms.max(1)), now, 0.2);
                            path.tcp.probe_success(now);
                        }
                        None => path.tcp.failure(now, false),
                    }
                }),
            });
        }
        None
    }

    pub fn measurement(&self, proxy: Arc<dyn Proxy>) -> Option<AdaptiveFlow> {
        let blamable = dial::is_blamable(proxy.as_ref());
        self.candidates(vec![proxy])
            .pop()
            .map(|candidate| AdaptiveFlow {
                path: candidate.path,
                counted: false,
                blamable,
                revision: None,
            })
    }
}
