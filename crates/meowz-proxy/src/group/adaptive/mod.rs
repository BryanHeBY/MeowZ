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
    pub weights_revision: String,
    pub network: AdaptiveNetwork,
    pub latency_weight: u16,
    pub bandwidth_weight: u16,
    pub max_attempts: u8,
    pub hedge: bool,
    pub metered_probes: bool,
    pub members: Vec<AdaptiveMemberSnapshot>,
}

/// One member entry in a transactional weight patch batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdaptiveWeightPatch {
    pub member: String,
    /// `Some(weight)` sets a runtime override (`1..=65535`); `None` clears any
    /// runtime override and restores the YAML baseline (default `1`).
    pub weight: Option<u16>,
}

/// Effective member weight returned after committing a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdaptiveMemberWeight {
    pub member: String,
    pub weight: u16,
}

/// Result of a transactional weight batch commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdaptiveWeightsCommit {
    pub weights_revision: String,
    pub members: Vec<AdaptiveMemberWeight>,
}

/// Validation or concurrency failure from [`AdaptiveBalancer::apply_weight_patches`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdaptiveWeightError {
    /// Invalid request payload (empty batch, duplicate member, or weight outside `1..=65535`).
    Invalid(String),
    /// One or more entries reference a member absent from the current candidate snapshot.
    UnknownMember(String),
    /// Revision token mismatch (stale revision or rebuilt group) or ambiguous member name.
    Conflict(String),
}

/// Origin of a member's currently active weight in [`AdaptiveMemberSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdaptiveWeightSource {
    /// Effective weight comes from the YAML baseline (or default `1`).
    Yaml,
    /// Effective weight comes from an active runtime `PATCH` update.
    Runtime,
}

impl AdaptiveWeightSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Yaml => "yaml",
            Self::Runtime => "runtime",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdaptiveMemberSnapshot {
    pub name: String,
    pub weight: u16,
    pub baseline_weight: u16,
    pub weight_source: AdaptiveWeightSource,
    pub available: bool,
    pub score: f64,
    pub share: f64,
    pub latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub latency_age_ms: Option<u64>,
    pub probe_delay_ms: Option<f64>,
    pub probe_delay_age_ms: Option<u64>,
    pub throughput_mbps: Option<f64>,
    pub throughput_age_ms: Option<u64>,
    pub reliability: f64,
    pub failures: u8,
    pub pending: u32,
    pub active_flows: u32,
    pub cooldown_remaining_ms: u64,
    pub udp_available: bool,
    pub udp_score: f64,
    pub udp_share: f64,
    pub udp_latency_ms: Option<f64>,
    pub udp_reliability: f64,
    pub udp_failures: u8,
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
    /// Per-instance random identity folded into `weights_revision` so tokens
    /// minted for a retired or reloaded group instance always fail with 409.
    instance_id: u128,
    /// Lock ordering: NEVER lock a `PathEntry` while holding `runtime`.
    runtime: Mutex<Runtime>,
}

#[derive(Debug, Default)]
struct Runtime {
    paths: HashMap<usize, Member>,
    network: AdaptiveNetwork,
    manual: Option<Weak<tokio::sync::watch::Sender<bool>>>,
    /// Sparse runtime overrides by logical member name. Entries equal to the
    /// YAML baseline are omitted.
    weight_overrides: HashMap<String, u16>,
    weights_revision: u64,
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
            instance_id: rand::random(),
            runtime: Mutex::default(),
        })
    }

    fn baseline_weight(&self, name: &str) -> u16 {
        *self.options.member_weights.get(name).unwrap_or(&1)
    }

    fn effective_weight_in(&self, runtime: &Runtime, name: &str) -> u16 {
        runtime
            .weight_overrides
            .get(name)
            .copied()
            .unwrap_or_else(|| self.baseline_weight(name))
    }

    fn format_revision(&self, revision: u64) -> String {
        format!("{:032x}:{revision}", self.instance_id)
    }

    pub fn weights_revision(&self) -> String {
        let runtime = self.runtime.lock();
        self.format_revision(runtime.weights_revision)
    }

    /// Count distinct transport-eligible member `Arc`s per logical name, using
    /// the exact same filter and pointer deduplication as [`Self::candidates`].
    fn candidate_name_counts(members: &[Arc<dyn Proxy>]) -> HashMap<&str, usize> {
        let mut seen = HashSet::with_capacity(members.len());
        let mut counts = HashMap::with_capacity(members.len());
        for member in members {
            if !is_transport_path(member.as_ref()) {
                continue;
            }
            let key = Arc::as_ptr(member).cast::<()>() as usize;
            if !seen.insert(key) {
                continue;
            }
            *counts.entry(member.name()).or_insert(0) += 1;
        }
        counts
    }

    /// Capture candidate handles, their effective weights, the current
    /// `weights_revision`, and network policy under a single `runtime` lock so
    /// dials and status snapshots never observe a torn batch update.
    fn candidates_with_meta(
        &self,
        mut members: Vec<Arc<dyn Proxy>>,
    ) -> (String, AdaptiveNetwork, Vec<Candidate>) {
        members.retain(|member| is_transport_path(member.as_ref()));
        let mut runtime = self.runtime.lock();
        // Weak references keep removed subscription nodes out of the
        // scheduler without holding on to their transport pools.
        runtime.paths.retain(|_, m| m.proxy.strong_count() != 0);
        let revision = self.format_revision(runtime.weights_revision);
        let network = runtime.network;
        let mut seen = HashSet::with_capacity(members.len());
        let candidates = members
            .into_iter()
            .filter_map(|proxy| {
                let key = Arc::as_ptr(&proxy).cast::<()>() as usize;
                if !seen.insert(key) {
                    return None;
                }
                let weight = self.effective_weight_in(&runtime, proxy.name());
                let member = runtime.paths.entry(key).or_insert_with(|| Member {
                    proxy: Arc::downgrade(&proxy),
                    path: Arc::default(),
                });
                Some(Candidate {
                    proxy,
                    path: Arc::clone(&member.path),
                    weight,
                })
            })
            .collect();
        (revision, network, candidates)
    }

    pub(in crate::group) fn candidates(&self, members: Vec<Arc<dyn Proxy>>) -> Vec<Candidate> {
        self.candidates_with_meta(members).2
    }

    /// Validate and atomically commit a batch of logical member weight updates.
    ///
    /// Either every patch passes validation and takes effect under a single
    /// `runtime` lock acquisition (advancing `weights_revision` at most once),
    /// or the whole batch is rejected leaving all overrides and revision intact.
    pub fn apply_weight_patches(
        &self,
        members: &[Arc<dyn Proxy>],
        expected_revision: &str,
        patches: &[AdaptiveWeightPatch],
    ) -> Result<AdaptiveWeightsCommit, AdaptiveWeightError> {
        if patches.is_empty() {
            return Err(AdaptiveWeightError::Invalid(
                "patches must not be empty".into(),
            ));
        }
        let mut seen_members = HashSet::with_capacity(patches.len());
        for (index, patch) in patches.iter().enumerate() {
            if patch.weight == Some(0) {
                return Err(AdaptiveWeightError::Invalid(format!(
                    "patches[{index}] ({}): weight must be between 1 and 65535",
                    patch.member
                )));
            }
            if !seen_members.insert(patch.member.as_str()) {
                return Err(AdaptiveWeightError::Invalid(format!(
                    "patches[{index}] ({}): duplicate member in batch",
                    patch.member
                )));
            }
        }

        // Compute candidate name multiplicity outside `runtime` so the lock
        // section stays tiny and strictly ordered.
        let name_counts = Self::candidate_name_counts(members);

        let mut runtime = self.runtime.lock();
        let current_revision = self.format_revision(runtime.weights_revision);
        if expected_revision != current_revision {
            return Err(AdaptiveWeightError::Conflict(
                "weights revision mismatch; refresh status and retry".into(),
            ));
        }

        // Validate every member against the snapshot before mutating anything.
        for (index, patch) in patches.iter().enumerate() {
            match name_counts.get(patch.member.as_str()).copied().unwrap_or(0) {
                0 => {
                    return Err(AdaptiveWeightError::UnknownMember(format!(
                        "patches[{index}] ({}): unknown adaptive group member",
                        patch.member
                    )));
                }
                1 => {}
                _ => {
                    return Err(AdaptiveWeightError::Conflict(format!(
                        "patches[{index}] ({}): ambiguous member name shared by multiple proxies",
                        patch.member
                    )));
                }
            }
        }

        let mut changed = false;
        let mut committed = Vec::with_capacity(patches.len());
        for patch in patches {
            let baseline = self.baseline_weight(&patch.member);
            let old_effective = self.effective_weight_in(&runtime, &patch.member);
            let new_effective = patch.weight.unwrap_or(baseline);
            if new_effective != old_effective {
                changed = true;
            }
            if new_effective == baseline {
                runtime.weight_overrides.remove(&patch.member);
            } else {
                runtime
                    .weight_overrides
                    .insert(patch.member.clone(), new_effective);
            }
            committed.push(AdaptiveMemberWeight {
                member: patch.member.clone(),
                weight: new_effective,
            });
        }

        if changed {
            runtime.weights_revision = runtime.weights_revision.wrapping_add(1);
        }
        let weights_revision = self.format_revision(runtime.weights_revision);
        Ok(AdaptiveWeightsCommit {
            weights_revision,
            members: committed,
        })
    }

    /// Carry runtime weight overrides from a predecessor adaptive group during
    /// a warm routing rebuild (`Tunnel::update_routing`).
    ///
    /// Only overrides whose member is uniquely present in `new_members` and
    /// whose YAML baseline weight is unchanged are inherited. The new group
    /// keeps its own fresh `instance_id` and revision counter so tokens minted
    /// for the old group still conflict.
    pub fn inherit_weight_overrides(&self, old: &Self, new_members: &[Arc<dyn Proxy>]) {
        if std::ptr::eq(self, old) {
            return;
        }
        // Snapshot old overrides and drop `old.runtime` before locking `self.runtime`
        // so two balancer locks are never held simultaneously.
        let carried: Vec<(String, u16, u16)> = {
            let old_runtime = old.runtime.lock();
            if old_runtime.weight_overrides.is_empty() {
                return;
            }
            old_runtime
                .weight_overrides
                .iter()
                .map(|(name, &weight)| (name.clone(), weight, old.baseline_weight(name)))
                .collect()
        };
        let new_counts = Self::candidate_name_counts(new_members);
        let mut runtime = self.runtime.lock();
        for (name, weight, old_baseline) in carried {
            if new_counts.get(name.as_str()).copied() != Some(1) {
                continue;
            }
            let new_baseline = self.baseline_weight(&name);
            if new_baseline != old_baseline || weight == new_baseline {
                continue;
            }
            runtime.weight_overrides.insert(name, weight);
        }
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
            .map(|c| c.score_factors(network, now))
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
        let (weights_revision, network, candidates) = self.candidates_with_meta(members);
        let mut tcp_factors = Vec::with_capacity(candidates.len());
        let mut udp_factors = Vec::with_capacity(candidates.len());
        let mut snapshots = Vec::with_capacity(candidates.len());
        for candidate in &candidates {
            let weight = candidate.weight;
            let baseline_weight = self.baseline_weight(candidate.proxy.name());
            let weight_source = if weight == baseline_weight {
                AdaptiveWeightSource::Yaml
            } else {
                AdaptiveWeightSource::Runtime
            };
            let active_flows = candidate.path.active_flows();
            let supports_udp = candidate.proxy.support_udp();
            let path = candidate.path.lock();
            let tcp = &path.tcp;
            let available = tcp.available(now);
            let (latency_ms, latency_age_ms) = tcp
                .latency
                .and_then(|s| s.fresh_with_age_ms(now))
                .map_or((None, None), |(v, age)| (Some(v), Some(age)));
            let jitter_ms = tcp.latency_dev.and_then(|s| s.fresh(now));
            let (probe_delay_ms, probe_delay_age_ms) = path
                .probe_delay
                .and_then(|s| s.fresh_with_age_ms(now))
                .map_or((None, None), |(v, age)| (Some(v), Some(age)));
            let effective_latency_ms = tcp.effective_latency_ms(path.probe_delay, now);
            let (throughput_mbps, throughput_age_ms) = path
                .throughput
                .and_then(|s| s.fresh_with_age_ms(now))
                .map_or((None, None), |(v, age)| (Some(v), Some(age)));
            let reliability = tcp.stability.reliability(now);
            let failures = tcp.recent_failures(now);
            let pending = tcp.pending;
            let cooldown_remaining_ms = tcp.cooldown_remaining_ms(now);

            let udp = &path.udp;
            let udp_available = supports_udp && udp.available(now);
            let udp_latency_ms = udp.latency.and_then(|s| s.fresh(now));
            let udp_effective_latency_ms = udp.effective_latency_ms(path.probe_delay, now);
            let udp_reliability = udp.stability.reliability(now);
            let udp_failures = udp.recent_failures(now);
            let udp_pending = udp.pending;
            let udp_cooldown_remaining_ms = udp.cooldown_remaining_ms(now);
            drop(path);

            tcp_factors.push(ScoreFactors {
                weight,
                available,
                effective_latency_ms,
                throughput_mbps,
                reliability,
                failures,
                pending,
                active_flows,
            });
            udp_factors.push(ScoreFactors {
                weight,
                available: udp_available,
                effective_latency_ms: udp_effective_latency_ms,
                throughput_mbps,
                reliability: udp_reliability,
                failures: udp_failures,
                pending: udp_pending,
                active_flows,
            });
            snapshots.push(AdaptiveMemberSnapshot {
                name: candidate.proxy.name().to_owned(),
                weight,
                baseline_weight,
                weight_source,
                available,
                score: 0.0,
                share: 0.0,
                latency_ms,
                jitter_ms,
                latency_age_ms,
                probe_delay_ms,
                probe_delay_age_ms,
                throughput_mbps,
                throughput_age_ms,
                reliability,
                failures,
                pending,
                active_flows,
                cooldown_remaining_ms,
                udp_available,
                udp_score: 0.0,
                udp_share: 0.0,
                udp_latency_ms,
                udp_reliability,
                udp_failures,
                udp_cooldown_remaining_ms,
            });
        }
        let delay_share = self.options.delay_share();
        let tcp_scores = score_all(&tcp_factors, delay_share);
        let tcp_total: f64 = tcp_scores.iter().sum();
        let udp_scores = score_all(&udp_factors, delay_share);
        let udp_total: f64 = udp_scores.iter().sum();
        for ((member, score), udp_score) in snapshots.iter_mut().zip(tcp_scores).zip(udp_scores) {
            member.score = score;
            member.share = if tcp_total > 0.0 {
                score / tcp_total
            } else {
                0.0
            };
            member.udp_score = udp_score;
            member.udp_share = if udp_total > 0.0 {
                udp_score / udp_total
            } else {
                0.0
            };
        }
        AdaptiveSnapshot {
            weights_revision,
            network,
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
