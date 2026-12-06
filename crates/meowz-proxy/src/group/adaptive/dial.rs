//! Connection-level adaptive dialing, hedging, outer-probe failover, and blame policy.

use super::state::{score_all, Candidate, Trial};
use super::{AdaptiveBalancer, AdaptiveNetwork, MAX_ATTEMPTS};
use crate::group::{commit_adaptive_pick, observe_connection_dial, DialObservation};
use futures::stream::{FuturesUnordered, StreamExt};
use meowz_common::{AdapterType, MeowZError, Network, Proxy};
use std::collections::HashSet;
use std::io::ErrorKind;
use std::ops::ControlFlow;
use std::sync::Arc;
use tokio::time::Instant;

static BACKUP_DIALS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);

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

pub(super) fn is_blamable(proxy: &dyn Proxy) -> bool {
    !matches!(
        proxy.adapter_type(),
        AdapterType::Direct | AdapterType::Compatible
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
    if !is_blamable(member) || !retryable(member, error) || error.is_capability_error() {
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
            | ErrorKind::UnexpectedEof
            | ErrorKind::BrokenPipe
            | ErrorKind::Other => Some(false),
            _ => None,
        },
        MeowZError::ProxyAuthFailed
        | MeowZError::NoAcceptableMethod
        | MeowZError::HttpConnectFailed(407) => Some(true),
        // Protocol-level errors (QUIC/TLS/WS/H2/Auth/Resolve mapped by proxy
        // adapters into `MeowZError::Proxy` or `Dns`) count as soft failures so
        // broken Hysteria2/Trojan/VLESS paths lose reliability and enter cooldown.
        MeowZError::Proxy(_)
        | MeowZError::Dns(_)
        | MeowZError::NoProxyAvailable
        | MeowZError::HttpConnectFailed(500..=599) => Some(false),
        MeowZError::RelayHopFailed { source, .. } => blame(member, source),
        _ => None,
    }
}

struct AttemptOutcome<T> {
    member: Arc<dyn Proxy>,
    observation: DialObservation,
    trial: Trial,
    cold: bool,
    result: meowz_common::Result<T>,
}

fn settle_attempt<T>(
    outcome: AttemptOutcome<T>,
    attach_flow: bool,
) -> ControlFlow<meowz_common::Result<T>, MeowZError> {
    let AttemptOutcome {
        member,
        observation,
        trial,
        cold,
        result,
    } = outcome;
    match result {
        Ok(connection) => {
            trial.success(cold);
            let leaf = observation.member.as_deref().unwrap_or(member.as_ref());
            let flow = attach_flow.then(|| trial.flow(is_blamable(leaf)));
            commit_adaptive_pick(member, observation, flow);
            ControlFlow::Break(Ok(connection))
        }
        Err(error) => {
            let leaf = observation.member.as_deref().unwrap_or(member.as_ref());
            if let Some(definitive) = blame(leaf, &error) {
                trial.failure(definitive);
            }
            let retry = retryable(leaf, &error);
            commit_adaptive_pick(member, observation, None);
            if !retry {
                return ControlFlow::Break(Err(error));
            }
            ControlFlow::Continue(error)
        }
    }
}

fn split_deadline(
    now: Instant,
    deadline: Instant,
    attempts_left: usize,
    remaining_available: usize,
) -> Instant {
    let shares = attempts_left.min(1 + remaining_available);
    if shares > 1 {
        let remaining = deadline.saturating_duration_since(now);
        now + remaining / u32::try_from(shares).unwrap_or(2)
    } else {
        deadline
    }
}

impl AdaptiveBalancer {
    /// Unified entry point for `LoadBalanceGroup` TCP/UDP dials so each caller
    /// instantiates only one `open` closure type instead of duplicating
    /// monomorphizations across `dial` and `dial_probe`.
    pub(in crate::group) async fn dial_for<T, F, Fut>(
        &self,
        candidates: Vec<Candidate>,
        network: Network,
        internal: bool,
        open: F,
    ) -> meowz_common::Result<T>
    where
        F: Fn(Arc<dyn Proxy>) -> Fut,
        Fut: std::future::Future<Output = meowz_common::Result<T>>,
    {
        if internal {
            self.dial_probe(candidates, network, open).await
        } else {
            self.dial(candidates, network, open).await
        }
    }

    /// Try each candidate at most once within the enclosing dial deadline.
    /// Each attempt owns its own task-local observations so a losing hedge
    /// cannot replace the actual connection's traffic attribution. Returning
    /// early on a winner drops losing futures inside `FuturesUnordered`,
    /// releasing their `Trial` (`pending -= 1`) and `BACKUP_DIALS` permit
    /// without recording a failure.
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
        let deadline = meowz_common::dial::dial_deadline()
            .unwrap_or_else(|| Instant::now() + meowz_common::dial::DIAL_TIMEOUT);
        let mut attempts = usize::from(self.options.max_attempts).min(candidates.len());
        let hedge = self.options.hedge
            && network == Network::Tcp
            && self.network() == AdaptiveNetwork::Unmetered;
        let mut pending = FuturesUnordered::new();
        let mut last_error = MeowZError::NoProxyAvailable;
        let mut can_hedge = hedge;
        let mut tried_any = false;

        loop {
            let mut hedge_at = None;
            if pending.is_empty() {
                if attempts == 0 || Instant::now() >= deadline {
                    return Err(last_error);
                }
                let picked = self.take(&mut candidates, network).or_else(|| {
                    // When every member is in cooldown, admit at most one
                    // in-flight recovery trial on the soonest-expiring path so
                    // transient network blips recover promptly without a stampede.
                    (!tried_any)
                        .then(|| self.take_earliest_cooled(&mut candidates, network))
                        .flatten()
                });
                let Some((candidate, trial)) = picked else {
                    return Err(last_error);
                };
                tried_any = true;
                let now = Instant::now();
                let remaining_available = candidates
                    .iter()
                    .filter(|c| c.path.lock().transport(network).available(now))
                    .count();
                let attempt_deadline = split_deadline(now, deadline, attempts, remaining_available);
                let reserve_backup = attempts > 1 && remaining_available > 0;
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
                                candidates.extend(same_network);
                                let now = Instant::now();
                                // Reserve budget for attempts 3..=4 if any remain after this hedge.
                                let remaining_available = candidates
                                    .iter()
                                    .filter(|c| c.path.lock().transport(network).available(now))
                                    .count();
                                let backup_deadline =
                                    split_deadline(now, deadline, attempts, remaining_available);
                                pending.push(run_attempt(
                                    backup,
                                    trial,
                                    backup_deadline,
                                    &open,
                                    Some(slot),
                                ));
                                attempts -= 1;
                            } else {
                                candidates.extend(same_network);
                            }
                        }
                        can_hedge = false;
                        continue;
                    }
                }
            } else {
                pending.next().await
            };
            let Some(outcome) = finished else {
                return Err(last_error);
            };
            match settle_attempt(outcome, network == Network::Tcp) {
                ControlFlow::Break(result) => return result,
                ControlFlow::Continue(error) => last_error = error,
            }
        }
    }

    /// Serial probe dial for outer groups (`Fallback`, `URLTest`, `/delay`):
    /// try members in descending adaptive score order (never hedging) so one
    /// dead member does not mark the entire adaptive group dead while another
    /// member can still serve traffic.
    pub(super) async fn dial_probe<T, F, Fut>(
        &self,
        candidates: Vec<Candidate>,
        network: Network,
        open: F,
    ) -> meowz_common::Result<T>
    where
        F: Fn(Arc<dyn Proxy>) -> Fut,
        Fut: std::future::Future<Output = meowz_common::Result<T>>,
    {
        let now = Instant::now();
        let deadline = meowz_common::dial::dial_deadline()
            .unwrap_or_else(|| now + meowz_common::dial::DIAL_TIMEOUT);
        let factors: Vec<_> = candidates
            .iter()
            .map(|c| {
                let weight = self.member_weight(c.proxy.name());
                let factor = c.score_factors(weight, network, now);
                let cooldown_ms = if factor.available {
                    0
                } else {
                    c.path.lock().transport(network).cooldown_remaining_ms(now)
                };
                (factor, cooldown_ms)
            })
            .collect();
        let score_inputs: Vec<_> = factors.iter().map(|(f, _)| *f).collect();
        let scores = score_all(&score_inputs, self.options.delay_share());

        let mut ordered: Vec<(Candidate, bool, f64, u64)> = candidates
            .into_iter()
            .zip(factors)
            .zip(scores)
            .map(|((candidate, (factor, cooldown_ms)), score)| {
                (candidate, factor.available, score, cooldown_ms)
            })
            .collect();
        ordered.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| b.2.total_cmp(&a.2))
                .then_with(|| a.3.cmp(&b.3))
        });

        let limit = ordered.len().min(MAX_ATTEMPTS);
        ordered.truncate(limit);
        let mut last_error = MeowZError::NoProxyAvailable;
        let mut tried = 0usize;
        let mut iter = ordered.into_iter();
        while let Some((candidate, available, _, _)) = iter.next() {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let trial = if available {
                candidate.claim(network)
            } else if tried == 0 {
                candidate.claim_emergency(network)
            } else {
                None
            };
            let Some(trial) = trial else {
                continue;
            };
            tried += 1;
            // Only reserve budget for remaining tail candidates that can actually run.
            let remaining_runnable = iter
                .as_slice()
                .iter()
                .filter(|(_, avail, _, _)| *avail)
                .count();
            let attempt_deadline = split_deadline(
                now,
                deadline,
                limit.saturating_sub(tried - 1),
                remaining_runnable,
            );
            let outcome = run_attempt(candidate, trial, attempt_deadline, &open, None).await;
            match settle_attempt(outcome, false) {
                ControlFlow::Break(result) => return result,
                ControlFlow::Continue(error) => last_error = error,
            }
        }
        Err(last_error)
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

    fn take_earliest_cooled(
        &self,
        candidates: &mut Vec<Candidate>,
        network: Network,
    ) -> Option<(Candidate, Trial)> {
        loop {
            let best = candidates
                .iter()
                .enumerate()
                .filter_map(|(idx, candidate)| {
                    let path = candidate.path.lock();
                    let state = path.transport(network);
                    (state.pending == 0).then_some((idx, state.cooldown_until))
                })
                .min_by_key(|(_, until)| *until)
                .map(|(idx, _)| idx)?;
            let candidate = candidates.swap_remove(best);
            if let Some(trial) = candidate.claim_emergency(network) {
                return Some((candidate, trial));
            }
        }
    }
}

async fn run_attempt<T, F, Fut>(
    candidate: Candidate,
    trial: Trial,
    deadline: Instant,
    open: &F,
    _slot: Option<tokio::sync::SemaphorePermit<'static>>,
) -> AttemptOutcome<T>
where
    F: Fn(Arc<dyn Proxy>) -> Fut,
    Fut: std::future::Future<Output = meowz_common::Result<T>>,
{
    let ((result, cold), observation) =
        observe_connection_dial(meowz_common::dial::observe_fresh_socket(async {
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
    AttemptOutcome {
        member: candidate.proxy,
        observation,
        trial,
        cold,
        result,
    }
}
