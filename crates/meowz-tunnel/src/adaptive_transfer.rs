//! Stack-allocated TCP relay telemetry for adaptive load-balance flows.
//!
//! # Hot-Path & Concurrency Invariants
//! - Lives on the relay task's stack frame (`Option<AdaptiveTransfer>`): zero
//!   per-flow heap allocations and zero socket wrapping (preserving Linux
//!   `splice(2)` and ADR-0008 HP-1).
//! - Uses `AtomicU64`/`AtomicBool` instead of `Cell` because `&AdaptiveTransfer`
//!   is shared by both `on_a_to_b` and `on_b_to_a` progress closures inside the
//!   `Send` future returned by `copy_bidirectional_buf_tracked_wg`, requiring
//!   `AdaptiveTransfer: Sync`.
//! - `Ordering::Relaxed` is sound because `copy_bidirectional_buf_tracked_wg`
//!   polls both directions serially on one task inside a single `poll_fn`, and
//!   `Drop` runs exclusively after the relay finishes or is cancelled.
//! - `0` is the sentinel for "no I/O observed yet", so timestamps store
//!   `elapsed_us.max(1)`.
//! - `on_io` reads `Instant::elapsed()` per relay chunk only for adaptive flows
//!   (non-adaptive flows skip it completely); cheap under Linux vDSO.
//! - `outcome_recorded` guarantees at-most-once post-dial health settlement:
//!   the **first** `on_download()` eagerly calls `record_verified_reply(ttfb)`
//!   (avoiding stale TTFB or post-outage corruption when long-lived HTTP/2 or
//!   WebSocket streams close minutes later), while `on_relay_error` reports
//!   proxy-side zero-reply transport faults.

use crate::relay::is_proxy_side_relay_error;
use crate::statistics::ConnCounters;
use meowz_proxy::group::adaptive::AdaptiveFlow;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Idle gaps longer than 1 s (typical of HTTP/2 or WebSocket keep-alive pauses)
/// are excluded from per-direction active transfer time so long-lived idle
/// connections do not drag a high-bandwidth path's throughput estimate down.
const ADAPTIVE_IDLE_GAP_US: u64 = 1_000_000;

/// Per-direction active duration tracker so cross-direction request→response
/// server think time / RTT is never folded into passive throughput.
struct DirectionClock {
    first_us: AtomicU64,
    last_us: AtomicU64,
    active_us: AtomicU64,
}

impl DirectionClock {
    const fn new() -> Self {
        Self {
            first_us: AtomicU64::new(0),
            last_us: AtomicU64::new(0),
            active_us: AtomicU64::new(0),
        }
    }

    /// Record a chunk timestamp (`now_us >= 1`). Returns `true` on the first
    /// observation in this direction.
    fn record(&self, now_us: u64) -> bool {
        let is_first = self.first_us.load(Ordering::Relaxed) == 0
            && self
                .first_us
                .compare_exchange(0, now_us, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok();
        let prev = self.last_us.swap(now_us, Ordering::Relaxed);
        if prev != 0 {
            let delta = now_us.saturating_sub(prev);
            if delta <= ADAPTIVE_IDLE_GAP_US {
                self.active_us.fetch_add(delta, Ordering::Relaxed);
            }
        }
        is_first
    }

    fn first_us(&self) -> u64 {
        self.first_us.load(Ordering::Relaxed)
    }

    fn active_duration(&self) -> Duration {
        Duration::from_micros(self.active_us.load(Ordering::Relaxed))
    }
}

pub(crate) struct AdaptiveTransfer {
    path: AdaptiveFlow,
    counters: Arc<ConnCounters>,
    started: Instant,
    up_clock: DirectionClock,
    dn_clock: DirectionClock,
    outcome_recorded: AtomicBool,
}

impl AdaptiveTransfer {
    pub(crate) fn new(path: AdaptiveFlow, counters: Arc<ConnCounters>) -> Self {
        Self {
            path,
            counters,
            started: Instant::now(),
            up_clock: DirectionClock::new(),
            dn_clock: DirectionClock::new(),
            outcome_recorded: AtomicBool::new(false),
        }
    }

    fn now_us(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_micros())
            .unwrap_or(u64::MAX)
            .max(1)
    }

    pub(crate) fn on_upload(&self) {
        self.up_clock.record(self.now_us());
    }

    pub(crate) fn on_download(&self) {
        let is_first = self.dn_clock.record(self.now_us());
        if is_first && !self.outcome_recorded.swap(true, Ordering::Relaxed) {
            self.path.record_verified_reply(self.ttfb());
        }
    }

    pub(crate) fn on_relay_error(&self, err: &std::io::Error, prefix_failed: bool) {
        if !prefix_failed && !is_proxy_side_relay_error(err) {
            return;
        }
        let up = self.counters.upload_bytes();
        let dn = self.counters.download_bytes();
        if (prefix_failed || up > 0)
            && dn == 0
            && !self.outcome_recorded.swap(true, Ordering::Relaxed)
        {
            self.path.record_early_relay_error(err);
        }
    }

    fn ttfb(&self) -> Option<Duration> {
        let up = self.up_clock.first_us();
        let dn = self.dn_clock.first_us();
        (up != 0 && dn >= up).then(|| Duration::from_micros(dn - up))
    }
}

impl Drop for AdaptiveTransfer {
    fn drop(&mut self) {
        let up = u64::try_from(self.counters.upload_bytes()).unwrap_or_default();
        let dn = u64::try_from(self.counters.download_bytes()).unwrap_or_default();
        let active = if dn >= up {
            self.dn_clock.active_duration()
        } else {
            self.up_clock.active_duration()
        };
        self.path.record_transfer(up, dn, active);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meowz_common::Proxy;
    use meowz_proxy::group::adaptive::{AdaptiveBalancer, AdaptiveOptions};

    fn test_member(yaml: &str, name: &str) -> Arc<dyn Proxy> {
        let raw: meowz_config::raw::RawConfig = serde_saphyr::from_str(yaml).unwrap();
        let built = meowz_config::rebuild_from_raw(&raw).unwrap();
        Arc::clone(built.proxies.get(name).unwrap())
    }

    #[test]
    fn active_duration_is_per_direction_and_excludes_idle_and_think_time() {
        let member = test_member("proxies:\n  - {name: node-a, type: direct}\n", "node-a");
        let balancer = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
        let flow = balancer.measurement(Arc::clone(&member)).unwrap();
        let counters = Arc::new(ConnCounters::default());
        counters.upload.store(256, Ordering::Relaxed);
        counters.download.store(512 * 1024, Ordering::Relaxed);

        let transfer = AdaptiveTransfer::new(flow, counters);
        // Upload at t=1ms, server thinks 800ms, then download streams over 250ms
        // followed by a 2s keep-alive idle gap. Only the 250ms download window
        // should count toward download throughput (~16.8 Mbps).
        transfer.up_clock.record(1_000);
        transfer.dn_clock.record(801_000);
        transfer.dn_clock.record(1_051_000);
        transfer.dn_clock.record(3_051_000);
        assert_eq!(transfer.ttfb(), Some(Duration::from_millis(800)));
        assert_eq!(
            transfer.dn_clock.active_duration(),
            Duration::from_millis(250)
        );
        drop(transfer);

        let snap = balancer.snapshot(vec![member]);
        let mbps = snap.members[0]
            .throughput_mbps
            .expect("active transfer should record throughput");
        assert!(
            mbps > 15.0 && mbps < 18.0,
            "expected ~16.8 Mbps from 250ms download window, got {mbps}"
        );
    }

    #[test]
    fn client_side_reset_never_blames_proxy_while_proxy_side_fault_does() {
        let member = test_member(
            "proxies:\n  - {name: node-s, type: socks5, server: 127.0.0.1, port: 1080}\n",
            "node-s",
        );
        let balancer = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();

        // Client-side reset (untagged io::Error) must not reduce reliability.
        let flow = balancer.measurement(Arc::clone(&member)).unwrap();
        let counters = Arc::new(ConnCounters::default());
        counters.upload.store(128, Ordering::Relaxed);
        let transfer = AdaptiveTransfer::new(flow, Arc::clone(&counters));
        let before = balancer.snapshot(vec![Arc::clone(&member)]).members[0].reliability;
        transfer.on_relay_error(
            &std::io::Error::new(std::io::ErrorKind::ConnectionReset, "client-to-proxy: rst"),
            false,
        );
        drop(transfer);
        let after_client_rst = balancer.snapshot(vec![Arc::clone(&member)]).members[0].reliability;
        assert_eq!(after_client_rst, before);

        // Proxy-side prefix write fault MUST reduce reliability.
        let flow = balancer.measurement(Arc::clone(&member)).unwrap();
        let transfer = AdaptiveTransfer::new(flow, Arc::clone(&counters));
        transfer.on_relay_error(
            &std::io::Error::new(std::io::ErrorKind::ConnectionReset, "rst"),
            true,
        );
        drop(transfer);
        let after_proxy_rst = balancer.snapshot(vec![Arc::clone(&member)]).members[0].reliability;
        assert!(
            after_proxy_rst < before,
            "proxy-side zero-reply fault should reduce reliability ({before} -> {after_proxy_rst})"
        );

        // End-to-end: a real proxy-side idle timeout from `relay` must also reduce reliability.
        let flow = balancer.measurement(Arc::clone(&member)).unwrap();
        let transfer = AdaptiveTransfer::new(flow, counters);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let err = rt.block_on(async {
            let (mut a, _a_peer) = tokio::io::duplex(64);
            let (mut b, _b_peer) = tokio::io::duplex(64);
            let mut buf_a = [0u8; 64];
            let mut buf_b = [0u8; 64];
            crate::relay::copy_bidirectional_buf_tracked_idle(
                &mut a,
                &mut b,
                &mut buf_a,
                &mut buf_b,
                |_| {},
                |_| {},
                Some(Duration::from_millis(50)),
            )
            .await
            .unwrap_err()
        });
        assert!(is_proxy_side_relay_error(&err));
        transfer.on_relay_error(&err, false);
        drop(transfer);
        let after_idle = balancer.snapshot(vec![member]).members[0].reliability;
        assert!(
            after_idle < after_proxy_rst,
            "proxy-side idle timeout from relay should reduce reliability ({after_proxy_rst} -> {after_idle})"
        );
    }

    #[test]
    fn first_download_records_verified_reply_eagerly_before_drop() {
        let member = test_member("proxies:\n  - {name: node-a, type: direct}\n", "node-a");
        let balancer = AdaptiveBalancer::new(AdaptiveOptions::default()).unwrap();
        let flow = balancer.measurement(Arc::clone(&member)).unwrap();
        let counters = Arc::new(ConnCounters::default());
        let transfer = AdaptiveTransfer::new(flow, counters);
        transfer.on_upload();
        std::thread::sleep(Duration::from_millis(5));
        transfer.on_download();
        // Latency must already be recorded while the long-lived stream stays open.
        let snap = balancer.snapshot(vec![member]);
        assert!(
            snap.members[0].latency_ms.is_some(),
            "first download should record TTFB eagerly instead of waiting for Drop"
        );
        drop(transfer);
    }
}
