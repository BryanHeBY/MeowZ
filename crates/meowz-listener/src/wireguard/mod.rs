//! WireGuard inbound listener (`listeners:` entry `type: wireguard`).
//!
//! meowz is the WireGuard *responder* here: it binds one UDP socket and
//! serves a static peer table. Each peer owns a vendored-boringtun
//! [`meowz_wireguard::Tunn`]; a handshake initiation is dispatched by the
//! peer public key it decrypts to, every other packet by the
//! `receiver_idx >> 8` slot namespace (see `demux.rs`). Decrypted inner
//! IPv4/IPv6 packets are terminated in userspace — TCP by a smoltcp
//! `Interface` behind a lazy per-(peer, dport) listen pool, UDP by a
//! per-flow `dial_udp` task — and routed through the normal tunnel, so
//! the listener is semantically a TUN inbound carried over WireGuard
//! (the sing-box `wireguard` inbound's shape).
//!
//! Everything smoltcp and every `Tunn` lives on one dedicated actor
//! thread running a current-thread Tokio runtime — the same actor
//! pattern as the outbound pump (`meowz-proxy/src/wireguard/pump.rs`).
//! Only the `Send` pieces cross: the bound std socket, the typed config,
//! the tunnel handle, and mpsc channels for conn/flow payload. Routing
//! tasks (TCP `route_inbound_tcp`, UDP flow loops) are spawned back onto
//! the main runtime through the `Handle` captured at [`spawn`](WireGuardListener::spawn).

mod actor;
mod demux;
mod inner_udp;
mod peer;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use std::{io, net::SocketAddr};

use meowz_tunnel::Tunnel;
use smol_str::SmolStr;
use tracing::debug;

use crate::sniffer::SnifferRuntime;

/// Listener-facing spec for one `type: wireguard` listener, mapped
/// from `meowz_config::WgListenerConfig` by the app layer — the same
/// ctor-args boundary `TunListenerConfig` keeps between meowz-config
/// and meowz-listener (this crate never takes a meowz-config type).
///
/// `Debug` is hand-rolled so `private_key`/`preshared_key` stay
/// out of logs.
#[derive(Clone)]
pub struct WgListenerSpec {
    /// Listener static private key, 32 bytes. Never logged.
    pub private_key: [u8; 32],
    /// Static peer table — at least one entry (config validation
    /// guarantees it; the demux rejects an overflowing table).
    pub peers: Vec<WgPeerSpec>,
    /// Outer (wire) MTU; `inner_mtu = mtu - 64` floors at 576.
    pub mtu: u16,
    /// `false` silently drops inner UDP datagrams.
    pub udp: bool,
    /// Inner UDP flow idle timeout.
    pub udp_timeout: Duration,
}

/// One static peer of the listener — the app-mapped copy of
/// `meowz_config::WgPeerConfig`.
#[derive(Clone)]
pub struct WgPeerSpec {
    /// Peer static public key — the handshake demux key; must be unique
    /// inside the table (config validation guarantees it).
    pub public_key: [u8; 32],
    /// Optional pre-shared symmetric key (Noise psk mixing). Never logged.
    pub preshared_key: Option<[u8; 32]>,
    /// Inbound inner-source-IP ACL — non-empty after validation.
    pub allowed_ips: Vec<ipnet::IpNet>,
    /// Log/diagnostic label only (`peer-<index>` when unnamed).
    pub name: SmolStr,
    /// WARP-style 3-byte `reserved` field stamped onto wire datagrams
    /// headed to this peer; inbound reserved bytes are cleared
    /// regardless.
    pub reserved: Option<[u8; 3]>,
}

impl std::fmt::Debug for WgListenerSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgListenerSpec")
            .field("private_key", &"[REDACTED]")
            .field("peers", &self.peers)
            .field("mtu", &self.mtu)
            .field("udp", &self.udp)
            .field("udp_timeout", &self.udp_timeout)
            .finish()
    }
}

impl std::fmt::Debug for WgPeerSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgPeerSpec")
            .field("public_key", &self.public_key)
            .field("preshared_key", &self.preshared_key.map(|_| "[REDACTED]"))
            .field("allowed_ips", &self.allowed_ips)
            .field("name", &self.name)
            .field("reserved", &self.reserved)
            .finish()
    }
}

/// `type: wireguard` named listener — see the module docs for the shape.
///
/// Constructed on the app (multi-threaded) runtime; [`Self::spawn`]
/// hands the bound UDP socket to the actor thread the returned
/// [`WireGuardListenerGuard`] owns.
pub struct WireGuardListener {
    tunnel: Tunnel,
    cfg: WgListenerSpec,
    name: String,
    max_connections: usize,
    sniffer: Option<Arc<SnifferRuntime>>,
    pub(super) client_acl: Option<Arc<meowz_common::LanAcl>>,
    /// `listeners[].proxy`/`rule` — the named-listener route override
    /// stamped onto every inner flow's `Metadata`.
    pub(super) route_override: Option<Arc<meowz_common::InboundRouteOverride>>,
}

/// Owning handle for a running WG listener. `shutdown()` (or drop)
/// stops the actor; [`Self::wait`] joins the thread and reports a
/// listener-level failure.
pub struct WireGuardListenerGuard {
    shutdown: tokio::sync::mpsc::Sender<()>,
    stop: Arc<ListenerStop>,
    thread: Option<std::thread::JoinHandle<std::io::Result<()>>>,
    health: tokio::sync::watch::Receiver<WireGuardListenerHealth>,
}

#[derive(Default)]
pub(super) struct ListenerStop(AtomicBool);

impl ListenerStop {
    fn request(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn requested(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Lifecycle of the actual WireGuard listener endpoint, not just its config.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireGuardListenerHealth {
    Starting(SocketAddr),
    Ready(SocketAddr),
    Recovering(SocketAddr),
    Draining(SocketAddr),
    Stopped,
    Failed(SocketAddr, io::ErrorKind),
}

pub(super) fn publish_listener_active(
    health: &tokio::sync::watch::Sender<WireGuardListenerHealth>,
    stop: &ListenerStop,
    shutdown: &mut tokio::sync::mpsc::Receiver<()>,
    next: WireGuardListenerHealth,
) -> bool {
    if listener_stop_pending(stop, shutdown) {
        request_listener_draining(health);
        return false;
    }
    let mut active = false;
    health.send_if_modified(|state| {
        // An observer may have held a watch read lock while the caller
        // recorded stop. Make the readiness decision only after the owner
        // obtains the watch write lock, without asking the caller to wait.
        if stop.requested() {
            return mark_listener_draining(state);
        }
        match state {
            WireGuardListenerHealth::Starting(_)
            | WireGuardListenerHealth::Ready(_)
            | WireGuardListenerHealth::Recovering(_) => {
                *state = next;
                active = true;
                true
            }
            _ => false,
        }
    });
    active
}

fn listener_stop_pending(
    stop: &ListenerStop,
    shutdown: &mut tokio::sync::mpsc::Receiver<()>,
) -> bool {
    // Receiving a direct stop or losing the owner channel also latches
    // stop. Only the owner thread publishes the watch state.
    if !matches!(
        shutdown.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ) {
        stop.request();
    }
    stop.requested()
}

pub(super) fn request_listener_draining(
    health: &tokio::sync::watch::Sender<WireGuardListenerHealth>,
) {
    health.send_if_modified(mark_listener_draining);
}

fn mark_listener_draining(state: &mut WireGuardListenerHealth) -> bool {
    match *state {
        WireGuardListenerHealth::Starting(addr)
        | WireGuardListenerHealth::Ready(addr)
        | WireGuardListenerHealth::Recovering(addr) => {
            *state = WireGuardListenerHealth::Draining(addr);
            true
        }
        _ => false,
    }
}

struct TerminalHealth {
    addr: SocketAddr,
    status: Option<tokio::sync::watch::Sender<WireGuardListenerHealth>>,
}

impl TerminalHealth {
    fn complete(mut self, result: &io::Result<()>) {
        if let Some(status) = self.status.take() {
            status.send_replace(match result {
                Ok(()) => WireGuardListenerHealth::Stopped,
                Err(error) => WireGuardListenerHealth::Failed(self.addr, error.kind()),
            });
        }
    }
}

impl Drop for TerminalHealth {
    fn drop(&mut self) {
        if let Some(status) = self.status.take() {
            // An unexpected unwind must not preserve stale Ready.
            status.send_replace(WireGuardListenerHealth::Failed(
                self.addr,
                io::ErrorKind::Other,
            ));
        }
    }
}

const RECOVERY_CHURN_WINDOW: Duration = Duration::from_secs(10);
const REBIND_RETRY_START: Duration = Duration::from_millis(50);
const REBIND_RETRY_CAP: Duration = Duration::from_millis(800);
const REBIND_ATTEMPTS: usize = 6;
pub(super) const RELEASE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
pub(super) struct RecoveryBudget {
    last: Option<tokio::time::Instant>,
    consecutive: u8,
}

impl RecoveryBudget {
    pub(super) fn start(&mut self, now: tokio::time::Instant) -> Option<Duration> {
        if self
            .last
            .is_none_or(|last| now.saturating_duration_since(last) >= RECOVERY_CHURN_WINDOW)
        {
            self.consecutive = 0;
        }
        self.last = Some(now);
        self.consecutive = self.consecutive.saturating_add(1);
        match self.consecutive {
            1 => Some(Duration::ZERO),
            2 => Some(Duration::from_millis(100)),
            3 => Some(Duration::from_millis(200)),
            _ => None,
        }
    }
}

/// A single owner retries one exact assigned address. A stop received while
/// waiting must prevent any further bind, including the first one.
pub(super) async fn rebind_owned<T>(
    addr: SocketAddr,
    shutdown: &mut tokio::sync::mpsc::Receiver<()>,
    mut wait: Duration,
    mut bind: impl FnMut(SocketAddr) -> io::Result<T>,
) -> io::Result<Option<T>> {
    let mut delay = REBIND_RETRY_START;
    let mut attempts = 0;
    loop {
        tokio::select! {
            biased;
            _ = shutdown.recv() => return Ok(None),
            _ = tokio::time::sleep(wait) => {}
        }
        attempts += 1;
        match bind(addr) {
            Ok(endpoint) => return Ok(Some(endpoint)),
            Err(error) if attempts == REBIND_ATTEMPTS => return Err(error),
            Err(_) => {
                wait = delay;
                delay = (delay * 2).min(REBIND_RETRY_CAP);
            }
        }
    }
}

impl WireGuardListener {
    /// `tunnel` is the shared routing engine — the actor clones its
    /// `Arc<TunnelInner>` into every spawned TCP route task and UDP flow.
    pub fn new(tunnel: Tunnel, cfg: WgListenerSpec, name: String) -> Self {
        Self {
            tunnel,
            cfg,
            name,
            max_connections: 0,
            sniffer: None,
            client_acl: None,
            route_override: None,
        }
    }

    /// Single cap over inner TCP connections + UDP flows combined
    /// (`max-connections`; `0` = unlimited) — the shadowsocks/TProxy
    /// listener precedent.
    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections;
        self
    }

    /// The global sniffer: a ClientHello/`Host` first payload names the
    /// flow before rule matching, same as the TUN inbound's TCP tail.
    pub fn with_sniffer(mut self, rt: Arc<SnifferRuntime>) -> Self {
        self.sniffer = Some(rt);
        self
    }

    /// Install the named listener's `proxy:`/`rule:` route override —
    /// stamped onto every inner TCP/UDP flow's `Metadata`.
    pub fn with_client_acl(mut self, acl: Option<Arc<meowz_common::LanAcl>>) -> Self {
        self.client_acl = acl;
        self
    }

    pub fn with_route_override(mut self, ov: Option<meowz_common::InboundRouteOverride>) -> Self {
        self.route_override = ov.map(Arc::new);
        self
    }

    /// Bind the listener's endpoint UDP socket. The app does this before
    /// spawning so a `port: 0` resolves to its real port for the
    /// `GET /listeners` snapshot — the same bind-before-spawn contract
    /// the TCP listeners follow. Nonblocking is set here; the actor
    /// wraps the socket in tokio and enlarges its receive buffer.
    pub fn bind(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
        let socket = std::net::UdpSocket::bind(addr)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }

    /// Spawn the dedicated actor thread. Everything smoltcp or `Tunn`
    /// touches is built inside the thread (the `spawn_pump` precedent);
    /// only the bound std socket and plain data cross. If the bridge
    /// terminates unexpectedly, the actor rebinds the assigned address
    /// with [`Self::bind`] defaults, retaining its peer and flow state.
    /// Datagrams during the transition can be lost.
    pub fn spawn(self, std_sock: std::net::UdpSocket) -> std::io::Result<WireGuardListenerGuard> {
        // Routing/DNS tasks use the app runtime, not the actor's wire loop.
        let main_rt = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let bound = std_sock.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (health_tx, health_rx) =
            tokio::sync::watch::channel(WireGuardListenerHealth::Starting(bound));
        let stop = Arc::new(ListenerStop::default());
        let actor_stop = Arc::clone(&stop);
        let thread_name = format!("wg-listener-{}", self.name);
        let name = self.name.clone();
        let thread = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let terminal_health = TerminalHealth {
                    addr: bound,
                    status: Some(health_tx.clone()),
                };
                let result = (|| {
                    if listener_stop_pending(&actor_stop, &mut shutdown_rx) {
                        request_listener_draining(&health_tx);
                        return Ok(());
                    }
                    // Two workers, not one: the actor's `service()` pass and the
                    // `CryptoPool` join are synchronous/blocked on the `block_on`
                    // driver thread — on a single-threaded runtime the
                    // `BridgedEndpoint` RX/TX tasks could never be scheduled mid-
                    // pass, so wire bursts overflowed the kernel receive buffer.
                    // One extra worker keeps socket I/O draining independently.
                    let rt = tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build()
                        .map_err(|e| {
                            std::io::Error::new(
                                e.kind(),
                                format!("'{name}': tokio runtime build failed: {e}"),
                            )
                        })?;
                    rt.block_on(async move {
                        actor::WgActor::new(
                            self,
                            std_sock,
                            shutdown_rx,
                            main_rt,
                            health_tx,
                            actor_stop,
                        )
                        .map_err(|e| {
                            std::io::Error::new(e.kind(), format!("'{name}': init failed: {e}"))
                        })?
                        .run()
                        .await
                    })
                })();
                terminal_health.complete(&result);
                result
            })?;
        Ok(WireGuardListenerGuard {
            shutdown: shutdown_tx,
            stop,
            thread: Some(thread),
            health: health_rx,
        })
    }
}

impl WireGuardListenerGuard {
    /// Subscribe to readiness, socket recovery and terminal state.
    pub fn subscribe_health(&self) -> tokio::sync::watch::Receiver<WireGuardListenerHealth> {
        self.health.clone()
    }

    /// Ask the actor to stop without waiting or writing its health watch.
    /// The actor publishes Draining and terminal state itself.
    pub fn shutdown(&self) {
        self.stop.request();
        let _ = self.shutdown.try_send(());
    }

    /// Wait for the actor thread to exit. The join runs on a blocking
    /// thread so a long-lived runtime worker is not parked on it.
    pub async fn wait(mut self) -> std::io::Result<()> {
        let Some(thread) = self.thread.take() else {
            return Ok(());
        };
        match tokio::task::spawn_blocking(move || thread.join()).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(std::io::Error::other("wireguard listener actor panicked")),
            Err(e) => Err(std::io::Error::other(format!(
                "wireguard listener join failed: {e}"
            ))),
        }
    }
}

impl Drop for WireGuardListenerGuard {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(thread) = self.thread.take() {
            // A blocking join inside a tokio worker would stall it — the
            // pump reaps its thread on a throwaway thread instead.
            if let Err(error) = std::thread::Builder::new()
                .name("wg-listener-reaper".into())
                .spawn(move || match thread.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::warn!("wireguard listener stopped with an error: {e}"),
                    Err(e) => debug!("wireguard listener actor join failed: {e:?}"),
                })
            {
                // The failed spawn drops its closure and owning join
                // handle, detaching an actor that has already been signaled.
                tracing::warn!(
                    "could not spawn WireGuard listener reaper; stopping actor detached: {error}"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wait_distinguishes_terminal_endpoint_failure_from_shutdown() {
        let (shutdown, _rx) = tokio::sync::mpsc::channel(1);
        let (_status, health) = tokio::sync::watch::channel(WireGuardListenerHealth::Stopped);
        let failed = WireGuardListenerGuard {
            shutdown: shutdown.clone(),
            stop: Arc::new(ListenerStop::default()),
            thread: Some(std::thread::spawn(|| {
                Err(std::io::ErrorKind::ConnectionReset.into())
            })),
            health: health.clone(),
        };
        assert_eq!(
            failed.wait().await.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
        let stopped = WireGuardListenerGuard {
            shutdown,
            stop: Arc::new(ListenerStop::default()),
            thread: Some(std::thread::spawn(|| Ok(()))),
            health,
        };
        stopped.wait().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn rebind_retries_only_the_assigned_address_and_is_bounded() {
        let (keep_running, mut shutdown) = tokio::sync::mpsc::channel(1);
        let addr = "127.0.0.1:51820".parse().unwrap();
        let mut tried = Vec::new();
        let result = rebind_owned(addr, &mut shutdown, Duration::ZERO, |attempt| {
            assert_eq!(attempt, addr);
            tried.push(tokio::time::Instant::now());
            Err::<(), _>(io::ErrorKind::AddrInUse.into())
        })
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AddrInUse);
        assert_eq!(tried.len(), REBIND_ATTEMPTS);
        assert!(tried
            .windows(2)
            .all(|pair| pair[1] - pair[0] >= REBIND_RETRY_START));
        drop(keep_running);
    }

    #[tokio::test(start_paused = true)]
    async fn rebind_shutdown_preempts_next_attempt() {
        let (shutdown, mut stop) = tokio::sync::mpsc::channel(1);
        let (first_failed, observe_failure) = tokio::sync::oneshot::channel();
        let mut first_failed = Some(first_failed);
        let addr = "127.0.0.1:51820".parse().unwrap();
        let retry = rebind_owned(addr, &mut stop, Duration::ZERO, |attempt| {
            assert_eq!(attempt, addr);
            first_failed
                .take()
                .expect("no bind after stop")
                .send(())
                .unwrap();
            Err::<(), _>(io::ErrorKind::AddrInUse.into())
        });
        let stopper = async {
            observe_failure.await.unwrap();
            shutdown.send(()).await.unwrap();
        };
        let (result, ()) = tokio::join!(retry, stopper);
        assert_eq!(result.unwrap(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn queued_stop_blocks_initial_and_recovered_readiness() {
        let addr = "127.0.0.1:51820".parse().unwrap();
        let (health, observer) =
            tokio::sync::watch::channel(WireGuardListenerHealth::Starting(addr));
        let (stop, mut shutdown) = tokio::sync::mpsc::channel(1);
        let stop_latch = ListenerStop::default();
        stop.try_send(()).unwrap();
        assert!(!publish_listener_active(
            &health,
            &stop_latch,
            &mut shutdown,
            WireGuardListenerHealth::Ready(addr)
        ));
        assert_eq!(*observer.borrow(), WireGuardListenerHealth::Draining(addr));

        health.send_replace(WireGuardListenerHealth::Recovering(addr));
        let stop_latch = ListenerStop::default();
        let replacement = rebind_owned(addr, &mut shutdown, Duration::ZERO, |bound| {
            // The stop wins while the modeled synchronous bind is in progress.
            stop.try_send(()).unwrap();
            Ok(bound)
        })
        .await
        .unwrap();
        assert_eq!(replacement, Some(addr));
        assert!(!publish_listener_active(
            &health,
            &stop_latch,
            &mut shutdown,
            WireGuardListenerHealth::Ready(addr)
        ));
        assert_eq!(*observer.borrow(), WireGuardListenerHealth::Draining(addr));

        // A public guard can latch the stop before sending its wake.
        health.send_replace(WireGuardListenerHealth::Recovering(addr));
        let stop_latch = ListenerStop::default();
        stop_latch.request();
        assert!(!publish_listener_active(
            &health,
            &stop_latch,
            &mut shutdown,
            WireGuardListenerHealth::Ready(addr)
        ));
    }

    #[test]
    fn shutdown_and_drop_do_not_wait_for_a_borrowed_health_watch() {
        let addr = "127.0.0.1:51820".parse().unwrap();
        let (_status, health) = tokio::sync::watch::channel(WireGuardListenerHealth::Ready(addr));
        let observer = health.clone();
        let borrowed = observer.borrow();
        let (shutdown, mut wake) = tokio::sync::mpsc::channel(1);
        let stop = Arc::new(ListenerStop::default());
        let listener = std::thread::spawn(move || {
            assert_eq!(wake.blocking_recv(), Some(()));
            Ok(())
        });
        let guard = WireGuardListenerGuard {
            shutdown,
            stop: Arc::clone(&stop),
            thread: Some(listener),
            health,
        };
        let (progress, done) = std::sync::mpsc::channel();
        let caller = std::thread::spawn(move || {
            guard.shutdown();
            progress.send("shutdown").unwrap();
            drop(guard);
            progress.send("drop").unwrap();
        });
        let returned_from_shutdown = done.recv_timeout(Duration::from_secs(5));
        let returned_from_drop = returned_from_shutdown
            .as_ref()
            .ok()
            .map(|_| done.recv_timeout(Duration::from_secs(5)));
        // Release and join before asserting, so a regressed implementation
        // fails the test instead of deadlocking the runner.
        drop(borrowed);
        caller.join().unwrap();
        assert_eq!(returned_from_shutdown.unwrap(), "shutdown");
        assert_eq!(returned_from_drop.unwrap().unwrap(), "drop");
        assert!(stop.requested());
    }

    #[test]
    fn delaying_a_health_publication_cannot_hide_an_already_latched_stop() {
        let addr = "127.0.0.1:51820".parse().unwrap();
        let (health, observer) =
            tokio::sync::watch::channel(WireGuardListenerHealth::Recovering(addr));
        let borrowed = observer.borrow();
        let (_keep_open, mut shutdown) = tokio::sync::mpsc::channel(1);
        let stop = Arc::new(ListenerStop::default());
        let publishing_stop = Arc::clone(&stop);
        let (starting, attempted) = std::sync::mpsc::channel();
        let owner = std::thread::spawn(move || {
            starting.send(()).unwrap();
            publish_listener_active(
                &health,
                &publishing_stop,
                &mut shutdown,
                WireGuardListenerHealth::Ready(addr),
            )
        });
        let attempted = attempted.recv_timeout(Duration::from_secs(5));
        stop.request();
        drop(borrowed);
        assert!(!owner.join().unwrap());
        attempted.unwrap();
        assert_eq!(*observer.borrow(), WireGuardListenerHealth::Draining(addr));
    }

    #[test]
    fn repeated_bridge_loss_is_bounded_but_stable_service_restores_budget() {
        let mut budget = RecoveryBudget::default();
        let now = tokio::time::Instant::now();
        assert_eq!(budget.start(now), Some(Duration::ZERO));
        assert_eq!(budget.start(now), Some(Duration::from_millis(100)));
        assert_eq!(budget.start(now), Some(Duration::from_millis(200)));
        assert_eq!(budget.start(now), None);
        assert_eq!(
            budget.start(now + RECOVERY_CHURN_WINDOW),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn terminal_health_cannot_keep_ready_after_owner_unwinds() {
        let addr = "127.0.0.1:51820".parse().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(WireGuardListenerHealth::Ready(addr));
        let owner = TerminalHealth {
            addr,
            status: Some(tx),
        };
        drop(owner);
        assert_eq!(
            *rx.borrow(),
            WireGuardListenerHealth::Failed(addr, io::ErrorKind::Other)
        );
    }

    /// The hand-rolled `Debug` impls must keep key material out of
    /// logs — a regression to `#[derive(Debug)]` would print
    /// `private_key`/`preshared_key` byte arrays. (meowz-config pins
    /// its own copy of this contract; these spec types are a second,
    /// separate implementation.)
    #[test]
    fn spec_debug_redacts_key_material() {
        let spec = WgListenerSpec {
            private_key: [0x5E; 32],
            peers: vec![WgPeerSpec {
                public_key: [0xA0; 32],
                preshared_key: Some([0x42; 32]),
                allowed_ips: vec!["10.0.0.0/8".parse().unwrap()],
                name: SmolStr::new("peer-a"),
                reserved: None,
            }],
            mtu: 1420,
            udp: true,
            udp_timeout: Duration::from_secs(60),
        };
        let dbg = format!("{spec:?}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
        for secret in [[0x5E; 32], [0x42; 32]] {
            let rendered = format!("{secret:?}");
            assert!(
                !dbg.contains(&rendered[..rendered.len() - 4]),
                "key material leaked into Debug: {dbg}"
            );
        }
        // Non-secret fields still show.
        assert!(dbg.contains("1420"), "{dbg}");
        assert!(dbg.contains("peer-a"), "{dbg}");
    }
}
