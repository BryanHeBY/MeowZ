//! DNS over QUIC (RFC 9250) and DNS over HTTPS over HTTP/3 (`prefer-h3`).
//!
//! Both ride `quiche`, which links the same vendored BoringSSL as
//! `meowz-transport` (via the `boring` crate), so the upstream certificate
//! decision is the shared one: chain and hostname validation against the
//! bundled Mozilla roots, through the same distrust-aware verify callback the
//! DoT/DoH path uses. No second crypto library joins the process and no
//! rustls client config is created.
//!
//! ## Architecture
//!
//! A [`QuicUpstream`] owns one long-lived QUIC connection per nameserver entry
//! and multiplexes every exchange over it. The connection is driven by a
//! background task that owns the socket and the [`quiche::Connection`];
//! callers hand it a serialized query and await a `oneshot` reply. A burst of
//! A/AAAA lookups therefore rides one connection instead of paying a
//! handshake each, and the task re-dials by itself after an idle timeout, a
//! peer close or a network change — the next query pays the handshake once
//! and the ones behind it share it.
//!
//! - **DoQ** follows RFC 9250: one bidirectional stream per query, the DNS
//!   message preceded by a two-octet length (the RFC 1035 §4.2.2 TCP
//!   framing), and the DNS transaction ID set to 0 on the wire — the peer
//!   MUST answer with ID 0, and the caller's real ID is restored before the
//!   shared response validation runs.
//! - **DoH3** is RFC 8484 over HTTP/3: one POST per query on its own request
//!   stream, `application/dns-message` both ways, `:status 200` required.
//!   `prefer-h3` is a preference, not a hard requirement: an exchange that
//!   fails at the QUIC layer falls back to the HTTP/2 / HTTP/1.1 DoH path in
//!   `client.rs`, and a failed handshake parks HTTP/3 for
//!   [`H3_RETRY_COOLDOWN`] so a server that does not speak HTTP/3 does not
//!   cost a handshake timeout on every query.
//!
//! Everything here is compiled only under the `quic-dns` feature, which
//! implies `encrypted` (the h1 fallback and certificate handling are shared
//! with DoH/DoT).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use boring::ssl::{SslContextBuilder, SslMethod, SslVerifyMode};
use parking_lot::Mutex as SyncMutex;
use quiche::h3;
use quiche::h3::NameValue as _;
use rand::RngCore;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Mutex, Notify};

use crate::client::{connection_generation, ClientError, DnsProxy, MAX_DOH_RESPONSE_BYTES};
use meowz_common::atomic::Uint;

/// Largest UDP datagram we build for one QUIC packet.
const MAX_DATAGRAM_SIZE: usize = 1350;
/// Let new input and timers make progress between large send/dispatch bursts.
const DRIVER_BATCH: usize = 64;
/// QUIC idle timeout: long enough that a bursty resolver keeps one connection
/// across quiet windows, short enough that a dead path is re-dialed promptly.
const IDLE_TIMEOUT_MS: u64 = 60_000;
const STREAM_RECEIVE_WINDOW: u64 = 1 << 20;
const CONN_RECEIVE_WINDOW: u64 = STREAM_RECEIVE_WINDOW * 4;
const MAX_CONCURRENT_STREAMS: u64 = 256;
/// ALPN for DNS over QUIC (RFC 9250 §4.1.1).
const ALPN_DOQ: &[u8] = b"doq";
const DOQ_REQUEST_CANCELLED: u64 = 0x3;
/// How long a failed HTTP/3 handshake parks h3 for this upstream. mihomo
/// probes h3 and falls back to h1/h2 when QUIC is unavailable; parking the
/// attempt keeps that fallback from costing one handshake timeout per query.
const H3_RETRY_COOLDOWN: Duration = Duration::from_secs(600);

/// Which application protocol a [`QuicUpstream`] speaks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum QuicMode {
    /// DNS over QUIC, RFC 9250.
    Doq,
    /// DNS over HTTPS over HTTP/3 (RFC 8484 over RFC 9114).
    Doh3 { path: Arc<str> },
}

impl QuicMode {
    fn alpn(&self) -> &'static [&'static [u8]] {
        match self {
            Self::Doq => &[ALPN_DOQ],
            Self::Doh3 { .. } => h3::APPLICATION_PROTOCOL,
        }
    }
}

/// A command handed to the connection driver task.
enum Cmd {
    Query {
        wire: Vec<u8>,
        reply: ReplySender,
        // Task-locals do not cross the driver task's spawn. Carry the
        // earliest query/dial deadline with the command so only the
        // connection generation this query starts restores it for bootstrap
        // resolution.
        establishment_deadline: Option<tokio::time::Instant>,
        // The resolver re-entry fences are task-locals too. Carry them with
        // the command so a spawned driver does not re-enter the lookup whose
        // proxy dial it is establishing.
        resolver_fence: meowz_common::socket_protect::ResolutionFence,
        // Family constraints are resolution metadata rather than socket
        // options. They are task-local too, so carry the explicit hook scope
        // across the same spawn; adapters can still apply their own node
        // dialer options inside the dial itself.
        resolution_family: Option<meowz_common::IpVersion>,
    },
    /// Close the live connection; the next query re-dials.
    Reset { ack: oneshot::Sender<()> },
}

impl Cmd {
    fn query(wire: Vec<u8>, reply: ReplySender) -> Self {
        Self::Query {
            wire,
            reply,
            establishment_deadline: current_establishment_deadline(),
            resolver_fence: meowz_common::socket_protect::resolution_fence(),
            resolution_family: meowz_common::socket_protect::resolution_family(),
        }
    }

    fn establishment_deadline(&self) -> Option<tokio::time::Instant> {
        match self {
            Cmd::Query {
                establishment_deadline,
                ..
            } => *establishment_deadline,
            Cmd::Reset { .. } => None,
        }
    }

    fn resolver_fence(&self) -> Option<meowz_common::socket_protect::ResolutionFence> {
        match self {
            Cmd::Query { resolver_fence, .. } => Some(*resolver_fence),
            Cmd::Reset { .. } => None,
        }
    }

    fn resolution_family(&self) -> Option<meowz_common::IpVersion> {
        match self {
            Cmd::Query {
                resolution_family, ..
            } => *resolution_family,
            Cmd::Reset { .. } => None,
        }
    }

    fn is_closed_query(&self) -> bool {
        match self {
            Cmd::Query { reply, .. } => reply.is_closed(),
            Cmd::Reset { .. } => false,
        }
    }
}

fn current_establishment_deadline() -> Option<tokio::time::Instant> {
    [
        crate::client::active_query_deadline(),
        meowz_common::dial::dial_deadline(),
    ]
    .into_iter()
    .flatten()
    .min()
}

/// Drop queued queries whose caller has already gone away.
fn prune_closed_commands(backlog: &mut VecDeque<Cmd>) {
    backlog.retain(|cmd| !cmd.is_closed_query());
}

/// The channel a dispatched query answers on.
type ReplySender = oneshot::Sender<Result<Vec<u8>, ClientError>>;

/// A stream id plus the exchange it now carries.
type Dispatched = (u64, Pending);

/// A dispatch failure together with the reply channel it still owns: the
/// caller fails that one query and leaves the connection running.
type DispatchError = (ClientError, ReplySender);

/// In-flight exchange waiting on the driver task.
struct Pending {
    reply: oneshot::Sender<Result<Vec<u8>, ClientError>>,
    /// Accumulates incoming response bytes (DoQ stream body / HTTP/3 DATA
    /// frames) until the stream finishes.
    buf: Vec<u8>,
    /// Bytes of the outgoing POST body not yet accepted by quiche. Retained
    /// across partial writes and retries while the request has no send credit.
    unsent: Vec<u8>,
    doq_write: Option<DoqWrite>,
    /// A complete HTTP/3 response may arrive before the local POST is
    /// finished. Keep both directions under the caller's existing deadline.
    h3_response_finished: bool,
}

impl Pending {
    fn new(reply: ReplySender) -> Self {
        Self {
            reply,
            buf: Vec::new(),
            unsent: Vec::new(),
            doq_write: None,
            h3_response_finished: false,
        }
    }

    fn resume_doq(
        &mut self,
        id: u64,
        send: impl FnOnce(u64, &[u8], bool) -> Result<usize, quiche::Error>,
    ) -> Result<(), quiche::Error> {
        if self.reply.is_closed() {
            return Ok(());
        }
        if let Some(write) = self.doq_write.as_mut() {
            if write.resume(id, send)? {
                self.doq_write = None;
            }
        }
        Ok(())
    }
}

struct DoqWrite {
    frame: Vec<u8>,
    offset: usize,
}

impl DoqWrite {
    fn after_send(frame: Vec<u8>, written: usize) -> Option<Self> {
        (written < frame.len()).then_some(Self {
            frame,
            offset: written,
        })
    }

    fn resume(
        &mut self,
        id: u64,
        send: impl FnOnce(u64, &[u8], bool) -> Result<usize, quiche::Error>,
    ) -> Result<bool, quiche::Error> {
        match send(id, &self.frame[self.offset..], true) {
            Ok(count) => {
                self.offset += count;
                Ok(self.offset == self.frame.len())
            }
            Err(quiche::Error::Done) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

enum IoKind {
    /// A connected UDP socket.
    Udp(UdpSocket),
    /// The proxy's UDP association for `?proxy=`.
    Proxied(Box<dyn meowz_common::ProxyPacketConn>),
}

/// One socket's worth of packet I/O for a QUIC connection: a connected UDP
/// socket for a direct upstream, or the proxy's datagram association for
/// `?proxy=`.
struct Io {
    kind: IoKind,
    /// The dial target — also the only source a reply may come from. Both
    /// sides are canonicalised (`bind_udp_for_peer`'s contract), so an
    /// IPv4-mapped reply is not filtered out and quiche sees one path.
    peer: SocketAddr,
}

impl Io {
    fn local_addr(&self) -> SocketAddr {
        match &self.kind {
            IoKind::Udp(socket) => socket
                .local_addr()
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0))),
            IoKind::Proxied(conn) => conn
                .local_addr()
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0))),
        }
    }

    async fn send(&self, buf: &[u8]) -> io::Result<()> {
        match &self.kind {
            IoKind::Udp(socket) => socket.send(buf).await.map(|_| ()),
            IoKind::Proxied(conn) => conn
                .write_packet(buf, &self.peer)
                .await
                .map(|_| ())
                // An adapter's `MeowZError` carries the transport detail; the
                // QUIC driver only needs an io error to report the exchange.
                .map_err(|e| io::Error::other(e.to_string())),
        }
    }

    /// Read one datagram and report its source. quiche drops packets whose
    /// source is not a known path, so the real source — not the dial target —
    /// is what the caller must pass to `RecvInfo`.
    async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match &self.kind {
            IoKind::Udp(socket) => socket.recv(buf).await.map(|n| (n, self.peer)),
            IoKind::Proxied(conn) => loop {
                let (n, from) = conn
                    .read_packet(buf)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                // Per-packet conns report the real wire source (the address we
                // asked the proxy for); bound conns report an unspecified
                // address. Anything else belongs to another peer and must not
                // reach this connection.
                let mapped_unspecified = from.ip().to_canonical().is_unspecified();
                if mapped_unspecified || meowz_common::canonical_socket_addr(from) == self.peer {
                    return Ok((n, from));
                }
            },
        }
    }
}

/// DNS over QUIC / DoH3 for one nameserver entry.
pub(crate) struct QuicUpstream {
    mode: QuicMode,
    server: SocketAddr,
    sni: Arc<str>,
    /// Extra CA roots (DER) for the handshake — empty in production; the
    /// integration tests inject a self-signed chain here instead of disabling
    /// verification (mirrors `DnsClient::with_tls_additional_roots`).
    /// Widening the set retires the live connection: it was verified against
    /// the old store.
    extra_roots: SyncMutex<Vec<Vec<u8>>>,
    /// Proxy adapter (`?proxy=`), attached by the sync builder before the
    /// first exchange; a `parking_lot` lock so `DnsClient::with_proxy` can
    /// stay a plain builder method.
    proxy: SyncMutex<Option<DnsProxy>>,
    proxy_target: SyncMutex<Option<(Arc<str>, u16)>>,
    /// The live driver task, spawned on first use.
    driver: Mutex<Option<Driver>>,
    /// Set by `reset_connections` / a proxy attach: the live connection was
    /// dialed under the old configuration and must not be reused.
    stale: AtomicBool,
    /// A failed HTTP/3 handshake suppresses retries only in its own epoch.
    h3_health: SyncMutex<H3Health>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct H3Epoch {
    global: Uint,
    local: Uint,
}

#[derive(Default)]
struct H3Health {
    local_epoch: Uint,
    cooldown: Option<H3Cooldown>,
    /// Keep the selected physical identity through its terminal verdict;
    /// installing a replacement fences all earlier observations.
    selected: Option<Arc<H3Handshake>>,
}

impl H3Health {
    fn selects(&self, attempt: &Arc<H3Handshake>) -> bool {
        self.selected
            .as_ref()
            .is_some_and(|selected| Arc::ptr_eq(selected, attempt))
    }
}

struct H3Cooldown {
    epoch: H3Epoch,
    until: Instant,
}

/// Records which physical connection this request actually joined. Waiting
/// for checkout, socket setup, or a stream on an established connection
/// is not evidence that an HTTP/3 handshake failed.
#[derive(Default)]
pub(crate) struct H3Probe {
    attempt: SyncMutex<Option<Arc<H3Handshake>>>,
}

#[derive(Default)]
struct H3Handshake {
    phase: SyncMutex<HandshakePhase>,
}

#[derive(Default)]
enum HandshakePhase {
    #[default]
    NoProbe,
    SilentSince(tokio::time::Instant),
    PeerResponded,
    Established,
    Expired,
    Retired,
}

impl H3Handshake {
    fn initial_sent(&self, now: tokio::time::Instant) {
        let mut phase = self.phase.lock();
        if matches!(*phase, HandshakePhase::NoProbe) {
            *phase = HandshakePhase::SilentSince(now);
        }
    }

    /// Synchronous packet processing and its phase observation have a
    /// single linearization point against caller timeout. No socket await
    /// or upstream health acquisition may happen inside `receive`.
    fn observe_receive<T>(&self, receive: impl FnOnce() -> (T, Option<bool>)) -> Option<T> {
        let mut phase = self.phase.lock();
        if matches!(*phase, HandshakePhase::Expired | HandshakePhase::Retired) {
            return None;
        }
        let (result, progress) = receive();
        match progress {
            Some(true) => *phase = HandshakePhase::Established,
            Some(false) if !matches!(*phase, HandshakePhase::Established) => {
                *phase = HandshakePhase::PeerResponded;
            }
            _ => {}
        }
        Some(result)
    }

    fn established(&self) -> bool {
        matches!(*self.phase.lock(), HandshakePhase::Established)
    }

    fn expire_if_silent(&self, now: tokio::time::Instant, spent: Duration) -> bool {
        let mut phase = self.phase.lock();
        if matches!(*phase, HandshakePhase::SilentSince(started) if now.saturating_duration_since(started) >= spent)
        {
            *phase = HandshakePhase::Expired;
            return true;
        }
        false
    }

    fn expired(&self) -> bool {
        matches!(*self.phase.lock(), HandshakePhase::Expired)
    }

    fn retire(&self) {
        *self.phase.lock() = HandshakePhase::Retired;
    }
}

struct Driver {
    generation: Uint,
    tx: mpsc::UnboundedSender<Cmd>,
    /// Set by the driver task when it exits; a caller that sees it drops the
    /// stale handle and redials.
    closed: Arc<AtomicBool>,
    accepting: Arc<AtomicBool>,
    abandoned: Arc<Notify>,
    handshake: Option<Arc<H3Handshake>>,
}

struct DriverHandle {
    tx: mpsc::UnboundedSender<Cmd>,
    abandoned: Arc<Notify>,
    handshake: Option<Arc<H3Handshake>>,
}

impl Driver {
    fn handle(&self) -> DriverHandle {
        DriverHandle {
            tx: self.tx.clone(),
            abandoned: Arc::clone(&self.abandoned),
            handshake: self.handshake.clone(),
        }
    }
}

struct ExchangeReply {
    rx: oneshot::Receiver<Result<Vec<u8>, ClientError>>,
    abandoned: Option<Arc<Notify>>,
}

impl ExchangeReply {
    async fn receive(mut self) -> Result<Result<Vec<u8>, ClientError>, oneshot::error::RecvError> {
        let result = (&mut self.rx).await;
        self.abandoned = None;
        result
    }
}

impl Drop for ExchangeReply {
    fn drop(&mut self) {
        if let Some(abandoned) = self.abandoned.take() {
            // Publish closure before waking the driver, which may be on a
            // different worker and immediately inspect Sender::is_closed.
            self.rx.close();
            abandoned.notify_one();
        }
    }
}

impl std::fmt::Debug for QuicUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicUpstream")
            .field("mode", &self.mode)
            .field("server", &self.server)
            .field("sni", &self.sni)
            .finish_non_exhaustive()
    }
}

impl QuicUpstream {
    pub(crate) fn new(mode: QuicMode, server: SocketAddr, sni: Arc<str>) -> Self {
        // `bind_udp_for_peer` canonicalises its peer and expects the caller to
        // `connect()` the canonical form; keeping one canonical address here
        // means the socket, `quiche::connect` and the reply filter agree (an
        // IPv4-mapped upstream would otherwise get an IPv4 socket dialled at a
        // V6-mapped address).
        let server = meowz_common::canonical_socket_addr(server);
        Self {
            mode,
            server,
            sni,
            extra_roots: SyncMutex::new(Vec::new()),
            proxy: SyncMutex::new(None),
            proxy_target: SyncMutex::new(None),
            driver: Mutex::new(None),
            stale: AtomicBool::new(false),
            h3_health: SyncMutex::new(H3Health::default()),
        }
    }

    /// Trust `der` in addition to the bundled roots — test hook, compiled
    /// only into test/debug builds like its DoT/DoH counterpart.
    #[cfg(any(test, debug_assertions))]
    pub(crate) fn add_extra_root(&self, der: Vec<u8>) {
        self.extra_roots.lock().push(der);
        self.mark_stale();
    }

    pub(crate) fn set_proxy(&self, proxy: DnsProxy) {
        *self.proxy.lock() = Some(proxy);
        // A connection built before the proxy was attached dialed direct;
        // retire it so the next query goes through the adapter.
        self.mark_stale();
    }

    pub(crate) fn set_proxy_target(&self, host: Arc<str>, port: u16) {
        *self.proxy_target.lock() = Some((host, port));
    }

    /// Retire the live connection without waiting: the next exchange dials a
    /// fresh one. The synchronous counterpart of [`DnsClient::reset_connections`].
    pub(crate) fn mark_stale(&self) {
        self.retire_driver(|| {
            let mut health = self.h3_health.lock();
            self.stale.store(true, Ordering::Release);
            health.local_epoch = health.local_epoch.wrapping_add(1);
            health.cooldown = None;
            health.selected = None;
        });
    }

    fn retire_driver(&self, publish_stale: impl FnOnce()) {
        // Acquire the optional slot before publication. Otherwise checkout
        // could consume stale, install a new driver, and then have that new
        // driver closed by this older reset. A busy slot is left alone: its
        // next checkout will consume stale.
        let slot = self.driver.try_lock();
        publish_stale();
        if let Ok(guard) = slot {
            if let Some(driver) = guard.as_ref() {
                driver.closed.store(true, Ordering::Release);
                driver
                    .tx
                    .send(Cmd::Reset {
                        ack: oneshot::channel().0,
                    })
                    .ok();
            }
        }
    }

    /// One exchange. `wire` is a serialized DNS message; DoQ zeroes its
    /// transaction ID on the wire (RFC 9250 §4.2.1) and restores the caller's
    /// before returning, so the response passes the shared validation.
    pub(crate) async fn exchange(&self, wire: &[u8]) -> Result<Vec<u8>, ClientError> {
        self.exchange_with_probe(wire, None).await
    }

    pub(crate) async fn exchange_with_probe(
        &self,
        wire: &[u8],
        probe: Option<&H3Probe>,
    ) -> Result<Vec<u8>, ClientError> {
        if wire.len() < 2 {
            return Err(ClientError::Protocol("query shorter than its ID"));
        }
        let original = u16::from_be_bytes([wire[0], wire[1]]);
        let mut request = wire.to_vec();
        if self.mode == QuicMode::Doq {
            request[0] = 0;
            request[1] = 0;
        }

        let mut response = self.exchange_once(&request, probe).await?;

        if self.mode == QuicMode::Doq {
            if response.len() < 2 {
                return Err(ClientError::Protocol("response shorter than its ID"));
            }
            response[0..2].copy_from_slice(&original.to_be_bytes());
        }
        Ok(response)
    }

    /// One exchange, retried once on a connection-level failure: the driver
    /// task re-dials on the next command, so the second attempt reaches a
    /// fresh connection. Certificate failures are never retried (they would
    /// only fail again) and never trigger the h1 fallback in `client.rs`.
    async fn exchange_once(
        &self,
        wire: &[u8],
        probe: Option<&H3Probe>,
    ) -> Result<Vec<u8>, ClientError> {
        self.exchange_with_checkout(wire, probe, || {
            self.driver_in_generation(connection_generation)
        })
        .await
    }

    async fn exchange_with_checkout<F>(
        &self,
        wire: &[u8],
        probe: Option<&H3Probe>,
        mut checkout: impl FnMut() -> F,
    ) -> Result<Vec<u8>, ClientError>
    where
        F: std::future::Future<Output = Result<DriverHandle, ClientError>>,
    {
        for attempt in 0..2 {
            if let Some(probe) = probe {
                *probe.attempt.lock() = None;
            }
            let DriverHandle {
                tx,
                abandoned,
                handshake,
            } = checkout().await?;
            let (reply, rx) = oneshot::channel();
            if tx.send(Cmd::query(wire.to_vec(), reply)).is_err() {
                self.drop_driver(&tx).await;
                if attempt == 1 {
                    // A later admission did not happen. Do not reassign
                    // an earlier generation's transport verdict to it.
                    return Err(driver_gone());
                }
                continue;
            }
            if let Some(probe) = probe {
                *probe.attempt.lock() = handshake;
            }
            let answer = ExchangeReply {
                rx,
                abandoned: Some(abandoned),
            };
            match answer.receive().await {
                Ok(Ok(response)) => return Ok(response),
                Ok(Err(err)) if retry_admission(&err).is_some() => {
                    // GOAWAY rejected this request or won the dispatch race.
                    // An already-admitted sibling on that socket is not
                    // evidence against the next HTTP/3 connection.
                    if attempt == 1 {
                        return Err(err);
                    }
                }
                Ok(Err(err)) => {
                    if !self.retire_on_connection_failure(&tx, &err).await || attempt == 1 {
                        return Err(err);
                    }
                }
                // The driver answered nothing (it shut down mid-flight).
                Err(_) => self.drop_driver(&tx).await,
            }
        }
        Err(driver_gone())
    }

    /// Snapshot admission and the epoch allowed to advertise its verdict.
    pub(crate) fn h3_health(&self) -> (H3Epoch, bool) {
        self.h3_health_at(connection_generation, Instant::now)
    }

    fn h3_health_at(
        &self,
        current_epoch: impl FnOnce() -> Uint,
        now: impl FnOnce() -> Instant,
    ) -> (H3Epoch, bool) {
        let health = self.h3_health.lock();
        let epoch = H3Epoch {
            global: current_epoch(),
            local: health.local_epoch,
        };
        let available = matches!(self.mode, QuicMode::Doh3 { .. })
            && !health
                .cooldown
                .as_ref()
                .is_some_and(|parked| parked.epoch == epoch && now() < parked.until);
        (epoch, available)
    }

    /// A delayed result can change shared cooldown only while its
    /// attempted physical driver is still the selected driver identity.
    pub(crate) fn publish_h3_verdict(&self, epoch: H3Epoch, probe: &H3Probe, park: bool) -> bool {
        self.publish_h3_at(epoch, probe, park, connection_generation, Instant::now)
    }

    /// A caller deadline may park only the current physical connection
    /// that has demonstrably attempted a still-silent handshake. Fence
    /// ownership and route epoch before retiring its retransmit loop.
    pub(crate) async fn park_silent_h3(
        &self,
        epoch: H3Epoch,
        probe: &H3Probe,
        spent: Duration,
    ) -> bool {
        let Some(attempt) = probe.attempt.lock().clone() else {
            return false;
        };
        let slot = self.driver.lock().await;
        let Some(driver) = slot.as_ref() else {
            return false;
        };
        let mut health = self.h3_health.lock();
        if health.local_epoch != epoch.local
            || connection_generation() != epoch.global
            || driver.generation != epoch.global
            || driver.closed.load(Ordering::Acquire)
            || !health.selects(&attempt)
            || !driver
                .handshake
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &attempt))
            || !attempt.expire_if_silent(tokio::time::Instant::now(), spent)
        {
            return false;
        }
        health.cooldown = Some(H3Cooldown {
            epoch,
            until: Instant::now() + H3_RETRY_COOLDOWN,
        });
        driver.closed.store(true, Ordering::Release);
        // Also wakes a driver sleeping on quiche's handshake timer, so
        // the now-parked socket stops sending background retries.
        driver.abandoned.notify_one();
        true
    }

    #[cfg(test)]
    pub(crate) async fn mock_h3_probe(
        &self,
        probe: &H3Probe,
        started: Option<tokio::time::Instant>,
        peer: bool,
    ) {
        let handshake = self
            .driver_in_generation(connection_generation)
            .await
            .unwrap()
            .handshake
            .unwrap();
        if let Some(started) = started {
            handshake.initial_sent(started);
        }
        if peer {
            assert!(handshake.observe_receive(|| ((), Some(true))).is_some());
        }
        *probe.attempt.lock() = Some(handshake);
    }

    #[cfg(test)]
    pub(crate) async fn retire_mock_h3_driver(&self) {
        let tx = self.driver.lock().await.as_ref().unwrap().tx.clone();
        self.drop_driver(&tx).await;
    }

    fn publish_h3_at(
        &self,
        epoch: H3Epoch,
        probe: &H3Probe,
        park: bool,
        current_epoch: impl FnOnce() -> Uint,
        now: impl FnOnce() -> Instant,
    ) -> bool {
        let Some(attempt) = probe.attempt.lock().clone() else {
            return false;
        };
        let mut health = self.h3_health.lock();
        if epoch.local != health.local_epoch
            || epoch.global != current_epoch()
            || !health.selects(&attempt)
            || (!park && !attempt.established())
        {
            return false;
        }
        health.cooldown = park.then(|| H3Cooldown {
            epoch,
            until: now() + H3_RETRY_COOLDOWN,
        });
        true
    }

    async fn retire_on_connection_failure(
        &self,
        sender: &mpsc::UnboundedSender<Cmd>,
        error: &ClientError,
    ) -> bool {
        if !is_connection_failure(error) {
            return false;
        }
        self.drop_driver(sender).await;
        true
    }

    async fn drop_driver(&self, failed: &mpsc::UnboundedSender<Cmd>) {
        let mut slot = self.driver.lock().await;
        // An exchange on the previous driver can report failure after a
        // successful replacement; it must never drop the new driver.
        if !slot
            .as_ref()
            .is_some_and(|driver| driver.tx.same_channel(failed))
        {
            return;
        }
        if let Some(driver) = slot.take() {
            driver.closed.store(true, Ordering::Release);
            // Tell the task to close its connection and exit. Without this the
            // old task keeps its socket and `quiche::Connection` alive while a
            // retry spawns a second one — two connections for one upstream.
            driver
                .tx
                .send(Cmd::Reset {
                    ack: oneshot::channel().0,
                })
                .ok();
        }
    }

    /// The live sender and its cancellation wake, spawning the driver task
    /// on first use or after retirement.
    async fn driver_in_generation(
        &self,
        current_generation: impl FnOnce() -> Uint,
    ) -> Result<DriverHandle, ClientError> {
        let mut slot = self.driver.lock().await;
        let generation = current_generation();
        let stale = self.stale.swap(false, Ordering::AcqRel);
        if let Some(driver) = slot.as_ref() {
            if !stale
                && driver.generation == generation
                && !driver.closed.load(Ordering::Acquire)
                && driver.accepting.load(Ordering::Acquire)
            {
                return Ok(driver.handle());
            }
        }
        if let Some(old) = slot.take() {
            if stale || old.generation != generation {
                old.closed.store(true, Ordering::Release);
                old.tx
                    .send(Cmd::Reset {
                        ack: oneshot::channel().0,
                    })
                    .ok();
            }
            // GOAWAY retires admission, not the socket. Existing request
            // handles keep that receiver alive until it has drained.
        }
        let proxy = self.proxy.lock().clone();
        let proxy_target = self.proxy_target.lock().clone();
        let extra_roots = self.extra_roots.lock().clone();
        let (tx, rx) = mpsc::unbounded_channel();
        let closed = Arc::new(AtomicBool::new(false));
        let accepting = Arc::new(AtomicBool::new(true));
        let abandoned = Arc::new(Notify::new());
        let handshake =
            matches!(self.mode, QuicMode::Doh3 { .. }).then(|| Arc::new(H3Handshake::default()));
        if let Some(handshake) = &handshake {
            self.h3_health.lock().selected = Some(Arc::clone(handshake));
        }
        let task = DriverTask {
            mode: self.mode.clone(),
            server: self.server,
            sni: Arc::clone(&self.sni),
            extra_roots,
            proxy,
            proxy_target,
            closed: Arc::clone(&closed),
            accepting: Arc::clone(&accepting),
            abandoned: Arc::clone(&abandoned),
            handshake: handshake.clone(),
        };
        tokio::spawn(task.run(rx));
        *slot = Some(Driver {
            generation,
            tx: tx.clone(),
            closed,
            accepting,
            abandoned: Arc::clone(&abandoned),
            handshake: handshake.clone(),
        });
        Ok(DriverHandle {
            tx,
            abandoned,
            handshake,
        })
    }
}

/// Owns the socket and the QUIC connection for the lifetime of one
/// connection generation.
struct DriverTask {
    mode: QuicMode,
    server: SocketAddr,
    sni: Arc<str>,
    extra_roots: Vec<Vec<u8>>,
    proxy: Option<DnsProxy>,
    proxy_target: Option<(Arc<str>, u16)>,
    closed: Arc<AtomicBool>,
    accepting: Arc<AtomicBool>,
    abandoned: Arc<Notify>,
    handshake: Option<Arc<H3Handshake>>,
}

enum ConnectionEnd {
    Closed,
    Graceful,
    ProbeExpired,
}

impl DriverTask {
    async fn run(self, mut rx: mpsc::UnboundedReceiver<Cmd>) {
        // One physical connection per channel, so an older caller's late
        // connection failure can never remove a newer socket on that channel.
        let mut backlog: VecDeque<Cmd> = VecDeque::new();
        let mut pending: HashMap<u64, Pending> = HashMap::new();
        let result = loop {
            match rx.recv().await {
                Some(Cmd::Reset { ack }) => {
                    let _ = ack.send(());
                    break Ok(ConnectionEnd::Closed);
                }
                Some(first) if first.is_closed_query() => continue,
                Some(first) => {
                    // Own the first reply before any fallible socket or TLS
                    // initialization so it sees the same verdict as siblings.
                    backlog.push_back(first);
                    break self.serve_conn(&mut rx, &mut backlog, &mut pending).await;
                }
                None => break Ok(ConnectionEnd::Closed),
            }
        };
        if let Some(handshake) = &self.handshake {
            handshake.retire();
        }
        close_driver_channel(&self.closed, &mut rx);
        let verdict = match result {
            Ok(ConnectionEnd::Closed) => driver_gone(),
            Ok(ConnectionEnd::Graceful) => graceful_retry(),
            Ok(ConnectionEnd::ProbeExpired) => {
                request_pressure("HTTP/3", "silent handshake deadline elapsed")
            }
            Err(err) => {
                tracing::debug!(
                    server = %self.server,
                    %err,
                    "DNS-over-QUIC connection ended; the next query re-dials"
                );
                err
            }
        };
        fail_all(pending, &verdict);
        fail_commands(&mut backlog, &verdict);
        while let Ok(cmd) = rx.try_recv() {
            fail_command(cmd, &verdict);
        }
    }

    /// The connection loop proper: `pending` is owned by [`Self::run`] so
    /// an error path cannot strand an in-flight query.
    async fn serve_conn(
        &self,
        rx: &mut mpsc::UnboundedReceiver<Cmd>,
        backlog: &mut VecDeque<Cmd>,
        pending: &mut HashMap<u64, Pending>,
    ) -> Result<ConnectionEnd, ClientError> {
        prune_closed_commands(backlog);
        if backlog.is_empty() {
            return Ok(ConnectionEnd::Closed);
        }
        let establishment_deadline = backlog.iter().filter_map(Cmd::establishment_deadline).min();
        let resolver_fence = backlog.iter().filter_map(Cmd::resolver_fence).fold(
            meowz_common::socket_protect::ResolutionFence::default(),
            meowz_common::socket_protect::ResolutionFence::union,
        );
        // Unlike deadlines, family constraints cannot be unioned: an ipv4
        // and an ipv6 requirement admit disjoint bootstrap answers. Use the
        // first live query's captured context — the query that owns this
        // connection generation — rather than inventing a combined one.
        let resolution_family = backlog
            .iter()
            .find(|cmd| matches!(cmd, Cmd::Query { .. }) && !cmd.is_closed_query())
            .and_then(Cmd::resolution_family);
        let io = self
            .open_socket_for_generation(establishment_deadline, resolver_fence, resolution_family)
            .await?;
        let local = io.local_addr();
        let verify_ip = parse_ip_literal(&self.sni);
        let mut config = build_config(&self.mode, verify_ip, &self.extra_roots)?;
        let mut scid = [0u8; quiche::MAX_CONN_ID_LEN];
        rand::rng().fill_bytes(&mut scid);
        let scid = quiche::ConnectionId::from_ref(&scid);
        // The path quiche dials is the peer the dial actually reached —
        // for a proxied hostname upstream the address the rule-routed
        // dialer resolved, not the bootstrapped placeholder `self.server`.
        // RFC 6066 §3 forbids IP literals in TLS SNI, and quiche's
        // `set_host_name` configures `X509_VERIFY_PARAM_set1_host` which never
        // matches `iPAddress` SANs; for IP literals `build_config` pins
        // `set_ip` on the verify store instead.
        let quiche_sni = if verify_ip.is_some() {
            None
        } else {
            Some(self.sni.as_ref())
        };
        let mut conn =
            quiche::connect(quiche_sni, &scid, local, io.peer, &mut config).map_err(quic_error)?;

        let mut h3_conn: Option<h3::Connection> = None;
        let mut next_stream_id: u64 = 0;
        let mut buf = vec![0u8; 65_535];
        let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
        // Shared read scratch for stream bodies: the driver's hot loop must
        // not allocate per datagram batch.
        let mut tmp = vec![0u8; 4096];
        let mut observed_established = false;

        loop {
            if !observed_established && self.handshake.as_ref().is_some_and(|phase| phase.expired())
            {
                // No need for a CONNECTION_CLOSE datagram on a silent
                // startup. Stop background retries on the parked socket.
                return Ok(ConnectionEnd::ProbeExpired);
            }
            if let Some(h3) = h3_conn.as_mut() {
                // Poll H3 control before admitting more requests; GOAWAY
                // may have just arrived even with no existing queries.
                drain_h3(&mut conn, h3, pending, &mut tmp, &self.accepting)?;
            }
            // Dispatch queued commands once the handshake is complete.
            let mut dispatched = 0;
            while conn.is_established() && dispatched < DRIVER_BATCH {
                let cmd = match backlog.pop_front() {
                    Some(cmd) => cmd,
                    None => match rx.try_recv() {
                        Ok(cmd) => cmd,
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            conn.close(false, 0, b"shutdown").ok();
                            let _ = flush(&mut conn, &io, &mut out, None).await;
                            return Ok(ConnectionEnd::Closed);
                        }
                    },
                };
                dispatched += 1;
                match cmd {
                    Cmd::Reset { ack } => {
                        let _ = ack.send(());
                        conn.close(false, 0, b"reset").ok();
                        let _ = flush(&mut conn, &io, &mut out, None).await;
                        return Ok(ConnectionEnd::Closed);
                    }
                    Cmd::Query { wire, reply, .. } => {
                        if reply.is_closed() {
                            continue;
                        }
                        if !self.accepting.load(Ordering::Acquire) {
                            let _ = reply.send(Err(graceful_retry()));
                            continue;
                        }
                        if h3_conn.is_none() && matches!(self.mode, QuicMode::Doh3 { .. }) {
                            let h3_config = h3::Config::new().map_err(h3_error)?;
                            h3_conn = Some(
                                h3::Connection::with_transport(&mut conn, &h3_config)
                                    .map_err(h3_error)?,
                            );
                        }
                        // Stream pressure/rejection fails one exchange;
                        // confirmed socket or connection failure fences
                        // this generation before publishing its verdict.
                        match h3_conn.as_mut() {
                            Some(h3_conn) => match send_h3_request(
                                &self.mode, &self.sni, h3_conn, &mut conn, wire, reply,
                            ) {
                                Ok((id, entry)) => pending.insert(id, entry),
                                Err((err, reply)) => {
                                    if is_connection_failure(&err)
                                        || matches!(err, ClientError::Tls(_))
                                    {
                                        close_driver_channel(&self.closed, rx);
                                        let _ = reply.send(Err(same_error(&err)));
                                        return Err(err);
                                    }
                                    let _ = reply.send(Err(err));
                                    None
                                }
                            },
                            None => {
                                match send_doq_query(&mut conn, &mut next_stream_id, &wire, reply) {
                                    Ok((id, entry)) => pending.insert(id, entry),
                                    Err((err, reply)) => {
                                        if is_connection_failure(&err)
                                            || matches!(err, ClientError::Tls(_))
                                        {
                                            close_driver_channel(&self.closed, rx);
                                            let _ = reply.send(Err(same_error(&err)));
                                            return Err(err);
                                        }
                                        let _ = reply.send(Err(err));
                                        None
                                    }
                                }
                            }
                        };
                    }
                }
            }

            if let Some(h3) = h3_conn.as_mut() {
                prune_abandoned(&self.mode, &mut conn, pending);
                resume_h3_writes(&mut conn, h3, pending)?;
            } else if matches!(self.mode, QuicMode::Doq) {
                drain_doq(&mut conn, pending, &mut tmp);
                prune_abandoned(&self.mode, &mut conn, pending);
                resume_doq_writes(&mut conn, pending)?;
            }
            if !self.accepting.load(Ordering::Acquire) && pending.is_empty() {
                let _ = conn.close(true, h3::WireErrorCode::NoError as u64, b"drained");
                let _ = flush(&mut conn, &io, &mut out, None).await;
                return Ok(ConnectionEnd::Graceful);
            }
            // Reads, shutdowns, and resumed writes can all enqueue packets.
            // Never sleep on a locally accepted request tail or cancellation.
            let probe = self.handshake.as_deref().filter(|_| !observed_established);
            let send_again = flush(&mut conn, &io, &mut out, probe).await?;

            if conn_terminal(&conn) {
                // A verdict, not a redial: report it so queued queries get
                // the reason (a TLS failure in particular must not be retried
                // into an endless reconnect loop).
                return Err(closed_error());
            }

            let timeout = conn.timeout();
            tokio::select! {
                cmd = rx.recv() => match cmd {
                    Some(Cmd::Reset { ack }) => {
                        let _ = ack.send(());
                        conn.close(false, 0, b"reset").ok();
                        let _ = flush(&mut conn, &io, &mut out, None).await;
                        return Ok(ConnectionEnd::Closed);
                    }
                    Some(cmd) => backlog.push_back(cmd),
                    None => {
                        conn.close(false, 0, b"shutdown").ok();
                        let _ = flush(&mut conn, &io, &mut out, None).await;
                        return Ok(ConnectionEnd::Closed);
                    }
                },
                r = io.recv(&mut buf) => {
                    // The real source, not the dial target: quiche drops
                    // packets whose path it does not know, and a proxied
                    // association may answer from the address it resolved.
                    let (n, from) = r?;
                    let info = quiche::RecvInfo { to: local, from };
                    let result = if let Some(handshake) = probe {
                        let Some(result) = handshake.observe_receive(|| {
                            let old_peer_id = conn.destination_id().into_owned();
                            let result = conn.recv(&mut buf[..n], info);
                            let progressed = match result {
                                Ok(_) | Err(quiche::Error::Done) => {
                                observed_established = conn.is_established();
                                // recv() may consume ignored datagrams
                                // without error. Count processed packets or
                                // an accepted Retry that changes the peer CID.
                                    (observed_established || conn.stats().recv != 0
                                        || old_peer_id.as_ref() != conn.destination_id().as_ref())
                                        .then_some(observed_established)
                                }
                                // This is now an explicit transport/TLS
                                // verdict, not a silent-handshake deadline.
                                Err(_) => Some(false),
                            };
                            (result, progressed)
                        }) else {
                            return Ok(ConnectionEnd::ProbeExpired);
                        };
                        result
                    } else {
                        conn.recv(&mut buf[..n], info)
                    };
                    match result {
                        Ok(_) | Err(quiche::Error::Done) => {}
                        Err(e) => {
                            // Includes `TlsFail`: the certificate/handshake
                            // verdict belongs to the query that opened the
                            // connection, not to a retry loop.
                            return Err(quic_error(e));
                        }
                    }
                }
                _ = sleep_opt(timeout) => conn.on_timeout(),
                _ = self.abandoned.notified() => {},
                _ = tokio::task::yield_now(), if send_again || dispatched == DRIVER_BATCH => {}
            }
        }
    }

    /// Open the socket for a new connection generation. Only this bounded
    /// establishment step runs under the earliest deadline carried by the
    /// live queries waiting on the generation; the long-lived driver task
    /// itself never inherits a query task-local.
    async fn open_socket_for_generation(
        &self,
        establishment_deadline: Option<tokio::time::Instant>,
        resolver_fence: meowz_common::socket_protect::ResolutionFence,
        resolution_family: Option<meowz_common::IpVersion>,
    ) -> Result<Io, ClientError> {
        let open_socket = self.open_socket();
        let open_socket = async move {
            match establishment_deadline {
                Some(deadline) => {
                    crate::client::query_deadline_at_scope(deadline, open_socket).await
                }
                None => open_socket.await,
            }
        };
        let open_socket = async move {
            match resolution_family {
                Some(family) => {
                    meowz_common::socket_protect::resolution_family_scope(family, open_socket).await
                }
                None => open_socket.await,
            }
        };
        meowz_common::socket_protect::resolution_fence_scope(resolver_fence, open_socket).await
    }

    /// Open the datagram socket: direct (socket family and outbound-interface
    /// binding follow the peer, Android `protect()` applied) or the proxy's
    /// UDP association for `?proxy=`.
    async fn open_socket(&self) -> Result<Io, ClientError> {
        match &self.proxy {
            Some(proxy) => {
                use meowz_common::{ConnType, Metadata, Network};
                let (host, dst_ip, dst_port) = match &self.proxy_target {
                    // A hostname upstream carries its name — mihomo keeps
                    // the original host for TLS and bootstraps the peer
                    // address before the handshake (dns/doq.go). The config
                    // layer only lets this shape through for the
                    // respect-rules dialer, whose per-dial resolution pins
                    // writes to the answer; the conn then reports that
                    // address as local fact, which is exactly the peer
                    // quiche must dial — it drops packets from a path it
                    // did not dial.
                    Some((host, port)) => (smol_str::SmolStr::from(host.as_ref()), None, *port),
                    None => {
                        let dst_ip = self.server.ip();
                        (
                            smol_str::SmolStr::from(dst_ip.to_string()),
                            Some(dst_ip),
                            self.server.port(),
                        )
                    }
                };
                let metadata = Metadata {
                    network: Network::Udp,
                    conn_type: ConnType::Inner,
                    host,
                    dst_ip,
                    dst_port,
                    // Resolver housekeeping: a `lazy` group serving this dial
                    // must not count it as use (ADR-0012).
                    internal: true,
                    ..Default::default()
                };
                let conn = meowz_common::socket_protect::dns_via_proxy_dial_scope(
                    proxy.dial_udp(&metadata),
                )
                .await
                .map_err(|e| ClientError::Io(e.into_io_error("dns-via-proxy udp dial")))?;
                let peer = match dst_ip {
                    Some(ip) => meowz_common::canonical_socket_addr(SocketAddr::new(ip, dst_port)),
                    None => conn
                        .local_udp_destination(self.server)
                        .map(meowz_common::canonical_socket_addr)
                        .ok_or(ClientError::Protocol(
                            "DNS over QUIC through a proxy needs an IP-literal server address: \
                             the QUIC peer must be known before the handshake, and a proxied \
                             hostname is resolved remotely",
                        ))?,
                };
                Ok(Io {
                    kind: IoKind::Proxied(conn),
                    peer,
                })
            }
            None => {
                let socket = meowz_common::bind_udp_for_peer(self.server.ip()).await?;
                socket.connect(self.server).await?;
                Ok(Io {
                    kind: IoKind::Udp(socket),
                    peer: self.server,
                })
            }
        }
    }
}

/// Wait for quiche's next timer, or park forever when none is pending (the
/// command arm of the `select!` still makes progress).
async fn sleep_opt(timeout: Option<Duration>) {
    match timeout {
        Some(timeout) => tokio::time::sleep(timeout).await,
        None => std::future::pending().await,
    }
}

/// Return true if we used the entire budget without seeing `Done`. An
/// undersized datagram does not imply that quiche has nothing left to send.
async fn flush(
    conn: &mut quiche::Connection,
    io: &Io,
    out: &mut [u8],
    probe: Option<&H3Handshake>,
) -> Result<bool, ClientError> {
    for _ in 0..DRIVER_BATCH {
        if probe.is_some_and(H3Handshake::expired) {
            return Ok(false);
        }
        let Some(written) = queued_datagram(conn.send(out).map(|(written, _)| written))? else {
            return Ok(false);
        };
        io.send(&out[..written.get()]).await?;
        if let Some(handshake) = probe {
            handshake.initial_sent(tokio::time::Instant::now());
        }
    }
    Ok(true)
}

fn queued_datagram(
    result: Result<usize, quiche::Error>,
) -> Result<Option<std::num::NonZeroUsize>, ClientError> {
    match result {
        Ok(n) => Ok(std::num::NonZeroUsize::new(n)),
        Err(quiche::Error::Done) => Ok(None),
        Err(e) => Err(quic_error(e)),
    }
}

/// Put one DoQ query on a fresh bidirectional stream, length-prefixed.
///
/// The error arm hands the reply channel back so the caller can fail *that*
/// query without touching the connection.
fn send_doq_query(
    conn: &mut quiche::Connection,
    next_stream_id: &mut u64,
    wire: &[u8],
    reply: ReplySender,
) -> Result<Dispatched, DispatchError> {
    if wire.len() > u16::MAX as usize {
        return Err((
            ClientError::Protocol("query larger than 65535 octets"),
            reply,
        ));
    }
    if conn_terminal(conn) {
        return Err((closed_error(), reply));
    }
    let mut framed = Vec::with_capacity(wire.len() + 2);
    framed.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    framed.extend_from_slice(wire);
    let offered_id = *next_stream_id;
    match submit_doq_stream(next_stream_id, |id| conn.stream_send(id, &framed, true)) {
        Ok((id, written)) => {
            let mut entry = Pending::new(reply);
            entry.doq_write = DoqWrite::after_send(framed, written);
            Ok((id, entry))
        }
        Err(e) => {
            let error = doq_dispatch_error(e, offered_id, conn_terminal(conn));
            if matches!(error, ClientError::Protocol(_)) {
                stop_doq_stream(conn, offered_id, true);
            }
            Err((error, reply))
        }
    }
}

fn submit_doq_stream(
    next_stream_id: &mut u64,
    send: impl FnOnce(u64) -> Result<usize, quiche::Error>,
) -> Result<(u64, usize), quiche::Error> {
    let id = *next_stream_id;
    match send(id) {
        // quiche did not open this stream. Preserve the cursor so the next
        // query can use the first ID when the peer grants more capacity.
        Err(quiche::Error::StreamLimit) => Err(quiche::Error::StreamLimit),
        result => {
            *next_stream_id += 4;
            // This is a fresh, never collected ID. quiche creates the
            // stream before checking connection-level flow control, so a
            // blocked nonempty query owns this stream with offset zero.
            match result {
                Err(quiche::Error::Done) => Ok((id, 0)),
                result => result.map(|written| (id, written)),
            }
        }
    }
}

/// Put one DoH3 query on its own request stream.
fn send_h3_request(
    mode: &QuicMode,
    sni: &str,
    h3_conn: &mut h3::Connection,
    conn: &mut quiche::Connection,
    wire: Vec<u8>,
    reply: ReplySender,
) -> Result<Dispatched, DispatchError> {
    let QuicMode::Doh3 { path } = mode else {
        unreachable!("send_h3_request on a non-HTTP/3 mode");
    };
    let headers = [
        h3::Header::new(b":method", b"POST"),
        h3::Header::new(b":scheme", b"https"),
        h3::Header::new(b":authority", sni.as_bytes()),
        h3::Header::new(b":path", path.as_bytes()),
        h3::Header::new(b"accept", b"application/dns-message"),
        h3::Header::new(b"content-type", b"application/dns-message"),
        h3::Header::new(b"user-agent", b"meowz"),
    ];
    let id = match h3_conn.send_request(conn, &headers, false) {
        Ok(id) => id,
        Err(e) => return Err((h3_request_admission_error(e, conn_terminal(conn)), reply)),
    };
    let mut entry = Pending::new(reply);
    entry.unsent = wire;
    match send_h3_body(conn, h3_conn, id, &mut entry.unsent) {
        Ok(()) => Ok((id, entry)),
        Err(error) => {
            stop_h3_stream(conn, id, true);
            Err((error, entry.reply))
        }
    }
}

fn send_h3_body(
    conn: &mut quiche::Connection,
    h3: &mut h3::Connection,
    id: u64,
    unsent: &mut Vec<u8>,
) -> Result<(), ClientError> {
    if unsent.is_empty() {
        return Ok(());
    }
    let result = h3.send_body(conn, id, unsent, true);
    advance_h3_body(
        unsent,
        id,
        result,
        conn_terminal(conn),
        conn.stream_closed(id),
    )
}

fn advance_h3_body(
    unsent: &mut Vec<u8>,
    id: u64,
    result: Result<usize, h3::Error>,
    terminal: bool,
    closed: bool,
) -> Result<(), ClientError> {
    match result {
        Ok(written) => {
            unsent.drain(..written);
        }
        Err(h3::Error::Done | h3::Error::StreamBlocked) if !terminal && !closed => {}
        Err(h3::Error::TransportError(quiche::Error::StreamStopped(code)))
            if !terminal && code == h3::WireErrorCode::NoError as u64 =>
        {
            // HTTP/3 permits the server to stop reading an upload but
            // still finish its response. Keep reading with the original
            // caller deadline; there is no remaining upload to retry.
            unsent.clear();
        }
        Err(h3::Error::Done | h3::Error::StreamBlocked | h3::Error::FrameUnexpected)
            if !terminal && closed =>
        {
            return Err(ClientError::Protocol("DoH3 request stream closed"));
        }
        Err(h3::Error::TransportError(error)) if !terminal && stream_write_ended(error, id) => {
            return Err(ClientError::Protocol("DoH3 request stream stopped"));
        }
        Err(error) => return Err(h3_error(error)),
    }
    Ok(())
}

fn resume_h3_writes(
    conn: &mut quiche::Connection,
    h3: &mut h3::Connection,
    pending: &mut HashMap<u64, Pending>,
) -> Result<(), ClientError> {
    let mut completed = Vec::new();
    for (&id, entry) in pending.iter_mut() {
        match send_h3_body(conn, h3, id, &mut entry.unsent) {
            Ok(()) if entry.h3_response_finished && entry.unsent.is_empty() => {
                completed.push((id, None));
            }
            Ok(()) => {}
            Err(err @ ClientError::Protocol(_)) => {
                stop_h3_stream(conn, id, true);
                // A complete response survives the peer refusing the
                // rest of its request upload (RFC 9114 section 4.1).
                completed.push((id, (!entry.h3_response_finished).then_some(err)));
            }
            Err(error) => return Err(error),
        }
    }
    for (id, error) in completed {
        if let Some(entry) = pending.remove(&id) {
            let _ = entry.reply.send(error.map_or_else(|| Ok(entry.buf), Err));
        }
    }
    Ok(())
}

/// Drop exchanges the caller abandoned (outer timeout, dropped future) and
/// release their streams. A long-lived connection would otherwise accumulate
/// one entry per timed-out query until `MAX_CONCURRENT_STREAMS` is exhausted.
fn prune_abandoned(
    mode: &QuicMode,
    conn: &mut quiche::Connection,
    pending: &mut HashMap<u64, Pending>,
) {
    if pending.is_empty() {
        return;
    }
    pending.retain(|id, entry| {
        if !entry.reply.is_closed() {
            return true;
        }
        match mode {
            QuicMode::Doq => stop_doq_stream(conn, *id, entry.doq_write.is_some()),
            QuicMode::Doh3 { .. } => stop_h3_stream(conn, *id, !entry.unsent.is_empty()),
        }
        false
    });
}

fn stop_doq_stream(conn: &mut quiche::Connection, id: u64, unfinished_write: bool) {
    stop_stream(conn, id, DOQ_REQUEST_CANCELLED, unfinished_write);
}

fn stop_h3_stream(conn: &mut quiche::Connection, id: u64, unfinished_write: bool) {
    stop_stream(
        conn,
        id,
        h3::WireErrorCode::RequestCancelled as u64,
        unfinished_write,
    );
}

fn stop_stream(conn: &mut quiche::Connection, id: u64, code: u64, unfinished_write: bool) {
    let _ = conn.stream_shutdown(id, quiche::Shutdown::Read, code);
    if unfinished_write {
        let _ = conn.stream_shutdown(id, quiche::Shutdown::Write, code);
    }
}

fn resume_doq_writes(
    conn: &mut quiche::Connection,
    pending: &mut HashMap<u64, Pending>,
) -> Result<(), ClientError> {
    let mut stopped = Vec::new();
    for (&id, entry) in pending.iter_mut() {
        match entry.resume_doq(id, |stream, tail, fin| {
            let result = conn.stream_send(stream, tail, fin);
            doq_resume_result(
                result,
                stream,
                conn_terminal(conn),
                conn.stream_closed(stream),
            )
        }) {
            Ok(()) => {}
            Err(error) if !conn_terminal(conn) && stream_write_ended(error, id) => stopped.push(id),
            Err(error) => return Err(quic_error(error)),
        }
    }
    for id in stopped {
        stop_doq_stream(conn, id, true);
        if let Some(entry) = pending.remove(&id) {
            let _ = entry
                .reply
                .send(Err(ClientError::Protocol("DoQ request stream stopped")));
        }
    }
    Ok(())
}

fn doq_resume_result(
    result: Result<usize, quiche::Error>,
    stream: u64,
    terminal: bool,
    closed: bool,
) -> Result<usize, quiche::Error> {
    match result {
        Err(quiche::Error::Done) if terminal => Err(quiche::Error::InvalidState),
        // quiche also returns Done after collecting the stream. Do not
        // keep the unaccepted suffix alive in that case.
        Err(quiche::Error::Done) if closed => Err(quiche::Error::InvalidStreamState(stream)),
        result => result,
    }
}

fn drain_doq(conn: &mut quiche::Connection, pending: &mut HashMap<u64, Pending>, tmp: &mut [u8]) {
    let mut finished = Vec::new();
    for (id, entry) in pending.iter_mut() {
        loop {
            match conn.stream_recv(*id, tmp) {
                Ok((n, fin)) => {
                    entry.buf.extend_from_slice(&tmp[..n]);
                    if fin || doq_frame_complete(&entry.buf) {
                        finished.push(*id);
                        break;
                    }
                }
                Err(quiche::Error::Done) => break,
                Err(_) => {
                    finished.push(*id);
                    break;
                }
            }
        }
    }
    for id in finished {
        let Some(entry) = pending.remove(&id) else {
            continue;
        };
        if entry.doq_write.is_some() {
            stop_doq_stream(conn, id, true);
            let _ = entry.reply.send(Err(ClientError::Protocol(
                "DoQ response ended before request was sent",
            )));
            continue;
        }
        // Strip the two-octet length prefix; the body is the DNS message.
        if entry.buf.len() < 2 {
            let _ = entry
                .reply
                .send(Err(ClientError::Protocol("truncated DoQ response")));
            continue;
        }
        let len = usize::from(u16::from_be_bytes([entry.buf[0], entry.buf[1]]));
        if entry.buf.len() < len + 2 {
            let _ = entry
                .reply
                .send(Err(ClientError::Protocol("truncated DoQ response")));
            continue;
        }
        let body = entry.buf[2..2 + len].to_vec();
        let _ = entry.reply.send(Ok(body));
    }
}

/// A DoQ response is complete once its two-octet length and body arrived.
fn doq_frame_complete(buf: &[u8]) -> bool {
    if buf.len() < 2 {
        return false;
    }
    let len = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    buf.len() >= len + 2
}

fn drain_h3(
    conn: &mut quiche::Connection,
    h3_conn: &mut h3::Connection,
    pending: &mut HashMap<u64, Pending>,
    tmp: &mut [u8],
    accepting: &AtomicBool,
) -> Result<(), ClientError> {
    loop {
        let (stream_id, event) = match h3_conn.poll(conn) {
            Ok(event) => event,
            Err(h3::Error::Done) => return Ok(()),
            Err(e) => return Err(h3_error(e)),
        };
        if matches!(event, h3::Event::GoAway) {
            accepting.store(false, Ordering::Release);
            for (id, entry) in declined_h3_requests(pending, stream_id) {
                stop_h3_stream(conn, id, !entry.unsent.is_empty());
                let _ = entry.reply.send(Err(graceful_retry()));
            }
            continue;
        }
        if !pending.contains_key(&stream_id) {
            continue;
        }
        match event {
            h3::Event::Headers { list, .. } => {
                let status = list
                    .iter()
                    .find(|h| h.name() == b":status")
                    .map(|h| h.value().to_vec());
                if status.as_deref() != Some(b"200") {
                    if let Some(entry) = pending.remove(&stream_id) {
                        stop_h3_stream(conn, stream_id, !entry.unsent.is_empty());
                        let _ = entry.reply.send(Err(ClientError::Protocol(
                            "DoH3 upstream returned a non-200 status",
                        )));
                    }
                }
            }
            h3::Event::Data => {
                let mut overflowed = false;
                while let Some(entry) = pending.get_mut(&stream_id) {
                    match h3_conn.recv_body(conn, stream_id, tmp) {
                        Ok(n) => {
                            entry.buf.extend_from_slice(&tmp[..n]);
                            // Same bound as the HTTP/1.1 DoH path: a hostile
                            // upstream must not drive unbounded growth.
                            if entry.buf.len() > MAX_DOH_RESPONSE_BYTES {
                                overflowed = true;
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if overflowed {
                    if let Some(entry) = pending.remove(&stream_id) {
                        stop_h3_stream(conn, stream_id, !entry.unsent.is_empty());
                        let _ = entry.reply.send(Err(ClientError::Protocol(
                            "DoH3 response exceeds the maximum DNS message size",
                        )));
                    }
                }
            }
            h3::Event::Finished => {
                if let Some(entry) = pending.get_mut(&stream_id) {
                    match finish_h3_response(entry) {
                        Some(verdict) => {
                            let entry = pending.remove(&stream_id).expect("finished stream exists");
                            if verdict.is_err() {
                                stop_h3_stream(conn, stream_id, !entry.unsent.is_empty());
                            }
                            let _ = entry.reply.send(verdict.map(|()| entry.buf));
                        }
                        None => {
                            // Peer finished its send side, not ours. The
                            // next write pass may still have POST data/FIN.
                        }
                    }
                }
            }
            h3::Event::Reset(_) => {
                if let Some(entry) = pending.remove(&stream_id) {
                    stop_h3_stream(conn, stream_id, !entry.unsent.is_empty());
                    let _ = entry
                        .reply
                        .send(Err(ClientError::Protocol("DoH3 stream reset by peer")));
                }
            }
            _ => {}
        }
    }
}

/// The GOAWAY ID is the lowest client request stream not processed by the
/// server. Older sibling requests remain on their current connection.
fn declined_h3_requests(pending: &mut HashMap<u64, Pending>, cutoff: u64) -> Vec<(u64, Pending)> {
    pending.extract_if(|id, _| *id >= cutoff).collect()
}

/// Record peer FIN without abandoning an upload the peer still accepts.
/// `None` keeps the complete response pending under the original deadline.
fn finish_h3_response(entry: &mut Pending) -> Option<Result<(), ClientError>> {
    if entry.buf.len() > MAX_DOH_RESPONSE_BYTES {
        return Some(Err(ClientError::Protocol(
            "DoH3 response exceeds the maximum DNS message size",
        )));
    }
    if entry.buf.is_empty() {
        return Some(Err(ClientError::Protocol("empty DoH3 response body")));
    }
    entry.h3_response_finished = true;
    entry.unsent.is_empty().then_some(Ok(()))
}

/// Fail every command still waiting for a connection.
fn fail_commands(backlog: &mut VecDeque<Cmd>, err: &ClientError) {
    for cmd in backlog.drain(..) {
        fail_command(cmd, err);
    }
}

/// Stop this exact channel before publishing connection-wide failures.
/// A retry can never be admitted to the physical generation that failed.
fn close_driver_channel(closed: &AtomicBool, rx: &mut mpsc::UnboundedReceiver<Cmd>) {
    closed.store(true, Ordering::Release);
    rx.close();
}

fn fail_command(cmd: Cmd, err: &ClientError) {
    match cmd {
        Cmd::Query { reply, .. } => {
            let _ = reply.send(Err(same_error(err)));
        }
        Cmd::Reset { ack } => {
            let _ = ack.send(());
        }
    }
}

fn fail_all(pending: HashMap<u64, Pending>, err: &ClientError) {
    for (_, entry) in pending {
        let _ = entry.reply.send(Err(same_error(err)));
    }
}

/// Rebuild a `ClientError` so one verdict can be handed to several callers.
fn same_error(err: &ClientError) -> ClientError {
    match err {
        ClientError::Io(e) => {
            if let Some(retry) = retry_admission(err) {
                return ClientError::Io(io::Error::other(AdmissionRetry(retry.0)));
            }
            if let Some(pressure) = e
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<RequestPressure>())
            {
                return ClientError::Io(io::Error::other(RequestPressure(pressure.0.clone())));
            }
            ClientError::Io(io::Error::new(e.kind(), e.to_string()))
        }
        ClientError::Timeout(d) => ClientError::Timeout(*d),
        ClientError::Protocol(m) => ClientError::Protocol(m),
        ClientError::Tls(m) => ClientError::Tls(m.clone()),
        ClientError::UpstreamErrorResponse(message) => {
            ClientError::UpstreamErrorResponse(Arc::clone(message))
        }
        other => ClientError::Protocol(match other {
            ClientError::Rcode(_) => "upstream rcode",
            ClientError::Proto(_) => "dns proto error",
            ClientError::Decode(_) => "dns decode error",
            _ => "dns upstream error",
        }),
    }
}

fn driver_gone() -> ClientError {
    // Closing before a command was admitted proves nothing about QUIC.
    // In particular a graceful/administrative shutdown can race checkout.
    ClientError::Io(io::Error::other(AdmissionRetry(
        "DNS-over-QUIC admission ended",
    )))
}

fn closed_error() -> ClientError {
    ClientError::Io(io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "QUIC connection closed",
    ))
}

/// Parse an IP literal from a nameserver SNI slot (accepting optional IPv6
/// brackets such as `[2400:3200::1]`).
fn parse_ip_literal(sni: &str) -> Option<IpAddr> {
    let bare = sni
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(sni);
    bare.parse().ok()
}

fn build_config(
    mode: &QuicMode,
    verify_ip: Option<IpAddr>,
    extra_roots: &[Vec<u8>],
) -> Result<quiche::Config, ClientError> {
    let mut ssl = SslContextBuilder::new(SslMethod::tls()).map_err(tls_error)?;
    seed_roots(&mut ssl, verify_ip, extra_roots)?;
    // For a DNS name, quiche installs the SNI as the verify-param hostname per
    // connection and never calls `verify_peer`, so the mode set here is what
    // BoringSSL enforces (same contract as the hysteria2/TrustTunnel clients).
    // For an IP literal, `quiche::connect` receives `None` and `seed_roots`
    // pins `set_ip` on the store so BoringSSL checks the `iPAddress` SAN.
    ssl.set_verify_callback(
        SslVerifyMode::PEER,
        meowz_transport::tls::distrust::verify_callback,
    );
    let mut config = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl)
        .map_err(tls_error)?;
    config
        .set_application_protos(mode.alpn())
        .map_err(tls_error)?;
    config.set_max_idle_timeout(IDLE_TIMEOUT_MS);
    config.set_initial_max_data(CONN_RECEIVE_WINDOW);
    config.set_initial_max_stream_data_bidi_local(STREAM_RECEIVE_WINDOW);
    config.set_initial_max_stream_data_bidi_remote(STREAM_RECEIVE_WINDOW);
    config.set_initial_max_stream_data_uni(STREAM_RECEIVE_WINDOW);
    config.set_initial_max_streams_bidi(MAX_CONCURRENT_STREAMS);
    config.set_initial_max_streams_uni(MAX_CONCURRENT_STREAMS);
    config.set_disable_active_migration(true);
    Ok(config)
}

/// Seed the BoringSSL verify store with the shared cached Mozilla bundle (plus
/// any test-only extra roots) and optional IP-literal verification target.
fn seed_roots(
    ssl: &mut SslContextBuilder,
    verify_ip: Option<IpAddr>,
    extra_roots: &[Vec<u8>],
) -> Result<(), ClientError> {
    let mut store = boring::x509::store::X509StoreBuilder::new()
        .map_err(|e| ClientError::Tls(format!("X509StoreBuilder: {e}")))?;
    for x509 in meowz_transport::tls::mozilla_roots() {
        store
            .add_cert(x509.clone())
            .map_err(|e| ClientError::Tls(format!("root store add_cert: {e}")))?;
    }
    for der in extra_roots {
        let x509 = boring::x509::X509::from_der(der)
            .map_err(|e| ClientError::Tls(format!("extra root parse: {e}")))?;
        store
            .add_cert(x509)
            .map_err(|e| ClientError::Tls(format!("extra root add_cert: {e}")))?;
    }
    if let Some(ip) = verify_ip {
        store
            .verify_param_mut()
            .set_ip(ip)
            .map_err(|e| ClientError::Tls(format!("verify IP {ip}: {e}")))?;
    }
    ssl.set_cert_store_builder(store);
    Ok(())
}

fn tls_error(e: impl std::fmt::Display) -> ClientError {
    ClientError::Tls(format!("quiche: {e}"))
}

// Distinguish typed request pressure without changing the public error
// envelope or confusing ordinary I/O and timeout failures with pressure.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct RequestPressure(String);

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct AdmissionRetry(&'static str);

fn graceful_retry() -> ClientError {
    ClientError::Io(io::Error::other(AdmissionRetry(
        "HTTP/3 connection stopped accepting new requests",
    )))
}

fn retry_admission(error: &ClientError) -> Option<&AdmissionRetry> {
    match error {
        ClientError::Io(io) => io.get_ref().and_then(|cause| cause.downcast_ref()),
        _ => None,
    }
}

fn request_pressure(protocol: &str, error: impl std::fmt::Display) -> ClientError {
    ClientError::Io(io::Error::other(RequestPressure(format!(
        "{protocol}: {error}"
    ))))
}

pub(crate) fn is_connection_failure(error: &ClientError) -> bool {
    if retry_admission(error).is_some() {
        return false;
    }
    match error {
        ClientError::Io(error) => error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<RequestPressure>())
            .is_none(),
        ClientError::Timeout(_) => true,
        _ => false,
    }
}

fn conn_terminal(conn: &quiche::Connection) -> bool {
    conn.is_closed() || conn.is_draining() || conn.is_timed_out()
}

fn stream_write_ended(error: quiche::Error, stream: u64) -> bool {
    match error {
        quiche::Error::StreamStopped(_) | quiche::Error::StreamReset(_) => true,
        quiche::Error::InvalidStreamState(id) => id == stream,
        _ => false,
    }
}

fn doq_dispatch_error(error: quiche::Error, id: u64, terminal: bool) -> ClientError {
    if !terminal {
        if error == quiche::Error::StreamLimit {
            return request_pressure("quiche", error);
        }
        if stream_write_ended(error, id) {
            return ClientError::Protocol("DoQ request stream stopped");
        }
    }
    quic_error(error)
}

fn h3_request_admission_error(error: h3::Error, terminal: bool) -> ClientError {
    if !terminal
        && matches!(
            error,
            h3::Error::StreamBlocked | h3::Error::TransportError(quiche::Error::StreamLimit)
        )
    {
        request_pressure("DoH3", error)
    } else {
        h3_error(error)
    }
}

fn quic_error(e: quiche::Error) -> ClientError {
    match e {
        quiche::Error::TlsFail => ClientError::Tls("QUIC handshake failed".to_string()),
        other => ClientError::Io(io::Error::other(format!("quiche: {other}"))),
    }
}

fn h3_error(e: h3::Error) -> ClientError {
    match e {
        h3::Error::TransportError(quiche::Error::TlsFail) => quic_error(quiche::Error::TlsFail),
        error => ClientError::Io(io::Error::other(format!("DoH3: {error}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ip_literal_handles_v4_v6_and_hostnames() {
        assert_eq!(
            parse_ip_literal("223.5.5.5"),
            Some("223.5.5.5".parse().unwrap())
        );
        assert_eq!(
            parse_ip_literal("2400:3200::1"),
            Some("2400:3200::1".parse().unwrap())
        );
        assert_eq!(
            parse_ip_literal("[2400:3200::1]"),
            Some("2400:3200::1".parse().unwrap())
        );
        assert_eq!(parse_ip_literal("[223.5.5.5"), None);
        assert_eq!(parse_ip_literal("dns.alidns.com"), None);
    }

    #[test]
    fn dispatch_pressure_is_not_a_connection_failure_or_h3_cooldown() {
        for (pressure, terminal) in [
            (
                doq_dispatch_error(quiche::Error::StreamLimit, 0, false),
                doq_dispatch_error(quiche::Error::StreamLimit, 0, true),
            ),
            (
                h3_request_admission_error(h3::Error::StreamBlocked, false),
                h3_request_admission_error(h3::Error::StreamBlocked, true),
            ),
            (
                h3_request_admission_error(
                    h3::Error::TransportError(quiche::Error::StreamLimit),
                    false,
                ),
                h3_request_admission_error(
                    h3::Error::TransportError(quiche::Error::StreamLimit),
                    true,
                ),
            ),
        ] {
            assert!(!is_connection_failure(&pressure));
            assert!(is_connection_failure(&terminal));
        }
        assert!(is_connection_failure(&doq_dispatch_error(
            quiche::Error::Done,
            0,
            false
        )));
        assert!(is_connection_failure(&h3_request_admission_error(
            h3::Error::Done,
            false
        )));
        assert!(is_connection_failure(&doq_dispatch_error(
            quiche::Error::InvalidState,
            0,
            false
        )));
        assert!(is_connection_failure(&h3_request_admission_error(
            h3::Error::TransportError(quiche::Error::InvalidState),
            false,
        )));
        assert!(is_connection_failure(&closed_error()));
        assert!(!is_connection_failure(&driver_gone()));
        assert!(is_connection_failure(&ClientError::Timeout(
            Duration::from_secs(1)
        )));
        assert!(!is_connection_failure(&quic_error(quiche::Error::TlsFail)));
    }

    #[test]
    fn unopened_doq_stream_does_not_consume_the_first_available_id() {
        let mut next_id = 8;
        for _ in 0..2 {
            assert_eq!(
                submit_doq_stream(&mut next_id, |id| {
                    assert_eq!(id, 8);
                    Err(quiche::Error::StreamLimit)
                }),
                Err(quiche::Error::StreamLimit),
            );
            assert_eq!(next_id, 8);
        }
        assert_eq!(submit_doq_stream(&mut next_id, |_| Ok(12)), Ok((8, 12)));
        assert_eq!(next_id, 12);
        assert_eq!(
            submit_doq_stream(&mut next_id, |_| Err(quiche::Error::Done)),
            Ok((12, 0)),
        );
        // Done may follow an allocated stream, unlike StreamLimit.
        assert_eq!(next_id, 16);
    }

    #[test]
    fn doq_short_write_resumes_only_the_unaccepted_suffix() {
        let frame = vec![0, 4, 10, 20, 30, 40];
        assert!(DoqWrite::after_send(frame.clone(), frame.len()).is_none());
        let mut write = DoqWrite::after_send(frame, 2).unwrap();
        let mut accepted = vec![0, 4];
        for (expected, result) in [
            (&[10, 20, 30, 40][..], Err(quiche::Error::Done)),
            (&[10, 20, 30, 40][..], Ok(2)),
            (&[30, 40][..], Ok(2)),
        ] {
            let complete = write
                .resume(8, |id, tail, fin| {
                    assert_eq!(id, 8);
                    assert!(fin);
                    assert_eq!(tail, expected);
                    if let Ok(count) = result {
                        accepted.extend_from_slice(&tail[..count]);
                    }
                    result
                })
                .unwrap();
            assert_eq!(complete, expected.len() == 2);
        }
        assert_eq!(accepted, [0, 4, 10, 20, 30, 40]);
    }

    #[test]
    fn doq_initial_pressure_and_resume_are_local_to_the_request() {
        let a = vec![0, 4, 0, 0, 9, 8];
        let b = [0, 4, 0, 0, 7, 6];
        let mut next_id = 0;
        let (a_id, offset) = submit_doq_stream(&mut next_id, |id| {
            assert_eq!(id, 0);
            Err(quiche::Error::Done)
        })
        .unwrap();
        let mut a = DoqWrite::after_send(a, offset).unwrap();
        assert!(!a.resume(a_id, |_, _, _| Err(quiche::Error::Done)).unwrap());
        assert_eq!(
            submit_doq_stream(&mut next_id, |id| {
                assert_eq!(id, 4);
                Ok(b.len())
            }),
            Ok((4, b.len()))
        );
        assert!(!a
            .resume(a_id, |id, bytes, fin| {
                assert_eq!((id, bytes, fin), (0, &[0, 4, 0, 0, 9, 8][..], true));
                Ok(2)
            })
            .unwrap());
        assert!(a
            .resume(a_id, |id, bytes, fin| {
                assert_eq!((id, bytes, fin), (0, &[0, 0, 9, 8][..], true));
                Ok(bytes.len())
            })
            .unwrap());
        assert_eq!(next_id, 8);
        let local = doq_resume_result(Err(quiche::Error::Done), a_id, false, true).unwrap_err();
        assert!(!is_connection_failure(&doq_dispatch_error(
            local, a_id, false
        )));
        assert!(is_connection_failure(&doq_dispatch_error(
            local, a_id, true
        )));
        assert!(is_connection_failure(&doq_dispatch_error(
            local,
            a_id + 4,
            false
        )));
    }

    #[test]
    fn h3_body_pressure_preserves_remaining_bytes_and_cooldown_state() {
        let mut first = vec![0, 0, 0, 2];
        let mut second = vec![0, 0, 0, 3];
        advance_h3_body(&mut first, 0, Err(h3::Error::Done), false, false).unwrap();
        advance_h3_body(&mut second, 4, Ok(4), false, false).unwrap();
        assert!(second.is_empty());
        advance_h3_body(&mut first, 0, Ok(2), false, false).unwrap();
        assert_eq!(first, [0, 2]);
        advance_h3_body(&mut first, 0, Ok(2), false, false).unwrap();
        assert!(first.is_empty());

        let mut body = vec![0, 0, 0, 2];
        let stop = Err(h3::Error::TransportError(quiche::Error::StreamStopped(
            h3::WireErrorCode::RequestCancelled as u64,
        )));
        let error = advance_h3_body(&mut body, 0, stop, false, false).unwrap_err();
        assert!(!is_connection_failure(&error));
        let error = advance_h3_body(
            &mut body,
            0,
            Err(h3::Error::TransportError(quiche::Error::InvalidState)),
            false,
            false,
        )
        .unwrap_err();
        assert!(is_connection_failure(&error));
        let error = advance_h3_body(&mut body, 0, Err(h3::Error::Done), true, false).unwrap_err();
        assert!(is_connection_failure(&error));
        let error = advance_h3_body(&mut body, 0, Err(h3::Error::Done), false, true).unwrap_err();
        assert!(!is_connection_failure(&error));
        advance_h3_body(
            &mut body,
            0,
            Err(h3::Error::TransportError(quiche::Error::StreamStopped(
                h3::WireErrorCode::NoError as u64,
            ))),
            false,
            false,
        )
        .unwrap();
        assert!(
            body.is_empty(),
            "a no-error stop leaves only the response pending"
        );
    }

    #[test]
    fn complete_h3_response_does_not_abandon_an_unfinished_upload() {
        let (reply, _rx) = oneshot::channel();
        let mut entry = Pending::new(reply);
        entry.buf = vec![0, 0, 0, 2];
        entry.unsent = vec![0, 0, 0, 1];
        assert!(finish_h3_response(&mut entry).is_none());
        assert!(entry.h3_response_finished);
        advance_h3_body(&mut entry.unsent, 0, Err(h3::Error::Done), false, false).unwrap();
        assert_eq!(entry.unsent.len(), 4);
        advance_h3_body(&mut entry.unsent, 0, Ok(2), false, false).unwrap();
        assert!(finish_h3_response(&mut entry).is_none());
        advance_h3_body(&mut entry.unsent, 0, Ok(2), false, false).unwrap();
        assert!(matches!(finish_h3_response(&mut entry), Some(Ok(()))));
        assert_eq!(entry.buf, [0, 0, 0, 2]);
    }

    #[test]
    fn short_quic_datagram_is_not_an_exhaustion_sentinel() {
        let queued = [Ok(MAX_DATAGRAM_SIZE - 1), Ok(42), Err(quiche::Error::Done)];
        let lengths: Vec<_> = queued
            .into_iter()
            .map(|item| queued_datagram(item).unwrap())
            .map(|item| item.map(std::num::NonZeroUsize::get))
            .collect();
        assert_eq!(lengths, [Some(MAX_DATAGRAM_SIZE - 1), Some(42), None]);
    }

    #[tokio::test]
    async fn benign_admission_races_never_turn_into_a_transport_failure() {
        let upstream = QuicUpstream::new(
            QuicMode::Doh3 {
                path: "/dns-query".into(),
            },
            "127.0.0.1:443".parse().unwrap(),
            "fixture.invalid".into(),
        );
        let handle = |verdict: Option<ClientError>| {
            let (tx, mut rx) = mpsc::unbounded_channel();
            if let Some(verdict) = verdict {
                tokio::spawn(async move {
                    let Some(Cmd::Query { reply, .. }) = rx.recv().await else {
                        return;
                    };
                    let _ = reply.send(Err(verdict));
                });
            }
            DriverHandle {
                tx,
                abandoned: Arc::new(Notify::new()),
                handshake: None,
            }
        };
        for (first, second, transport_failure) in [
            (None, None, false),
            (Some(graceful_retry()), None, false),
            (Some(graceful_retry()), Some(graceful_retry()), false),
            (Some(closed_error()), None, false),
            (Some(closed_error()), Some(graceful_retry()), false),
            (None, Some(closed_error()), true),
            (Some(closed_error()), Some(closed_error()), true),
        ] {
            let mut handles = [handle(first), handle(second)].into_iter();
            let failure = upstream
                .exchange_with_checkout(&[0, 0], None, || {
                    std::future::ready(Ok(handles.next().expect("two attempts only")))
                })
                .await
                .unwrap_err();
            assert_eq!(is_connection_failure(&failure), transport_failure);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn silent_h3_probe_cannot_park_after_its_physical_driver_was_replaced() {
        let upstream = QuicUpstream::new(
            QuicMode::Doh3 {
                path: "/dns-query".into(),
            },
            "127.0.0.1:443".parse().unwrap(),
            "fixture.invalid".into(),
        );
        let (epoch, _) = upstream.h3_health();
        let probe = H3Probe::default();
        upstream
            .mock_h3_probe(&probe, Some(tokio::time::Instant::now()), false)
            .await;
        let old = upstream
            .driver_in_generation(connection_generation)
            .await
            .unwrap()
            .tx;
        upstream.drop_driver(&old).await;
        let new = upstream
            .driver_in_generation(connection_generation)
            .await
            .unwrap()
            .tx;
        tokio::time::advance(Duration::from_millis(200)).await;
        assert!(
            !upstream
                .park_silent_h3(epoch, &probe, Duration::from_millis(100))
                .await
        );
        assert_eq!(upstream.h3_health(), (epoch, true));
        assert!(!new.is_closed());
    }

    #[tokio::test]
    async fn dropped_reply_publishes_cancellation_before_wake() {
        let abandoned = Arc::new(Notify::new());
        let (reply, rx) = oneshot::channel();
        drop(ExchangeReply {
            rx,
            abandoned: Some(Arc::clone(&abandoned)),
        });
        assert!(reply.is_closed());
        tokio::time::timeout(Duration::from_secs(1), abandoned.notified())
            .await
            .expect("cancellation wakes the owning driver");
    }

    #[test]
    fn cancelled_doq_write_never_calls_the_sender() {
        let (reply, rx) = oneshot::channel();
        let mut pending = Pending::new(reply);
        pending.doq_write = DoqWrite::after_send(vec![0, 2, 10, 20], 2);
        drop(rx);
        pending
            .resume_doq(8, |_, _, _| panic!("cancelled stream wrote bytes"))
            .unwrap();
        assert_eq!(pending.doq_write.unwrap().offset, 2);
    }

    #[tokio::test]
    async fn request_pressure_keeps_the_fake_driver_and_terminal_failure_retires_it() {
        let upstream = QuicUpstream::new(
            QuicMode::Doq,
            "127.0.0.1:443".parse().unwrap(),
            "localhost".into(),
        );
        let (tx, mut rx) = mpsc::unbounded_channel();
        let closed = Arc::new(AtomicBool::new(false));
        *upstream.driver.lock().await = Some(Driver {
            generation: connection_generation(),
            tx: tx.clone(),
            closed: Arc::clone(&closed),
            accepting: Arc::new(AtomicBool::new(true)),
            abandoned: Arc::new(Notify::new()),
            handshake: None,
        });
        let pressure = doq_dispatch_error(quiche::Error::StreamLimit, 0, false);
        assert!(!upstream.retire_on_connection_failure(&tx, &pressure).await);
        assert!(upstream
            .driver
            .lock()
            .await
            .as_ref()
            .unwrap()
            .tx
            .same_channel(&tx));
        assert!(!closed.load(Ordering::Acquire));
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let (old, _old_rx) = mpsc::unbounded_channel();
        assert!(
            upstream
                .retire_on_connection_failure(&old, &closed_error())
                .await
        );
        assert!(!closed.load(Ordering::Acquire));
        assert!(
            upstream
                .retire_on_connection_failure(&tx, &closed_error())
                .await
        );
        assert!(closed.load(Ordering::Acquire));
        assert!(matches!(rx.try_recv(), Ok(Cmd::Reset { .. })));
        assert!(upstream.driver.lock().await.is_none());
    }

    #[test]
    fn observed_handshake_advance_and_expiry_share_one_linearization_point() {
        let handshake = H3Handshake::default();
        let start = tokio::time::Instant::now();
        let budget = Duration::from_millis(100);
        handshake.initial_sent(start);
        std::thread::scope(|scope| {
            let (entered, entered_rx) = std::sync::mpsc::channel();
            let (release, release_rx) = std::sync::mpsc::channel();
            let receiving_handshake = &handshake;
            let receive = scope.spawn(move || {
                receiving_handshake.observe_receive(|| {
                    entered.send(()).unwrap();
                    release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    ((), Some(true))
                })
            });
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let phase_is_held = handshake.phase.try_lock().is_none();
            let expire = scope.spawn(|| handshake.expire_if_silent(start + budget, budget));
            release.send(()).unwrap();
            assert!(
                phase_is_held,
                "classification must own the guard while decoding"
            );
            assert!(receive.join().unwrap().is_some());
            assert!(!expire.join().unwrap());
        });
        let expired = H3Handshake::default();
        expired.initial_sent(start);
        assert!(expired.expire_if_silent(start + budget, budget));
        assert!(expired
            .observe_receive(|| -> ((), Option<bool>) {
                panic!("receive processed after expiration")
            })
            .is_none());
    }

    fn mock_healthy_probe(upstream: &QuicUpstream) -> H3Probe {
        let handshake = Arc::new(H3Handshake::default());
        assert!(handshake.observe_receive(|| ((), Some(true))).is_some());
        upstream.h3_health.lock().selected = Some(Arc::clone(&handshake));
        H3Probe {
            attempt: SyncMutex::new(Some(handshake)),
        }
    }

    #[test]
    fn h3_cooldown_does_not_cross_connection_epochs() {
        let upstream = QuicUpstream::new(
            QuicMode::Doh3 {
                path: "/dns-query".into(),
            },
            "127.0.0.1:443".parse().expect("fixture address"),
            "localhost".into(),
        );
        let probe = mock_healthy_probe(&upstream);
        let start = Instant::now();
        let health = |epoch, elapsed| upstream.h3_health_at(|| epoch, || start + elapsed);
        let verdict = |admitted, park, epoch| {
            upstream.publish_h3_at(admitted, &probe, park, || epoch, || start);
        };
        let now = Duration::ZERO;

        let (old, available) = health(9, now);
        assert!(available);
        verdict(old, true, 9);
        assert_eq!(health(9, now), (old, false));

        let (new, available) = health(10, now);
        assert_ne!(new, old);
        assert_eq!(new.local, old.local);
        assert!(available, "old cooldown must not block new checkout");
        verdict(new, false, 10);
        verdict(old, true, 10);
        assert_eq!(
            health(10, now),
            (new, true),
            "old failure must not park new path"
        );

        verdict(new, true, 10);
        verdict(old, false, 10);
        assert_eq!(
            health(10, now),
            (new, false),
            "old success must not unpark new path"
        );
        assert_eq!(
            health(10, H3_RETRY_COOLDOWN - Duration::from_nanos(1)),
            (new, false)
        );
        assert_eq!(health(10, H3_RETRY_COOLDOWN), (new, true));
        verdict(new, false, 10);
        assert_eq!(health(10, now), (new, true));
    }

    #[test]
    fn h3_cooldown_local_retirement_leaves_other_upstreams_untouched() {
        let new_upstream = || {
            QuicUpstream::new(
                QuicMode::Doh3 {
                    path: "/dns-query".into(),
                },
                "127.0.0.1:443".parse().expect("fixture address"),
                "localhost".into(),
            )
        };
        let upstream = new_upstream();
        let peer = new_upstream();
        let now = Instant::now();
        let health = |entry: &QuicUpstream| entry.h3_health_at(|| 5, || now);
        let verdict = |entry: &QuicUpstream, probe: &H3Probe, epoch, park| {
            entry.publish_h3_at(epoch, probe, park, || 5, || now);
        };

        let old_probe = mock_healthy_probe(&upstream);
        let peer_probe = mock_healthy_probe(&peer);
        let (old, true) = health(&upstream) else {
            panic!("new upstream must allow H3");
        };
        let (peer_epoch, _) = health(&peer);
        verdict(&upstream, &old_probe, old, true);
        verdict(&peer, &peer_probe, peer_epoch, true);
        upstream.mark_stale();
        let new_probe = mock_healthy_probe(&upstream);
        let (new, available) = health(&upstream);
        assert_ne!(new, old);
        assert_eq!(new.global, old.global);
        assert!(available);
        assert_eq!(health(&peer), (peer_epoch, false));

        verdict(&upstream, &old_probe, old, true);
        assert_eq!(health(&upstream), (new, true));
        verdict(&upstream, &new_probe, new, true);
        verdict(&upstream, &old_probe, old, false);
        assert_eq!(health(&upstream), (new, false));
    }

    #[tokio::test]
    async fn h3_goaway_forks_admission_without_resetting_accepted_siblings() {
        let upstream = QuicUpstream::new(
            QuicMode::Doh3 {
                path: "/dns-query".into(),
            },
            "127.0.0.1:443".parse().unwrap(),
            "fixture.invalid".into(),
        );
        let (old_tx, mut old_rx) = mpsc::unbounded_channel();
        *upstream.driver.lock().await = Some(Driver {
            generation: 41,
            tx: old_tx.clone(),
            closed: Arc::new(AtomicBool::new(false)),
            accepting: Arc::new(AtomicBool::new(false)),
            abandoned: Arc::new(Notify::new()),
            handshake: None,
        });
        let (older, older_rx) = oneshot::channel();
        let (later, mut later_rx) = oneshot::channel();
        let mut pending = HashMap::from([(0, Pending::new(older)), (4, Pending::new(later))]);
        for (_, entry) in declined_h3_requests(&mut pending, 4) {
            let _ = entry.reply.send(Err(graceful_retry()));
        }
        let err = later_rx.try_recv().unwrap().unwrap_err();
        assert!(retry_admission(&same_error(&err)).is_some());
        assert!(!is_connection_failure(&err));

        let new = upstream.driver_in_generation(|| 41).await.unwrap();
        assert!(!old_tx.same_channel(&new.tx));
        assert!(matches!(
            old_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let _ = pending.remove(&0).unwrap().reply.send(Ok(vec![0, 0, 0, 2]));
        assert_eq!(older_rx.await.unwrap().unwrap(), [0, 0, 0, 2]);
    }

    #[tokio::test]
    async fn old_terminal_physical_generation_cannot_retire_its_replacement() {
        let upstream = QuicUpstream::new(
            QuicMode::Doq,
            "127.0.0.1:853".parse().unwrap(),
            "fixture.invalid".into(),
        );
        let (old_tx, mut old_rx) = mpsc::unbounded_channel();
        let old_closed = Arc::new(AtomicBool::new(false));
        *upstream.driver.lock().await = Some(Driver {
            generation: 41,
            tx: old_tx.clone(),
            closed: Arc::clone(&old_closed),
            accepting: Arc::new(AtomicBool::new(true)),
            abandoned: Arc::new(Notify::new()),
            handshake: None,
        });
        // There are no outstanding requests when the physical socket
        // closes. The failure still fences the old admission channel.
        close_driver_channel(&old_closed, &mut old_rx);
        assert!(old_tx.is_closed());
        let fresh = upstream.driver_in_generation(|| 41).await.unwrap();
        assert!(!old_tx.same_channel(&fresh.tx));
        assert!(
            upstream
                .retire_on_connection_failure(&old_tx, &closed_error())
                .await
        );
        assert!(fresh
            .tx
            .same_channel(&upstream.driver_in_generation(|| 41).await.unwrap().tx));
    }

    #[tokio::test]
    async fn local_stale_publication_cannot_retire_the_replacement_driver() {
        let upstream = QuicUpstream::new(
            QuicMode::Doq,
            "127.0.0.1:853".parse().unwrap(),
            "fixture.invalid".into(),
        );
        let old = upstream.driver_in_generation(|| 42).await.unwrap();
        upstream.retire_driver(|| {
            upstream.stale.store(true, Ordering::Release);
            // Force the critical interleaving: checkout tries to acquire the
            // slot immediately after stale is published. It cannot progress
            // until eager retirement has finished on the old sender.
            assert!(upstream.driver.try_lock().is_err());
        });
        let replacement = upstream.driver_in_generation(|| 42).await.unwrap();
        assert!(!old.tx.same_channel(&replacement.tx));
        assert!(!Arc::ptr_eq(&old.abandoned, &replacement.abandoned));
        assert!(replacement
            .tx
            .same_channel(&upstream.driver_in_generation(|| 42).await.unwrap().tx));

        // If checkout already owns the slot, do not wait or send Reset to
        // whichever connection happens to become visible after it releases.
        let slot = upstream.driver.lock().await;
        upstream.mark_stale();
        assert!(!slot.as_ref().unwrap().closed.load(Ordering::Acquire));
        assert!(upstream.stale.load(Ordering::Acquire));
        drop(slot);
        assert!(!replacement
            .tx
            .same_channel(&upstream.driver_in_generation(|| 42).await.unwrap().tx));
    }

    #[tokio::test]
    async fn quic_driver_checkout_fences_generation_and_late_old_failure() {
        // Drivers remain idle, so this tests the exact checkout/retirement
        // path without opening a socket or mutating the process-global epoch.
        let upstream = QuicUpstream::new(
            QuicMode::Doq,
            "127.0.0.1:853".parse().unwrap(),
            Arc::from("fixture.invalid"),
        );
        let old = upstream.driver_in_generation(|| 41).await.unwrap().tx;
        assert!(old.same_channel(&upstream.driver_in_generation(|| 41).await.unwrap().tx));
        let current = upstream.driver_in_generation(|| 42).await.unwrap().tx;
        assert!(!old.same_channel(&current));
        upstream.drop_driver(&old).await;
        assert!(current.same_channel(&upstream.driver_in_generation(|| 42).await.unwrap().tx));
        upstream.drop_driver(&current).await;
        assert!(!current.same_channel(&upstream.driver_in_generation(|| 42).await.unwrap().tx));
    }
}
