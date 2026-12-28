//! UDP TPROXY datagram path for the `tproxy` listener (issue #564).
//!
//! Linux-only and opt-in (`listeners[].udp: true`); requires
//! `firewall: false` — meowz never installs the PREROUTING TPROXY rules,
//! the matching `ip rule`/`local` route table, or any sysctl. The
//! deployment contract is in `docs/tproxy-gateway.md`.
//!
//! Plane layout:
//!
//! ```text
//! LAN client ──udp──▶ kernel TPROXY ──▶ listener socket (IP_TRANSPARENT
//!                                        + IP_RECVORIGDSTADDR)
//!      ▲                                   │ recvmsg: (payload, client,
//!      │                                   │           original_dst)
//!      │                                   ▼
//!      │                            flow table (client, orig_dst)
//!      │                                   │  per-flow task: metadata →
//!      │                                   │  rules → dial_udp → pump
//!      │                                   ▼
//!      └─── transparent reply socket ◄── reply dispatch task
//!           bound to orig_dst (one          (shared cache, one bound
//!           per original destination)        socket per orig_dst)
//! ```
//!
//! The reply path cannot reuse the listener socket: `IP_PKTINFO` can pick
//! the source *address* but not an arbitrary source *port*, and the client
//! expects replies from `original_dst` exactly (incl. a fake-IP). So each
//! distinct original destination gets one `IP_TRANSPARENT` socket bound to
//! it, shared across clients. Those sockets never collide with the TPROXY
//! lookup — the kernel keys that lookup on `--on-port`, i.e. the listener
//! port — and they are write-only (nothing reads them; anything routed to
//! them is genuinely addressed to that destination).
//!
//! Flow machinery (`relay_udp_flow`, queue bounds) is platform-neutral and
//! unit-tested on every OS; the socket/`recvmsg` layer is `cfg(linux/android)`.

/// Per-flow routing/relay machinery — platform-neutral so the unit tests
/// below exercise it on every OS. In production it is only reachable from
/// the Linux/Android socket layer.
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(super) mod flow {
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use meowz_common::{ConnType, Metadata, Network};
    use meowz_tunnel::{MatchedRule, Tunnel, UsingProxy};
    use tokio::sync::mpsc;
    use tokio::time::{sleep_until, Instant};
    use tracing::{debug, info};

    /// One datagram payload cap. UDP tops out below 64 KiB.
    pub(super) const DATAGRAM_BUF: usize = 65535;
    /// Per-flow upstream queue in datagrams — buffers while the flow task
    /// is routing/dialing; overflow is dropped (UDP semantics).
    pub(super) const FLOW_QUEUE: usize = 64;

    /// Ordinary flow replies have no resolver epoch. DNS answers carry the
    /// query's epoch through both queueing and final nonblocking delivery.
    pub(super) type ReplyMsg = (
        Vec<u8>,
        SocketAddr,
        SocketAddr,
        Option<meowz_common::packet_epoch::PacketEpoch>,
    );

    use std::future::Future;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use std::io;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use tokio::net::UdpSocket;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use tracing::warn;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const SOCKET_RETRY_BACKOFF: Duration = Duration::from_secs(1);
    enum InboundFrame {
        Queued(Vec<u8>),
        Direct(usize),
    }
    pub(super) enum ReplyOutcome {
        Sent,
        Dropped,
        #[cfg_attr(not(test), allow(dead_code, reason = "exercised by channel test peer"))]
        Closed,
    }

    pub(super) trait ClientPeer: Send + 'static {
        fn prepare(&mut self, _orig_dst: SocketAddr, _client: SocketAddr) {}

        fn send_reply(
            &mut self,
            data: &[u8],
            orig_dst: SocketAddr,
            client: SocketAddr,
        ) -> impl Future<Output = ReplyOutcome> + Send;

        fn recv_direct(&mut self, buf: &mut [u8]) -> impl Future<Output = usize> + Send;
    }

    #[cfg(test)]
    impl ClientPeer for mpsc::Sender<ReplyMsg> {
        async fn send_reply(
            &mut self,
            data: &[u8],
            orig_dst: SocketAddr,
            client: SocketAddr,
        ) -> ReplyOutcome {
            match self.try_send((data.to_vec(), orig_dst, client, None)) {
                Ok(()) => ReplyOutcome::Sent,
                Err(mpsc::error::TrySendError::Full(_)) => ReplyOutcome::Dropped,
                Err(mpsc::error::TrySendError::Closed(_)) => ReplyOutcome::Closed,
            }
        }

        async fn recv_direct(&mut self, _buf: &mut [u8]) -> usize {
            std::future::pending().await
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) struct SocketPeer<F> {
        make_socket: F,
        socket: Option<UdpSocket>,
        failed_at: Option<Instant>,
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    impl<F> SocketPeer<F>
    where
        F: FnMut(SocketAddr, SocketAddr) -> io::Result<UdpSocket> + Send + 'static,
    {
        pub(super) fn new(make_socket: F) -> Self {
            Self {
                make_socket,
                socket: None,
                failed_at: None,
            }
        }

        fn ensure_socket(
            &mut self,
            orig_dst: SocketAddr,
            client: SocketAddr,
        ) -> Option<&UdpSocket> {
            if self.socket.is_none() {
                if self
                    .failed_at
                    .is_some_and(|t| t.elapsed() < SOCKET_RETRY_BACKOFF)
                {
                    return None;
                }
                match (self.make_socket)(orig_dst, client) {
                    Ok(sock) => {
                        self.failed_at = None;
                        self.socket = Some(sock);
                    }
                    Err(e) => {
                        warn!(
                            "tproxy UDP: cannot open transparent client socket {orig_dst} <-> {client}: {e}"
                        );
                        self.failed_at = Some(Instant::now());
                        return None;
                    }
                }
            }
            self.socket.as_ref()
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    impl<F> ClientPeer for SocketPeer<F>
    where
        F: FnMut(SocketAddr, SocketAddr) -> io::Result<UdpSocket> + Send + 'static,
    {
        fn prepare(&mut self, orig_dst: SocketAddr, client: SocketAddr) {
            let _ = self.ensure_socket(orig_dst, client);
        }

        async fn send_reply(
            &mut self,
            data: &[u8],
            orig_dst: SocketAddr,
            client: SocketAddr,
        ) -> ReplyOutcome {
            let Some(sock) = self.ensure_socket(orig_dst, client) else {
                return ReplyOutcome::Dropped;
            };
            match sock.send(data).await {
                Ok(_) => ReplyOutcome::Sent,
                Err(e) => {
                    debug!("tproxy UDP reply {orig_dst} -> {client}: {e}");
                    ReplyOutcome::Dropped
                }
            }
        }

        async fn recv_direct(&mut self, buf: &mut [u8]) -> usize {
            loop {
                let Some(sock) = &self.socket else {
                    return std::future::pending().await;
                };
                match sock.recv(buf).await {
                    Ok(n) => return n,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::ConnectionRefused
                        ) => {}
                    Err(e) => {
                        debug!("tproxy UDP direct recv: {e}");
                        self.socket = None;
                        self.failed_at = Some(Instant::now());
                    }
                }
            }
        }
    }

    /// Everything a flow needs that is not the channels — the tuple key,
    /// its idle timeout, and the listener identity for metadata.
    pub(super) struct FlowCtx {
        pub client: SocketAddr,
        pub orig_dst: SocketAddr,
        pub udp_timeout: Duration,
        pub in_name: String,
        pub in_port: u16,
        /// The named listener's `proxy:`/`rule:` route override, shared
        /// with every sibling flow (Arc bump per flow).
        pub local_origin: bool,
        pub route_override: Option<Arc<meowz_common::InboundRouteOverride>>,
        pub sniffer: Option<Arc<crate::sniffer::SnifferRuntime>>,
    }

    /// Route `orig_dst` through the tunnel, dial the outbound, then pump
    /// datagrams both ways until `udp_timeout` of silence. Mirrors the TUN
    /// `relay_flow` shape; replies go through `reply_tx` so the caller
    /// decides how the client-facing transport materialises `original_dst`
    /// as source.
    ///
    /// `queued_bytes` tracks this flow's share of the inbound queue; it is
    /// decremented as datagrams are dequeued and dies with the flow.
    pub(super) async fn relay_udp_flow<P: ClientPeer>(
        tunnel: Tunnel,
        mut rx: mpsc::Receiver<Vec<u8>>,
        queued_bytes: Arc<AtomicUsize>,
        mut peer: P,
        ctx: FlowCtx,
    ) -> Result<(), String> {
        let FlowCtx {
            client,
            orig_dst,
            udp_timeout,
            in_name,
            in_port,
            local_origin,
            route_override,
            sniffer,
        } = ctx;
        // The flow key and metadata dst are the ORIGINAL destination — which
        // may be a fake-IP — never the post-resolution address: two fake-IPs
        // that resolve to the same real service must keep separate reply
        // identities (issue #564 §2).
        let mut metadata = Metadata {
            network: Network::Udp,
            conn_type: ConnType::TProxy,
            src_ip: Some(client.ip()),
            src_port: client.port(),
            dst_ip: Some(orig_dst.ip()),
            dst_port: orig_dst.port(),
            in_name: in_name.into(),
            in_port,
            local_origin,
            ..Default::default()
        };
        // The named listener's `proxy:`/`rule:` override stamps before
        // the fake-IP guard and the route scan (upstream Additions order)
        // — shared, not cloned: the ctx Arc is dead after this point.
        meowz_common::InboundRouteOverride::apply_owned_arc(route_override, &mut metadata);
        tunnel
            .apply_connection_owner(&mut metadata, client, orig_dst)
            .await;

        // Hold at most four queued Initial datagrams, charged against the
        // existing queue byte cap until replay. Never invent a domain when a
        // packet cannot be parsed (including ECH), and never change the flow
        // key/reply identity. Respect authoritative DNS mappings.
        let mut held = VecDeque::new();
        if let Some(rt) = sniffer.as_deref() {
            // A live fake-IP allocation is authoritative, unlike a real IP
            // shared by multiple domains. For real IPs sniff before consulting
            // the shared DNS cache, just like the TCP listener.
            if tunnel.resolver().in_fake_ip_range(orig_dst.ip()) {
                if let Some((host, source)) = tunnel
                    .resolver()
                    .reverse_for_flow(orig_dst.ip())
                    .filter(|(h, _)| meowz_common::is_valid_host(h))
                {
                    metadata.host = host;
                    metadata.host_source = source;
                }
            }
            if rt.wants_quic(&metadata) {
                let deadline = Instant::now() + rt.timeout();
                let mut quic = crate::sniffer_quic::QuicSniffer::default();
                let mut sniff_flush = tunnel.inner().udp_flush_watch();
                while held.len() < 4 {
                    let packet = tokio::select! {
                        biased;
                        () = sniff_flush.flushed() => return Ok(()),
                        packet = tokio::time::timeout_at(deadline, rx.recv()) => packet,
                    };
                    let Ok(Some(data)) = packet else { break };
                    let step = quic.feed(&data);
                    held.push_back(data);
                    match step {
                        crate::sniffer_quic::QuicSniffStep::Name(name) => {
                            rt.maybe_apply_sniff(&name, &mut metadata);
                            break;
                        }
                        crate::sniffer_quic::QuicSniffStep::More => {}
                        crate::sniffer_quic::QuicSniffStep::Done => break,
                    }
                }
            }
        }

        // The visible per-flow name wins over a real-IP reverse cache entry.
        // Keep the original IP for datagram identity and transport routing.
        if metadata.host.is_empty() && meowz_common::is_valid_host(&metadata.sniff_host) {
            metadata.host = metadata.sniff_host.clone();
            metadata.host_source = meowz_common::metadata::HostSource::Sniff;
        }

        let inner = tunnel.inner();
        if matches!(
            inner.pre_handle_metadata(&mut metadata),
            meowz_tunnel::PreHandleVerdict::Drop
        ) {
            return Err("unmapped fake-ip destination".into());
        }

        // Per-app direct bypass (e.g. Android excluded apps) resolves lazily
        // so restored Fake-IP domains dial DIRECT via `direct-nameserver`
        // instead of stalling on the main nameserver.
        let (conn, dst_addr, mut flush): (
            Arc<dyn meowz_common::ProxyPacketConn>,
            SocketAddr,
            meowz_tunnel::udp::UdpFlushWatch,
        ) = if inner.should_direct_bypass(&metadata) {
            let hosts_override = crate::udp_route::resolve_hosts_override(inner, &mut metadata)
                .await
                .map_err(|e| e.to_string())?;
            let Some(target) = inner.resolve_proxy_lazy(&mut metadata).await else {
                return Err(format!(
                    "no matching rule for {}",
                    metadata.remote_address()
                ));
            };
            let proxy = &target.adapter;
            let rule_name = &target.rule_name;
            let rule_payload = &target.rule_payload;
            info!(
                "UDP {client} --> {orig_dst} match {} using {}",
                MatchedRule::new(rule_name, rule_payload, proxy.name()),
                UsingProxy::new(proxy.as_ref(), &metadata)
            );
            let flush = inner.udp_flush_watch();
            let (conn, dst_addr) = crate::udp_route::dial(
                inner,
                &target,
                &mut metadata,
                Some(orig_dst),
                hosts_override,
            )
            .await
            .map_err(|e| format!("dial_udp via {}: {e}", proxy.name()))?;
            drop(target);
            (Arc::from(conn), dst_addr, flush)
        } else {
            // UDP keeps the eager pre_resolve (no lazy enrichment): transports
            // dial `dst_ip` regardless of what the rules demand — including
            // after a fake-IP was rewritten back to a hostname.
            inner.pre_resolve(&mut metadata).await;
            let probed = inner.resolve_udp_dst(&mut metadata).await;

            // Port 53 follows ordinary routing — no implicit DNS hijack here
            // (external rules feed queries to the standalone DNS server if
            // wanted). A `REJECT` verdict resolves to the REJECT adapter, whose
            // `dial_udp` succeeds with a conn that errors on first read — the
            // flow dies and the datagrams drop; a UDP-incapable outbound errors
            // at dial. Either way datagrams are never silently diverted to
            // DIRECT.
            // When `resolve_udp_dst` probed it produced the committed
            // decision — use it so the direct-nameserver verdict and the
            // route agree (issue #974).
            let resolved = match probed {
                Some(target) => Some(target),
                None => inner.resolve_proxy_flow(&mut metadata).await,
            };
            let Some(meowz_tunnel::ResolvedTarget {
                adapter: proxy,
                rule_name,
                rule_payload,
                route: _route,
            }) = resolved
            else {
                return Err(format!(
                    "no matching rule for {}",
                    metadata.remote_address()
                ));
            };
            // A `type: dns` leaf never contacts the destination — its conn only
            // echoes this addr back as the reply source, so mandatory
            // pre-resolution must not gate it and the ORIGINAL destination is
            // what gets stamped (issue #974 review). Transports keep requiring
            // `dst_ip` — they actually dial it.
            let dst_addr = if proxy.adapter_type() == meowz_common::AdapterType::Dns {
                metadata.dns_udp_dst(Some(orig_dst))
            } else {
                let Some(dst_ip) = metadata.dst_ip else {
                    return Err(format!(
                        "dst_ip not resolved for {}",
                        metadata.remote_address()
                    ));
                };
                SocketAddr::new(dst_ip, metadata.dst_port)
            };
            info!(
                "UDP {client} --> {orig_dst} match {} using {}",
                MatchedRule::new(&rule_name, &rule_payload, proxy.name()),
                UsingProxy::new(proxy.as_ref(), &metadata)
            );

            // Taken before the dial so a flush landing mid-dial still ends the
            // flow (issue #695): its socket may predate the new outbound binding.
            let flush = inner.udp_flush_watch();
            let conn: Arc<dyn meowz_common::ProxyPacketConn> = Arc::from(
                inner
                    .dial_udp_routed(proxy.as_ref(), &metadata, &rule_name, &rule_payload)
                    .await
                    .map_err(|e| format!("dial_udp via {}: {e}", proxy.name()))?,
            );
            // `_route` exists to pin the route-table generation across the
            // dial only — a long-lived flow must not keep its dial-time
            // generation alive across config reloads (same contract as the
            // TCP path).
            drop(_route);
            (conn, dst_addr, flush)
        };

        let _conn_guard = crate::udp_guard::ConnGuard(Arc::clone(&conn));
        // Dedicated reader task holding one persistent buffer — reads are
        // never cancelled, so a stream-framed conn (e.g. Trojan UoT) cannot
        // lose a partially consumed frame to a dropped mid-flight read
        // (issue #514 pattern, same as the TUN path).
        let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(FLOW_QUEUE);
        let mut reply_task = tokio::spawn({
            let conn = Arc::clone(&conn);
            async move {
                let mut rbuf = vec![0u8; DATAGRAM_BUF];
                loop {
                    match conn.read_packet(&mut rbuf).await {
                        Ok((n, _from)) => {
                            if up_tx.send(rbuf[..n].to_vec()).await.is_err() {
                                return Ok(()); // flow gone
                            }
                        }
                        Err(e) => return Err(format!("downstream read: {e}")),
                    }
                }
            }
        });
        let _reply_guard = crate::udp_guard::AbortOnDrop(reply_task.abort_handle());

        peer.prepare(orig_dst, client);
        let mut direct_buf = vec![0u8; DATAGRAM_BUF];
        let idle = sleep_until(next_deadline(udp_timeout));
        tokio::pin!(idle);
        let mut closed = conn.controller_closed();
        let result = loop {
            let frame = tokio::select! {
                () = &mut closed => break Ok(()),
                () = &mut idle => break Ok(()),
                () = flush.flushed() => break Ok(()),
                queued = async { match held.pop_front() { Some(data) => Some(data), None => rx.recv().await } } => match queued {
                    Some(data) => {
                        queued_bytes.fetch_sub(data.len(), Ordering::Relaxed);
                        InboundFrame::Queued(data)
                    }
                    None => break Ok(()),
                },
                n = peer.recv_direct(&mut direct_buf) => InboundFrame::Direct(n),
                received = up_rx.recv() => {
                    match received {
                        Some(data) => {
                            let outcome = tokio::select! {
                                () = &mut closed => break Ok(()),
                                () = &mut idle => break Ok(()),
                                () = flush.flushed() => break Ok(()),
                                result = peer.send_reply(&data, orig_dst, client) => result,
                            };
                            match outcome {
                                ReplyOutcome::Sent => idle.as_mut().reset(next_deadline(udp_timeout)),
                                ReplyOutcome::Dropped => {
                                    debug!("tproxy UDP dropped reply {orig_dst} -> {client}");
                                }
                                ReplyOutcome::Closed => break Ok(()),
                            }
                        }
                        None => break Err(match (&mut reply_task).await {
                            Ok(Err(e)) => e,
                            Ok(Ok(())) => "downstream reader exited".into(),
                            Err(e) => format!("downstream reader task: {e}"),
                        }),
                    }
                    continue;
                }
            };

            let payload: &[u8] = match &frame {
                InboundFrame::Queued(data) => data,
                InboundFrame::Direct(n) => &direct_buf[..*n],
            };
            let write_result = tokio::select! {
                () = &mut closed => break Ok(()),
                () = &mut idle => break Ok(()),
                () = flush.flushed() => break Ok(()),
                done = &mut reply_task => break Err(match done {
                    Ok(Err(e)) => e,
                    Ok(Ok(())) => "downstream reader exited".into(),
                    Err(e) => format!("downstream reader task: {e}"),
                }),
                r = conn.write_packet(payload, &dst_addr) => r,
            };
            match write_result {
                Ok(n) if n == payload.len() => {
                    idle.as_mut().reset(next_deadline(udp_timeout));
                }
                Ok(n) => {
                    break Err(format!(
                        "upstream write {dst_addr}: short write {n}/{}",
                        payload.len()
                    ));
                }
                Err(e) => {
                    break Err(format!("upstream write {dst_addr}: {e}"));
                }
            }
        };

        drop(_reply_guard);
        result
    }

    /// `Instant + Duration` panics when the deadline leaves the
    /// representable range — clamp absurd `udp-timeout` values to a
    /// far-future deadline instead of crashing the flow task.
    fn next_deadline(udp_timeout: Duration) -> Instant {
        Instant::now()
            .checked_add(udp_timeout)
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(86400 * 30))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use super::super::UdpSocketError;
    use super::flow::{self, ReplyMsg, DATAGRAM_BUF, FLOW_QUEUE};
    use meowz_common::packet_epoch::PacketEpoch;
    use meowz_common::{Metadata, Network};
    use meowz_dns::server::{
        disabled_answer, fit_udp_reply_for_transport, DnsServer, LocalAnswer, LocalResponse,
    };
    use meowz_tunnel::Tunnel;
    use std::collections::{HashMap, HashSet};
    use std::io;
    use std::mem;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
    use std::panic::AssertUnwindSafe;
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::Interest;
    use tokio::net::UdpSocket;
    use tokio::sync::{mpsc, Semaphore};
    use tokio::task::JoinSet;
    use tokio::time::Instant;
    use tracing::{debug, warn};

    /// Max concurrent upstream DNS queries dispatched by UDP `DNS_HIJACK`.
    const HIJACK_IN_FLIGHT: usize = 64;
    /// Unfragmented UDP DNS reply payload ceilings (MTU minus IP + UDP header).
    const DNS_UDP_CEILING_V4: usize = 1472;
    const DNS_UDP_CEILING_V6: usize = 1232;

    /// First socket-level receive retry delay; doubles to one second. This
    /// mirrors `ErrorBackoff`'s curve, but the multiplexer stores absolute
    /// deadlines instead of awaiting inside a selectable branch.
    const RECV_BACKOFF_INITIAL: Duration = Duration::from_millis(10);
    const RECV_BACKOFF_MAX: Duration = Duration::from_secs(1);

    /// Per-flow queued-byte cap, independent of the datagram count — a flood
    /// of max-size datagrams cannot pin more than ~1 MiB of queue per flow.
    const FLOW_QUEUE_BYTES: usize = 1 << 20;
    /// Queue feeding the reply dispatcher (flow → client direction).
    const REPLY_QUEUE: usize = 512;
    /// Sweep dead flow-table entries every this many received datagrams.
    const SWEEP_INTERVAL: u32 = 256;
    /// Backoff before retrying a failed transparent-reply bind for the same
    /// destination, so a bad address cannot spin the datagram loop.
    const REPLY_BIND_BACKOFF: Duration = Duration::from_secs(1);
    /// Bound on distinct transparent-reply sockets (one FD per original
    /// destination) — beyond this, replies for new destinations are dropped.
    const MAX_REPLY_SOCKETS: usize = 1024;
    /// Reply sockets idle longer than this are evicted — long-running
    /// gateways see unbounded distinct destinations otherwise.
    const REPLY_SOCKET_IDLE: Duration = Duration::from_secs(300);
    /// Sweep idle reply sockets / stale bind-failure entries every this
    /// many replies — the cap-only sweep would let a quiet gateway pin
    /// every FD it ever bound.
    const REPLY_SWEEP_INTERVAL: u32 = 256;
    /// Hard bound on the bind-failure backoff map — a spray of failing
    /// destinations must not grow it at inbound rate.
    const MAX_REPLY_BIND_FAILURES: usize = 256;

    /// Flow-table entry. `queued_bytes` is shared with the flow task so the
    /// byte cap survives across channel enqueues (decremented on dequeue).
    struct FlowEntry {
        tx: mpsc::Sender<Vec<u8>>,
        queued_bytes: Arc<AtomicUsize>,
    }

    /// The flow table and inbound dispatch, owned by `run_udp`'s loop so no
    /// locking is needed.
    enum PeerFactory {
        Connected(Option<SocketProtectFn>),
        #[cfg(test)]
        Channel(mpsc::Sender<ReplyMsg>),
    }

    struct FlowDispatch {
        flows: HashMap<(SocketAddr, SocketAddr), FlowEntry>,
        peer: PeerFactory,
        max_flows: usize,
        udp_timeout: Duration,
        in_name: String,
        in_port: u16,
        /// Shared `proxy:`/`rule:` override carried into every spawned
        /// flow's `FlowCtx`.
        local_addrs: Option<Arc<HashSet<IpAddr>>>,
        route_override: Option<Arc<meowz_common::InboundRouteOverride>>,
        sniffer: Option<Arc<crate::sniffer::SnifferRuntime>>,
        client_acl: Option<Arc<meowz_common::LanAcl>>,
        sweep_countdown: u32,
        /// Last time a flow-cap drop was `warn!`-logged — rate-limited so a
        /// saturated `max-connections` is visible at default log levels
        /// without one warn per dropped datagram.
        cap_warned_at: Option<std::time::Instant>,
    }

    impl FlowDispatch {
        fn new(
            peer: PeerFactory,
            max_flows: usize,
            udp_timeout: Duration,
            in_name: String,
            in_port: u16,
            local_addrs: Option<Arc<HashSet<IpAddr>>>,
            route_override: Option<Arc<meowz_common::InboundRouteOverride>>,
            client_acl: Option<Arc<meowz_common::LanAcl>>,
        ) -> Self {
            Self {
                flows: HashMap::new(),
                peer,
                max_flows,
                udp_timeout,
                in_name,
                in_port,
                local_addrs,
                route_override,
                sniffer: None,
                client_acl,
                sweep_countdown: SWEEP_INTERVAL,
                cap_warned_at: None,
            }
        }

        /// Route one inbound datagram to its flow, creating the flow if
        /// needed. Returns `false` when the datagram was dropped by a bound
        /// (flow cap, queue full) — the caller logs the drop decision.
        fn dispatch(
            &mut self,
            tunnel: &Tunnel,
            data: Vec<u8>,
            client: SocketAddr,
            orig_dst: SocketAddr,
        ) -> bool {
            if let Some(acl) = &self.client_acl {
                if !acl.allows(client.ip()) {
                    debug!(
                        "tproxy UDP '{}': dropped {client} -> {orig_dst} (rejected by client ACL)",
                        self.in_name
                    );
                    return true;
                }
            }
            let key = (client, orig_dst);

            self.sweep_countdown -= 1;
            if self.sweep_countdown == 0 {
                self.sweep_countdown = SWEEP_INTERVAL;
                self.flows.retain(|_, f| !f.tx.is_closed());
            }

            if let Some(entry) = self.flows.get(&key) {
                // A dead flow keeps its last byte count — check liveness
                // first or a saturated dead entry blackholes the tuple
                // until the periodic sweep.
                if entry.tx.is_closed() {
                    self.flows.remove(&key);
                    return self.dispatch_new(tunnel, data, key);
                }
                let len = data.len();
                // Both bounds are explicit: datagram count AND queued bytes.
                if entry.queued_bytes.load(Ordering::Relaxed) + len > FLOW_QUEUE_BYTES {
                    return false;
                }
                // Account BEFORE enqueue: the flow task can dequeue and
                // subtract before try_send returns, so adding after would
                // underflow the counter and permanently trip the cap.
                entry.queued_bytes.fetch_add(len, Ordering::Relaxed);
                match entry.tx.try_send(data) {
                    Ok(()) => return true,
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        entry.queued_bytes.fetch_sub(len, Ordering::Relaxed);
                        return false;
                    }
                    // Flow task ended: evict and re-create below.
                    Err(mpsc::error::TrySendError::Closed(data)) => {
                        entry.queued_bytes.fetch_sub(len, Ordering::Relaxed);
                        self.flows.remove(&key);
                        return self.dispatch_new(tunnel, data, key);
                    }
                }
            }
            self.dispatch_new(tunnel, data, key)
        }

        fn dispatch_new(
            &mut self,
            tunnel: &Tunnel,
            data: Vec<u8>,
            key: (SocketAddr, SocketAddr),
        ) -> bool {
            // A destination inside the fake-IP range with no live
            // allocation would spawn a flow that immediately drops —
            // drop the datagram here instead of churning a spawn+evict
            // per packet under a stale flood (issue #618). The flow task
            // re-checks the verdict; the call is idempotent.
            let mut probe = Metadata {
                network: Network::Udp,
                dst_ip: Some(key.1.ip()),
                dst_port: key.1.port(),
                ..Default::default()
            };
            if matches!(
                tunnel.inner().pre_handle_metadata(&mut probe),
                meowz_tunnel::PreHandleVerdict::Drop
            ) {
                debug!("tproxy udp: drop datagram to unmapped fake-ip {}", key.1);
                return false;
            }
            // `max_flows == 0` means explicitly unlimited (SS
            // `max-connections` precedent); a pending dial occupies its
            // budget too, so concurrent first packets of a new tuple always
            // fold into exactly one flow.
            if self.max_flows != 0 && self.flows.len() >= self.max_flows {
                // Reap dead flows first so a just-evicted tuple doesn't
                // keep charging against the cap until the periodic sweep.
                self.flows.retain(|_, f| !f.tx.is_closed());
                if self.flows.len() >= self.max_flows {
                    if self
                        .cap_warned_at
                        .is_none_or(|t| t.elapsed() > Duration::from_secs(60))
                    {
                        warn!(
                            "tproxy UDP '{}': flow cap {} reached — inbound \
                             datagrams are being dropped",
                            self.in_name, self.max_flows
                        );
                        self.cap_warned_at = Some(std::time::Instant::now());
                    }
                    return false;
                }
            }
            let (tx, rx) = mpsc::channel(FLOW_QUEUE);
            let queued_bytes = Arc::new(AtomicUsize::new(data.len()));
            tx.try_send(data).expect("fresh flow queue has capacity");
            self.flows.insert(
                key,
                FlowEntry {
                    tx,
                    queued_bytes: Arc::clone(&queued_bytes),
                },
            );
            let ctx = flow::FlowCtx {
                client: key.0,
                orig_dst: key.1,
                udp_timeout: self.udp_timeout,
                in_name: self.in_name.clone(),
                in_port: self.in_port,
                local_origin: super::super::is_local_tproxy_source(
                    key.0.ip(),
                    self.local_addrs.as_deref(),
                ),
                route_override: self.route_override.clone(),
                sniffer: self.sniffer.clone(),
            };
            match &self.peer {
                PeerFactory::Connected(protect) => {
                    let protect = protect.clone();
                    let peer = flow::SocketPeer::new(move |orig_dst, client| {
                        connect_reply_socket(orig_dst, client, protect.as_ref())
                    });
                    spawn_flow(tunnel.clone(), rx, queued_bytes, peer, ctx);
                }
                #[cfg(test)]
                PeerFactory::Channel(sender) => {
                    spawn_flow(tunnel.clone(), rx, queued_bytes, sender.clone(), ctx);
                }
            }
            true
        }
    }

    /// Spawn the per-flow task; kept separate so the recv loop stays tiny.
    /// Dropping the returned `JoinHandle` detaches the task — eviction is
    /// via the closed channel, not the handle, so no orphan can outlive a
    /// dead channel entry.
    fn spawn_flow<P: flow::ClientPeer>(
        tunnel: Tunnel,
        rx: mpsc::Receiver<Vec<u8>>,
        queued_bytes: Arc<AtomicUsize>,
        peer: P,
        ctx: flow::FlowCtx,
    ) {
        let client = ctx.client;
        let orig_dst = ctx.orig_dst;
        tokio::spawn(async move {
            if let Err(e) = flow::relay_udp_flow(tunnel, rx, queued_bytes, peer, ctx).await {
                debug!("tproxy UDP {client} -> {orig_dst}: {e}");
            }
        });
    }

    // A pending write must not block retirement. Reacquire on each poll
    // so retirement also wins between a writable wakeup and the syscall.
    async fn send_dns_reply(
        epoch: &PacketEpoch,
        mut poll_send: impl FnMut(&mut Context<'_>) -> Poll<io::Result<usize>>,
    ) -> io::Result<()> {
        tokio::select! {
            biased;
            () = epoch.retired() => Ok(()),
            result = std::future::poll_fn(|cx| {
                let Some(_delivery) = epoch.acquire() else {
                    return Poll::Ready(Ok(()));
                };
                poll_send(cx).map_ok(|_| ())
            }) => result,
        }
    }

    /// Dispatch client-bound replies through the transparent-reply socket
    /// cache — one `IP_TRANSPARENT` socket per distinct original
    /// destination, shared across clients. Owned by this task.
    async fn reply_dispatch(
        mut rx: mpsc::Receiver<ReplyMsg>,
        socket_protect: Option<SocketProtectFn>,
    ) {
        // (socket, last_used) — idle entries are evicted so a long-running
        // gateway doesn't pin one FD per historical destination forever.
        let mut sockets: HashMap<SocketAddr, (Arc<UdpSocket>, Instant)> = HashMap::new();
        let mut failed: HashMap<SocketAddr, Instant> = HashMap::new();
        let mut sweep_countdown = REPLY_SWEEP_INTERVAL;
        while let Some((data, orig_dst, client, epoch)) = rx.recv().await {
            if epoch.as_ref().is_some_and(|epoch| !epoch.is_current()) {
                continue;
            }
            // Periodic idle sweep — otherwise a gateway that never reaches
            // the socket cap would pin every FD it ever bound forever.
            sweep_countdown -= 1;
            if sweep_countdown == 0 {
                sweep_countdown = REPLY_SWEEP_INTERVAL;
                sockets.retain(|_, (_, t)| t.elapsed() < REPLY_SOCKET_IDLE);
                failed.retain(|_, t| t.elapsed() < REPLY_BIND_BACKOFF * 4);
            }
            let sock = match sockets.get_mut(&orig_dst) {
                Some(entry) => {
                    entry.1 = Instant::now();
                    Some(Arc::clone(&entry.0))
                }
                None => {
                    if failed
                        .get(&orig_dst)
                        .is_some_and(|t| t.elapsed() < REPLY_BIND_BACKOFF)
                    {
                        None
                    } else {
                        if sockets.len() >= MAX_REPLY_SOCKETS {
                            // Reclaim the idle-expired before dropping —
                            // destinations from an hour ago are almost
                            // certainly dead flows.
                            sockets.retain(|_, (_, t)| t.elapsed() < REPLY_SOCKET_IDLE);
                        }
                        if sockets.len() >= MAX_REPLY_SOCKETS {
                            warn!(
                                "tproxy UDP: reply socket cache full ({MAX_REPLY_SOCKETS}); \
                                 dropping reply to {client} from {orig_dst}"
                            );
                            None
                        } else {
                            match bind_reply_socket(orig_dst, socket_protect.as_ref()) {
                                Ok(s) => {
                                    let s = Arc::new(s);
                                    sockets.insert(orig_dst, (Arc::clone(&s), Instant::now()));
                                    failed.remove(&orig_dst);
                                    Some(s)
                                }
                                Err(e) => {
                                    warn!(
                                        "tproxy UDP: cannot bind transparent reply socket to \
                                         {orig_dst} (replies to {client} dropped): {e}"
                                    );
                                    // Keep the backoff map bounded — a
                                    // spray of failing destinations must
                                    // not grow it at inbound rate.
                                    if failed.len() < MAX_REPLY_BIND_FAILURES {
                                        failed.insert(orig_dst, Instant::now());
                                    }
                                    None
                                }
                            }
                        }
                    }
                }
            };
            if let Some(sock) = sock {
                let result = match epoch {
                    Some(epoch) => {
                        send_dns_reply(&epoch, |cx| sock.poll_send_to(cx, &data, client)).await
                    }
                    None => sock.send_to(&data, client).await.map(|_| ()),
                };
                if let Err(e) = result {
                    debug!("tproxy UDP reply {orig_dst} -> {client}: {e}");
                }
            }
        }
    }

    /// One bound ingress socket plus the address captured at preparation
    /// time. Carrying the latter avoids a per-packet `getsockname` and the
    /// old IPv4-wildcard fallback when it fails.
    pub(super) struct UdpIngress {
        socket: UdpSocket,
        local_addr: SocketAddr,
        /// Unit-test script used to prove multiplexer fairness without
        /// requiring a kernel TPROXY path; production constructors leave it unset.
        #[cfg(test)]
        scripted: Option<ScriptedRecv>,
    }

    /// The ingress sockets selected by the configured listen address. At
    /// most one socket exists per family; a `[::]` listener uses both.
    pub(in crate::tproxy) struct UdpIngresses {
        v4: Option<UdpIngress>,
        v6: Option<UdpIngress>,
    }

    /// Bind the UDP TPROXY listener socket(s): transparent mode makes each
    /// socket visible to the TPROXY lookup for packets the deployer steers
    /// via `--on-port` + fwmark/policy-routing, and `RECVORIGDSTADDR` asks
    /// for the original destination in ancillary data. `0.0.0.0` or a
    /// specific IPv4 address binds IPv4 only; a specific IPv6 address binds
    /// IPv6 only; `[::]` binds a V6ONLY IPv6 socket plus the IPv4 wildcard
    /// socket on the same port. Either socket creation failure drops the
    /// other one — a listener never publishes half of the dual-stack pair.
    ///
    /// Transparency requires `CAP_NET_ADMIN`/`CAP_NET_RAW` — a failure here
    /// is the explicit permission diagnostic the issue asks for.
    pub fn bind_transparent(
        addr: SocketAddr,
        protect: Option<&SocketProtectFn>,
    ) -> io::Result<UdpIngresses> {
        // Validate before any branch rebuilds the address: `SocketAddr::new`
        // drops a v6 scope id, and the programmatic contract must reject it.
        validate_udp_socket_addr(addr)?;
        match addr.ip() {
            IpAddr::V4(ip) => Ok(UdpIngresses {
                v4: Some(bind_ingress(
                    SocketAddr::new(IpAddr::V4(ip), addr.port()),
                    protect,
                )?),
                v6: None,
            }),
            IpAddr::V6(ip) if ip.is_unspecified() => {
                let v6 = bind_ingress(
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), addr.port()),
                    protect,
                )?;
                // `prepare` normally passes the TCP socket's resolved port.
                // For a programmatic port-0 caller, keep the pair on the
                // port the first bind actually received instead of letting
                // the second socket pick an unrelated ephemeral port.
                let port = if addr.port() == 0 {
                    v6.local_addr.port()
                } else {
                    addr.port()
                };
                let v4 = bind_ingress(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                    protect,
                )?;
                Ok(UdpIngresses {
                    v4: Some(v4),
                    v6: Some(v6),
                })
            }
            IpAddr::V6(ip) => Ok(UdpIngresses {
                v4: None,
                v6: Some(bind_ingress(
                    SocketAddr::new(IpAddr::V6(ip), addr.port()),
                    protect,
                )?),
            }),
        }
    }

    // Keep io::Result for internal callers. The original errno must remain
    // reachable through source(), even with the per-family bind context.
    fn socket_error(context: String, source: io::Error) -> io::Error {
        io::Error::new(source.kind(), UdpSocketError { context, source })
    }

    fn bind_ingress(addr: SocketAddr, protect: Option<&SocketProtectFn>) -> io::Result<UdpIngress> {
        let std_sock = transparent_udp_socket(addr, true, protect)?;
        let local_addr = std_sock
            .local_addr()
            .map_err(|e| socket_error(format!("getsockname UDP transparent listener {addr}"), e))?;
        let socket = UdpSocket::from_std(std_sock)?;
        Ok(UdpIngress {
            socket,
            local_addr,
            #[cfg(test)]
            scripted: None,
        })
    }

    /// Bind the client-facing write-only reply socket to `orig_dst` so replies
    /// leave with the original destination as source address AND port.
    ///
    /// Sets `SO_REUSEADDR` (unlike the TPROXY ingress listener) because local
    /// services such as Android Wi-Fi hotspot `dnsmasq` (`0.0.0.0:53`) or Linux
    /// `systemd-resolved` (`127.0.0.53:53`) also bind `:53` with `SO_REUSEADDR`;
    /// without it, `udp_v4_get_port` returns `EADDRINUSE` and drops all hijacked
    /// UDP `:53` replies.
    pub fn bind_reply_socket(
        orig_dst: SocketAddr,
        protect: Option<&SocketProtectFn>,
    ) -> io::Result<UdpSocket> {
        let std_sock = transparent_udp_socket(orig_dst, false, protect)?;
        UdpSocket::from_std(std_sock)
    }

    // Pinned to one original destination and client. DNS hijack stays on its
    // epoch-checked dispatch lane. Protection is applied before bind and connect.
    fn connect_reply_socket(
        orig_dst: SocketAddr,
        client: SocketAddr,
        protect: Option<&SocketProtectFn>,
    ) -> io::Result<UdpSocket> {
        validate_udp_socket_addr(client)?;
        validate_udp_socket_addr(orig_dst)?;
        if orig_dst.is_ipv4() != client.is_ipv4() {
            return Err(invalid_udp_addr("mismatched UDP address families"));
        }
        let socket = transparent_udp_socket(orig_dst, false, protect)?;
        socket.connect(client)?;
        UdpSocket::from_std(socket)
    }

    fn invalid_udp_addr(message: impl Into<String>) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, message.into())
    }

    /// The v1 UDP data plane accepts only native-family, unscoped,
    /// non-link-local IPv6 endpoints. Scope rejection must happen before a
    /// `SocketAddr` is flattened into `Metadata` (which has no zone field).
    fn validate_udp_socket_addr(addr: SocketAddr) -> io::Result<()> {
        let SocketAddr::V6(v6) = addr else {
            return Ok(());
        };
        let ip = v6.ip();
        if ip.to_ipv4_mapped().is_some() {
            return Err(invalid_udp_addr(format!(
                "IPv4-mapped IPv6 address {ip} is not valid for UDP TPROXY; use native IPv4"
            )));
        }
        if v6.scope_id() != 0 {
            return Err(invalid_udp_addr(format!(
                "scoped IPv6 address {v6} is not valid for UDP TPROXY v1"
            )));
        }
        if is_ipv6_link_local(ip) {
            return Err(invalid_udp_addr(format!(
                "link-local IPv6 address {ip} is not valid for UDP TPROXY v1"
            )));
        }
        Ok(())
    }

    fn is_ipv6_link_local(ip: &Ipv6Addr) -> bool {
        ip.segments()[0] & 0xffc0 == 0xfe80
    }

    /// Invoke `protect` (when installed) strictly before `libc::bind`.
    fn apply_protect_and_bind(
        fd: RawFd,
        addr: SocketAddr,
        family: &str,
        protect: Option<&SocketProtectFn>,
    ) -> io::Result<()> {
        if let Some(protect) = protect {
            protect(fd)?;
        }
        // SAFETY: `fd` is a valid socket fd matching `addr`'s family.
        let bind_result = unsafe {
            match addr {
                SocketAddr::V4(v4) => {
                    let sa = libc::sockaddr_in {
                        sin_family: libc::AF_INET as libc::sa_family_t,
                        sin_port: addr.port().to_be(),
                        sin_addr: libc::in_addr {
                            s_addr: u32::from_ne_bytes(v4.ip().octets()),
                        },
                        sin_zero: [0; 8],
                    };
                    libc::bind(
                        fd,
                        &sa as *const _ as *const libc::sockaddr,
                        mem::size_of_val(&sa) as libc::socklen_t,
                    )
                }
                SocketAddr::V6(v6) => {
                    let sa = libc::sockaddr_in6 {
                        sin6_family: libc::AF_INET6 as libc::sa_family_t,
                        sin6_port: addr.port().to_be(),
                        sin6_flowinfo: 0,
                        sin6_addr: libc::in6_addr {
                            s6_addr: v6.ip().octets(),
                        },
                        // Zero today by the validation above; propagate the
                        // field rather than baking that assumption into the
                        // sockaddr construction.
                        sin6_scope_id: v6.scope_id(),
                    };
                    libc::bind(
                        fd,
                        &sa as *const _ as *const libc::sockaddr,
                        mem::size_of_val(&sa) as libc::socklen_t,
                    )
                }
            }
        };
        if bind_result != 0 {
            let e = io::Error::last_os_error();
            return Err(socket_error(
                format!("bind UDP transparent {family} socket {addr}"),
                e,
            ));
        }
        Ok(())
    }

    /// Enable `SO_REUSEADDR` on write-only transparent reply sockets
    /// (`recv_orig_dst == false`) before `bind()` so UDP `:53` hijack replies
    /// can coexist with local wildcard/stub DNS services (`dnsmasq` on
    /// `0.0.0.0:53`, `systemd-resolved` on `127.0.0.53:53`). Ingress sockets
    /// (`recv_orig_dst == true`) keep `SO_REUSEADDR` off so port conflicts fail
    /// loudly at startup.
    fn configure_reply_reuseaddr(fd: RawFd, family: &str, recv_orig_dst: bool) -> io::Result<()> {
        if recv_orig_dst {
            return Ok(());
        }
        let one: libc::c_int = 1;
        // SAFETY: `fd` is a live UDP socket fd and `one` is a valid `c_int`.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int).cast(),
                mem::size_of_val(&one) as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            let e = io::Error::last_os_error();
            Err(io::Error::new(
                e.kind(),
                format!("setsockopt {family}/SO_REUSEADDR: {e}"),
            ))
        }
    }

    fn transparent_udp_socket(
        addr: SocketAddr,
        recv_orig_dst: bool,
        protect: Option<&SocketProtectFn>,
    ) -> io::Result<std::net::UdpSocket> {
        validate_udp_socket_addr(addr)?;
        unsafe {
            let (domain, family) = match addr {
                SocketAddr::V4(_) => (libc::AF_INET, "ipv4"),
                SocketAddr::V6(_) => (libc::AF_INET6, "ipv6"),
            };
            let fd = libc::socket(
                domain,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            );
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // From here on the fd is owned by `sock` — early returns close it.
            let sock = std::net::UdpSocket::from_raw_fd(fd);

            let set_opt = |level, opt, opt_name: &'static str| {
                let one: libc::c_int = 1;
                if libc::setsockopt(
                    fd,
                    level,
                    opt,
                    &one as *const _ as *const libc::c_void,
                    mem::size_of_val(&one) as libc::socklen_t,
                ) == 0
                {
                    Ok(())
                } else {
                    let e = io::Error::last_os_error();
                    let hint = if e.kind() == io::ErrorKind::PermissionDenied
                        && matches!(opt_name, "IP_TRANSPARENT" | "IPV6_TRANSPARENT")
                    {
                        " (needs CAP_NET_ADMIN/CAP_NET_RAW)"
                    } else {
                        ""
                    };
                    Err(socket_error(
                        format!("setsockopt {family}/{opt_name}{hint}"),
                        e,
                    ))
                }
            };

            let (level, transparent, recv_orig) = match addr {
                SocketAddr::V4(_) => (libc::SOL_IP, libc::IP_TRANSPARENT, libc::IP_RECVORIGDSTADDR),
                SocketAddr::V6(_) => {
                    // Never depend on net.ipv6.bindv6only: the v6 half of a
                    // dual-stack listener must leave IPv4 to its own socket.
                    set_opt(libc::SOL_IPV6, libc::IPV6_V6ONLY, "IPV6_V6ONLY")?;
                    (
                        libc::SOL_IPV6,
                        libc::IPV6_TRANSPARENT,
                        libc::IPV6_RECVORIGDSTADDR,
                    )
                }
            };
            set_opt(
                level,
                transparent,
                if addr.is_ipv4() {
                    "IP_TRANSPARENT"
                } else {
                    "IPV6_TRANSPARENT"
                },
            )?;
            if recv_orig_dst {
                set_opt(
                    level,
                    recv_orig,
                    if addr.is_ipv4() {
                        "IP_RECVORIGDSTADDR"
                    } else {
                        "IPV6_RECVORIGDSTADDR"
                    },
                )?;
            }
            configure_reply_reuseaddr(fd, family, recv_orig_dst)?;

            apply_protect_and_bind(fd, addr, family, protect)?;
            Ok(sock)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum RecvDrop {
        Truncated,
        BadSource,
        MissingOrigDst,
        /// An IPv4-mapped address appeared on the IPv6 ingress. That shape
        /// must never become a flow key: the dual-socket design keys only
        /// native-family endpoints.
        MappedV6,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum RecvOutcome {
        Datagram {
            len: usize,
            client: SocketAddr,
            orig_dst: SocketAddr,
        },
        Drop(RecvDrop),
    }

    /// Receive one datagram plus its original destination. Returns a drop
    /// outcome for truncation, missing/malformed ancillary data, or an
    /// unusable source — never fall back to treating the listener address
    /// as the destination.
    async fn recv_dgram(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<RecvOutcome> {
        let fd = socket.as_raw_fd();
        loop {
            // Unlike `readable()`, `poll_recv_ready` participates in tokio's
            // task coop budget, so a continuously-ready datagram flood cannot
            // pin a runtime worker inside one task poll.
            std::future::poll_fn(|cx| socket.poll_recv_ready(cx)).await?;
            match socket.try_io(Interest::READABLE, || unsafe {
                recvmsg_with_orig_dst(fd, buf)
            }) {
                Ok(r) => return Ok(r),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// `cmsg_len`/`msg_controllen` are `usize` under glibc and `u32` under
    /// musl. Routing the conversion through a generic helper keeps both ABI
    /// widths compiling without a same-type `as usize` cast (see 25962cb1).
    fn ffi_usize<T: TryInto<usize>>(value: T) -> Option<usize> {
        value.try_into().ok()
    }

    /// Raw `recvmsg` on `fd`: payload into `buf`, source address from
    /// `msg_name`, original destination from either the v4 or v6
    /// `ORIGDSTADDR` cmsg. Every shape check the issue calls out is
    /// enforced here — malformed metadata means "drop the datagram", never
    /// "guess".
    unsafe fn recvmsg_with_orig_dst(fd: RawFd, buf: &mut [u8]) -> io::Result<RecvOutcome> {
        let mut name: libc::sockaddr_storage = mem::zeroed();
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: buf.len(),
        };
        // 64 bytes holds one v6 ORIGDSTADDR cmsg (48 bytes on a 64-bit
        // ABI, 40 on 32-bit) with room for the small leading unknown-cmsg
        // cases the parser tests exercise. The parser reads integer fields
        // byte-wise, but aligned storage also keeps the header itself at
        // the kernel's natural alignment.
        let mut cbuf = [0u64; 8];
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_name = (&mut name as *mut libc::sockaddr_storage).cast::<libc::c_void>();
        msg.msg_namelen = mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = mem::size_of_val(&cbuf) as _;

        let n = libc::recvmsg(fd, &mut msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        // A truncated payload is unusable — the tail bytes are lost — and a
        // truncated cmsg could parse a wrong orig_dst; drop both.
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Ok(RecvOutcome::Drop(RecvDrop::Truncated));
        }

        let client = match sockaddr_to_addr(&name, msg.msg_namelen) {
            Ok(client) => client,
            Err(EndpointReject::MappedV6) => {
                return Ok(RecvOutcome::Drop(RecvDrop::MappedV6));
            }
            Err(_) => return Ok(RecvOutcome::Drop(RecvDrop::BadSource)),
        };
        // Byte view over the control buffer — no copy.
        let cbuf_bytes =
            std::slice::from_raw_parts(cbuf.as_ptr().cast::<u8>(), mem::size_of_val(&cbuf));
        let controllen = ffi_usize(msg.msg_controllen).unwrap_or(0);
        match scan_orig_dst(cbuf_bytes, controllen) {
            OrigDstScan::Found(orig_dst) => Ok(RecvOutcome::Datagram {
                len: n as usize,
                client,
                orig_dst,
            }),
            OrigDstScan::Rejected(EndpointReject::MappedV6) => {
                Ok(RecvOutcome::Drop(RecvDrop::MappedV6))
            }
            OrigDstScan::Missing | OrigDstScan::Rejected(_) => {
                Ok(RecvOutcome::Drop(RecvDrop::MissingOrigDst))
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum EndpointReject {
        Truncated,
        UnsupportedFamily,
        WrongFamily,
        MappedV6,
        ScopedV6,
        LinkLocalV6,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum OrigDstScan {
        Missing,
        Found(SocketAddr),
        Rejected(EndpointReject),
    }

    /// Kernel/ABI control-message alignment: `sizeof(long)` on the target
    /// Linux ABI (the same rule backing libc's private `CMSG_ALIGN`).
    fn cmsg_align(len: usize) -> Option<usize> {
        let mask = mem::size_of::<usize>() - 1;
        len.checked_add(mask).map(|v| v & !mask)
    }

    /// Scan a control buffer for either original-destination cmsg:
    /// `(SOL_IP, IP_ORIGDSTADDR)` carrying `sockaddr_in`, or `(SOL_IPV6,
    /// IPV6_ORIGDSTADDR)` carrying `sockaddr_in6`. `controllen` is the
    /// kernel-reported byte count; every payload-length check is against
    /// the bytes remaining after the current header offset, never against
    /// the whole buffer.
    fn scan_orig_dst(cbuf: &[u8], controllen: usize) -> OrigDstScan {
        let controllen = controllen.min(cbuf.len());
        let hdr_size = mem::size_of::<libc::cmsghdr>();
        let mut offset = 0usize;
        while offset + hdr_size <= controllen {
            // `read_unaligned` keeps synthetic test buffers safe too; the
            // production cbuf is naturally aligned. `cmsghdr` is plain
            // integer fields with no padding on the supported Linux ABIs.
            let hdr = unsafe {
                std::ptr::read_unaligned(cbuf.as_ptr().add(offset).cast::<libc::cmsghdr>())
            };
            let Some(cmsg_len) = ffi_usize(hdr.cmsg_len) else {
                return OrigDstScan::Rejected(EndpointReject::Truncated);
            };
            if cmsg_len < hdr_size {
                return OrigDstScan::Rejected(EndpointReject::Truncated);
            }
            let data_len = cmsg_len - hdr_size;
            let data_start = offset + hdr_size;
            let Some(data_end) = data_start.checked_add(data_len) else {
                return OrigDstScan::Rejected(EndpointReject::Truncated);
            };
            if data_end > controllen {
                return OrigDstScan::Rejected(EndpointReject::Truncated);
            }
            let payload = &cbuf[data_start..data_end];
            if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == libc::IP_ORIGDSTADDR {
                return match decode_sockaddr_in(payload) {
                    Ok(addr) => OrigDstScan::Found(addr),
                    Err(reject) => OrigDstScan::Rejected(reject),
                };
            }
            if hdr.cmsg_level == libc::SOL_IPV6 && hdr.cmsg_type == libc::IPV6_ORIGDSTADDR {
                return match decode_sockaddr_in6(payload) {
                    Ok(addr) => OrigDstScan::Found(addr),
                    Err(reject) => OrigDstScan::Rejected(reject),
                };
            }

            let Some(step) = cmsg_align(cmsg_len) else {
                return OrigDstScan::Rejected(EndpointReject::Truncated);
            };
            let Some(next) = offset.checked_add(step) else {
                return OrigDstScan::Rejected(EndpointReject::Truncated);
            };
            if next <= offset {
                return OrigDstScan::Rejected(EndpointReject::Truncated);
            }
            offset = next;
        }
        OrigDstScan::Missing
    }

    /// Decode the fixed Linux `sockaddr_in` wire layout byte-wise. Ports
    /// are network-endian; the family field is host-endian.
    fn decode_sockaddr_in(bytes: &[u8]) -> Result<SocketAddr, EndpointReject> {
        if bytes.len() < mem::size_of::<libc::sockaddr_in>() {
            return Err(EndpointReject::Truncated);
        }
        let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
        if family as i32 != libc::AF_INET {
            return Err(EndpointReject::WrongFamily);
        }
        let port = u16::from_be_bytes([bytes[2], bytes[3]]);
        let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
        Ok(SocketAddr::new(IpAddr::V4(ip), port))
    }

    /// Decode the fixed Linux `sockaddr_in6` layout: family at 0..2, port
    /// at 2..4, flowinfo at 4..8 (not part of flow identity), address at
    /// 8..24, scope at 24..28. A scope zone cannot survive into `Metadata`,
    /// so a nonzero zone and link-local addressing are rejects rather than
    /// data silently dropped by the conversion.
    fn decode_sockaddr_in6(bytes: &[u8]) -> Result<SocketAddr, EndpointReject> {
        if bytes.len() < mem::size_of::<libc::sockaddr_in6>() {
            return Err(EndpointReject::Truncated);
        }
        let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
        if family as i32 != libc::AF_INET6 {
            return Err(EndpointReject::WrongFamily);
        }
        let port = u16::from_be_bytes([bytes[2], bytes[3]]);
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&bytes[8..24]);
        let ip = Ipv6Addr::from(octets);
        if ip.to_ipv4_mapped().is_some() {
            return Err(EndpointReject::MappedV6);
        }
        if bytes[24..28].iter().any(|b| *b != 0) {
            return Err(EndpointReject::ScopedV6);
        }
        if is_ipv6_link_local(&ip) {
            return Err(EndpointReject::LinkLocalV6);
        }
        Ok(SocketAddr::new(IpAddr::V6(ip), port))
    }

    /// Decode `msg_name` as either socket family. Only the first `namelen`
    /// bytes are read; short or foreign-family names are rejects.
    fn sockaddr_to_addr(
        name: &libc::sockaddr_storage,
        namelen: libc::socklen_t,
    ) -> Result<SocketAddr, EndpointReject> {
        let namelen = (namelen as usize).min(mem::size_of::<libc::sockaddr_storage>());
        if namelen < mem::size_of::<libc::sa_family_t>() {
            return Err(EndpointReject::Truncated);
        }
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (name as *const libc::sockaddr_storage).cast::<u8>(),
                namelen,
            )
        };
        let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
        if family as i32 == libc::AF_INET {
            decode_sockaddr_in(bytes)
        } else if family as i32 == libc::AF_INET6 {
            decode_sockaddr_in6(bytes)
        } else {
            Err(EndpointReject::UnsupportedFamily)
        }
    }

    #[cfg(test)]
    use super::super::is_safe_orig_dst;
    use super::super::{is_safe_orig_dst_for_flow, SocketProtectFn, BLOCK_UDP_443, DNS_HIJACK};

    /// Binds a spawned task's lifetime to a scope: when the owning task's
    /// frame is dropped (abort/cancellation — `run_udp` itself never
    /// returns), the guard aborts the reply dispatcher, which otherwise
    /// lingered until every flow channel closed, up to `udp_timeout`
    /// (issue #621).
    struct AbortOnDrop(tokio::task::AbortHandle);

    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    /// Per-ingress retry state. Unlike `ErrorBackoff`, the delay is an
    /// absolute deadline recorded before the select loop continues: a
    /// sleep branch cancelled by the sibling socket must not discard the
    /// penalty or leave the delay ungrown.
    struct IngressBackoff {
        delay: Duration,
        retry_at: Option<Instant>,
    }

    impl IngressBackoff {
        fn new() -> Self {
            Self {
                delay: RECV_BACKOFF_INITIAL,
                retry_at: None,
            }
        }

        fn waiting_until(&self, now: Instant) -> Option<Instant> {
            self.retry_at.filter(|deadline| *deadline > now)
        }

        /// Record one failure. Returns `true` for socket-level failures,
        /// matching `ErrorBackoff`'s loud-log contract; per-datagram ICMP/
        /// queue-progress errors neither sleep nor grow the delay.
        fn failed(&mut self, err: &io::Error, now: Instant) -> bool {
            if is_per_datagram_error(err) {
                return false;
            }
            self.retry_at = Some(now + self.delay);
            self.delay = (self.delay * 2).min(RECV_BACKOFF_MAX);
            true
        }

        fn succeeded(&mut self) {
            self.delay = RECV_BACKOFF_INITIAL;
            self.retry_at = None;
        }
    }

    /// Linux `recvmsg` errors that consumed a datagram or report a pending
    /// per-peer error. They are progress, not socket failure — the same
    /// classification `ErrorBackoff` documents, reproduced here because the
    /// multiplexer cannot use that helper's internally-sleeping API.
    fn is_per_datagram_error(e: &io::Error) -> bool {
        match e.kind() {
            io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::Interrupted
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkDown => true,
            _ => matches!(
                e.raw_os_error(),
                Some(
                    libc::EPROTO
                        | libc::ENOPROTOOPT
                        | libc::EHOSTDOWN
                        | libc::EOPNOTSUPP
                        | libc::ENONET
                )
            ),
        }
    }

    struct IngressState {
        socket: UdpSocket,
        local_addr: SocketAddr,
        buf: Vec<u8>,
        backoff: IngressBackoff,
        mapped_v6_drops: u64,
        #[cfg(test)]
        scripted: Option<ScriptedRecv>,
    }

    #[cfg(test)]
    enum ScriptedRecv {
        Queue(std::collections::VecDeque<RecvOutcome>),
        Repeat(RecvOutcome),
    }

    impl IngressState {
        fn new(ingress: UdpIngress) -> Self {
            Self {
                socket: ingress.socket,
                local_addr: ingress.local_addr,
                buf: vec![0u8; DATAGRAM_BUF],
                backoff: IngressBackoff::new(),
                mapped_v6_drops: 0,
                #[cfg(test)]
                scripted: ingress.scripted,
            }
        }

        async fn recv_one(&mut self) -> io::Result<RecvOutcome> {
            #[cfg(test)]
            if let Some(scripted) = &mut self.scripted {
                return match scripted {
                    ScriptedRecv::Queue(queue) => match queue.pop_front() {
                        Some(outcome) => Ok(outcome),
                        None => std::future::pending().await,
                    },
                    ScriptedRecv::Repeat(outcome) => Ok(*outcome),
                };
            }
            recv_dgram(&self.socket, &mut self.buf).await
        }
    }

    /// A datagram is valid only when its source and original destination
    /// are both in the ingress socket's family. This rejects a foreign or
    /// normalized-mapped endpoint before it can enter the native-family
    /// flow key space.
    fn ingress_family_consistent(
        ingress_is_v4: bool,
        client: SocketAddr,
        orig_dst: SocketAddr,
    ) -> bool {
        client.is_ipv4() == ingress_is_v4
            && orig_dst.is_ipv4() == ingress_is_v4
            && client.is_ipv4() == orig_dst.is_ipv4()
    }

    /// A repeated scripted ingress has no real readiness object, so charge
    /// the same coop budget a real socket would have spent in `recv_dgram`.
    /// Charging only when the outer receive branch completes keeps the flood
    /// test discriminating: an implementation that retries filtered drops in
    /// its inner loop never reaches this point.
    #[cfg(test)]
    async fn scripted_repeat_progress(is_repeat: bool) {
        if !is_repeat {
            return;
        }
        std::future::poll_fn(|cx| {
            let coop = std::task::ready!(tokio::task::coop::poll_proceed(cx));
            coop.made_progress();
            std::task::Poll::Ready(())
        })
        .await;
    }

    enum IngressPacket {
        Flow(Vec<u8>, SocketAddr, SocketAddr),
        DnsHijack(Vec<u8>, SocketAddr, SocketAddr),
    }

    struct DnsHijackCtx {
        reply_tx: mpsc::Sender<ReplyMsg>,
        permits: Arc<Semaphore>,
        tasks: JoinSet<()>,
    }

    impl DnsHijackCtx {
        fn new(reply_tx: mpsc::Sender<ReplyMsg>) -> Self {
            Self {
                reply_tx,
                permits: Arc::new(Semaphore::new(HIJACK_IN_FLIGHT)),
                tasks: JoinSet::new(),
            }
        }

        fn reap(&mut self) {
            while self.tasks.try_join_next().is_some() {}
        }
    }

    fn queue_dns_reply(
        tx: &mpsc::Sender<ReplyMsg>,
        response: Vec<u8>,
        orig_dst: SocketAddr,
        client: SocketAddr,
        epoch: PacketEpoch,
    ) {
        if epoch.is_current() {
            let _ = tx.try_send((response, orig_dst, client, Some(epoch)));
        }
    }

    fn handle_dns_hijack(
        tunnel: &Tunnel,
        hijack: &mut DnsHijackCtx,
        data: Vec<u8>,
        client: SocketAddr,
        orig_dst: SocketAddr,
    ) {
        hijack.reap();
        let (query, enabled, epoch) = {
            let slot = tunnel.resolver_slot();
            let current = slot.read();
            (
                current.snapshot_query(),
                current.enabled,
                current.resolver.reply_epoch(),
            )
        };
        let ceiling = if client.is_ipv4() {
            DNS_UDP_CEILING_V4
        } else {
            DNS_UDP_CEILING_V6
        };
        let local = if enabled {
            DnsServer::try_answer_local(&data, &query)
        } else {
            match disabled_answer(&data) {
                Some(response) => LocalAnswer::Answer(LocalResponse {
                    response,
                    hook: None,
                }),
                None => LocalAnswer::Drop,
            }
        };
        match local {
            LocalAnswer::Answer(LocalResponse { response, hook }) => {
                let Some(response) = fit_udp_reply_for_transport(&data, response, ceiling) else {
                    return;
                };
                match hook {
                    Some(work) => {
                        let reply_tx = hijack.reply_tx.clone();
                        tokio::task::spawn_blocking(move || {
                            work.run();
                            queue_dns_reply(&reply_tx, response, orig_dst, client, epoch);
                        });
                    }
                    None => queue_dns_reply(&hijack.reply_tx, response, orig_dst, client, epoch),
                }
            }
            LocalAnswer::Drop => {}
            LocalAnswer::Upstream => {
                let Ok(permit) = Arc::clone(&hijack.permits).try_acquire_owned() else {
                    debug!("tproxy UDP dns-hijack saturated; dropping query from {client}");
                    return;
                };
                let reply_tx = hijack.reply_tx.clone();
                hijack.tasks.spawn(async move {
                    let _permit = permit;
                    // Catch panics without depending on `futures` so standalone
                    // `listener-tproxy` builds keep their minimal dependency graph.
                    let mut query_fut = std::pin::pin!(DnsServer::handle_query(&data, &query));
                    let answer = std::future::poll_fn(|cx| {
                        match std::panic::catch_unwind(AssertUnwindSafe(|| {
                            std::future::Future::poll(query_fut.as_mut(), cx)
                        })) {
                            Ok(std::task::Poll::Ready(res)) => std::task::Poll::Ready(Ok(res)),
                            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
                            Err(_) => std::task::Poll::Ready(Err(())),
                        }
                    });
                    let outcome = tokio::select! {
                        biased;
                        () = epoch.retired() => return,
                        result = answer => result,
                    };
                    match outcome {
                        Ok(Ok(response)) => {
                            if let Some(response) =
                                fit_udp_reply_for_transport(&data, response, ceiling)
                            {
                                queue_dns_reply(&reply_tx, response, orig_dst, client, epoch);
                            }
                        }
                        Ok(Err(e)) => {
                            debug!("tproxy UDP dns-hijack: unanswerable query from {client}: {e}");
                        }
                        Err(_) => {
                            warn!("tproxy UDP dns-hijack: query task survived a panic");
                        }
                    }
                });
            }
        }
    }

    /// Receive and validate at most one datagram from one ingress. Even a
    /// filtered datagram completes the selectable branch (`None`), so a
    /// malformed-packet flood cannot keep this future permanently ready and
    /// starve the sibling family; the outer loop may immediately poll this
    /// ingress again after giving the sibling its chance. Error `None` has
    /// already been classified by the socket-error backoff helper; ordinary
    /// filter drops never touch that backoff.
    async fn recv_ingress(
        state: Option<&mut IngressState>,
        in_name: &str,
        local_addrs: Option<&HashSet<IpAddr>>,
        forwarding_flags: Option<&AtomicU32>,
    ) -> Option<IngressPacket> {
        let state = state.expect("recv branch polled while disabled");
        let local_addr = state.local_addr;
        let ingress_is_v4 = local_addr.is_ipv4();
        let family = if ingress_is_v4 { "ipv4" } else { "ipv6" };

        let result = match state.recv_one().await {
            Err(e) => {
                if state.backoff.failed(&e, Instant::now()) {
                    warn!("tproxy UDP '{in_name}' {family} recv error: {e}");
                } else {
                    debug!("tproxy UDP '{in_name}' {family} recv error: {e}");
                }
                None
            }
            Ok(RecvOutcome::Drop(reason)) => {
                match reason {
                    RecvDrop::Truncated => debug!(
                        "tproxy UDP '{in_name}' {family}: dropping truncated datagram"
                    ),
                    RecvDrop::BadSource => debug!(
                        "tproxy UDP '{in_name}' {family}: dropping datagram with invalid source addr"
                    ),
                    RecvDrop::MissingOrigDst => debug!(
                        "tproxy UDP '{in_name}' {family}: dropping datagram without usable ORIGDSTADDR cmsg"
                    ),
                    RecvDrop::MappedV6 => {
                        state.mapped_v6_drops += 1;
                        let total = state.mapped_v6_drops;
                        debug!(
                            "tproxy UDP '{in_name}' {family}: dropping IPv4-mapped endpoint \
                             (total {total}); dual-socket flow keys are native-family"
                        );
                    }
                }
                None
            }
            Ok(RecvOutcome::Datagram {
                len,
                client,
                orig_dst,
            }) => {
                state.backoff.succeeded();
                let flags = forwarding_flags.map_or(0, |f| f.load(Ordering::Acquire));
                let hijack_dns = orig_dst.port() == 53 && flags & DNS_HIJACK != 0;
                if !ingress_family_consistent(ingress_is_v4, client, orig_dst) {
                    debug!(
                        "tproxy UDP '{in_name}' {family}: dropping family-inconsistent \
                         datagram {client} -> {orig_dst}"
                    );
                    None
                } else if !is_safe_orig_dst_for_flow(orig_dst, local_addr, local_addrs, hijack_dns)
                {
                    // Sanity-guard the recovered destination before it ever
                    // reaches a flow — see `is_safe_orig_dst_for_flow`.
                    debug!(
                        "tproxy UDP '{in_name}' {family}: dropping datagram to unsafe orig_dst {orig_dst}"
                    );
                    None
                } else if orig_dst.port() == 443 && flags & BLOCK_UDP_443 != 0 {
                    debug!(
                        "tproxy UDP '{in_name}' {family}: dropping QUIC UDP/443 {client} -> {orig_dst}"
                    );
                    None
                } else if hijack_dns {
                    Some(IngressPacket::DnsHijack(
                        state.buf[..len].to_vec(),
                        client,
                        orig_dst,
                    ))
                } else {
                    // Zero-length datagrams are legal UDP — copied and forwarded
                    // like any other.
                    Some(IngressPacket::Flow(
                        state.buf[..len].to_vec(),
                        client,
                        orig_dst,
                    ))
                }
            }
        };
        #[cfg(test)]
        scripted_repeat_progress(matches!(state.scripted, Some(ScriptedRecv::Repeat(_)))).await;
        result
    }

    async fn wait_retry(deadline: Instant) {
        tokio::time::sleep_until(deadline).await;
    }

    fn dispatch_received(
        tunnel: &Tunnel,
        dispatch: &mut FlowDispatch,
        hijack: &mut DnsHijackCtx,
        received: Option<IngressPacket>,
    ) {
        match received {
            Some(IngressPacket::Flow(data, client, orig_dst)) => {
                if !dispatch.dispatch(tunnel, data, client, orig_dst) {
                    debug!("tproxy UDP: dropped {client} -> {orig_dst} (flow/queue bound)");
                }
            }
            Some(IngressPacket::DnsHijack(data, client, orig_dst)) => {
                handle_dns_hijack(tunnel, hijack, data, client, orig_dst);
            }
            None => {}
        }
    }

    /// Single-family listeners keep the pre-dual-stack receive shape: no
    /// sibling backoff bookkeeping in the hot loop. The
    /// receive/validate/dispatch steps are the same helpers the dual-path
    /// uses, so filtering semantics cannot drift apart.
    async fn run_single_ingress(
        tunnel: &Tunnel,
        state: &mut IngressState,
        dispatch: &mut FlowDispatch,
        hijack: &mut DnsHijackCtx,
        in_name: &str,
        local_addrs: Option<&HashSet<IpAddr>>,
        forwarding_flags: Option<&AtomicU32>,
    ) {
        loop {
            hijack.reap();
            // `retry_at` is empty on the hot path; only a socket-error backoff
            // pays for the clock read.
            if let Some(deadline) = state
                .backoff
                .retry_at
                .filter(|deadline| *deadline > Instant::now())
            {
                wait_retry(deadline).await;
                continue;
            }
            let received = tokio::select! {
                received = recv_ingress(Some(&mut *state), in_name, local_addrs, forwarding_flags) => received,
                Some(_) = hijack.tasks.join_next(), if !hijack.tasks.is_empty() => None,
            };
            dispatch_received(tunnel, dispatch, hijack, received);
        }
    }

    /// The UDP receive multiplexer: one or two ingress sockets → one flow
    /// table and one reply dispatcher. Runs until the task is aborted.
    /// Socket errors retry with per-ingress exponential backoff rather than
    /// terminate; a degraded IPv6 ingress cannot stop IPv4 receives, and a
    /// persistent failure still surfaces via the backoff-rate-limited
    /// `warn!`. Idle-flow eviction is lazy (channel-close observed on the
    /// next datagram, or the periodic sweep).
    ///
    /// `local_addrs` is the listener's interface-address snapshot — the
    /// self-target half of `is_safe_orig_dst_for_flow`; `None` keeps the
    /// conservative same-port rule.
    #[allow(
        clippy::too_many_arguments,
        reason = "the listener's UDP knobs, passed once at task spawn"
    )]
    pub async fn run_udp(
        tunnel: Tunnel,
        ingresses: UdpIngresses,
        udp_timeout: Duration,
        max_flows: usize,
        in_name: String,
        in_port: u16,
        local_addrs: Option<Arc<HashSet<IpAddr>>>,
        route_override: Option<meowz_common::InboundRouteOverride>,
        forwarding_flags: Option<Arc<AtomicU32>>,
        socket_protect: Option<SocketProtectFn>,
        sniffer: Option<Arc<crate::sniffer::SnifferRuntime>>,
        client_acl: Option<Arc<meowz_common::LanAcl>>,
    ) {
        let (reply_tx, reply_rx) = mpsc::channel::<ReplyMsg>(REPLY_QUEUE);
        let _dispatcher = AbortOnDrop(
            tokio::spawn(reply_dispatch(reply_rx, socket_protect.clone())).abort_handle(),
        );

        let mut hijack = DnsHijackCtx::new(reply_tx);
        let mut dispatch = FlowDispatch::new(
            PeerFactory::Connected(socket_protect),
            max_flows,
            udp_timeout,
            in_name.clone(),
            in_port,
            local_addrs.clone(),
            route_override.map(Arc::new),
            client_acl,
        );
        dispatch.sniffer = sniffer;
        let mut v4 = ingresses.v4.map(IngressState::new);
        let mut v6 = ingresses.v6.map(IngressState::new);
        if v4.is_none() && v6.is_none() {
            warn!("tproxy UDP '{in_name}': no ingress sockets; UDP dataplane disabled");
            return;
        }
        let local_addrs = local_addrs.as_deref();
        let flags_ref = forwarding_flags.as_deref();

        if v4.is_some() != v6.is_some() {
            let ((Some(state), None) | (None, Some(state))) = (v4.as_mut(), v6.as_mut()) else {
                unreachable!("exactly one ingress checked above");
            };
            run_single_ingress(
                &tunnel,
                state,
                &mut dispatch,
                &mut hijack,
                &in_name,
                local_addrs,
                flags_ref,
            )
            .await;
            return;
        }

        loop {
            hijack.reap();
            let now = Instant::now();
            let v4_wait = v4
                .as_ref()
                .and_then(|state| state.backoff.waiting_until(now));
            let v6_wait = v6
                .as_ref()
                .and_then(|state| state.backoff.waiting_until(now));
            let v4_active = v4.is_some() && v4_wait.is_none();
            let v6_active = v6.is_some() && v6_wait.is_none();

            tokio::select! {
                received = recv_ingress(v4.as_mut(), &in_name, local_addrs, flags_ref), if v4_active => {
                    dispatch_received(&tunnel, &mut dispatch, &mut hijack, received);
                }
                received = recv_ingress(v6.as_mut(), &in_name, local_addrs, flags_ref), if v6_active => {
                    dispatch_received(&tunnel, &mut dispatch, &mut hijack, received);
                }
                Some(_) = hijack.tasks.join_next(), if !hijack.tasks.is_empty() => {}
                // The deadline is already persisted in `IngressState`; when
                // a sibling datagram cancels this sleep nothing is lost.
                () = wait_retry(v4_wait.unwrap_or(now)), if v4_wait.is_some() => {}
                () = wait_retry(v6_wait.unwrap_or(now)), if v6_wait.is_some() => {}
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::tproxy::udp::tests::{mk_tunnel, RecordingProxy, CLIENT, ORIG_DST};

        fn dispatch_with(max_flows: usize) -> (FlowDispatch, mpsc::Receiver<ReplyMsg>) {
            let (reply_tx, reply_rx) = mpsc::channel(8);
            (
                FlowDispatch::new(
                    PeerFactory::Channel(reply_tx),
                    max_flows,
                    Duration::from_secs(60),
                    "t".into(),
                    7894,
                    None,
                    None,
                    None,
                ),
                reply_rx,
            )
        }

        fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
            SocketAddr::from(([a, b, c, d], port))
        }

        fn dummy_udp_socket() -> UdpSocket {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            UdpSocket::from_std(socket).unwrap()
        }

        /// A scripted ingress never reads its dummy socket; it exists only so
        /// the production multiplexer can be exercised without a kernel
        /// TPROXY path or capabilities.
        fn scripted_ingress(local_addr: SocketAddr, outcomes: Vec<RecvOutcome>) -> UdpIngress {
            UdpIngress {
                socket: dummy_udp_socket(),
                local_addr,
                scripted: Some(ScriptedRecv::Queue(outcomes.into_iter().collect())),
            }
        }

        fn repeating_drop_ingress(local_addr: SocketAddr, drop: RecvDrop) -> UdpIngress {
            UdpIngress {
                socket: dummy_udp_socket(),
                local_addr,
                scripted: Some(ScriptedRecv::Repeat(RecvOutcome::Drop(drop))),
            }
        }

        #[test]
        fn udp_socket_context_preserves_kind_and_original_errno() {
            use std::error::Error;
            for (errno, kind) in [
                (libc::EADDRINUSE, io::ErrorKind::AddrInUse),
                (libc::EACCES, io::ErrorKind::PermissionDenied),
                (libc::EADDRNOTAVAIL, io::ErrorKind::AddrNotAvailable),
            ] {
                let err = socket_error("bind UDP".into(), io::Error::from_raw_os_error(errno));
                assert_eq!(err.kind(), kind);
                let original = err.source().unwrap().downcast_ref::<io::Error>().unwrap();
                assert_eq!(original.raw_os_error(), Some(errno));
            }
        }

        // Exercise the public boundary without needing transparent socket
        // capabilities. The isolated Docker test covers real bind conflicts.
        #[tokio::test]
        async fn udp_prepare_preserves_io_error_before_socket_creation() {
            let addr = "[2001:db8::1%7]:7893".parse().unwrap();
            let listener = crate::tproxy::TProxyListener::new(
                mk_tunnel(None),
                addr,
                false,
                None,
                "udp".into(),
            )
            .with_firewall(false)
            .with_udp(true, Duration::from_secs(60));
            let Err(err) = listener.prepare(addr).await else {
                panic!("scoped v6 bind must be rejected");
            };
            assert!(err.to_string().contains(&addr.to_string()));
            let source = err.source().unwrap().downcast_ref::<io::Error>().unwrap();
            assert_eq!(source.kind(), io::ErrorKind::InvalidInput);
            assert!(source.to_string().contains("scoped IPv6"));
        }

        /// A programmatic scoped v6 bind must be rejected before any branch
        /// rebuilds the address and loses `scope_id` — no capabilities are
        /// needed because validation precedes socket creation.
        #[test]
        fn connected_reply_peer_checks_family_before_open() {
            let v4 = "192.0.2.1:53".parse().unwrap();
            let v6 = "[2001:db8::1]:1000".parse().unwrap();
            assert_eq!(
                connect_reply_socket(v4, v6, None).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }

        #[test]
        fn bind_transparent_rejects_scoped_v6_before_reconstruction() {
            let ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
            let addr = SocketAddr::V6(std::net::SocketAddrV6::new(ip, 7893, 0, 7));
            let Err(err) = bind_transparent(addr, None) else {
                panic!("scoped v6 bind must be rejected");
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(err.to_string().contains("scoped IPv6"), "got: {err}");
        }

        /// The selectable receive future consumes at most one ingress packet
        /// per outer poll, even when that packet is filtered.
        #[tokio::test]
        async fn recv_ingress_returns_after_one_filtered_datagram() {
            let local = v4(0, 0, 0, 0, 7893);
            let ingress = scripted_ingress(
                local,
                vec![
                    RecvOutcome::Drop(RecvDrop::MissingOrigDst),
                    RecvOutcome::Drop(RecvDrop::MissingOrigDst),
                ],
            );
            let mut state = IngressState::new(ingress);
            let received = tokio::time::timeout(
                Duration::from_millis(100),
                recv_ingress(Some(&mut state), "t", None, None),
            )
            .await
            .expect("filtered datagram did not complete the receive branch");
            assert!(received.is_none());
            let ScriptedRecv::Queue(queue) = state.scripted.as_ref().unwrap() else {
                panic!("test ingress uses a queue");
            };
            assert_eq!(
                queue.len(),
                1,
                "the second queued drop belongs to the next outer poll"
            );
            assert!(
                state.backoff.waiting_until(Instant::now()).is_none(),
                "ordinary filter drops must not become socket-error backoff"
            );
        }

        /// Draining a continuously-ready production receive path must spend
        /// tokio's finite task budget before the finite kernel backlog is gone.
        ///
        /// The arithmetic is deliberately relative to a measured backlog. A
        /// 1-byte loopback datagram costs roughly a kilobyte of skb truesize,
        /// so the common 212992-byte `rmem_max` admits only about 369 packets
        /// even when a larger buffer is requested. Correct coop behaviour is
        /// one 128-poll budget window, or two in the least favourable task
        /// spawn order (~256). Requiring 320 initial packets therefore leaves
        /// at least 32 packets of regression margin; a non-cooperative drain
        /// observes essentially the entire measured backlog before the probe.
        #[test]
        fn production_udp_receive_spends_coop_budget() {
            const MIN_INITIAL_BACKLOG: usize = 320;
            const REGRESSION_MARGIN: usize = 32;
            const MIN_PROBE_PROGRESS: usize = 100;

            let receiver = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )
            .unwrap();
            receiver.set_recv_buffer_size(4 * 1024 * 1024).unwrap();
            receiver
                .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
                .unwrap();
            receiver.set_nonblocking(true).unwrap();
            let addr = receiver.local_addr().unwrap().as_socket().unwrap();
            let receiver: std::net::UdpSocket = receiver.into();
            let receiver_clone = receiver.try_clone().unwrap();
            let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            sender.set_nonblocking(true).unwrap();
            for _ in 0..2048 {
                let _ = sender.send_to(&[0], addr);
            }

            // Send success is not enqueue evidence. Wait until at least one
            // datagram is visibly queued; the exact initial backlog is still
            // measured below rather than inferred from send or peek success.
            let mut peeked = false;
            let peek_deadline = std::time::Instant::now() + Duration::from_millis(500);
            while std::time::Instant::now() < peek_deadline {
                if receiver_clone.peek(&mut [0]).is_ok() {
                    peeked = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(peeked, "no prefilled datagram entered the UDP queue");

            let probe_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let probe_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
            let thread = std::thread::spawn({
                let probe_done = Arc::clone(&probe_done);
                let probe_count = Arc::clone(&probe_count);
                let count = Arc::clone(&count);
                let stop = Arc::clone(&stop);
                move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    rt.block_on(async move {
                        let socket = UdpSocket::from_std(receiver).unwrap();
                        let hog_count = Arc::clone(&count);
                        tokio::spawn(async move {
                            let mut buf = vec![0; 64];
                            while !stop.load(Ordering::Relaxed) {
                                if recv_dgram(&socket, &mut buf).await.is_ok() {
                                    hog_count.fetch_add(1, Ordering::SeqCst);
                                }
                            }
                        });
                        let probe_source = Arc::clone(&count);
                        tokio::spawn(async move {
                            tokio::task::yield_now().await;
                            probe_count
                                .store(probe_source.load(Ordering::SeqCst), Ordering::SeqCst);
                            probe_done.store(true, Ordering::SeqCst);
                        });
                        let _ = shutdown_rx.await;
                    });
                }
            });

            let start = std::time::Instant::now();
            while start.elapsed() < Duration::from_secs(2) && !probe_done.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(2));
            }
            let ran = probe_done.load(Ordering::SeqCst);
            let probe_observed = probe_count.load(Ordering::SeqCst);
            stop.store(true, Ordering::SeqCst);
            let _ = shutdown_tx.send(());
            thread.join().unwrap();

            // No sender remains active. Everything not consumed by the hog is
            // still in the cloned receive queue, so consumed + remaining is
            // the real initial backlog rather than an optimistic send count.
            let hog_total = count.load(Ordering::SeqCst);
            let mut remaining = 0usize;
            let mut empty_polls = 0usize;
            let mut drain_buf = [0u8; 64];
            loop {
                match receiver_clone.recv_from(&mut drain_buf) {
                    Ok(_) => {
                        remaining += 1;
                        empty_polls = 0;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        empty_polls += 1;
                        if empty_polls == 20 {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => panic!("drain cloned receiver: {e}"),
                }
            }
            let initial = hog_total + remaining;
            assert!(
                initial >= MIN_INITIAL_BACKLOG,
                "environment provided initial UDP backlog {initial} \
                 (hog {hog_total}, remaining {remaining}); need at least \
                 {MIN_INITIAL_BACKLOG} for coop regression margins"
            );
            assert!(ran, "production receive path did not yield");
            assert!(
                probe_observed >= MIN_PROBE_PROGRESS,
                "probe ran before meaningful production drain progress ({probe_observed})"
            );
            assert!(
                probe_observed + REGRESSION_MARGIN < initial,
                "probe observed {probe_observed} of {initial} drained datagrams; \
                 non-cooperative drain leaves less than {REGRESSION_MARGIN} packets of margin"
            );
        }

        /// A one-family listener takes the direct receive loop and still
        /// reaches the ordinary flow dispatcher.
        #[tokio::test]
        async fn single_ingress_fast_path_dispatches_valid_datagram() {
            let proxy = RecordingProxy::new(false);
            let tunnel = mk_tunnel(Some(Arc::clone(&proxy)));
            let ingresses = UdpIngresses {
                v4: Some(scripted_ingress(
                    v4(0, 0, 0, 0, 7893),
                    vec![RecvOutcome::Datagram {
                        len: 4,
                        client: CLIENT,
                        orig_dst: ORIG_DST,
                    }],
                )),
                v6: None,
            };
            let task = tokio::spawn(run_udp(
                tunnel,
                ingresses,
                Duration::from_secs(60),
                0,
                "t".into(),
                7893,
                None,
                None,
                None,
                None,
                None,
                None,
            ));
            tokio::time::timeout(Duration::from_secs(2), async {
                while proxy.dial_count() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("single ingress did not dispatch its valid datagram");
            task.abort();
        }

        /// With one ingress producing an unbroken filtered-datagram stream,
        /// the sibling's valid datagram still reaches the ordinary flow path.
        #[tokio::test]
        async fn sibling_valid_datagram_progresses_during_drop_flood() {
            let proxy = RecordingProxy::new(false);
            let tunnel = mk_tunnel(Some(Arc::clone(&proxy)));
            let client6 = v6(0x2001, 0xdb8, 0, 7, 41234);
            let dst6 = v6(0x2001, 0xdb8, 0, 53, 53);
            let ingresses = UdpIngresses {
                v4: Some(repeating_drop_ingress(
                    v4(0, 0, 0, 0, 7893),
                    RecvDrop::MissingOrigDst,
                )),
                v6: Some(scripted_ingress(
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 7893),
                    vec![RecvOutcome::Datagram {
                        len: 4,
                        client: client6,
                        orig_dst: dst6,
                    }],
                )),
            };
            let task = tokio::spawn(run_udp(
                tunnel,
                ingresses,
                Duration::from_secs(60),
                0,
                "t".into(),
                7893,
                None,
                None,
                None,
                None,
                None,
                None,
            ));
            tokio::time::timeout(Duration::from_secs(2), async {
                while proxy.dial_count() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("valid sibling datagram starved behind filtered flood");
            task.abort();
        }

        #[test]
        fn apply_protect_and_bind_invokes_protect_before_bind() {
            use std::sync::atomic::AtomicBool;

            fn unbound_port(fd: RawFd) -> u16 {
                let mut sa: libc::sockaddr_in = unsafe { mem::zeroed() };
                let mut len = mem::size_of_val(&sa) as libc::socklen_t;
                let rc = unsafe {
                    libc::getsockname(fd, (&mut sa as *mut libc::sockaddr_in).cast(), &mut len)
                };
                assert_eq!(rc, 0);
                u16::from_be(sa.sin_port)
            }

            let fd = unsafe {
                libc::socket(
                    libc::AF_INET,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            assert!(fd >= 0);
            let sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
            let called = Arc::new(AtomicBool::new(false));
            let called_ref = Arc::clone(&called);
            let protect: SocketProtectFn = Arc::new(move |raw| {
                assert_eq!(unbound_port(raw), 0, "protect must run before bind()");
                called_ref.store(true, Ordering::SeqCst);
                Ok(())
            });
            apply_protect_and_bind(fd, "127.0.0.1:0".parse().unwrap(), "ipv4", Some(&protect))
                .unwrap();
            assert!(called.load(Ordering::SeqCst));
            assert_ne!(sock.local_addr().unwrap().port(), 0);

            let fd2 = unsafe {
                libc::socket(
                    libc::AF_INET,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            assert!(fd2 >= 0);
            let sock2 = unsafe { std::net::UdpSocket::from_raw_fd(fd2) };
            let fail: SocketProtectFn =
                Arc::new(|_| Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied")));
            let err =
                apply_protect_and_bind(fd2, "127.0.0.1:0".parse().unwrap(), "ipv4", Some(&fail))
                    .expect_err("protect error must prevent bind");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(sock2.local_addr().unwrap().port(), 0);
        }

        #[test]
        fn reply_socket_enables_reuseaddr_to_coexist_with_wildcard_listener() {
            fn get_reuseaddr(fd: RawFd) -> libc::c_int {
                let mut val: libc::c_int = 0;
                let mut len = mem::size_of_val(&val) as libc::socklen_t;
                let rc = unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_REUSEADDR,
                        (&mut val as *mut libc::c_int).cast(),
                        &mut len,
                    )
                };
                assert_eq!(rc, 0);
                val
            }

            // Simulate a local service (e.g. Android hotspot dnsmasq) bound to
            // 0.0.0.0:<port> with SO_REUSEADDR=1.
            let wild_fd = unsafe {
                libc::socket(
                    libc::AF_INET,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            assert!(wild_fd >= 0);
            let wild_sock = unsafe { std::net::UdpSocket::from_raw_fd(wild_fd) };
            configure_reply_reuseaddr(wild_fd, "ipv4", false).unwrap();
            assert_ne!(get_reuseaddr(wild_fd), 0);
            apply_protect_and_bind(wild_fd, "0.0.0.0:0".parse().unwrap(), "ipv4", None).unwrap();
            let port = wild_sock.local_addr().unwrap().port();

            // Ingress path (`recv_orig_dst == true`) keeps SO_REUSEADDR off.
            let ingress_fd = unsafe {
                libc::socket(
                    libc::AF_INET,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            assert!(ingress_fd >= 0);
            let _ingress_sock = unsafe { std::net::UdpSocket::from_raw_fd(ingress_fd) };
            configure_reply_reuseaddr(ingress_fd, "ipv4", true).unwrap();
            assert_eq!(get_reuseaddr(ingress_fd), 0);
            let conflict = apply_protect_and_bind(
                ingress_fd,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                "ipv4",
                None,
            )
            .expect_err("ingress without SO_REUSEADDR must conflict with wildcard bind");
            assert_eq!(conflict.kind(), io::ErrorKind::AddrInUse);

            // Write-only reply path (`recv_orig_dst == false`) enables SO_REUSEADDR
            // and binds the specific endpoint alongside 0.0.0.0:<port>.
            let reply_fd = unsafe {
                libc::socket(
                    libc::AF_INET,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            assert!(reply_fd >= 0);
            let reply_sock = unsafe { std::net::UdpSocket::from_raw_fd(reply_fd) };
            configure_reply_reuseaddr(reply_fd, "ipv4", false).unwrap();
            assert_ne!(get_reuseaddr(reply_fd), 0);
            apply_protect_and_bind(
                reply_fd,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                "ipv4",
                None,
            )
            .expect("reply socket with SO_REUSEADDR must coexist with 0.0.0.0:<port>");
            assert_eq!(reply_sock.local_addr().unwrap().port(), port);
        }

        fn fake_ip_resolver(cidr: &str) -> Arc<meowz_dns::Resolver> {
            let mut resolver = meowz_dns::Resolver::new(
                vec![],
                vec![],
                meowz_common::DnsMode::FakeIp,
                meowz_trie::DomainTrie::new(),
                false,
                true,
            );
            let net: ipnet::IpNet = cidr.parse().unwrap();
            resolver.set_fakeip_v4(Arc::new(
                meowz_dns::fakeip::Pool::new(
                    net,
                    Arc::new(meowz_dns::fakeip::MemoryStore::new(64)),
                )
                .unwrap(),
            ));
            Arc::new(resolver)
        }

        fn dns_a_query(name: &str) -> Vec<u8> {
            let mut pkt = vec![0x42, 0x24, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
            for label in name.split('.') {
                pkt.push(label.len() as u8);
                pkt.extend_from_slice(label.as_bytes());
            }
            pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
            pkt
        }

        #[tokio::test]
        async fn dns_reply_generation_is_carried_through_the_queue() {
            let tunnel = Tunnel::new(fake_ip_resolver("198.18.0.0/16"));
            let dst = v4(192, 0, 2, 53, 53);
            let query = dns_a_query("queued-answer.test");
            let (tx, mut rx) = mpsc::channel(2);
            let mut hijack = DnsHijackCtx::new(tx);

            // A local SERVFAIL is queued without an asynchronous hook.
            tunnel.set_resolver(tunnel.resolver(), false);
            handle_dns_hijack(&tunnel, &mut hijack, query.clone(), CLIENT, dst);
            assert_eq!(rx.len(), 1);
            tunnel.set_resolver(fake_ip_resolver("198.19.0.0/16"), true);
            handle_dns_hijack(&tunnel, &mut hijack, query, CLIENT, dst);

            let mut delivered = Vec::new();
            for _ in 0..2 {
                let (data, source, client, epoch) =
                    tokio::time::timeout(Duration::from_secs(2), rx.recv())
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!((source, client), (dst, CLIENT));
                send_dns_reply(&epoch.expect("DNS answer needs a lease"), |_| {
                    delivered.push(data.clone());
                    Poll::Ready(Ok(data.len()))
                })
                .await
                .unwrap();
            }
            assert_eq!(delivered.len(), 1);
            let answer = &delivered[0];
            assert_eq!(&answer[answer.len() - 4..answer.len() - 2], &[198, 19]);
        }

        #[tokio::test]
        async fn dns_reply_generation_retirement_interrupts_a_pending_write() {
            let epoch = PacketEpoch::default();
            let mut polls = 0;
            {
                let mut sending = std::pin::pin!(send_dns_reply(&epoch, |_| {
                    polls += 1;
                    Poll::Pending
                }));
                tokio::select! {
                    biased;
                    _ = &mut sending => panic!("write should be pending"),
                    () = std::future::ready(()) => {}
                }
                epoch.retire();
                tokio::time::timeout(Duration::from_secs(1), sending)
                    .await
                    .unwrap()
                    .unwrap();
            }
            assert_eq!(polls, 1, "retired DNS write must not be retried");
        }

        #[tokio::test]
        async fn udp_dns_hijack_local_upstream_hotswap_and_block_udp_443() {
            let tunnel = Tunnel::new(fake_ip_resolver("198.18.0.0/16"));
            let flags = AtomicU32::new(0);
            let lo_dns = v4(127, 0, 0, 1, 53);
            let quic_dst = v4(203, 0, 113, 9, 443);
            let query = dns_a_query("udp-hijack.test");

            let (reply_tx, mut reply_rx) = mpsc::channel(8);
            let mut hijack = DnsHijackCtx::new(reply_tx);
            let (mut dispatch, _d_rx) = dispatch_with(8);

            // With flags=0, loopback :53 is rejected by recv_ingress.
            let mut state = IngressState::new(scripted_ingress(
                v4(0, 0, 0, 0, 7893),
                vec![RecvOutcome::Datagram {
                    len: query.len(),
                    client: CLIENT,
                    orig_dst: lo_dns,
                }],
            ));
            state.buf[..query.len()].copy_from_slice(&query);
            assert!(recv_ingress(Some(&mut state), "t", None, Some(&flags))
                .await
                .is_none());

            // Enable DNS_HIJACK: local Fake-IP reply without creating a flow.
            flags.store(DNS_HIJACK, Ordering::Release);
            let mut state = IngressState::new(scripted_ingress(
                v4(0, 0, 0, 0, 7893),
                vec![RecvOutcome::Datagram {
                    len: query.len(),
                    client: CLIENT,
                    orig_dst: lo_dns,
                }],
            ));
            state.buf[..query.len()].copy_from_slice(&query);
            let pkt = recv_ingress(Some(&mut state), "t", None, Some(&flags))
                .await
                .expect("hijacked loopback :53 must pass");
            assert!(matches!(pkt, IngressPacket::DnsHijack(_, _, _)));
            dispatch_received(&tunnel, &mut dispatch, &mut hijack, Some(pkt));
            assert!(dispatch.flows.is_empty());
            let (resp, src, dst, epoch) =
                tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
            assert!(epoch.unwrap().is_current());
            assert_eq!(src, lo_dns);
            assert_eq!(dst, CLIENT);
            assert_eq!(&resp[resp.len() - 4..resp.len() - 2], &[198, 18]);

            // Hot-swap resolver_slot to a second Fake-IP range.
            *tunnel.resolver_slot().write() = meowz_dns::server::ResolverGen {
                resolver: fake_ip_resolver("198.19.0.0/16"),
                enabled: true,
            };
            handle_dns_hijack(&tunnel, &mut hijack, query.clone(), CLIENT, lo_dns);
            let (resp2, _, _, epoch) =
                tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
            assert!(epoch.unwrap().is_current());
            assert_eq!(&resp2[resp2.len() - 4..resp2.len() - 2], &[198, 19]);

            // Hot-swap to Normal mode with a mock upstream DNS server to cover
            // the bounded upstream path.
            let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let raw = meowz_config::parse_raw_yaml(&format!(
                "dns:\n  enable: true\n  use-system-hosts: false\n  nameserver: ['{}']\n",
                upstream.local_addr().unwrap()
            ))
            .unwrap();
            let dns_cfg = meowz_config::parse_dns_from_raw(
                &raw,
                None,
                &HashMap::new(),
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
            *tunnel.resolver_slot().write() = meowz_dns::server::ResolverGen {
                resolver: dns_cfg.resolver,
                enabled: true,
            };
            let upstream_task = tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let (n, peer) = upstream.recv_from(&mut buf).await.unwrap();
                let mut resp = buf[..n].to_vec();
                resp[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                resp.extend_from_slice(&[
                    0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 55,
                ]);
                upstream.send_to(&resp, peer).await.unwrap();
            });
            handle_dns_hijack(&tunnel, &mut hijack, query, CLIENT, lo_dns);
            let (resp3, src3, dst3, epoch) =
                tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
            assert!(epoch.unwrap().is_current());
            assert_eq!(src3, lo_dns);
            assert_eq!(dst3, CLIENT);
            assert_eq!(&resp3[resp3.len() - 4..], &[203, 0, 113, 55]);
            assert!(dispatch.flows.is_empty());
            upstream_task.await.unwrap();

            // BLOCK_UDP_443 drops UDP/443 before FlowDispatch; clearing it restores flow.
            flags.store(BLOCK_UDP_443, Ordering::Release);
            let mut state = IngressState::new(scripted_ingress(
                v4(0, 0, 0, 0, 7893),
                vec![RecvOutcome::Datagram {
                    len: 4,
                    client: CLIENT,
                    orig_dst: quic_dst,
                }],
            ));
            assert!(recv_ingress(Some(&mut state), "t", None, Some(&flags))
                .await
                .is_none());

            flags.store(0, Ordering::Release);
            let mut state = IngressState::new(scripted_ingress(
                v4(0, 0, 0, 0, 7893),
                vec![RecvOutcome::Datagram {
                    len: 4,
                    client: CLIENT,
                    orig_dst: quic_dst,
                }],
            ));
            assert!(matches!(
                recv_ingress(Some(&mut state), "t", None, Some(&flags)).await,
                Some(IngressPacket::Flow(_, _, _))
            ));
        }

        /// The flow key is `(client, orig_dst)` — the same client port
        /// talking to two different original destinations must never share
        /// a flow (issue #564 §3: reply identities would cross).
        #[tokio::test]
        async fn distinct_orig_dst_gets_distinct_flows() {
            let tunnel = mk_tunnel(Some(RecordingProxy::new(false)));
            let (mut d, _rx) = dispatch_with(0);
            let other_dst = v4(203, 0, 113, 5, 53);
            assert!(d.dispatch(&tunnel, b"a".to_vec(), CLIENT, ORIG_DST));
            assert!(d.dispatch(&tunnel, b"b".to_vec(), CLIENT, other_dst));
            assert_eq!(d.flows.len(), 2);
        }

        /// Concurrent first packets of one tuple fold into exactly one
        /// flow — the second datagram lands on the existing queue.
        #[tokio::test]
        async fn client_acl_drops_disallowed_udp_peer_without_allocating_flow() {
            let tunnel = mk_tunnel(Some(RecordingProxy::new(false)));
            let acl = Arc::new(meowz_common::LanAcl::new(
                vec!["0.0.0.0/0".parse().unwrap()],
                vec!["192.0.2.0/24".parse().unwrap()],
            ));
            let (reply_tx, _reply_rx) = mpsc::channel(8);
            let mut d = FlowDispatch::new(
                PeerFactory::Channel(reply_tx),
                0,
                Duration::from_secs(60),
                "t".into(),
                7894,
                None,
                None,
                Some(acl),
            );
            assert!(d.dispatch(&tunnel, b"a".to_vec(), CLIENT, ORIG_DST));
            assert_eq!(d.flows.len(), 0);
            assert!(d.dispatch(&tunnel, b"b".to_vec(), v4(198, 51, 100, 7, 41234), ORIG_DST));
            assert_eq!(d.flows.len(), 1);
        }

        #[tokio::test]
        async fn same_tuple_folds_into_one_flow() {
            let tunnel = mk_tunnel(Some(RecordingProxy::new(false)));
            let (mut d, _rx) = dispatch_with(0);
            assert!(d.dispatch(&tunnel, b"a".to_vec(), CLIENT, ORIG_DST));
            assert!(d.dispatch(&tunnel, b"b".to_vec(), CLIENT, ORIG_DST));
            assert_eq!(d.flows.len(), 1);
        }

        /// `max_flows` bounds live+pending flows; `0` is unlimited.
        #[tokio::test]
        async fn max_flows_cap_bounds_new_tuples() {
            let tunnel = mk_tunnel(Some(RecordingProxy::new(false)));
            let (mut d, _rx) = dispatch_with(1);
            assert!(d.dispatch(&tunnel, b"a".to_vec(), CLIENT, ORIG_DST));
            assert!(
                !d.dispatch(&tunnel, b"b".to_vec(), v4(192, 0, 2, 8, 1000), ORIG_DST),
                "a second tuple past max_flows must be dropped"
            );
            // The existing flow still accepts its own datagrams.
            assert!(d.dispatch(&tunnel, b"c".to_vec(), CLIENT, ORIG_DST));
            assert_eq!(d.flows.len(), 1);
        }

        /// The queued-byte bound drops datagrams independently of the
        /// datagram-count bound — a flow holding a full byte budget cannot
        /// take even a 1-byte datagram.
        #[tokio::test]
        async fn queued_byte_cap_drops() {
            let tunnel = mk_tunnel(Some(RecordingProxy::new(false)));
            let (mut d, _rx) = dispatch_with(0);
            assert!(d.dispatch(&tunnel, b"a".to_vec(), CLIENT, ORIG_DST));
            let entry = d.flows.get(&(CLIENT, ORIG_DST)).unwrap();
            entry
                .queued_bytes
                .store(FLOW_QUEUE_BYTES, Ordering::Relaxed);
            assert!(
                !d.dispatch(&tunnel, b"x".to_vec(), CLIENT, ORIG_DST),
                "datagram must be dropped once the byte cap is saturated"
            );
        }

        /// A flow whose task ended (channel closed) is evicted and a new
        /// flow created on the next datagram — timeouts/errors permit
        /// recreation (issue #564 §3).
        #[tokio::test]
        async fn closed_flow_is_recreated() {
            let tunnel = mk_tunnel(Some(RecordingProxy::new(false)));
            let (mut d, _rx) = dispatch_with(0);
            // Insert a stale entry whose receiver is already dropped.
            let (tx, rx) = mpsc::channel::<Vec<u8>>(FLOW_QUEUE);
            drop(rx);
            d.flows.insert(
                (CLIENT, ORIG_DST),
                FlowEntry {
                    tx,
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                },
            );
            assert!(d.dispatch(&tunnel, b"a".to_vec(), CLIENT, ORIG_DST));
            assert!(
                !d.flows.get(&(CLIENT, ORIG_DST)).unwrap().tx.is_closed(),
                "the closed entry must have been replaced by a live flow"
            );
        }

        fn v6(a: u16, b: u16, c: u16, d: u16, port: u16) -> SocketAddr {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 1)), port)
        }

        fn sockaddr_in_payload(family: libc::sa_family_t, ip: [u8; 4], port: u16) -> Vec<u8> {
            let mut bytes = vec![0u8; mem::size_of::<libc::sockaddr_in>()];
            bytes[0..2].copy_from_slice(&family.to_ne_bytes());
            bytes[2..4].copy_from_slice(&port.to_be_bytes());
            bytes[4..8].copy_from_slice(&ip);
            bytes
        }

        fn sockaddr_in6_payload(
            family: libc::sa_family_t,
            ip: Ipv6Addr,
            port: u16,
            flowinfo: u32,
            scope: u32,
        ) -> Vec<u8> {
            let mut bytes = vec![0u8; mem::size_of::<libc::sockaddr_in6>()];
            bytes[0..2].copy_from_slice(&family.to_ne_bytes());
            bytes[2..4].copy_from_slice(&port.to_be_bytes());
            bytes[4..8].copy_from_slice(&flowinfo.to_ne_bytes());
            bytes[8..24].copy_from_slice(&ip.octets());
            bytes[24..28].copy_from_slice(&scope.to_ne_bytes());
            bytes
        }

        fn bytes_mut(words: &mut [u64]) -> &mut [u8] {
            unsafe {
                std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), words.len() * 8)
            }
        }

        fn cmsg_bytes(words: &[u64]) -> &[u8] {
            unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * 8) }
        }

        /// Write one control message at `offset` and return the aligned
        /// offset of the next one. The backing store is `u64` words, so the
        /// first header is naturally aligned on every supported ABI.
        fn put_cmsg(
            words: &mut [u64],
            offset: usize,
            level: libc::c_int,
            ty: libc::c_int,
            cmsg_len: usize,
            payload: &[u8],
        ) -> usize {
            let hdr_size = mem::size_of::<libc::cmsghdr>();
            let bytes = bytes_mut(words);
            // musl's 64-bit cmsghdr carries endian-dependent padding around
            // its u32 length field, so zero-initialize and assign the public
            // fields rather than using a literal whose shape varies by ABI.
            let mut hdr: libc::cmsghdr = unsafe { mem::zeroed() };
            // musl types this u32 while glibc uses usize; `as _` fits
            // whichever ABI the test target declares.
            hdr.cmsg_len = cmsg_len as _;
            hdr.cmsg_level = level;
            hdr.cmsg_type = ty;
            unsafe {
                std::ptr::write_unaligned(
                    bytes.as_mut_ptr().add(offset).cast::<libc::cmsghdr>(),
                    hdr,
                );
            }
            bytes[offset + hdr_size..offset + hdr_size + payload.len()].copy_from_slice(payload);
            offset + cmsg_align(cmsg_len).unwrap()
        }

        fn one_cmsg(
            level: libc::c_int,
            ty: libc::c_int,
            cmsg_len: usize,
            payload: &[u8],
        ) -> (Vec<u64>, usize) {
            let mut words = vec![0u64; 8];
            let next = put_cmsg(&mut words, 0, level, ty, cmsg_len, payload);
            (words, next)
        }

        fn cmsg_len_for(payload_len: usize) -> usize {
            mem::size_of::<libc::cmsghdr>() + payload_len
        }

        /// Both kernel cmsg families recover their embedded address/port;
        /// nonzero IPv6 flowinfo is ignored as part of flow identity.
        #[test]
        fn scan_orig_dst_parses_valid_ipv4_and_ipv6_cmsgs() {
            let payload4 = sockaddr_in_payload(libc::AF_INET as _, [203, 0, 113, 9], 5353);
            let len4 = cmsg_len_for(payload4.len());
            let (words, _) = one_cmsg(libc::SOL_IP, libc::IP_ORIGDSTADDR, len4, &payload4);
            assert_eq!(
                scan_orig_dst(cmsg_bytes(&words), len4),
                OrigDstScan::Found(v4(203, 0, 113, 9, 5353))
            );

            let ip6: Ipv6Addr = "2001:db8::53".parse().unwrap();
            let payload6 = sockaddr_in6_payload(libc::AF_INET6 as _, ip6, 53, 0x1234, 0);
            let len6 = cmsg_len_for(payload6.len());
            let (words, _) = one_cmsg(libc::SOL_IPV6, libc::IPV6_ORIGDSTADDR, len6, &payload6);
            assert_eq!(
                scan_orig_dst(cmsg_bytes(&words), len6),
                OrigDstScan::Found(SocketAddr::new(IpAddr::V6(ip6), 53))
            );
        }

        /// A valid unknown control message before the target is skipped at
        /// its aligned boundary, not mistaken for the original destination.
        #[test]
        fn scan_orig_dst_skips_unknown_cmsg_then_finds_target() {
            let mut words = vec![0u64; 12];
            let hdr_size = mem::size_of::<libc::cmsghdr>();
            // hdr+1 is deliberately unaligned: skipping must round up to the
            // next CMSG boundary before the target header can be found.
            let off = put_cmsg(
                &mut words,
                0,
                libc::SOL_IP,
                libc::IP_PKTINFO,
                hdr_size + 1,
                &[0x5a],
            );
            let payload = sockaddr_in6_payload(
                libc::AF_INET6 as _,
                "2001:db8::5353".parse().unwrap(),
                5353,
                0,
                0,
            );
            let len = cmsg_len_for(payload.len());
            let end = put_cmsg(
                &mut words,
                off,
                libc::SOL_IPV6,
                libc::IPV6_ORIGDSTADDR,
                len,
                &payload,
            );
            assert_eq!(
                scan_orig_dst(cmsg_bytes(&words), end),
                OrigDstScan::Found("[2001:db8::5353]:5353".parse().unwrap())
            );
        }

        /// Malformed or mismatched control data fails closed. In particular
        /// the payload bound is checked against the bytes remaining after
        /// this message's offset, not against the whole control buffer.
        #[test]
        fn scan_orig_dst_rejects_malformed_and_mismatched() {
            let payload4 = sockaddr_in_payload(libc::AF_INET as _, [203, 0, 113, 9], 53);
            let good_len = cmsg_len_for(payload4.len());

            // Right level/type but a non-IPv4 payload family.
            let bad = sockaddr_in_payload(libc::AF_INET6 as _, [203, 0, 113, 9], 53);
            let (words, end) = one_cmsg(libc::SOL_IP, libc::IP_ORIGDSTADDR, good_len, &bad);
            assert_eq!(
                scan_orig_dst(cmsg_bytes(&words), end),
                OrigDstScan::Rejected(EndpointReject::WrongFamily)
            );

            // cmsg_len too small to hold a sockaddr_in.
            let (words, end) =
                one_cmsg(libc::SOL_IP, libc::IP_ORIGDSTADDR, good_len - 4, &payload4);
            assert_eq!(
                scan_orig_dst(cmsg_bytes(&words), end),
                OrigDstScan::Rejected(EndpointReject::Truncated)
            );

            // A different ancillary type is skipped, not misread.
            let (words, end) = one_cmsg(libc::SOL_IP, libc::IP_PKTINFO, good_len, &payload4);
            assert_eq!(scan_orig_dst(cmsg_bytes(&words), end), OrigDstScan::Missing);

            // controllen shorter than one cmsghdr finds nothing.
            let (words, _) = one_cmsg(libc::SOL_IP, libc::IP_ORIGDSTADDR, good_len, &payload4);
            assert_eq!(
                scan_orig_dst(cmsg_bytes(&words), mem::size_of::<libc::cmsghdr>() - 1),
                OrigDstScan::Missing
            );

            // A valid first message followed by a second whose payload runs
            // beyond controllen is rejected at the current offset boundary.
            let mut words = vec![0u64; 8];
            let hdr_size = mem::size_of::<libc::cmsghdr>();
            let off = put_cmsg(&mut words, 0, libc::SOL_IP, libc::IP_PKTINFO, hdr_size, &[]);
            put_cmsg(
                &mut words,
                off,
                libc::SOL_IP,
                libc::IP_ORIGDSTADDR,
                good_len,
                &payload4,
            );
            let short_end = off + hdr_size + 2;
            assert_eq!(
                scan_orig_dst(cmsg_bytes(&words), short_end),
                OrigDstScan::Rejected(EndpointReject::Truncated)
            );
        }

        /// Scoped, link-local, and IPv4-mapped IPv6 control data is rejected
        /// before a zone-less `SocketAddr` can enter a flow key.
        #[test]
        fn scan_orig_dst_rejects_unsupported_ipv6_shapes() {
            for (ip, scope, want) in [
                ("2001:db8::53", 2, EndpointReject::ScopedV6),
                ("fe80::53", 0, EndpointReject::LinkLocalV6),
                ("::ffff:203.0.113.9", 0, EndpointReject::MappedV6),
            ] {
                let ip: Ipv6Addr = ip.parse().unwrap();
                let payload = sockaddr_in6_payload(libc::AF_INET6 as _, ip, 53, 0, scope);
                let len = cmsg_len_for(payload.len());
                let (words, end) = one_cmsg(libc::SOL_IPV6, libc::IPV6_ORIGDSTADDR, len, &payload);
                assert_eq!(
                    scan_orig_dst(cmsg_bytes(&words), end),
                    OrigDstScan::Rejected(want),
                    "ip={ip} scope={scope}"
                );
            }
        }

        fn storage_with(bytes: &[u8]) -> (libc::sockaddr_storage, libc::socklen_t) {
            let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    (&mut storage as *mut libc::sockaddr_storage).cast::<u8>(),
                    bytes.len(),
                );
            }
            (storage, bytes.len() as libc::socklen_t)
        }

        /// `msg_name` decoding is dual-family and rejects short/scoped or
        /// otherwise unsupported v6 source addresses.
        #[test]
        fn sockaddr_to_addr_parses_both_families_and_rejects_bad_v6() {
            let p4 = sockaddr_in_payload(libc::AF_INET as _, [192, 0, 2, 7], 41234);
            let (storage, len) = storage_with(&p4);
            assert_eq!(sockaddr_to_addr(&storage, len), Ok(v4(192, 0, 2, 7, 41234)));

            let ip6: Ipv6Addr = "2001:db8::7".parse().unwrap();
            let p6 = sockaddr_in6_payload(libc::AF_INET6 as _, ip6, 41234, 0, 0);
            let (storage, len) = storage_with(&p6);
            assert_eq!(
                sockaddr_to_addr(&storage, len),
                Ok(SocketAddr::new(IpAddr::V6(ip6), 41234))
            );

            let (storage, len) = storage_with(&p6[..p6.len() - 1]);
            assert_eq!(
                sockaddr_to_addr(&storage, len),
                Err(EndpointReject::Truncated)
            );

            let scoped = sockaddr_in6_payload(libc::AF_INET6 as _, ip6, 41234, 0, 3);
            let (storage, len) = storage_with(&scoped);
            assert_eq!(
                sockaddr_to_addr(&storage, len),
                Err(EndpointReject::ScopedV6)
            );
        }

        /// The flow table is family-neutral: distinct v6 destinations are
        /// isolated, a repeated v6 tuple folds, and v4/v6 tuples share the
        /// same configured flow cap rather than doubling it.
        #[tokio::test]
        async fn v6_flow_keys_and_shared_cap() {
            let tunnel = mk_tunnel(Some(RecordingProxy::new(false)));
            let client6 = v6(0x2001, 0xdb8, 0, 7, 41234);
            let dst6 = v6(0x2001, 0xdb8, 0, 53, 53);
            let other6 = v6(0x2001, 0xdb8, 0, 54, 53);
            let (mut d, _rx) = dispatch_with(0);
            assert!(d.dispatch(&tunnel, b"a".to_vec(), client6, dst6));
            assert!(d.dispatch(&tunnel, b"b".to_vec(), client6, dst6));
            assert!(d.dispatch(&tunnel, b"c".to_vec(), client6, other6));
            assert_eq!(d.flows.len(), 2);

            let (mut capped, _rx) = dispatch_with(1);
            assert!(capped.dispatch(&tunnel, b"a".to_vec(), CLIENT, ORIG_DST));
            assert!(
                !capped.dispatch(&tunnel, b"b".to_vec(), client6, dst6),
                "the v6 tuple must charge against the same cap as v4"
            );
        }

        /// Every cross-family combination is rejected before the shared
        /// flow table; only native v4↔v4 and v6↔v6 tuples pass.
        #[test]
        fn ingress_family_consistent_rejects_mixed_families() {
            let c4 = v4(192, 0, 2, 7, 41234);
            let d4 = v4(203, 0, 113, 9, 53);
            let c6 = v6(0x2001, 0xdb8, 0, 7, 41234);
            let d6 = v6(0x2001, 0xdb8, 0, 53, 53);
            assert!(ingress_family_consistent(true, c4, d4));
            assert!(ingress_family_consistent(false, c6, d6));
            for (ingress_is_v4, client, dst) in [
                (true, c6, d6),
                (true, c4, d6),
                (true, c6, d4),
                (false, c4, d4),
                (false, c6, d4),
                (false, c4, d6),
            ] {
                assert!(
                    !ingress_family_consistent(ingress_is_v4, client, dst),
                    "ingress_is_v4={ingress_is_v4} client={client} dst={dst}"
                );
            }
        }

        /// The absolute-deadline backoff keeps growing even if the select
        /// sleep is cancelled by sibling ingress traffic; only a successful
        /// receive resets it.
        #[test]
        fn ingress_backoff_state_survives_cancelled_sleep() {
            let err = io::Error::other("socket pressure");
            let now = Instant::now();
            let mut backoff = IngressBackoff::new();
            assert!(backoff.failed(&err, now));
            let first = backoff.waiting_until(now).unwrap();
            assert!(backoff
                .waiting_until(now + Duration::from_millis(1))
                .is_some());
            assert!(backoff.failed(&err, now + Duration::from_millis(2)));
            assert!(backoff.waiting_until(now).unwrap() > first);
            backoff.succeeded();
            assert!(backoff.failed(&err, now));
            assert_eq!(
                backoff.waiting_until(now).unwrap() - now,
                Duration::from_millis(10)
            );
        }

        /// The recovered-destination sanity filter: plausible LAN targets
        /// pass; self-target, port 0, and non-unicast addresses are rejected.
        #[test]
        fn is_safe_orig_dst_filters() {
            let local = "127.0.0.1:7895".parse::<SocketAddr>().unwrap();
            let wild = "0.0.0.0:7895".parse::<SocketAddr>().unwrap();
            let ok = "203.0.113.9:443".parse::<SocketAddr>().unwrap();
            let none: Option<&std::collections::HashSet<IpAddr>> = None;
            assert!(is_safe_orig_dst(ok, local, none));
            assert!(is_safe_orig_dst(ok, wild, none));
            // Self-target: exact endpoint, and — without an address
            // snapshot — any same-port dst on wildcard (conservative).
            assert!(!is_safe_orig_dst(local, local, none));
            assert!(!is_safe_orig_dst(
                "203.0.113.9:7895".parse().unwrap(),
                wild,
                none
            ));
            // With the interface snapshot, same-port self-target means a
            // LOCAL address at the listener port — a remote service that
            // merely shares the port number now passes.
            let addrs: std::collections::HashSet<IpAddr> = ["192.0.2.1".parse::<IpAddr>().unwrap()]
                .into_iter()
                .collect();
            let set = Some(&addrs);
            assert!(!is_safe_orig_dst(
                "192.0.2.1:7895".parse().unwrap(),
                wild,
                set
            ));
            assert!(is_safe_orig_dst(
                "198.51.100.7:7895".parse().unwrap(),
                wild,
                set
            ));
            // Different-port dst on a specific bind is NOT self (but this
            // particular dst is loopback, so still filtered overall).
            assert!(!is_safe_orig_dst(
                "127.0.0.1:80".parse().unwrap(),
                local,
                none
            ));
            // Port 0 / unspecified / multicast / broadcast.
            for bad in [
                "203.0.113.9:0",
                "0.0.0.0:53",
                "224.0.0.1:53",
                "255.255.255.255:53",
            ] {
                assert!(!is_safe_orig_dst(bad.parse().unwrap(), wild, none), "{bad}");
            }
            assert!(!is_safe_orig_dst("[::1]:53".parse().unwrap(), wild, none));
            assert!(!is_safe_orig_dst(
                "[ff00::1]:53".parse().unwrap(),
                wild,
                none
            ));
            assert!(!is_safe_orig_dst("[::]:53".parse().unwrap(), wild, none));
            let wild6 = "[::]:7895".parse::<SocketAddr>().unwrap();
            assert!(!is_safe_orig_dst(
                "[2001:db8::1]:7895".parse().unwrap(),
                wild6,
                none
            ));
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) use linux::{bind_transparent, run_udp, UdpIngresses};

#[cfg(test)]
mod tests {
    use super::flow;
    use async_trait::async_trait;
    use meowz_common::adapter::ProxyAdapter;
    use meowz_common::error::Result as MeowZResult;
    use meowz_common::{
        AdapterType, DelayHistory, DnsMode, MeowZError, Metadata, Proxy, ProxyConn, ProxyHealth,
        ProxyPacketConn, TunnelMode,
    };
    use meowz_tunnel::Tunnel;
    use smol_str::SmolStr;
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::{mpsc, Notify};

    /// `(payload, addr)` pairs a conn has seen via `write_packet`.
    type WriteLog = Arc<Mutex<Vec<(Vec<u8>, SocketAddr)>>>;

    /// Shared, observable state of one `dial_udp` product — the test holds
    /// this handle to push scripted replies and inspect writes/close.
    pub(super) struct ConnHandle {
        writes: WriteLog,
        wrote: Arc<Notify>,
        closed: Arc<AtomicBool>,
        reply_tx: mpsc::Sender<Vec<u8>>,
    }

    /// Optional stalls on a produced conn: `write` parks `write_packet`
    /// (a stalled upstream), `fail_read` fails `read_packet` (a dead
    /// reply reader) — both wait on `Notify`s the test fires at will.
    #[derive(Default, Clone)]
    pub(super) struct ConnGates {
        write: Option<Arc<Notify>>,
        fail_read: Option<Arc<Notify>>,
    }

    struct RecordingConn {
        writes: WriteLog,
        wrote: Arc<Notify>,
        closed: Arc<AtomicBool>,
        replies: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
        gates: ConnGates,
    }

    #[async_trait]
    impl ProxyPacketConn for RecordingConn {
        async fn read_packet(&self, buf: &mut [u8]) -> MeowZResult<(usize, SocketAddr)> {
            let recv = async {
                let mut rx = self.replies.lock().await;
                match rx.recv().await {
                    Some(data) => {
                        let n = data.len().min(buf.len());
                        buf[..n].copy_from_slice(&data[..n]);
                        Ok((n, "0.0.0.0:0".parse().unwrap()))
                    }
                    // The test stopped scripting replies — park until the
                    // flow aborts this reader, never spin into an error storm.
                    None => std::future::pending().await,
                }
            };
            match &self.gates.fail_read {
                None => recv.await,
                Some(gate) => tokio::select! {
                    v = recv => v,
                    () = gate.notified() => Err(MeowZError::Proxy("injected read failure".into())),
                },
            }
        }
        async fn write_packet(&self, buf: &[u8], addr: &SocketAddr) -> MeowZResult<usize> {
            self.writes.lock().unwrap().push((buf.to_vec(), *addr));
            self.wrote.notify_one();
            if let Some(gate) = &self.gates.write {
                gate.notified().await;
            }
            Ok(buf.len())
        }
        fn local_addr(&self) -> MeowZResult<SocketAddr> {
            Ok("0.0.0.0:0".parse().unwrap())
        }
        fn close(&self) -> MeowZResult<()> {
            self.closed.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    /// UDP-capable adapter handing out `RecordingConn`s; `dial_udp` records
    /// every attempt so tests can assert zero-dial on REJECT/error paths.
    pub(super) struct RecordingProxy {
        dials: AtomicUsize,
        conns: Mutex<Vec<ConnHandle>>,
        /// `remote_address()` of every `dial_udp` metadata — lets tests pin
        /// the host the outbound actually saw (fake-IP rewrite check).
        meta_log: Mutex<Vec<String>>,
        local_origin_log: Mutex<Vec<bool>>,
        health: ProxyHealth,
        fail_dial: bool,
        gates: ConnGates,
    }

    impl RecordingProxy {
        pub(super) fn new(fail_dial: bool) -> Arc<Self> {
            Self::build(fail_dial, ConnGates::default())
        }

        /// Same as [`Self::new`] but produced conns honour `gates`.
        pub(super) fn new_gated(fail_dial: bool, gates: ConnGates) -> Arc<Self> {
            Self::build(fail_dial, gates)
        }

        fn build(fail_dial: bool, gates: ConnGates) -> Arc<Self> {
            Arc::new(Self {
                dials: AtomicUsize::new(0),
                conns: Mutex::new(Vec::new()),
                meta_log: Mutex::new(Vec::new()),
                local_origin_log: Mutex::new(Vec::new()),
                health: ProxyHealth::new(),
                fail_dial,
                gates,
            })
        }

        #[cfg(any(target_os = "linux", target_os = "android"))]
        pub(super) fn dial_count(&self) -> usize {
            self.dials.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl ProxyAdapter for RecordingProxy {
        fn name(&self) -> &str {
            "recording"
        }
        fn adapter_type(&self) -> AdapterType {
            AdapterType::Direct
        }
        fn addr(&self) -> &str {
            ""
        }
        fn support_udp(&self) -> bool {
            true
        }
        async fn dial_tcp(&self, _metadata: &Metadata) -> MeowZResult<Box<dyn ProxyConn>> {
            Err(MeowZError::NotSupported("recording: tcp".into()))
        }
        async fn dial_udp(&self, metadata: &Metadata) -> MeowZResult<Box<dyn ProxyPacketConn>> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            self.meta_log
                .lock()
                .unwrap()
                .push(metadata.remote_address().to_string());
            self.local_origin_log
                .lock()
                .unwrap()
                .push(metadata.local_origin);
            if self.fail_dial {
                return Err(MeowZError::NotSupported("recording: udp".into()));
            }
            let (reply_tx, replies) = mpsc::channel(8);
            let conn = ConnHandle {
                writes: Arc::new(Mutex::new(Vec::new())),
                wrote: Arc::new(Notify::new()),
                closed: Arc::new(AtomicBool::new(false)),
                reply_tx,
            };
            let packet_conn = RecordingConn {
                writes: Arc::clone(&conn.writes),
                wrote: Arc::clone(&conn.wrote),
                closed: Arc::clone(&conn.closed),
                replies: tokio::sync::Mutex::new(replies),
                gates: self.gates.clone(),
            };
            self.conns.lock().unwrap().push(conn);
            Ok(Box::new(packet_conn))
        }
        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    impl Proxy for RecordingProxy {
        fn alive(&self) -> bool {
            true
        }
        fn alive_for_url(&self, _url: &str) -> bool {
            true
        }
        fn last_delay(&self) -> u16 {
            0
        }
        fn last_delay_for_url(&self, _url: &str) -> u16 {
            0
        }
        fn delay_history(&self) -> Vec<DelayHistory> {
            Vec::new()
        }
    }

    pub(super) fn mk_tunnel(proxy: Option<Arc<RecordingProxy>>) -> Tunnel {
        let resolver = Arc::new(meowz_dns::Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            meowz_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new(resolver);
        if let Some(p) = proxy {
            tunnel.set_mode(TunnelMode::Global);
            let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
            proxies.insert("GLOBAL".into(), p as Arc<dyn Proxy>);
            let res = meowz_config::rebuild_from_raw(&Default::default()).unwrap();
            tunnel.update_proxies(proxies, res.dialer_registry);
            tunnel.update_rules(vec![Box::new(meowz_rules::final_rule::FinalRule::new(
                "GLOBAL",
            ))]);
        }
        tunnel
    }

    fn ctx(timeout_secs: u64) -> flow::FlowCtx {
        flow::FlowCtx {
            client: CLIENT,
            orig_dst: ORIG_DST,
            udp_timeout: Duration::from_secs(timeout_secs),
            in_name: "tproxy".into(),
            in_port: 7894,
            local_origin: false,
            route_override: None,
            sniffer: None,
        }
    }

    pub(super) const CLIENT: SocketAddr = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7)),
        41234,
    );
    pub(super) const ORIG_DST: SocketAddr = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 9)),
        53,
    );

    #[tokio::test]
    async fn quic_initial_routes_by_domain_and_replays_original_datagram() {
        let text: String = include_str!("../sniffer/fixtures/rfc9001-client.hex")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let packet: Vec<u8> = text
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect();
        let domain_proxy = RecordingProxy::new(false);
        let fallback = RecordingProxy::new(false);
        let tunnel = mk_tunnel(None);
        tunnel.set_mode(TunnelMode::Rule);
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("DOMAIN".into(), Arc::clone(&domain_proxy) as Arc<dyn Proxy>);
        proxies.insert("FALLBACK".into(), Arc::clone(&fallback) as Arc<dyn Proxy>);
        let res = meowz_config::rebuild_from_raw(&Default::default()).unwrap();
        tunnel.update_proxies(proxies, res.dialer_registry);
        tunnel.update_rules(vec![
            Box::new(meowz_rules::domain::DomainRule::new(
                "example.com",
                "DOMAIN",
            )),
            Box::new(meowz_rules::final_rule::FinalRule::new("FALLBACK")),
        ]);
        let mut flow_ctx = ctx(60);
        flow_ctx.orig_dst.set_port(443);
        flow_ctx.sniffer = Some(Arc::new(crate::sniffer::SnifferRuntime::new(
            meowz_common::sniffer::SnifferConfig {
                enable: true,
                quic_ports: vec![443],
                ..Default::default()
            },
        )));
        let (tx, rx) = mpsc::channel(flow::FLOW_QUEUE);
        let (reply_tx, _reply_rx) = mpsc::channel(8);
        let queued = Arc::new(AtomicUsize::new(packet.len()));
        tx.send(packet.clone()).await.unwrap();
        let t = tokio::spawn(flow::relay_udp_flow(
            tunnel.clone(),
            rx,
            Arc::clone(&queued),
            reply_tx,
            flow_ctx,
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let writes = domain_proxy
                    .conns
                    .lock()
                    .unwrap()
                    .first()
                    .map(|c| c.writes.lock().unwrap().clone())
                    .unwrap_or_default();
                if !writes.is_empty() {
                    assert_eq!(
                        writes,
                        vec![(packet.clone(), SocketAddr::new(ORIG_DST.ip(), 443))]
                    );
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("QUIC did not route by domain");
        assert_eq!(fallback.dials.load(Ordering::SeqCst), 0);
        assert_eq!(queued.load(Ordering::SeqCst), 0);
        drop(tx);
        t.await.unwrap().unwrap();

        // A different tuple to the same address with no name must not
        // inherit the preceding flow's sniffed hostname.
        let mut opaque_ctx = ctx(60);
        opaque_ctx.orig_dst.set_port(443);
        opaque_ctx.client.set_port(CLIENT.port() + 1);
        opaque_ctx.sniffer = Some(Arc::new(crate::sniffer::SnifferRuntime::new(
            meowz_common::sniffer::SnifferConfig {
                enable: true,
                quic_ports: vec![443],
                ..Default::default()
            },
        )));
        let opaque = b"not a QUIC Initial".to_vec();
        let (tx, rx) = mpsc::channel(flow::FLOW_QUEUE);
        let (reply_tx, _reply_rx) = mpsc::channel(8);
        let queued = Arc::new(AtomicUsize::new(opaque.len()));
        tx.send(opaque.clone()).await.unwrap();
        let t = tokio::spawn(flow::relay_udp_flow(
            tunnel,
            rx,
            Arc::clone(&queued),
            reply_tx,
            opaque_ctx,
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let writes = fallback
                    .conns
                    .lock()
                    .unwrap()
                    .first()
                    .map(|c| c.writes.lock().unwrap().clone())
                    .unwrap_or_default();
                if !writes.is_empty() {
                    assert_eq!(
                        writes,
                        vec![(opaque.clone(), SocketAddr::new(ORIG_DST.ip(), 443))]
                    );
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("opaque flow did not take fallback");
        assert_eq!(domain_proxy.dials.load(Ordering::SeqCst), 1);
        assert_eq!(queued.load(Ordering::SeqCst), 0);
        drop(tx);
        t.await.unwrap().unwrap();
    }

    /// Both directions flow through one `dial_udp`, replies carry the
    /// original-destination identity, and dropping the queue shuts the
    /// whole flow down (conn closed, reader task gone).
    #[tokio::test]
    async fn flow_relays_both_directions_and_closes_clean() {
        let proxy = RecordingProxy::new(false);
        let tunnel = mk_tunnel(Some(Arc::clone(&proxy)));
        let (flow_tx, flow_rx) = mpsc::channel::<Vec<u8>>(flow::FLOW_QUEUE);
        let (reply_tx, mut reply_rx) = mpsc::channel::<flow::ReplyMsg>(8);
        let queued = Arc::new(AtomicUsize::new(0));

        let task = tokio::spawn(flow::relay_udp_flow(
            tunnel,
            flow_rx,
            Arc::clone(&queued),
            reply_tx,
            ctx(60),
        ));

        // Client → upstream: one datagram must reach write_packet at the
        // original destination, and queued_bytes must drain to zero.
        // `queued` mirrors the FlowDispatch accounting contract: enqueue
        // adds len, dequeue subtracts it.
        queued.fetch_add(5, Ordering::SeqCst);
        flow_tx.send(b"hello".to_vec()).await.unwrap();
        let conn = loop {
            if let Some(c) = proxy.conns.lock().unwrap().first() {
                break ConnHandle {
                    writes: Arc::clone(&c.writes),
                    wrote: Arc::clone(&c.wrote),
                    closed: Arc::clone(&c.closed),
                    reply_tx: c.reply_tx.clone(),
                };
            }
            tokio::time::timeout(Duration::from_secs(2), tokio::task::yield_now())
                .await
                .expect("dial_udp never ran");
        };
        tokio::time::timeout(Duration::from_secs(2), conn.wrote.notified())
            .await
            .expect("write_packet never saw the datagram");
        {
            let writes = conn.writes.lock().unwrap();
            assert_eq!(writes.len(), 1);
            assert_eq!(writes[0].0, b"hello");
            assert_eq!(writes[0].1, ORIG_DST);
        }
        assert_eq!(queued.load(Ordering::SeqCst), 0);

        // Upstream → client: the reply rides reply_tx with the ORIGINAL
        // destination — the dispatcher, not the flow, decides how that
        // identity materialises on the wire.
        conn.reply_tx.send(b"world".to_vec()).await.unwrap();
        let (data, src, dst, epoch) = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .expect("reply never arrived")
            .expect("reply channel closed");
        assert!(epoch.is_none());
        assert_eq!(data, b"world");
        assert_eq!(src, ORIG_DST);
        assert_eq!(dst, CLIENT);

        // Listener teardown = flow queue closed → flow exits Ok and the
        // outbound session is closed, not leaked.
        drop(flow_tx);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("flow did not exit")
            .expect("flow task panicked")
            .expect("flow returned error");
        assert!(conn.closed.load(Ordering::SeqCst));
    }

    /// Fake-IP original destination: `pre_handle_metadata` must reverse the
    /// fake IP back to its hostname for rule matching/dialing and resolve a
    /// real `dst_ip` for the outbound, while the flow key and the reply
    /// identity stay the fake IP — the client sees responses sourced from
    /// the exact address it sent to.
    #[tokio::test]
    async fn flow_fake_ip_dst_rewrites_and_keeps_reply_identity() {
        // Deterministic resolution: the hosts trie answers "example.com"
        // with a real IP instead of exercising the upstream DNS path.
        let real_ip: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let mut hosts = meowz_trie::DomainTrie::new();
        hosts.insert(
            "example.com",
            meowz_dns::HostEntry::Addresses(vec![real_ip]),
        );
        let pool = Arc::new(
            meowz_dns::fakeip::Pool::new(
                "198.18.0.0/16".parse().unwrap(),
                Arc::new(meowz_dns::fakeip::MemoryStore::new(1024)),
            )
            .unwrap(),
        );
        let fake_ip = pool.lookup("example.com");
        let mut resolver =
            meowz_dns::Resolver::new(vec![], vec![], DnsMode::FakeIp, hosts, true, true);
        resolver.set_fakeip_v4(pool);
        let tunnel = Tunnel::new(Arc::new(resolver));

        let proxy = RecordingProxy::new(false);
        tunnel.set_mode(TunnelMode::Global);
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("GLOBAL".into(), Arc::clone(&proxy) as Arc<dyn Proxy>);
        let res = meowz_config::rebuild_from_raw(&Default::default()).unwrap();
        tunnel.update_proxies(proxies, res.dialer_registry);
        tunnel.update_rules(vec![Box::new(meowz_rules::final_rule::FinalRule::new(
            "GLOBAL",
        ))]);

        let fake_dst = SocketAddr::new(fake_ip, 443);
        let (flow_tx, flow_rx) = mpsc::channel::<Vec<u8>>(flow::FLOW_QUEUE);
        let (reply_tx, mut reply_rx) = mpsc::channel::<flow::ReplyMsg>(8);
        let queued = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(flow::relay_udp_flow(
            tunnel,
            flow_rx,
            Arc::clone(&queued),
            reply_tx,
            flow::FlowCtx {
                client: CLIENT,
                orig_dst: fake_dst,
                udp_timeout: Duration::from_secs(60),
                in_name: "tproxy-fake".into(),
                in_port: 7895,
                local_origin: false,
                route_override: None,
                sniffer: None,
            },
        ));

        // The outbound must see the recovered hostname and dial the REAL
        // resolved address — never the fake IP itself.
        queued.fetch_add(5, Ordering::SeqCst);
        flow_tx.send(b"hello".to_vec()).await.unwrap();
        let conn = loop {
            if let Some(c) = proxy.conns.lock().unwrap().first() {
                break ConnHandle {
                    writes: Arc::clone(&c.writes),
                    wrote: Arc::clone(&c.wrote),
                    closed: Arc::clone(&c.closed),
                    reply_tx: c.reply_tx.clone(),
                };
            }
            tokio::time::timeout(Duration::from_secs(2), tokio::task::yield_now())
                .await
                .expect("dial_udp never ran");
        };
        tokio::time::timeout(Duration::from_secs(2), conn.wrote.notified())
            .await
            .expect("write_packet never saw the datagram");
        assert_eq!(proxy.meta_log.lock().unwrap()[0], "example.com:443");
        {
            let writes = conn.writes.lock().unwrap();
            assert_eq!(writes.len(), 1);
            assert_eq!(writes[0].1, SocketAddr::new(real_ip, 443));
        }

        // The reply keeps the FAKE-IP identity — that's the whole point of
        // keying flows on orig_dst: the client believes it talks to the
        // address it originally sent to.
        conn.reply_tx.send(b"world".to_vec()).await.unwrap();
        let (data, src, dst, epoch) = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .expect("reply never arrived")
            .expect("reply channel closed");
        assert!(epoch.is_none());
        assert_eq!(data, b"world");
        assert_eq!(src, fake_dst);
        assert_eq!(dst, CLIENT);

        drop(flow_tx);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("flow did not exit")
            .expect("flow task panicked")
            .expect("flow returned error");
        assert!(conn.closed.load(Ordering::SeqCst));
    }

    /// The fake-IP identity contract is family-neutral: a fake AAAA is
    /// resolved back to its hostname/real v6 address for the outbound,
    /// while the client-facing reply source remains the original fake v6
    /// endpoint.
    #[tokio::test]
    async fn flow_fake_ip_v6_dst_rewrites_and_keeps_reply_identity() {
        let real_ip: std::net::IpAddr = "2001:db8::7".parse().unwrap();
        let mut hosts = meowz_trie::DomainTrie::new();
        hosts.insert(
            "example.com",
            meowz_dns::HostEntry::Addresses(vec![real_ip]),
        );
        let pool = Arc::new(
            meowz_dns::fakeip::Pool::new(
                "fc00::/64".parse().unwrap(),
                Arc::new(meowz_dns::fakeip::MemoryStore::new(1024)),
            )
            .unwrap(),
        );
        let fake_ip = pool.lookup("example.com");
        assert!(fake_ip.is_ipv6(), "fc00::/64 must allocate a v6 fake");
        let mut resolver =
            meowz_dns::Resolver::new(vec![], vec![], DnsMode::FakeIp, hosts, true, true);
        resolver.set_fakeip_v6(pool);
        let tunnel = Tunnel::new(Arc::new(resolver));

        let proxy = RecordingProxy::new(false);
        tunnel.set_mode(TunnelMode::Global);
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("GLOBAL".into(), Arc::clone(&proxy) as Arc<dyn Proxy>);
        let res = meowz_config::rebuild_from_raw(&Default::default()).unwrap();
        tunnel.update_proxies(proxies, res.dialer_registry);
        tunnel.update_rules(vec![Box::new(meowz_rules::final_rule::FinalRule::new(
            "GLOBAL",
        ))]);

        let client: SocketAddr = "[2001:db8:1::7]:41234".parse().unwrap();
        let fake_dst = SocketAddr::new(fake_ip, 443);
        let (flow_tx, flow_rx) = mpsc::channel::<Vec<u8>>(flow::FLOW_QUEUE);
        let (reply_tx, mut reply_rx) = mpsc::channel::<flow::ReplyMsg>(8);
        let queued = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(flow::relay_udp_flow(
            tunnel,
            flow_rx,
            Arc::clone(&queued),
            reply_tx,
            flow::FlowCtx {
                client,
                orig_dst: fake_dst,
                udp_timeout: Duration::from_secs(60),
                in_name: "tproxy-fake6".into(),
                in_port: 7895,
                local_origin: false,
                route_override: None,
                sniffer: None,
            },
        ));

        queued.fetch_add(5, Ordering::SeqCst);
        flow_tx.send(b"hello6".to_vec()).await.unwrap();
        let conn = loop {
            if let Some(c) = proxy.conns.lock().unwrap().first() {
                break ConnHandle {
                    writes: Arc::clone(&c.writes),
                    wrote: Arc::clone(&c.wrote),
                    closed: Arc::clone(&c.closed),
                    reply_tx: c.reply_tx.clone(),
                };
            }
            tokio::time::timeout(Duration::from_secs(2), tokio::task::yield_now())
                .await
                .expect("dial_udp never ran");
        };
        tokio::time::timeout(Duration::from_secs(2), conn.wrote.notified())
            .await
            .expect("write_packet never saw the datagram");
        assert_eq!(proxy.meta_log.lock().unwrap()[0], "example.com:443");
        {
            let writes = conn.writes.lock().unwrap();
            assert_eq!(writes.len(), 1);
            assert_eq!(writes[0].1, SocketAddr::new(real_ip, 443));
        }

        conn.reply_tx.send(b"world6".to_vec()).await.unwrap();
        let (data, src, dst, epoch) = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .expect("reply never arrived")
            .expect("reply channel closed");
        assert!(epoch.is_none());
        assert_eq!(data, b"world6");
        assert_eq!(src, fake_dst);
        assert_eq!(dst, client);

        drop(flow_tx);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("flow did not exit")
            .expect("flow task panicked")
            .expect("flow returned error");
        assert!(conn.closed.load(Ordering::SeqCst));
    }

    /// A `REJECT` verdict must route to the REJECT-named adapter — never a
    /// silent DIRECT fallback (the issue's hard requirement). The map key
    /// is what `resolve_proxy_flow` looks up, so the recording stub stands in
    /// for the real reject adapter; a DIRECT fallback leaves the dial
    /// counter at zero, while the reject path dials it exactly once and
    /// then parks on the drop conn until idle eviction.
    #[tokio::test(start_paused = true)]
    async fn flow_reject_verdict_dials_reject_adapter() {
        let proxy = RecordingProxy::new(false);
        let tunnel = mk_tunnel(None);
        tunnel.set_mode(TunnelMode::Rule);
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("REJECT".into(), Arc::clone(&proxy) as Arc<dyn Proxy>);
        let res = meowz_config::rebuild_from_raw(&Default::default()).unwrap();
        tunnel.update_proxies(proxies, res.dialer_registry);
        tunnel.update_rules(vec![Box::new(meowz_rules::final_rule::FinalRule::new(
            "REJECT",
        ))]);
        let (_flow_tx, flow_rx) = mpsc::channel::<Vec<u8>>(flow::FLOW_QUEUE);
        let (reply_tx, _reply_rx) = mpsc::channel::<flow::ReplyMsg>(8);

        // Idle eviction under the paused clock ends the flow quickly.
        flow::relay_udp_flow(
            tunnel,
            flow_rx,
            Arc::new(AtomicUsize::new(0)),
            reply_tx,
            ctx(30),
        )
        .await
        .expect("rejected flow must exit cleanly");
        assert_eq!(proxy.dials.load(Ordering::SeqCst), 1);
    }

    /// A UDP-incapable outbound (dial_udp error) kills the flow — packets
    /// are dropped, never diverted to DIRECT.
    #[tokio::test]
    async fn flow_unsupported_outbound_dies() {
        let proxy = RecordingProxy::new(true);
        let tunnel = mk_tunnel(Some(Arc::clone(&proxy)));
        let (_flow_tx, flow_rx) = mpsc::channel::<Vec<u8>>(flow::FLOW_QUEUE);
        let (reply_tx, _reply_rx) = mpsc::channel::<flow::ReplyMsg>(8);

        let err = flow::relay_udp_flow(
            tunnel,
            flow_rx,
            Arc::new(AtomicUsize::new(0)),
            reply_tx,
            ctx(60),
        )
        .await
        .expect_err("unsupported udp must error, not fall back");
        assert!(err.contains("dial_udp"));
    }

    /// Idle timeout evicts the flow — `start_paused` advances the clock
    /// without real waiting.
    #[tokio::test(start_paused = true)]
    async fn flow_idle_timeout_evicts() {
        let proxy = RecordingProxy::new(false);
        let tunnel = mk_tunnel(Some(Arc::clone(&proxy)));
        let (_flow_tx, flow_rx) = mpsc::channel::<Vec<u8>>(flow::FLOW_QUEUE);
        let (reply_tx, _reply_rx) = mpsc::channel::<flow::ReplyMsg>(8);

        flow::relay_udp_flow(
            tunnel,
            flow_rx,
            Arc::new(AtomicUsize::new(0)),
            reply_tx,
            ctx(30),
        )
        .await
        .expect("idle eviction is a clean exit");
    }

    /// PR #900 review: a `write_packet` that never completes must not park
    /// the flow's termination signals — an outbound-session flush ends the
    /// flow immediately and closes the conn.
    #[tokio::test(start_paused = true)]
    async fn pending_write_does_not_block_flush() {
        let gate = Arc::new(Notify::new());
        let proxy = RecordingProxy::new_gated(
            false,
            ConnGates {
                write: Some(Arc::clone(&gate)),
                ..Default::default()
            },
        );
        let tunnel = mk_tunnel(Some(Arc::clone(&proxy)));
        let (flow_tx, flow_rx) = mpsc::channel::<Vec<u8>>(flow::FLOW_QUEUE);
        let (reply_tx, _reply_rx) = mpsc::channel::<flow::ReplyMsg>(8);
        let queued = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(flow::relay_udp_flow(
            tunnel.clone(),
            flow_rx,
            Arc::clone(&queued),
            reply_tx,
            ctx(3600),
        ));

        queued.fetch_add(6, Ordering::SeqCst);
        flow_tx.send(b"parked".to_vec()).await.unwrap();
        let conn = loop {
            if let Some(c) = proxy.conns.lock().unwrap().first() {
                break ConnHandle {
                    writes: Arc::clone(&c.writes),
                    wrote: Arc::clone(&c.wrote),
                    closed: Arc::clone(&c.closed),
                    reply_tx: c.reply_tx.clone(),
                };
            }
            tokio::time::timeout(Duration::from_secs(2), tokio::task::yield_now())
                .await
                .expect("dial_udp never ran");
        };
        tokio::time::timeout(Duration::from_secs(2), conn.wrote.notified())
            .await
            .expect("write_packet never entered");

        assert_eq!(tunnel.close_all_udp_sessions(), 1);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("flush did not end the parked-write flow")
            .expect("flow task panicked")
            .expect("flow returned error");
        assert!(conn.closed.load(Ordering::SeqCst));
    }

    /// Same gate, opposite signal: advancing the clock past `udp_timeout`
    /// must evict the flow while `write_packet` is still parked.
    #[tokio::test(start_paused = true)]
    async fn pending_write_does_not_block_idle_eviction() {
        let gate = Arc::new(Notify::new());
        let proxy = RecordingProxy::new_gated(
            false,
            ConnGates {
                write: Some(Arc::clone(&gate)),
                ..Default::default()
            },
        );
        let tunnel = mk_tunnel(Some(Arc::clone(&proxy)));
        let (flow_tx, flow_rx) = mpsc::channel::<Vec<u8>>(flow::FLOW_QUEUE);
        let (reply_tx, _reply_rx) = mpsc::channel::<flow::ReplyMsg>(8);
        let queued = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(flow::relay_udp_flow(
            tunnel,
            flow_rx,
            Arc::clone(&queued),
            reply_tx,
            ctx(30),
        ));

        queued.fetch_add(6, Ordering::SeqCst);
        flow_tx.send(b"parked".to_vec()).await.unwrap();
        let conn = loop {
            if let Some(c) = proxy.conns.lock().unwrap().first() {
                break ConnHandle {
                    writes: Arc::clone(&c.writes),
                    wrote: Arc::clone(&c.wrote),
                    closed: Arc::clone(&c.closed),
                    reply_tx: c.reply_tx.clone(),
                };
            }
            tokio::time::timeout(Duration::from_secs(2), tokio::task::yield_now())
                .await
                .expect("dial_udp never ran");
        };
        tokio::time::timeout(Duration::from_secs(2), conn.wrote.notified())
            .await
            .expect("write_packet never entered");

        // Paused clock auto-advances: idle eviction fires during the parked
        // write; regression (write holds the loop) shows up as the timeout.
        tokio::time::timeout(Duration::from_secs(120), task)
            .await
            .expect("idle eviction did not end the parked-write flow")
            .expect("flow task panicked")
            .expect("flow returned error");
        assert!(conn.closed.load(Ordering::SeqCst));
    }

    /// The `done = &mut reply_task` arm added in this batch: a dead
    /// downstream reader during a parked write must surface immediately
    /// (same error text the `up_rx` `None` arm produces), not on idle.
    #[tokio::test(start_paused = true)]
    async fn pending_write_does_not_block_reader_death() {
        let gate = Arc::new(Notify::new());
        let fail_read = Arc::new(Notify::new());
        let proxy = RecordingProxy::new_gated(
            false,
            ConnGates {
                write: Some(Arc::clone(&gate)),
                fail_read: Some(Arc::clone(&fail_read)),
            },
        );
        let tunnel = mk_tunnel(Some(Arc::clone(&proxy)));
        let (flow_tx, flow_rx) = mpsc::channel::<Vec<u8>>(flow::FLOW_QUEUE);
        let (reply_tx, _reply_rx) = mpsc::channel::<flow::ReplyMsg>(8);
        let queued = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(flow::relay_udp_flow(
            tunnel,
            flow_rx,
            Arc::clone(&queued),
            reply_tx,
            ctx(3600),
        ));

        queued.fetch_add(6, Ordering::SeqCst);
        flow_tx.send(b"parked".to_vec()).await.unwrap();
        let conn = loop {
            if let Some(c) = proxy.conns.lock().unwrap().first() {
                break ConnHandle {
                    writes: Arc::clone(&c.writes),
                    wrote: Arc::clone(&c.wrote),
                    closed: Arc::clone(&c.closed),
                    reply_tx: c.reply_tx.clone(),
                };
            }
            tokio::time::timeout(Duration::from_secs(2), tokio::task::yield_now())
                .await
                .expect("dial_udp never ran");
        };
        tokio::time::timeout(Duration::from_secs(2), conn.wrote.notified())
            .await
            .expect("write_packet never entered");

        fail_read.notify_one();
        let err = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("reader death did not end the parked-write flow")
            .expect("flow task panicked")
            .expect_err("a dead reader must surface as an error");
        assert!(err.contains("downstream read"), "unexpected: {err}");
        assert!(conn.closed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn flow_direct_bypass_skips_main_nameserver_and_dials_restored_fake_ip() {
        struct BypassOwner;

        #[async_trait]
        impl meowz_tunnel::ConnectionOwnerLookup for BypassOwner {
            async fn lookup(
                &self,
                _network: meowz_common::Network,
                _source: SocketAddr,
                _destination: SocketAddr,
            ) -> Option<meowz_common::ProcessInfo> {
                Some(meowz_common::ProcessInfo {
                    name: "com.example.bypass".into(),
                    path: "/app".into(),
                    uid: Some(10042),
                })
            }
        }

        let main_dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let raw = meowz_config::parse_raw_yaml(&format!(
            "ipv6: false\ndns:\n  enable: true\n  enhanced-mode: fake-ip\n  use-system-hosts: false\n  nameserver: ['{}']\n  fake-ip-range: 198.18.0.1/16\n",
            main_dns.local_addr().unwrap()
        ))
        .unwrap();
        let dns_cfg =
            meowz_config::parse_dns_from_raw(&raw, None, &HashMap::new(), None, None, None, None)
                .await
                .unwrap();
        let fake_ip = dns_cfg
            .resolver
            .lookup_ipv4("bypass.example")
            .await
            .unwrap();
        assert!(dns_cfg.resolver.is_fake_ip(fake_ip));

        let tunnel = Tunnel::new_with_connection_owner(
            meowz_dns::server::new_resolver_slot(dns_cfg.resolver),
            Some(Arc::new(BypassOwner)),
        );
        let direct = RecordingProxy::new(false);
        let mut proxies: HashMap<SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert("DIRECT".into(), Arc::clone(&direct) as Arc<dyn Proxy>);
        let res = meowz_config::rebuild_from_raw(&Default::default()).unwrap();
        tunnel.update_proxies(proxies, res.dialer_registry);
        tunnel.update_rules(vec![
            meowz_rules::parse_rule("IP-CIDR,203.0.113.0/24,REJECT", &Default::default()).unwrap(),
            Box::new(meowz_rules::final_rule::FinalRule::new("REJECT")),
        ]);
        tunnel.set_process_lookup_mode(meowz_common::ProcessLookupMode::Off);
        tunnel.set_direct_bypass_predicate(Some(Arc::new(|md| md.uid == Some(10042))));

        let fake_dst = SocketAddr::new(fake_ip, 443);
        let (flow_tx, flow_rx) = mpsc::channel::<Vec<u8>>(flow::FLOW_QUEUE);
        let (reply_tx, mut reply_rx) = mpsc::channel::<flow::ReplyMsg>(8);
        let queued = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(flow::relay_udp_flow(
            tunnel,
            flow_rx,
            Arc::clone(&queued),
            reply_tx,
            flow::FlowCtx {
                local_origin: true,
                client: CLIENT,
                orig_dst: fake_dst,
                udp_timeout: Duration::from_secs(60),
                in_name: "tproxy-bypass".into(),
                in_port: 7895,
                route_override: None,
                sniffer: None,
            },
        ));

        queued.fetch_add(5, Ordering::SeqCst);
        flow_tx.send(b"hello".to_vec()).await.unwrap();
        let conn = loop {
            if let Some(c) = direct.conns.lock().unwrap().first() {
                break ConnHandle {
                    writes: Arc::clone(&c.writes),
                    wrote: Arc::clone(&c.wrote),
                    closed: Arc::clone(&c.closed),
                    reply_tx: c.reply_tx.clone(),
                };
            }
            tokio::time::timeout(Duration::from_secs(2), tokio::task::yield_now())
                .await
                .expect("dial_udp never ran");
        };
        tokio::time::timeout(Duration::from_secs(2), conn.wrote.notified())
            .await
            .expect("write_packet never saw datagram");
        assert_eq!(direct.meta_log.lock().unwrap()[0], "bypass.example:443");
        let mut dns_buf = [0u8; 512];
        assert!(
            matches!(
                main_dns.try_recv_from(&mut dns_buf),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
            ),
            "DirectBypass lazy dialing must not query the main nameserver"
        );

        conn.reply_tx.send(b"world".to_vec()).await.unwrap();
        let (data, src, dst, epoch) = tokio::time::timeout(Duration::from_secs(2), reply_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(epoch.is_none());
        assert_eq!(data, b"world");
        assert_eq!(src, fake_dst);
        assert_eq!(dst, CLIENT);

        drop(flow_tx);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn flow_local_origin_stamps_metadata_from_ctx() {
        for expected in [true, false] {
            let proxy = RecordingProxy::new(false);
            let tunnel = mk_tunnel(Some(Arc::clone(&proxy)));
            let (flow_tx, flow_rx) = mpsc::channel::<Vec<u8>>(flow::FLOW_QUEUE);
            let (reply_tx, _reply_rx) = mpsc::channel::<flow::ReplyMsg>(8);
            let queued = Arc::new(AtomicUsize::new(0));
            let mut flow_ctx = ctx(60);
            flow_ctx.local_origin = expected;
            let task = tokio::spawn(flow::relay_udp_flow(
                tunnel,
                flow_rx,
                Arc::clone(&queued),
                reply_tx,
                flow_ctx,
            ));

            queued.fetch_add(4, Ordering::SeqCst);
            flow_tx.send(b"ping".to_vec()).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if !proxy.local_origin_log.lock().unwrap().is_empty() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("dial_udp never ran");
            assert_eq!(
                proxy.local_origin_log.lock().unwrap().as_slice(),
                &[expected]
            );
            drop(flow_tx);
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("flow did not exit")
                .expect("flow task panicked")
                .expect("flow returned error");
        }
    }
}
