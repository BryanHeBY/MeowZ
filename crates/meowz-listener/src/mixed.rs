use crate::http_proxy;
use crate::sniffer::SnifferRuntime;
use crate::socks5;
use meowz_common::{
    new_lan_acl_slot, AuthConfig, InboundRouteOverride, LanAcl, LanAclSlot, TcpKeepaliveConfig,
};
use meowz_tunnel::Tunnel;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{debug, error, info, warn};

/// Default cap on in-flight inbound connections per listener.
/// `0` explicitly disables the cap. Set a positive value (via the
/// `max-connections` config key, top-level or per-listener) to back-pressure
/// the TCP listen queue and bound RSS under burst load: each live
/// VLESS+WS+TLS+ECH tunnel costs ~90 KB of userland memory, so a cap of 256
/// holds RSS to ~50 MB on top of an ~18 MB idle baseline.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;

#[cfg(test)]
type AcceptedSocketInspector = Arc<dyn Fn(&tokio::net::TcpStream) + Send + Sync>;

pub struct MixedListener {
    tunnel: Tunnel,
    listen_addr: SocketAddr,
    sniffer: Option<Arc<SnifferRuntime>>,
    name: String,
    auth: Option<Arc<AuthConfig>>,
    max_connections: usize,
    /// Keepalive knobs applied to every accepted socket (see
    /// [`crate::tcp_posture`]); `enabled: false` writes no keepalive
    /// sockopts. `TCP_NODELAY` is unconditional.
    tcp_keepalive: TcpKeepaliveConfig,
    /// `lan-allowed-ips`/`lan-disallowed-ips` — the shared inbound ACL
    /// checked against the remote IP right after `accept` (upstream's
    /// `ipfilter` gate). `None` = no ACL configured (e.g. tests that
    /// build the listener directly).
    lan_acl: Option<LanAclSlot>,
    client_acl: Option<Arc<LanAcl>>,
    /// `listeners[].proxy`/`rule` — the named-listener route override
    /// stamped onto every flow's `Metadata` (upstream `BaseOption`
    /// Additions). `None` = plain routing.
    route_override: Option<InboundRouteOverride>,
    /// `listeners[].routing-mark` — carried to the SOCKS5 UDP-associate
    /// relay socket this listener binds per association (the TCP listen
    /// socket itself is marked by the caller at bind; accepted sockets
    /// inherit it, the separately bound UDP relay does not). Linux only.
    routing_mark: Option<u32>,
    /// Unit-test observer invoked after accept-time socket posture is
    /// applied and before the stream moves into its protocol task.
    #[cfg(test)]
    accepted_socket_inspector: Option<AcceptedSocketInspector>,
}

/// Receipt for the socket owned by this runtime. Failed binds retain the
/// requested endpoint without claiming it was listening.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MixedStatus {
    #[default]
    Inactive,
    Disabled,
    Starting,
    Listening(SocketAddr),
    Failed {
        stage: &'static str,
        address: SocketAddr,
        errno: Option<i32>,
    },
}

impl MixedStatus {
    pub fn bound_address(self) -> Option<SocketAddr> {
        match self {
            Self::Listening(address) => Some(address),
            _ => None,
        }
    }

    pub fn to_json(self) -> serde_json::Value {
        match self {
            Self::Inactive => serde_json::json!({"state": "inactive"}),
            Self::Disabled => serde_json::json!({"state": "disabled"}),
            Self::Starting => serde_json::json!({"state": "starting"}),
            Self::Listening(address) => serde_json::json!({
                "state": "listening", "address": address.ip(), "port": address.port(),
            }),
            Self::Failed {
                stage,
                address,
                errno,
            } => serde_json::json!({
                "state": "failed", "stage": stage, "address": address.ip(),
                "port": address.port(), "errno": errno,
            }),
        }
    }
}

impl MixedListener {
    pub fn new(tunnel: Tunnel, listen_addr: SocketAddr, name: String) -> Self {
        Self {
            tunnel,
            listen_addr,
            sniffer: None,
            name,
            auth: None,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            tcp_keepalive: TcpKeepaliveConfig::default(),
            lan_acl: None,
            client_acl: None,
            route_override: None,
            routing_mark: None,
            #[cfg(test)]
            accepted_socket_inspector: None,
        }
    }

    #[cfg(test)]
    fn with_accepted_socket_inspector(mut self, inspector: AcceptedSocketInspector) -> Self {
        self.accepted_socket_inspector = Some(inspector);
        self
    }

    /// Override the cap on in-flight inbound connections (default
    /// [`DEFAULT_MAX_CONNECTIONS`]). `0` disables the cap.
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }

    /// Override the TCP keepalive posture applied to every accepted socket
    /// (default [`TcpKeepaliveConfig::default`]). `enabled: false` performs
    /// no keepalive `setsockopt` at all.
    pub fn with_tcp_keepalive(mut self, cfg: TcpKeepaliveConfig) -> Self {
        self.tcp_keepalive = cfg;
        self
    }

    pub fn with_sniffer(mut self, sniffer: Arc<SnifferRuntime>) -> Self {
        if sniffer.is_enabled() {
            self.sniffer = Some(sniffer);
        }
        self
    }

    pub fn with_auth(mut self, auth: Arc<AuthConfig>) -> Self {
        if !auth.credentials.is_empty() {
            self.auth = Some(auth);
        }
        self
    }

    /// Install the shared LAN CIDR ACL (top-level
    /// `lan-allowed-ips`/`lan-disallowed-ips`). Deliberately independent
    /// of [`Self::with_auth`]: the check runs whether or not the global
    /// credential store holds any credentials.
    pub fn with_lan_acl(mut self, acl: Arc<LanAcl>) -> Self {
        self.lan_acl = Some(new_lan_acl_slot(acl));
        self
    }

    pub fn with_lan_acl_slot(mut self, slot: LanAclSlot) -> Self {
        self.lan_acl = Some(slot);
        self
    }

    pub fn with_client_acl(mut self, acl: Option<Arc<LanAcl>>) -> Self {
        self.client_acl = acl;
        self
    }

    /// Install the named listener's `proxy:`/`rule:` route override —
    /// stamped onto every accepted flow's `Metadata` before routing.
    pub fn with_route_override(mut self, ov: Option<InboundRouteOverride>) -> Self {
        self.route_override = ov;
        self
    }

    /// `listeners[].routing-mark` for the UDP-associate relay socket —
    /// the only socket this listener binds itself (the caller marks the
    /// TCP listen socket). Linux only; `None` writes no sockopt.
    pub fn with_routing_mark(mut self, mark: Option<u32>) -> Self {
        self.routing_mark = mark;
        self
    }

    pub async fn run(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let listener = TcpListener::bind(self.listen_addr).await?;
        self.run_on(listener).await
    }

    /// Serve on an already-bound socket. Lets the caller bind first (e.g. to
    /// resolve a `port: 0` ephemeral listener to its OS-assigned port before
    /// the API snapshot is taken) and hand the socket over.
    pub async fn run_on(
        &self,
        listener: TcpListener,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.serve(listener, None).await
    }

    /// Serve an attachment-owned socket. Dropping the serve future closes
    /// the listener and cancels all connections accepted by that attachment.
    pub async fn run_on_scoped(
        &self,
        listener: TcpListener,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.serve(listener, Some(JoinSet::new())).await
    }

    async fn serve(
        &self,
        listener: TcpListener,
        mut connections: Option<JoinSet<()>>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let bound_addr = listener.local_addr().unwrap_or(self.listen_addr);
        if self.max_connections == 0 {
            info!(
                "Mixed listener '{}' on {} (max_connections=unlimited)",
                self.name, bound_addr
            );
        } else {
            info!(
                "Mixed listener '{}' on {} (max_connections={})",
                self.name, bound_addr, self.max_connections
            );
        }

        // Bound the number of in-flight connection-handler tasks so RSS stays
        // capped under burst load. The semaphore is None when max=0
        // (cap disabled).
        let conn_limit: Option<Arc<Semaphore>> = if self.max_connections > 0 {
            Some(Arc::new(Semaphore::new(self.max_connections)))
        } else {
            None
        };
        let mut warned_saturated = false;
        // A persistent accept failure (fd exhaustion) must not spin the loop
        // or flood the log; a transient one must not be delayed meaningfully.
        let mut accept_backoff = meowz_common::ErrorBackoff::new();

        loop {
            if let Some(connections) = connections.as_mut() {
                while let Some(result) = connections.try_join_next() {
                    if let Err(error) = result {
                        warn!(
                            "Mixed listener '{}' connection task ended: {error}",
                            self.name
                        );
                    }
                }
            }
            let (stream, src_addr) = match listener.accept().await {
                Ok(v) => {
                    accept_backoff.succeeded();
                    v
                }
                Err(e) => {
                    if accept_backoff.failed(&e).await {
                        error!("Mixed listener '{}' accept error: {}", self.name, e);
                    } else {
                        debug!("Mixed listener '{}' accept error: {}", self.name, e);
                    }
                    continue;
                }
            };

            if let Some(acl) = &self.lan_acl {
                if !acl.read().allows(src_addr.ip()) {
                    debug!(
                        "Mixed listener '{}' dropped {src_addr}: outside lan-allowed-ips",
                        self.name
                    );
                    continue;
                }
            }
            if let Some(acl) = &self.client_acl {
                if !acl.allows(src_addr.ip()) {
                    debug!(
                        "Mixed listener '{}' dropped {src_addr}: rejected by client ACL",
                        self.name
                    );
                    continue;
                }
            }

            let permit = if let Some(sem) = &conn_limit {
                let sem = Arc::clone(sem);
                if sem.available_permits() == 0 && !warned_saturated {
                    warn!(
                        "Mixed listener '{}' saturated at {} concurrent connections; new clients will queue",
                        self.name, self.max_connections
                    );
                    warned_saturated = true;
                }
                match sem.acquire_owned().await {
                    Ok(p) => {
                        if warned_saturated {
                            debug!("Mixed listener '{}' has free capacity again", self.name);
                            warned_saturated = false;
                        }
                        Some(p)
                    }
                    Err(_) => return Ok(()),
                }
            } else {
                None
            };

            // Earliest point in the accepted socket's life: posture must be
            // set before protocol peek/handshake/relay so nodelay covers the
            // first bytes and a dead peer is reaped even mid-handshake.
            crate::tcp_posture::apply(&stream, self.tcp_keepalive, &self.name);
            #[cfg(test)]
            if let Some(inspector) = &self.accepted_socket_inspector {
                inspector(&stream);
            }

            let tunnel = self.tunnel.clone();
            let sniffer = self.sniffer.clone();
            let name = self.name.clone();
            let port = bound_addr.port();
            let auth = self.auth.clone();
            let route_override = self.route_override.clone();
            let routing_mark = self.routing_mark;
            let connection = async move {
                handle_connection(
                    tunnel,
                    stream,
                    src_addr,
                    sniffer,
                    name,
                    port,
                    auth,
                    route_override,
                    routing_mark,
                )
                .await;
                drop(permit);
            };
            if let Some(connections) = connections.as_mut() {
                connections.spawn(connection);
            } else {
                tokio::spawn(connection);
            }
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent inbound-scoped value the \
              handler forwards; bundling them only renames the list"
)]
async fn handle_connection(
    tunnel: Tunnel,
    stream: tokio::net::TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<Arc<SnifferRuntime>>,
    name: String,
    port: u16,
    auth: Option<Arc<AuthConfig>>,
    route_override: Option<InboundRouteOverride>,
    routing_mark: Option<u32>,
) {
    // Peek the first byte to determine protocol
    let mut peek = [0u8; 1];
    match tokio::time::timeout(crate::DEFAULT_HANDSHAKE_TIMEOUT, stream.peek(&mut peek)).await {
        Err(_) => {
            debug!("Protocol detection timed out for {src_addr}");
            return;
        }
        Ok(Ok(0)) => return,
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            debug!("Peek error: {}", e);
            return;
        }
    }

    if peek[0] == 0x05 {
        // SOCKS5
        socks5::handle_socks5(
            &tunnel,
            stream,
            src_addr,
            sniffer.as_deref(),
            auth.as_deref(),
            &name,
            port,
            route_override.as_ref(),
            routing_mark,
        )
        .await;
    } else {
        // HTTP proxy
        http_proxy::handle_http(
            &tunnel,
            stream,
            src_addr,
            sniffer.as_deref(),
            auth.as_deref(),
            &name,
            port,
            route_override.as_ref(),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;

    fn test_tunnel() -> Tunnel {
        let resolver = Arc::new(meowz_dns::Resolver::new(
            vec![],
            vec![],
            meowz_common::DnsMode::Normal,
            meowz_trie::DomainTrie::new(),
            false,
            true,
        ));
        Tunnel::new(resolver)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accepted_socket_has_tcp_nodelay_enabled() {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = socket.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let tx = Arc::new(std::sync::Mutex::new(Some(tx)));
        let inspector: AcceptedSocketInspector = Arc::new(move |stream| {
            if let Some(tx) = tx.lock().unwrap().take() {
                let _ = tx.send(stream.nodelay().unwrap_or(false));
            }
        });
        let listener = MixedListener::new(test_tunnel(), bound, "nodelay-test".into())
            .with_accepted_socket_inspector(inspector);
        let server = tokio::spawn(async move {
            let _ = listener.run_on(socket).await;
        });

        let client = TcpStream::connect(bound).await.unwrap();
        let nodelay = tokio::time::timeout(std::time::Duration::from_secs(2), rx)
            .await
            .expect("mixed listener did not accept the probe connection")
            .expect("accept observer channel closed");
        assert!(
            nodelay,
            "mixed listener accepted socket must carry TCP_NODELAY"
        );

        drop(client);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scoped_mixed_listener_starts_and_stops_independently() {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = socket.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let accepted_tx = Arc::new(std::sync::Mutex::new(Some(accepted_tx)));
        let inspector: AcceptedSocketInspector = Arc::new(move |_stream| {
            if let Some(tx) = accepted_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
        });
        let listener = MixedListener::new(test_tunnel(), bound, "scoped-mixed".into())
            .with_accepted_socket_inspector(inspector);
        let server = tokio::spawn(async move {
            let _ = listener.run_on_scoped(socket).await;
        });

        let mut client = TcpStream::connect(bound).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), accepted_rx)
            .await
            .expect("scoped mixed listener did not accept client")
            .unwrap();

        server.abort();
        let _ = server.await;

        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 1];
        let closed = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("accepted connection was not closed when scoped listener stopped");
        assert!(matches!(closed, Ok(0) | Err(_)));
        assert!(
            TcpStream::connect(bound).await.is_err(),
            "listener port must be closed once scoped server stops"
        );
    }

    #[tokio::test]
    async fn apply_loopback_owner_canonicalizes_mapped_v4_and_skips_non_loopback() {
        type Calls = Arc<std::sync::Mutex<Vec<(meowz_common::Network, SocketAddr, SocketAddr)>>>;
        struct RecordingOwner(Calls);

        #[async_trait::async_trait]
        impl meowz_tunnel::ConnectionOwnerLookup for RecordingOwner {
            async fn lookup(
                &self,
                network: meowz_common::Network,
                source: SocketAddr,
                destination: SocketAddr,
            ) -> Option<meowz_common::ProcessInfo> {
                self.0.lock().unwrap().push((network, source, destination));
                Some(meowz_common::ProcessInfo {
                    name: "mapped-app".into(),
                    path: "/bin/mapped-app".into(),
                    uid: Some(10077),
                })
            }
        }

        let calls: Calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let resolver = Arc::new(meowz_dns::Resolver::new(
            vec![],
            vec![],
            meowz_common::DnsMode::Normal,
            meowz_trie::DomainTrie::new(),
            false,
            true,
        ));
        let tunnel = Tunnel::new_with_connection_owner(
            meowz_dns::server::new_resolver_slot(resolver),
            Some(Arc::new(RecordingOwner(Arc::clone(&calls)))),
        );
        tunnel.set_process_lookup_mode(meowz_common::ProcessLookupMode::Always);

        let mut md_mapped = meowz_common::Metadata {
            network: meowz_common::Network::Tcp,
            ..Default::default()
        };
        crate::apply_loopback_owner(
            &tunnel,
            &mut md_mapped,
            "[::ffff:127.0.0.1]:40000".parse().unwrap(),
            "[::ffff:127.0.0.1]:7890".parse().unwrap(),
        )
        .await;
        assert_eq!(md_mapped.uid, Some(10077));
        assert_eq!(md_mapped.process.as_str(), "mapped-app");

        let mut md_lan = meowz_common::Metadata {
            network: meowz_common::Network::Tcp,
            ..Default::default()
        };
        crate::apply_loopback_owner(
            &tunnel,
            &mut md_lan,
            "192.0.2.5:40000".parse().unwrap(),
            "192.0.2.1:7890".parse().unwrap(),
        )
        .await;
        assert_eq!(md_lan.uid, None);

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].1, "127.0.0.1:40000".parse().unwrap());
        assert_eq!(recorded[0].2, "127.0.0.1:7890".parse().unwrap());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_owner_attributed_for_http_socks5_and_udp_associate() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        type Calls = Arc<std::sync::Mutex<Vec<(meowz_common::Network, SocketAddr, SocketAddr)>>>;
        struct SelectiveOwner {
            calls: Calls,
            answer_udp: bool,
        }

        #[async_trait::async_trait]
        impl meowz_tunnel::ConnectionOwnerLookup for SelectiveOwner {
            async fn lookup(
                &self,
                network: meowz_common::Network,
                source: SocketAddr,
                destination: SocketAddr,
            ) -> Option<meowz_common::ProcessInfo> {
                self.calls
                    .lock()
                    .unwrap()
                    .push((network, source, destination));
                if network == meowz_common::Network::Udp && !self.answer_udp {
                    return None;
                }
                Some(meowz_common::ProcessInfo {
                    name: "com.example.client".into(),
                    path: "/app/client".into(),
                    uid: Some(10088),
                })
            }
        }

        fn make_tunnel(answer_udp: bool) -> (Tunnel, Calls) {
            let calls: Calls = Arc::new(std::sync::Mutex::new(Vec::new()));
            let resolver = Arc::new(meowz_dns::Resolver::new(
                vec![],
                vec![],
                meowz_common::DnsMode::Normal,
                meowz_trie::DomainTrie::new(),
                false,
                true,
            ));
            let tunnel = Tunnel::new_with_connection_owner(
                meowz_dns::server::new_resolver_slot(resolver),
                Some(Arc::new(SelectiveOwner {
                    calls: Arc::clone(&calls),
                    answer_udp,
                })),
            );
            let res = meowz_config::rebuild_from_raw(&Default::default()).unwrap();
            tunnel.update_proxies(res.proxies, res.dialer_registry);
            tunnel.update_rules(vec![Box::new(meowz_rules::final_rule::FinalRule::new(
                "REJECT",
            ))]);
            tunnel.set_process_lookup_mode(meowz_common::ProcessLookupMode::Off);
            tunnel.set_direct_bypass_predicate(Some(Arc::new(|md| md.uid == Some(10088))));
            (tunnel, calls)
        }

        // TCP echo server so bypassed DIRECT flows succeed cleanly.
        let echo_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_tcp.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_tcp.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await {
                        if buf.starts_with(b"GET ") {
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                .await;
                        } else if n > 0 {
                            let _ = s.write_all(&buf[..n]).await;
                        }
                    }
                });
            }
        });

        let (tunnel, calls) = make_tunnel(false);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = listener.local_addr().unwrap();
        let mixed = MixedListener::new(tunnel, bound, "owner-mixed".into());
        let server = tokio::spawn(async move {
            let _ = mixed.run_on_scoped(listener).await;
        });

        // 1. HTTP CONNECT
        let mut c = TcpStream::connect(bound).await.unwrap();
        c.write_all(
            format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = [0u8; 64];
        let n = c.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200"));
        c.write_all(b"ping").await.unwrap();
        let n = c.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"ping");
        drop(c);

        // 2. Plain HTTP
        let mut c = TcpStream::connect(bound).await.unwrap();
        c.write_all(
            format!("GET http://{echo_addr}/ HTTP/1.1\r\nHost: {echo_addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut http_resp = Vec::new();
        c.read_to_end(&mut http_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&http_resp).contains("200 OK"));
        drop(c);

        // 3. SOCKS5 CONNECT
        let mut c = TcpStream::connect(bound).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut buf = [0u8; 2];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, [0x05, 0x00]);
        let port_be = echo_addr.port().to_be_bytes();
        c.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_be[0], port_be[1]])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        c.write_all(b"pong").await.unwrap();
        let n = c.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"pong");
        drop(c);

        // 4. SOCKS5 UDP ASSOCIATE with UDP owner lookup returning None —
        //    must fall back to the control TCP connection's attributed owner.
        let echo_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_udp_addr = echo_udp.local_addr().unwrap();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (n, peer) = echo_udp.recv_from(&mut buf).await.unwrap();
            echo_udp.send_to(&buf[..n], peer).await.unwrap();
        });

        let mut c = TcpStream::connect(bound).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        c.read_exact(&mut buf).await.unwrap();
        c.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
        let relay_addr: SocketAddr = ([rep[4], rep[5], rep[6], rep[7]], relay_port).into();

        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let uport = echo_udp_addr.port().to_be_bytes();
        let mut dgram = vec![0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, uport[0], uport[1]];
        dgram.extend_from_slice(b"udp-ok");
        client_udp.send_to(&dgram, relay_addr).await.unwrap();
        let mut ubuf = [0u8; 128];
        let (un, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client_udp.recv_from(&mut ubuf),
        )
        .await
        .expect("UDP associate must bypass REJECT via control-socket owner fallback")
        .unwrap();
        assert_eq!(&ubuf[10..un], b"udp-ok");
        udp_task.await.unwrap();
        drop(c);

        let recorded = calls.lock().unwrap();
        assert!(recorded
            .iter()
            .any(|(n, _, _)| *n == meowz_common::Network::Tcp));
        assert!(recorded
            .iter()
            .any(|(n, _, _)| *n == meowz_common::Network::Udp));
        assert!(recorded
            .iter()
            .all(|(_, src, dst)| src.is_ipv4() && dst.is_ipv4()));

        server.abort();
        echo_task.abort();
    }
}
