//! Bounded, cancellable measurements through a running engine's outbounds.

mod http;
mod stun;
mod udp;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use meowz_common::{ConnType, Metadata, Network, ProxyAdapter};
use meowz_config::proxy_provider::ProxyProvider;
use meowz_tunnel::Tunnel;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

/// Error returned when a probe request is invalid, cancelled, timed out, or fails.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ProbeError {
    pub code: &'static str,
    pub message: String,
}

impl ProbeError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn failed(message: impl Into<String>) -> Self {
        Self::new("failed", message)
    }

    pub(crate) fn timeout(message: impl Into<String>) -> Self {
        Self::new("timeout", message)
    }

    pub(crate) fn udp_unsupported() -> Self {
        Self::new("udp-unsupported", "the proxy does not relay UDP")
    }

    pub fn to_json(&self) -> Value {
        json!({
            "code": self.code,
            "error": self.message,
        })
    }
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} ({})", self.message, self.code)
    }
}

impl std::error::Error for ProbeError {}

pub type ProbeResult = Result<Value, ProbeError>;

fn tcp_metadata(host: &str, port: u16) -> Metadata {
    Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Tunnel,
        host: host.into(),
        dst_port: port,
        ..Metadata::default()
    }
}

fn udp_metadata(dst: SocketAddr) -> Metadata {
    Metadata {
        network: Network::Udp,
        conn_type: ConnType::Tunnel,
        dst_ip: Some(dst.ip()),
        dst_port: dst.port(),
        ..Metadata::default()
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis())
        .unwrap_or(u64::MAX)
        .max(1)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeKind {
    HttpGet,
    UdpLatency,
    Nat,
    Download,
    Upload,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRequest {
    pub kind: ProbeKind,
    pub proxy: Option<String>,
    pub provider: Option<String>,
    pub url: Option<String>,
    pub timeout_ms: u32,
}

impl ProbeRequest {
    /// Validate request fields and build the routing `Metadata` (`ConnType::Inner`).
    pub fn validate(&self) -> Result<Metadata, ProbeError> {
        if !(1..=30_000).contains(&self.timeout_ms) {
            return Err(ProbeError::new(
                "bad-request",
                "timeout_ms must be between 1 and 30000",
            ));
        }
        if self.provider.is_some() && self.proxy.is_none() {
            return Err(ProbeError::new("bad-request", "provider requires proxy"));
        }
        if self.proxy.as_ref().is_some_and(String::is_empty) {
            return Err(ProbeError::new("bad-request", "proxy must not be empty"));
        }
        if self.provider.as_ref().is_some_and(String::is_empty) {
            return Err(ProbeError::new("bad-request", "provider must not be empty"));
        }
        let mut metadata = match self.kind {
            ProbeKind::HttpGet => {
                let url = self.url.as_deref().ok_or_else(|| {
                    ProbeError::new("bad-request", "url is required for http-get")
                })?;
                let (host, port) = http::Url::parse(url)
                    .ok_or_else(|| {
                        ProbeError::new("bad-request", format!("not an http(s) URL: {url}"))
                    })?
                    .into_destination();
                tcp_metadata(&host, port)
            }
            ProbeKind::Download | ProbeKind::Upload => tcp_metadata(http::SPEED_HOST, 443),
            ProbeKind::UdpLatency => udp_metadata(udp::DNS_SERVERS[0]),
            ProbeKind::Nat => Metadata {
                network: Network::Udp,
                host: stun::ROUTED_SERVER.0.into(),
                dst_port: stun::ROUTED_SERVER.1,
                ..Metadata::default()
            },
        };
        metadata.conn_type = ConnType::Inner;
        Ok(metadata)
    }

    async fn measure(&self, proxy: &dyn ProxyAdapter) -> ProbeResult {
        match self.kind {
            ProbeKind::HttpGet => http::get(proxy, self.url.as_deref().unwrap_or_default()).await,
            ProbeKind::UdpLatency => udp::latency(proxy).await,
            ProbeKind::Nat => stun::nat_type(proxy).await,
            ProbeKind::Download => http::download(proxy).await,
            ProbeKind::Upload => http::upload(proxy).await,
        }
    }
}

async fn probe_through(
    tunnel: &Tunnel,
    proxy_providers: &DashMap<String, Arc<ProxyProvider>>,
    request: &ProbeRequest,
    mut metadata: Metadata,
) -> ProbeResult {
    let inner = tunnel.inner();
    if let Some(name) = &request.proxy {
        let route = tunnel.route_snapshot();
        let proxy = if let Some(provider) = &request.provider {
            let provider = proxy_providers
                .get(provider)
                .map(|entry| Arc::clone(entry.value()))
                .ok_or_else(|| ProbeError::new("no-provider", "unknown proxy provider"))?;
            provider
                .proxies()
                .iter()
                .find(|proxy| proxy.name() == name)
                .cloned()
        } else {
            route.proxies.get(name.as_str()).cloned()
        };
        let proxy = proxy.ok_or_else(|| ProbeError::new("no-proxy", "unknown proxy"))?;
        return request.measure(proxy.as_ref()).await;
    }
    inner.pre_resolve(&mut metadata).await;
    let target = inner
        .resolve_proxy(&metadata)
        .await
        .ok_or_else(|| ProbeError::new("no-route", "no route for the probe destination"))?;
    request.measure(target.adapter.as_ref()).await
}

/// Run a bounded, cancellable probe through an explicit proxy/provider or the
/// tunnel's routing rules.
pub async fn run_probe(
    tunnel: &Tunnel,
    proxy_providers: &DashMap<String, Arc<ProxyProvider>>,
    request: &ProbeRequest,
    cancel: CancellationToken,
) -> Result<Value, ProbeError> {
    let metadata = request.validate()?;
    let epoch = tunnel.resolver().reply_epoch();
    let deadline = Duration::from_millis(u64::from(request.timeout_ms));
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(ProbeError::new("cancelled", "the probe was cancelled")),
        () = epoch.retired() => Err(ProbeError::new("expired", "the network or resolver changed")),
        result = tokio::time::timeout(
            deadline,
            probe_through(tunnel, proxy_providers, request, metadata),
        ) => {
            result.unwrap_or_else(|_| Err(ProbeError::timeout("the probe timed out")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meowz_common::{
        AdapterType, DelayHistory, DnsMode, Proxy, ProxyConn, ProxyHealth, ProxyPacketConn,
    };
    use meowz_dns::Resolver;
    use meowz_proxy::DirectAdapter;
    use meowz_trie::DomainTrie;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_tunnel() -> Tunnel {
        let resolver = Resolver::new(
            vec![],
            vec![],
            DnsMode::Normal,
            DomainTrie::new(),
            true,
            false,
        );
        Tunnel::new(Arc::new(resolver))
    }

    struct StubAdapter {
        name: &'static str,
        udp: bool,
        pend: bool,
        health: ProxyHealth,
    }

    impl StubAdapter {
        fn new(name: &'static str, udp: bool, pend: bool) -> Self {
            Self {
                name,
                udp,
                pend,
                health: ProxyHealth::new(),
            }
        }
    }

    #[async_trait::async_trait]
    impl ProxyAdapter for StubAdapter {
        fn name(&self) -> &str {
            self.name
        }

        fn adapter_type(&self) -> AdapterType {
            AdapterType::Socks5
        }

        fn addr(&self) -> &str {
            "127.0.0.1:0"
        }

        fn support_udp(&self) -> bool {
            self.udp
        }

        async fn dial_tcp(&self, _: &Metadata) -> meowz_common::Result<Box<dyn ProxyConn>> {
            if self.pend {
                std::future::pending::<()>().await;
            }
            Err(meowz_common::MeowZError::Proxy("stub dial error".into()))
        }

        async fn dial_udp(&self, _: &Metadata) -> meowz_common::Result<Box<dyn ProxyPacketConn>> {
            if self.pend {
                std::future::pending::<()>().await;
            }
            Err(meowz_common::MeowZError::Proxy("stub udp error".into()))
        }

        fn health(&self) -> &ProxyHealth {
            &self.health
        }
    }

    impl Proxy for StubAdapter {
        fn alive(&self) -> bool {
            self.health.alive()
        }

        fn alive_for_url(&self, _: &str) -> bool {
            self.alive()
        }

        fn last_delay(&self) -> u16 {
            self.health.last_delay()
        }

        fn last_delay_for_url(&self, _: &str) -> u16 {
            self.last_delay()
        }

        fn delay_history(&self) -> Vec<DelayHistory> {
            self.health.delay_history()
        }
    }

    #[test]
    fn validate_rejects_invalid_requests_and_marks_inner_conn_type() {
        let base = ProbeRequest {
            kind: ProbeKind::HttpGet,
            proxy: None,
            provider: None,
            url: Some("http://127.0.0.1:8080/ok".into()),
            timeout_ms: 1000,
        };
        let meta = base.validate().unwrap();
        assert_eq!(meta.conn_type, ConnType::Inner);
        assert_eq!(meta.network, Network::Tcp);
        assert_eq!(meta.host, "127.0.0.1");
        assert_eq!(meta.dst_port, 8080);

        for bad in [
            ProbeRequest {
                timeout_ms: 0,
                ..base.clone()
            },
            ProbeRequest {
                timeout_ms: 30_001,
                ..base.clone()
            },
            ProbeRequest {
                provider: Some("prov".into()),
                ..base.clone()
            },
            ProbeRequest {
                proxy: Some(String::new()),
                ..base.clone()
            },
            ProbeRequest {
                proxy: Some("node".into()),
                provider: Some(String::new()),
                ..base.clone()
            },
            ProbeRequest {
                url: None,
                ..base.clone()
            },
            ProbeRequest {
                url: Some("ftp://127.0.0.1/file".into()),
                ..base
            },
        ] {
            assert_eq!(bad.validate().unwrap_err().code, "bad-request");
        }

        for kind in [
            ProbeKind::UdpLatency,
            ProbeKind::Nat,
            ProbeKind::Download,
            ProbeKind::Upload,
        ] {
            let meta = ProbeRequest {
                kind,
                proxy: None,
                provider: None,
                url: None,
                timeout_ms: 500,
            }
            .validate()
            .unwrap();
            assert_eq!(meta.conn_type, ConnType::Inner);
        }
    }

    #[test]
    fn probe_error_display_and_json() {
        let err = ProbeError::new("timeout", "the probe timed out");
        assert_eq!(err.to_string(), "the probe timed out (timeout)");
        assert_eq!(
            err.to_json(),
            json!({ "code": "timeout", "error": "the probe timed out" })
        );
    }

    #[tokio::test]
    async fn run_probe_handles_cancellation_expiration_and_timeout() {
        let tunnel = test_tunnel();
        let providers = DashMap::new();
        let mut proxies: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            "slow".into(),
            Arc::new(StubAdapter::new("slow", false, true)),
        );
        tunnel.update_proxies(proxies, Default::default());

        let req = ProbeRequest {
            kind: ProbeKind::HttpGet,
            proxy: Some("slow".into()),
            provider: None,
            url: Some("http://127.0.0.1:9/".into()),
            timeout_ms: 1000,
        };

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let err = run_probe(&tunnel, &providers, &req, cancelled)
            .await
            .unwrap_err();
        assert_eq!(err.code, "cancelled");

        let short = ProbeRequest {
            timeout_ms: 40,
            ..req.clone()
        };
        let err = run_probe(&tunnel, &providers, &short, CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(err.code, "timeout");

        let err = run_probe(
            &tunnel,
            &providers,
            &ProbeRequest {
                kind: ProbeKind::UdpLatency,
                proxy: Some("slow".into()),
                provider: None,
                url: None,
                timeout_ms: 500,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "udp-unsupported");

        tunnel.resolver().retire_reply_epoch();
        let err = run_probe(&tunnel, &providers, &req, CancellationToken::new())
            .await
            .unwrap_err();
        assert_eq!(err.code, "expired");
    }

    #[tokio::test]
    async fn run_probe_reports_missing_proxy_or_provider() {
        let tunnel = test_tunnel();
        let providers = DashMap::new();

        let err = run_probe(
            &tunnel,
            &providers,
            &ProbeRequest {
                kind: ProbeKind::UdpLatency,
                proxy: Some("missing".into()),
                provider: None,
                url: None,
                timeout_ms: 500,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "no-proxy");

        let err = run_probe(
            &tunnel,
            &providers,
            &ProbeRequest {
                kind: ProbeKind::UdpLatency,
                proxy: Some("missing".into()),
                provider: Some("unknown-provider".into()),
                url: None,
                timeout_ms: 500,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "no-provider");
    }

    #[tokio::test]
    async fn run_probe_http_get_through_direct_adapter() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
            let _ = socket.shutdown().await;
        });

        let tunnel = test_tunnel();
        let providers = DashMap::new();
        let mut proxies: HashMap<smol_str::SmolStr, Arc<dyn Proxy>> = HashMap::new();
        proxies.insert(
            "DIRECT".into(),
            Arc::new(meowz_config::proxy_parser::WrappedProxy::new(Box::new(
                DirectAdapter::new(),
            ))) as Arc<dyn Proxy>,
        );
        tunnel.update_proxies(proxies, Default::default());

        let result = run_probe(
            &tunnel,
            &providers,
            &ProbeRequest {
                kind: ProbeKind::HttpGet,
                proxy: Some("DIRECT".into()),
                provider: None,
                url: Some(format!("http://{addr}/ping")),
                timeout_ms: 2000,
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(result, json!({ "status": 200, "body": "ok" }));
    }
}
