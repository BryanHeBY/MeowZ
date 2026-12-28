//! Simple async DNS cache to reduce repeated lookups for popular domains.

use crate::util::{AnyTlsError, Result};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::io::{Error, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::lookup_host;
use tokio::sync::RwLock;
use tracing::{debug, info};

/// TTL for cached DNS entries.
const DEFAULT_TTL: Duration = Duration::from_secs(60);
/// Timeout for DNS lookup operations.
const DNS_TIMEOUT: Duration = Duration::from_secs(10);

static DNS_CACHE: Lazy<DnsCache> = Lazy::new(DnsCache::new);
static DNS_RESOLVER: Lazy<RwLock<Option<Arc<TokioResolver>>>> = Lazy::new(|| RwLock::new(None));

struct CacheEntry {
    addresses: Vec<SocketAddr>,
    expires_at: Instant,
    next_index: usize,
}

pub struct DnsCache {
    inner: RwLock<HashMap<String, CacheEntry>>,
}

impl DnsCache {
    fn new() -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
        }
    }

    async fn get(&self, host: &str) -> Option<SocketAddr> {
        let cache = self.inner.read().await;
        if let Some(entry) = cache.get(host)
            && Instant::now() <= entry.expires_at
            && !entry.addresses.is_empty()
        {
            let index = entry.next_index % entry.addresses.len();
            return Some(entry.addresses[index]);
        }
        None
    }

    async fn insert(&self, host: String, addresses: Vec<SocketAddr>) {
        let mut cache = self.inner.write().await;
        cache.insert(
            host,
            CacheEntry {
                addresses,
                expires_at: Instant::now() + DEFAULT_TTL,
                next_index: 0,
            },
        );
    }

    async fn advance(&self, host: &str) {
        let mut cache = self.inner.write().await;
        if let Some(entry) = cache.get_mut(host) {
            entry.next_index = entry.next_index.wrapping_add(1);
        }
    }

    async fn clear(&self) {
        let mut cache = self.inner.write().await;
        cache.clear();
    }
}

/// Resolve a hostname with caching and timeout.
pub async fn resolve_host_with_cache(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }

    if let Some(mut addr) = DNS_CACHE.get(host).await {
        DNS_CACHE.advance(host).await;
        // Scope and flow information belong to the system resolver's
        // address. Only the port belongs to this particular request.
        addr.set_port(port);
        return Ok(addr);
    }

    let resolver_opt = DNS_RESOLVER.read().await.clone();
    let mut addresses: Vec<SocketAddr> = if let Some(resolver) = resolver_opt {
        let lookup = tokio::time::timeout(DNS_TIMEOUT, resolver.lookup_ip(host))
            .await
            .map_err(|_| {
                AnyTlsError::Protocol(format!(
                    "DNS resolution timeout ({}s) for {}",
                    DNS_TIMEOUT.as_secs(),
                    host
                ))
            })?
            .map_err(|err| {
                AnyTlsError::Io(Error::other(format!(
                    "DNS resolution failed for {}: {}",
                    host, err
                )))
            })?;
        lookup.iter().map(|ip| SocketAddr::new(ip, port)).collect()
    } else {
        let lookup_future = lookup_host((host, port));
        tokio::time::timeout(DNS_TIMEOUT, lookup_future)
            .await
            .map_err(|_| {
                AnyTlsError::Protocol(format!(
                    "DNS resolution timeout ({}s) for {}",
                    DNS_TIMEOUT.as_secs(),
                    host
                ))
            })?
            .map_err(|err| {
                AnyTlsError::Io(Error::other(format!(
                    "DNS resolution failed for {}: {}",
                    host, err
                )))
            })?
            .collect()
    };

    if addresses.is_empty() {
        return Err(AnyTlsError::Protocol(format!(
            "No address found for {}",
            host
        )));
    }

    // Sort to keep stability across runs (helps caching)
    addresses.sort_unstable();

    debug!(
        "[DNS] Resolved {} -> {} entries (ttl={}s)",
        host,
        addresses.len(),
        DEFAULT_TTL.as_secs()
    );

    let first = addresses[0];
    DNS_CACHE.insert(host.to_string(), addresses).await;
    DNS_CACHE.advance(host).await;
    Ok(first)
}

pub async fn set_custom_dns_servers(servers: &[String]) -> Result<()> {
    let mut parsed_servers = Vec::new();
    for raw in servers {
        let socket = parse_dns_server(raw)
            .map_err(|err| AnyTlsError::Config(format!("Invalid DNS server '{}': {}", raw, err)))?;
        parsed_servers.push(socket);
    }

    let mut resolver_guard = DNS_RESOLVER.write().await;

    if parsed_servers.is_empty() {
        *resolver_guard = None;
        DNS_CACHE.clear().await;
        info!("[DNS] Using system DNS resolver");
        return Ok(());
    }

    let nameservers = parsed_servers
        .iter()
        .map(|server| {
            let mut udp = ConnectionConfig::udp();
            let mut tcp = ConnectionConfig::tcp();
            udp.port = server.port();
            tcp.port = server.port();
            NameServerConfig::new(server.ip(), true, vec![udp, tcp])
        })
        .collect();
    let resolver_config = ResolverConfig::from_parts(None, Vec::new(), nameservers);
    let resolver =
        TokioResolver::builder_with_config(resolver_config, TokioRuntimeProvider::default())
            .build()
            .map_err(|error| {
                AnyTlsError::Config(format!("could not initialize custom DNS: {error}"))
            })?;
    *resolver_guard = Some(Arc::new(resolver));
    DNS_CACHE.clear().await;

    info!(
        "[DNS] Custom DNS servers configured: {}",
        parsed_servers
            .iter()
            .map(|addr| addr.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );

    Ok(())
}

fn parse_dns_server(entry: &str) -> std::io::Result<SocketAddr> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "DNS server address is empty",
        ));
    }

    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok(addr);
    }

    // Allow IPv6 without port (e.g., "2001:4860:4860::8888")
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }

    // Allow bracketed IPv6 without port (e.g., "[2001:4860:4860::8888]")
    if trimmed.starts_with('[')
        && trimmed.ends_with(']')
        && let Ok(ip) = trimmed[1..trimmed.len() - 1].parse::<IpAddr>()
    {
        return Ok(SocketAddr::new(ip, 53));
    }

    Err(Error::new(
        ErrorKind::InvalidInput,
        format!("invalid DNS server '{}'", entry),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV6};

    #[tokio::test]
    async fn a_cached_address_uses_each_callers_port() {
        let first = super::resolve_host_with_cache("localhost", 10053)
            .await
            .unwrap();
        let cached = super::resolve_host_with_cache("localhost", 20053)
            .await
            .unwrap();
        assert_eq!(first.port(), 10053);
        assert_eq!(cached.port(), 20053);
    }

    #[tokio::test]
    async fn cached_address_uses_each_requests_port_and_preserves_scope() {
        let host = "cached-port.test";
        let ip: Ipv6Addr = "fe80::1".parse().unwrap();
        let cached = SocketAddr::V6(SocketAddrV6::new(ip, 10053, 0x1234, 7));
        DNS_CACHE.insert(host.into(), vec![cached]).await;

        for port in [10053, 20053, 30053] {
            let address = resolve_host_with_cache(host, port).await.unwrap();
            assert_eq!(
                address,
                SocketAddr::V6(SocketAddrV6::new(ip, port, 0x1234, 7))
            );
        }
    }
}
