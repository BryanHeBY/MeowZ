//! Embedded runtime helpers for DNS state summaries, provider state
//! summaries, and transactional DNS candidate prepare/commit.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

use dashmap::DashMap;
use meowz_config::proxy_provider::ProxyProvider;
use meowz_config::raw::{RawConfig, RawDns};
use meowz_config::rule_provider::RuleProvider;
use meowz_config::{DnsAdmissionError, DnsConfig, DnsProxyChecks, PreparedFallbackGeoIp};
use meowz_tunnel::Tunnel;
use parking_lot::{Mutex, RwLock};
use serde_json::{json, Value};

/// Error produced while preparing or committing an embedded DNS update.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum DnsRuntimeError {
    Invalid(String),
    Unsupported(String),
    Expired(String),
    RequiresReattach(String),
    Busy(String),
    GeoIpUnavailable(String),
    ProxyUnavailable(String),
    ProxyUdpUnsupported(String),
    PersistFailed,
}

impl DnsRuntimeError {
    pub fn message(&self) -> &str {
        match self {
            Self::Invalid(msg)
            | Self::Unsupported(msg)
            | Self::Expired(msg)
            | Self::RequiresReattach(msg)
            | Self::Busy(msg)
            | Self::GeoIpUnavailable(msg)
            | Self::ProxyUnavailable(msg)
            | Self::ProxyUdpUnsupported(msg) => msg.as_str(),
            Self::PersistFailed => "failed to persist DNS configuration",
        }
    }

    pub(crate) fn from_config_error(error: &anyhow::Error) -> Self {
        let message = format!("{error:#}");
        match error.downcast_ref::<DnsAdmissionError>() {
            Some(DnsAdmissionError::GeoIpUnavailable) => Self::GeoIpUnavailable(message),
            Some(DnsAdmissionError::ProxyUnavailable { .. }) => Self::ProxyUnavailable(message),
            Some(DnsAdmissionError::ProxyUdpUnsupported { .. }) => {
                Self::ProxyUdpUnsupported(message)
            }
            None => Self::Invalid(message),
        }
    }
}

impl std::fmt::Display for DnsRuntimeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for DnsRuntimeError {}

/// Redacted summary of the active or candidate DNS state.
pub fn dns_state_summary(
    raw: &RawConfig,
    resolver: &meowz_dns::Resolver,
    enabled: bool,
    revision: u64,
    network_generation: u64,
    include_upstreams: bool,
) -> Value {
    let mut effective = json!({
        "revision": revision,
        "networkGeneration": network_generation,
        "enabled": enabled,
        "mode": resolver.mode().to_string(),
        "ipv6Lookups": raw
            .dns
            .as_ref()
            .and_then(|dns| dns.ipv6)
            .unwrap_or_else(|| meowz_config::effective_ipv6(raw.ipv6)),
        "ipv6Explicit": raw.dns.as_ref().is_some_and(|dns| dns.ipv6.is_some()),
        "fallbackGeoIp": resolver.fallback_geoip_reader().is_some(),
    });
    if include_upstreams {
        effective["upstreams"] = meowz_config::dns_upstream_summary(raw);
    }
    effective
}

/// Summary of configured proxy and rule provider load states.
pub fn provider_states_summary(
    raw: &RawConfig,
    proxy_providers: &DashMap<String, Arc<ProxyProvider>>,
    rule_providers: &HashMap<String, Arc<RuleProvider>>,
) -> Value {
    let proxies = raw
        .proxy_providers
        .iter()
        .flat_map(|entries| entries.keys())
        .map(|name| {
            let state = proxy_providers
                .get(name)
                .map_or("failed", |provider| provider.load_state());
            (name.clone(), state)
        })
        .collect::<BTreeMap<_, _>>();
    let rules = raw
        .rule_providers
        .iter()
        .flat_map(|entries| entries.keys())
        .map(|name| {
            let state = rule_providers
                .get(name)
                .map_or("failed", |provider| provider.load_state());
            (name.clone(), state)
        })
        .collect::<BTreeMap<_, _>>();
    json!({ "proxyProviders": proxies, "ruleProviders": rules })
}

/// Validated DNS configuration ready to be committed transactionally.
pub struct PreparedDnsCandidate {
    revision: u64,
    network_generation: u64,
    route: std::sync::Weak<meowz_tunnel::tunnel::RouteTable>,
    raw: RawDns,
    dns: DnsConfig,
    verified_geoip: Option<PreparedFallbackGeoIp>,
    proxy_checks: DnsProxyChecks,
    summary: Value,
    capture_changed: bool,
}

impl PreparedDnsCandidate {
    pub fn details(&self) -> &Value {
        &self.summary
    }

    pub fn capture_changed(&self) -> bool {
        self.capture_changed
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn network_generation(&self) -> u64 {
        self.network_generation
    }

    pub fn raw(&self) -> &RawDns {
        &self.raw
    }

    pub fn dns(&self) -> &DnsConfig {
        &self.dns
    }

    fn route_matches(&self, route: &Arc<meowz_tunnel::tunnel::RouteTable>) -> bool {
        self.route.ptr_eq(&Arc::downgrade(route))
    }
}

/// Inputs for [`prepare_dns_candidate`].
pub struct DnsPrepareParams<'a> {
    pub tunnel: &'a Tunnel,
    pub raw: &'a RwLock<RawConfig>,
    pub rule_providers: &'a RwLock<HashMap<String, Arc<RuleProvider>>>,
    pub resources: &'a Path,
    pub fallback_geoip: Option<&'a PreparedFallbackGeoIp>,
    pub require_geoip: bool,
    pub proxy_checks: DnsProxyChecks,
    pub expected_revision: u64,
    pub network_generation: u64,
    pub attached: bool,
    pub dns_yaml: RawDns,
}

/// Build and validate a DNS candidate while holding `CONFIG_MUTATION`.
///
/// `check_revision` runs after acquiring the configuration mutation lane and
/// returns the authoritative `(network_generation, attached)` state observed
/// under the embedder's own lock (or `Err(DnsRuntimeError::Expired(..))` when
/// `expected_revision` no longer matches).
pub async fn prepare_dns_candidate(
    params: DnsPrepareParams<'_>,
    check_revision: impl FnOnce() -> Result<(u64, bool), DnsRuntimeError>,
) -> Result<PreparedDnsCandidate, DnsRuntimeError> {
    let _lane = crate::routes::CONFIG_MUTATION.lock().await;
    let (network_generation, attached) = check_revision()?;
    let mut candidate = params.raw.read().clone();
    let old = candidate.dns.as_ref();
    if params.dns_yaml.listen.as_ref() != old.and_then(|dns| dns.listen.as_ref()) {
        return Err(DnsRuntimeError::Unsupported(
            "embedded DNS does not rebind a listener".into(),
        ));
    }
    let capture_changed = params.dns_yaml.fake_ip_range.as_ref()
        != old.and_then(|dns| dns.fake_ip_range.as_ref())
        || params.dns_yaml.fake_ip_range6.as_ref()
            != old.and_then(|dns| dns.fake_ip_range6.as_ref())
        || params.dns_yaml.store_fake_ip != old.and_then(|dns| dns.store_fake_ip);
    if capture_changed && attached {
        return Err(DnsRuntimeError::RequiresReattach(
            "DNS pool change requires stopping the attachment".into(),
        ));
    }
    candidate.dns = Some(params.dns_yaml.clone());
    let previous = params.tunnel.resolver();
    let route = params.tunnel.route_snapshot();
    let rules = params.rule_providers.read().clone();
    meowz_config::check_dns_proxy_capabilities(&candidate, &route.proxies, params.proxy_checks)
        .map_err(|error| DnsRuntimeError::from_config_error(&error))?;
    // Hosts may supply a current-thread runtime. Move the owned candidate
    // to the blocking pool rather than blocking the runtime (or cloning the
    // whole config). The commit still checks the captured network and route.
    let (candidate, verified_geoip) = if params.require_geoip {
        let resources = params.resources.to_path_buf();
        let fallback = params.fallback_geoip.cloned();
        tokio::task::spawn_blocking(move || {
            meowz_config::prepare_required_fallback_geoip(&candidate, &resources, fallback.as_ref())
                .map(|verified| (candidate, verified))
        })
        .await
        .map_err(|_| DnsRuntimeError::GeoIpUnavailable("GeoIP preparation task failed".into()))?
        .map_err(|error| DnsRuntimeError::from_config_error(&error))?
    } else {
        (candidate, None)
    };
    let dns = meowz_config::parse_dns_from_raw_with_fallback_geoip(
        &candidate,
        Some(params.resources),
        &route.proxies,
        Some(&rules),
        None,
        Some(&previous),
        Some(&route.dialer_registry),
        if params.require_geoip {
            verified_geoip.as_ref()
        } else {
            params.fallback_geoip
        },
    )
    .await
    .map_err(|error| DnsRuntimeError::from_config_error(&error))?;
    if !capture_changed && !dns.resolver.retain_fakeip_mappings(&previous) {
        return Err(DnsRuntimeError::RequiresReattach(
            "DNS candidate would replace a live fake-IP pool".into(),
        ));
    }
    let summary = dns_state_summary(
        &candidate,
        &dns.resolver,
        dns.enabled,
        params.expected_revision,
        network_generation,
        true,
    );
    Ok(PreparedDnsCandidate {
        revision: params.expected_revision,
        network_generation,
        route: Arc::downgrade(&route),
        raw: params.dns_yaml,
        dns,
        verified_geoip,
        proxy_checks: params.proxy_checks,
        summary,
        capture_changed,
    })
}

/// Live runtime state needed to commit a [`PreparedDnsCandidate`].
#[derive(Clone, Copy)]
pub struct DnsCommitContext<'a> {
    pub tunnel: &'a Tunnel,
    pub raw: &'a RwLock<RawConfig>,
    pub fallback_geoip: &'a Mutex<Option<PreparedFallbackGeoIp>>,
    pub require_geoip: bool,
    pub attached: bool,
    pub current_revision: u64,
    pub network_generation: u64,
    pub retire_queries: &'a dyn Fn(),
    pub publish_host_resolver: &'a dyn Fn(&DnsConfig),
}

/// Proof that the caller holds `CONFIG_MUTATION` during a synchronous DNS commit.
pub struct DnsCommitGuard<'a>(#[allow(dead_code)] tokio::sync::MutexGuard<'a, ()>);

/// Try to acquire `CONFIG_MUTATION` without blocking.
pub fn try_lock_dns_commit() -> Result<DnsCommitGuard<'static>, DnsRuntimeError> {
    crate::routes::CONFIG_MUTATION
        .try_lock()
        .map(DnsCommitGuard)
        .map_err(|_| DnsRuntimeError::Busy("configuration mutation in progress".into()))
}

/// Commit a prepared DNS candidate while already holding [`DnsCommitGuard`].
///
/// Embedders with an outer state mutex should call [`try_lock_dns_commit`],
/// lock their state mutex, validate ownership, and call this helper so the
/// lock order matches [`prepare_dns_candidate`].
pub fn commit_dns_with_guard(
    _guard: &DnsCommitGuard<'_>,
    ctx: DnsCommitContext<'_>,
    candidate: &PreparedDnsCandidate,
    persist: impl FnOnce() -> bool,
) -> Result<u64, DnsRuntimeError> {
    if ctx.current_revision != candidate.revision
        || ctx.network_generation != candidate.network_generation
        || !candidate.route_matches(&ctx.tunnel.route_snapshot())
    {
        return Err(DnsRuntimeError::Expired("DNS candidate is stale".into()));
    }
    if candidate.capture_changed && ctx.attached {
        return Err(DnsRuntimeError::RequiresReattach(
            "DNS pool change requires stopping the attachment".into(),
        ));
    }
    let next_revision = ctx
        .current_revision
        .checked_add(1)
        .ok_or_else(|| DnsRuntimeError::Expired("DNS revision exhausted".into()))?;
    if !persist() {
        return Err(DnsRuntimeError::PersistFailed);
    }

    let _publication = meowz_common::route_check::publishing();
    let next = &candidate.dns;
    let previous = ctx.tunnel.resolver();
    next.resolver.clear_cache();
    next.resolver
        .restore_reverse_cache(previous.reverse_cache_snapshot());
    crate::routes::publish_respect_rules(next, ctx.tunnel);
    (ctx.retire_queries)();
    next.resolver.activate_fake_ip_persistence();
    ctx.tunnel
        .set_resolver(Arc::clone(&next.resolver), next.enabled);
    (ctx.publish_host_resolver)(next);
    ctx.tunnel.invalidate_owned_system_dns_cache();
    *ctx.tunnel.dns_outbound_cell().write() = Some(ctx.tunnel.resolver_slot());
    // Retire only after the tunnel and host have moved to the live generation.
    // A rejected persistence callback must leave the old pool writable.
    if !Arc::ptr_eq(&previous, &next.resolver) {
        previous.retire_replaced_fake_ip(Some(next.resolver.as_ref()));
    }
    ctx.raw.write().dns = Some(candidate.raw.clone());
    ctx.tunnel.set_dns_proxy_checks(candidate.proxy_checks);
    let geoip = if ctx.require_geoip {
        candidate.verified_geoip.clone()
    } else {
        PreparedFallbackGeoIp::from_resolver(&next.resolver)
    };
    if let Some(geoip) = geoip {
        *ctx.fallback_geoip.lock() = Some(geoip);
    }
    Ok(next_revision)
}

/// Non-blocking transactional commit of a prepared DNS candidate.
pub fn commit_dns_candidate(
    ctx: DnsCommitContext<'_>,
    candidate: &PreparedDnsCandidate,
    persist: impl FnOnce() -> bool,
) -> Result<u64, DnsRuntimeError> {
    let guard = try_lock_dns_commit()?;
    commit_dns_with_guard(&guard, ctx, candidate, persist)
}

#[cfg(test)]
mod tests {
    use super::*;
    use meowz_common::DnsMode;
    use meowz_dns::Resolver;
    use meowz_trie::DomainTrie;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn test_resolver(mode: DnsMode) -> Arc<Resolver> {
        Arc::new(Resolver::new(
            vec![],
            vec![],
            mode,
            DomainTrie::new(),
            true,
            false,
        ))
    }

    #[test]
    fn dns_state_summary_redacts_secret_upstream_details() {
        let raw = meowz_config::parse_raw_yaml(
            r#"
dns:
  enable: true
  ipv6: false
  nameserver:
    - "https://dns.example.test/secret-path?proxy=secret-proxy#secret-sni.example.test"
"#,
        )
        .unwrap();
        let resolver = test_resolver(DnsMode::Normal);
        let summary = dns_state_summary(&raw, &resolver, true, 3, 7, false);
        assert_eq!(summary["revision"], 3);
        assert_eq!(summary["networkGeneration"], 7);
        assert_eq!(summary["enabled"], true);
        assert_eq!(summary["mode"], "normal");
        assert_eq!(summary["ipv6Lookups"], false);
        assert_eq!(summary["ipv6Explicit"], true);
        assert_eq!(summary["fallbackGeoIp"], false);
        assert!(summary.get("upstreams").is_none());

        let detailed = dns_state_summary(&raw, &resolver, true, 3, 7, true);
        assert_eq!(detailed["upstreams"]["primary"][0]["egress"], "namedProxy");
        let serialized = detailed.to_string();
        for secret in ["secret-path", "secret-proxy", "secret-sni"] {
            assert!(
                !serialized.contains(secret),
                "summary leaked {secret}: {serialized}"
            );
        }
    }

    #[test]
    fn provider_states_summary_reports_present_and_missing_providers() {
        let dir = tempfile::tempdir().unwrap();
        let proxy_path = dir.path().join("proxies.yaml");
        std::fs::write(
            &proxy_path,
            "proxies: [{name: node-a, type: socks5, server: 192.0.2.1, port: 1080}]",
        )
        .unwrap();
        let rule_path = dir.path().join("rules.yaml");
        std::fs::write(&rule_path, "payload:\n  - DOMAIN,example.com\n").unwrap();

        let raw = meowz_config::parse_raw_yaml(&format!(
            r#"
proxy-providers:
  loaded-p:
    type: file
    path: {}
  missing-p:
    type: file
    path: {}
rule-providers:
  loaded-r:
    type: file
    behavior: domain
    path: {}
  missing-r:
    type: file
    behavior: domain
    path: {}
"#,
            proxy_path.display(),
            proxy_path.display(),
            rule_path.display(),
            rule_path.display(),
        ))
        .unwrap();

        let loaded_proxy = Arc::new(
            ProxyProvider::new(
                "loaded-p",
                raw.proxy_providers
                    .as_ref()
                    .unwrap()
                    .get("loaded-p")
                    .unwrap(),
                Some(dir.path()),
                false,
                true,
                Default::default(),
            )
            .unwrap(),
        );
        let proxy_providers = DashMap::new();
        proxy_providers.insert("loaded-p".into(), loaded_proxy);

        let mut raw_rules = HashMap::new();
        raw_rules.insert(
            "loaded-r".into(),
            raw.rule_providers
                .as_ref()
                .unwrap()
                .get("loaded-r")
                .unwrap()
                .clone(),
        );
        let rule_providers = meowz_config::rule_provider::load_providers(
            &raw_rules,
            Some(dir.path()),
            &meowz_rules::ParserContext::default(),
            None,
            false,
        )
        .unwrap();

        let summary = provider_states_summary(&raw, &proxy_providers, &rule_providers);
        assert_eq!(summary["proxyProviders"]["missing-p"], "failed");
        assert_eq!(summary["ruleProviders"]["missing-r"], "failed");
        assert_eq!(
            summary["proxyProviders"]["loaded-p"],
            proxy_providers.get("loaded-p").unwrap().load_state()
        );
        assert_eq!(
            summary["ruleProviders"]["loaded-r"],
            rule_providers.get("loaded-r").unwrap().load_state()
        );
    }

    #[tokio::test]
    async fn prepare_and_commit_dns_candidate_is_transactional() {
        let dir = tempfile::tempdir().unwrap();
        let initial_raw = meowz_config::parse_raw_yaml(
            r#"
dns:
  enable: true
  enhanced-mode: normal
  nameserver:
    - 1.1.1.1
"#,
        )
        .unwrap();
        let mut initial_resolver = test_resolver(DnsMode::Normal);
        // Normal mode can still hold a mapping table for existing flows.
        let pool = Arc::new(
            meowz_dns::Pool::new(
                "198.19.0.0/16".parse().unwrap(),
                Arc::new(meowz_dns::MemoryStore::new(1024)),
            )
            .unwrap(),
        );
        Arc::get_mut(&mut initial_resolver)
            .unwrap()
            .set_fakeip_v4(Arc::clone(&pool));
        let tunnel = Tunnel::new(Arc::clone(&initial_resolver));
        let raw = RwLock::new(initial_raw);
        let rule_providers = RwLock::new(HashMap::new());
        let fallback_geoip = Mutex::new(None);
        let next_dns = meowz_config::parse_dns_yaml(
            r#"
enable: true
enhanced-mode: fake-ip
fake-ip-range: 198.18.0.1/16
nameserver:
  - 8.8.8.8
"#,
        )
        .unwrap();

        // Stale revision fails before constructing a candidate.
        let stale = prepare_dns_candidate(
            DnsPrepareParams {
                tunnel: &tunnel,
                raw: &raw,
                rule_providers: &rule_providers,
                resources: dir.path(),
                fallback_geoip: None,
                require_geoip: false,
                proxy_checks: DnsProxyChecks::None,
                expected_revision: 5,
                network_generation: 2,
                attached: false,
                dns_yaml: next_dns.clone(),
            },
            || Err(DnsRuntimeError::Expired("DNS revision changed".into())),
        )
        .await;
        assert!(matches!(stale, Err(DnsRuntimeError::Expired(_))));

        // Attached pool change returns RequiresReattach.
        let pool_change = prepare_dns_candidate(
            DnsPrepareParams {
                tunnel: &tunnel,
                raw: &raw,
                rule_providers: &rule_providers,
                resources: dir.path(),
                fallback_geoip: None,
                require_geoip: false,
                proxy_checks: DnsProxyChecks::None,
                expected_revision: 1,
                network_generation: 2,
                attached: true,
                dns_yaml: next_dns.clone(),
            },
            || Ok((2, true)),
        )
        .await;
        assert!(matches!(
            pool_change,
            Err(DnsRuntimeError::RequiresReattach(_))
        ));

        // A missing mandatory database is a typed error even on this
        // current-thread runtime. It cannot retire the active resolver.
        let needs_database = meowz_config::parse_dns_yaml(
            "enable: true\nnameserver: [127.0.0.1]\nfallback: [127.0.0.2]\nfallback-filter: {geoip: true, geoip-code: US}\n",
        ).unwrap();
        let unavailable = prepare_dns_candidate(
            DnsPrepareParams {
                tunnel: &tunnel,
                raw: &raw,
                rule_providers: &rule_providers,
                resources: dir.path(),
                fallback_geoip: None,
                require_geoip: true,
                proxy_checks: DnsProxyChecks::None,
                expected_revision: 1,
                network_generation: 2,
                attached: false,
                dns_yaml: needs_database,
            },
            || Ok((2, false)),
        )
        .await;
        assert!(matches!(
            unavailable,
            Err(DnsRuntimeError::GeoIpUnavailable(_))
        ));
        assert!(Arc::ptr_eq(&tunnel.resolver(), &initial_resolver));

        // Detached prepare succeeds and exposes candidate metadata.
        let mut candidate = prepare_dns_candidate(
            DnsPrepareParams {
                tunnel: &tunnel,
                raw: &raw,
                rule_providers: &rule_providers,
                resources: dir.path(),
                fallback_geoip: None,
                require_geoip: true,
                proxy_checks: DnsProxyChecks::None,
                expected_revision: 1,
                network_generation: 2,
                attached: false,
                dns_yaml: next_dns,
            },
            || Ok((2, false)),
        )
        .await
        .unwrap();
        assert!(candidate.capture_changed());
        assert_eq!(candidate.revision(), 1);
        assert_eq!(candidate.network_generation(), 2);
        assert_eq!(candidate.details()["mode"], "fake-ip");
        assert_eq!(candidate.raw().enhanced_mode.as_deref(), Some("fake-ip"));
        assert_eq!(candidate.dns().resolver.mode(), DnsMode::FakeIp);

        let retired = AtomicBool::new(false);
        let published = AtomicBool::new(false);

        // The host must not persist anything if the mutation lane is busy
        // or either component of the prepared identity has expired.
        let ctx = DnsCommitContext {
            tunnel: &tunnel,
            raw: &raw,
            fallback_geoip: &fallback_geoip,
            require_geoip: true,
            attached: false,
            current_revision: 1,
            network_generation: 2,
            retire_queries: &|| retired.store(true, Ordering::SeqCst),
            publish_host_resolver: &|_| published.store(true, Ordering::SeqCst),
        };
        let lane = try_lock_dns_commit().unwrap();
        assert!(matches!(
            commit_dns_candidate(ctx, &candidate, || unreachable!()),
            Err(DnsRuntimeError::Busy(_))
        ));
        drop(lane);
        for stale in [
            DnsCommitContext {
                current_revision: 99,
                ..ctx
            },
            DnsCommitContext {
                network_generation: 3,
                ..ctx
            },
        ] {
            assert!(matches!(
                commit_dns_candidate(stale, &candidate, || unreachable!()),
                Err(DnsRuntimeError::Expired(_))
            ));
            assert!(Arc::ptr_eq(&tunnel.resolver(), &initial_resolver));
        }
        assert!(!retired.load(Ordering::SeqCst));
        assert!(!published.load(Ordering::SeqCst));

        candidate.revision = u64::MAX;
        assert!(matches!(
            commit_dns_candidate(
                DnsCommitContext {
                    current_revision: u64::MAX,
                    ..ctx
                },
                &candidate,
                || unreachable!()
            ),
            Err(DnsRuntimeError::Expired(_))
        ));
        candidate.revision = 1;

        // Failed persist leaves live resolver and raw config untouched.
        let err = commit_dns_candidate(ctx, &candidate, || false).unwrap_err();
        assert_eq!(err, DnsRuntimeError::PersistFailed);
        assert!(pool.lookup("still-live.test").is_some());
        assert!(!retired.load(Ordering::SeqCst));
        assert!(!published.load(Ordering::SeqCst));
        assert_eq!(tunnel.resolver().mode(), DnsMode::Normal);
        assert_eq!(
            raw.read()
                .dns
                .as_ref()
                .and_then(|dns| dns.enhanced_mode.as_deref()),
            Some("normal")
        );

        // Successful commit swaps resolver, invokes hooks, and advances revision.
        let next_revision = commit_dns_candidate(ctx, &candidate, || true).unwrap();
        assert_eq!(next_revision, 2);
        assert!(pool.lookup("too-late.test").is_none());
        assert!(retired.load(Ordering::SeqCst));
        assert!(published.load(Ordering::SeqCst));
        assert_eq!(tunnel.resolver().mode(), DnsMode::FakeIp);
        assert_eq!(
            raw.read()
                .dns
                .as_ref()
                .and_then(|dns| dns.enhanced_mode.as_deref()),
            Some("fake-ip")
        );
    }
}
