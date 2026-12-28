//! Background subscription auto-refresh loop.
//!
//! Extracted from `main.rs` so downstream FFI callers that build a `Tunnel`
//! directly can wire the same auto-refresh behavior in without
//! reimplementing it.

use meowz_common::logbook::{self, Level};
use meowz_config::proxy_provider::ProxyProvider;
use meowz_config::raw::{RawConfig, RawSubscription};
use meowz_tunnel::Tunnel;
use parking_lot::RwLock;
use std::sync::Arc;
use tracing::{debug, error, info, warn};

fn due(source: &RawSubscription) -> bool {
    match (source.interval, source.last_updated) {
        (_, None) => true,
        (Some(interval), Some(last)) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            // Clamp before the cast so an excessive interval cannot wrap.
            now.saturating_sub(last) >= interval.min(meowz_common::MAX_DURATION_SECS) as i64
        }
        (None, Some(_)) => false,
    }
}

/// Poll subscriptions in `raw_config` every 60s; for each subscription whose
/// `interval` has elapsed (or which has never been fetched), download the
/// remote config, merge its proxies/groups/rules contribution (issue #640 —
/// local entries and sibling subscriptions survive), rebuild the tunnel, and
/// persist back to `config_path`. Runs forever; spawn as a background task.
///
/// The loop captures the tunnel weakly (issue #514): an embedder that drops
/// every `Tunnel` handle stops this loop instead of leaving it mutating a
/// dead tunnel's route table forever.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a shared handle wired at startup; grouping \
              them would only rename the same list"
)]
pub async fn run_loop(
    raw_config: Arc<RwLock<RawConfig>>,
    tunnel: Tunnel,
    // Backing config file for write-back — `None` under `--config-string`
    // (refreshes still apply in-memory; the persist step is skipped with a
    // warning rather than writing a phantom `./config.yaml`, issue #717).
    config_path: Option<String>,
    dns_server: Arc<RwLock<Option<meowz_api::routes::DnsServerHandle>>>,
    rule_providers: Arc<
        RwLock<std::collections::HashMap<String, Arc<meowz_config::rule_provider::RuleProvider>>>,
    >,
    // The live proxy-provider registry — `materialize_proxy_providers`
    // reuses its entries for still-declared names so committed groups
    // keep the live provider's slot, health state, and fetched content
    // instead of rebinding a freshly loaded (initially empty) provider.
    proxy_providers: Arc<dashmap::DashMap<String, Arc<ProxyProvider>>>,
    // The live provider-dialer cell (`Config::provider_dialer_registry`) —
    // providers a commit materializes for newly declared defs share the
    // registry the tunnel republishes (issue #489).
    provider_dialer_registry: meowz_proxy::dialer::ProxyRegistry,
    // Shared supervisor — reconciled after each committed registry swap so
    // provider additions/removals/interval changes gain/lose their refresh
    // task without a restart (issue #543).
    rule_provider_refresh: Arc<meowz_config::rule_provider_refresh::RefreshSupervisor>,
    // Shared supervisor for the proxy-provider `interval` tasks —
    // `commit_proxy_providers` reconciles it against the committed
    // declarations after each registry swap (issue #625).
    proxy_provider_refresh: Arc<
        meowz_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor,
    >,
    // The running named listeners (startup snapshot — refreshes never
    // rebind them): their `proxy:`/`rule:` overrides gate every route
    // the loop would publish.
    running_listeners: Vec<meowz_config::NamedListener>,
) {
    run_loop_with_revision(
        raw_config,
        tunnel,
        config_path,
        None,
        dns_server,
        rule_providers,
        proxy_providers,
        provider_dialer_registry,
        rule_provider_refresh,
        proxy_provider_refresh,
        running_listeners,
    )
    .await;
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a shared handle wired at startup; grouping \
              them would only rename the same list"
)]
pub async fn run_loop_with_revision(
    raw_config: Arc<RwLock<RawConfig>>,
    tunnel: Tunnel,
    config_path: Option<String>,
    config_revision: Option<Arc<meowz_config::ConfigFileRevision>>,
    dns_server: Arc<RwLock<Option<meowz_api::routes::DnsServerHandle>>>,
    rule_providers: Arc<
        RwLock<std::collections::HashMap<String, Arc<meowz_config::rule_provider::RuleProvider>>>,
    >,
    proxy_providers: Arc<dashmap::DashMap<String, Arc<ProxyProvider>>>,
    provider_dialer_registry: meowz_proxy::dialer::ProxyRegistry,
    rule_provider_refresh: Arc<meowz_config::rule_provider_refresh::RefreshSupervisor>,
    proxy_provider_refresh: Arc<
        meowz_config::proxy_provider_refresh::ProxyProviderRefreshSupervisor,
    >,
    running_listeners: Vec<meowz_config::NamedListener>,
) {
    // Same provider-cache directory `load_config` used at startup — trusted
    // rebuilds of the daemon's own config must keep resolving relative
    // rule-provider paths the same way, not hard-fail with `cache_dir: None`
    // (issue #429 follow-up). A `--config-string` run has no backing file —
    // `None` reproduces startup's strictness instead of inventing a root
    // (issue #717).
    let cache_dir = config_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(meowz_config::resource_cache_dir_for_config_path);
    let weak = tunnel.weak_inner();
    drop(tunnel);
    loop {
        // Pin the tunnel for one pass only — between passes it may be
        // dropped, in which case this loop exits.
        let Some(inner) = weak.upgrade() else {
            info!("tunnel dropped; stopping subscription refresh loop");
            return;
        };
        let tunnel = Tunnel::from_inner(inner);
        let subs_to_refresh: Vec<_> = {
            let _lane = meowz_api::routes::CONFIG_MUTATION.lock().await;
            let raw = raw_config.read();
            raw.subscriptions
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .filter(|source| due(source))
                .map(|source| {
                    (
                        source.name.clone(),
                        tunnel.subscription_instance(&source.name),
                    )
                })
                .collect()
        };

        for (queued_name, queued_instance) in subs_to_refresh {
            // The preceding fetch may have yielded long enough for a
            // deletion, replacement, or manual refresh to commit.
            let (source, strict, route, refresh, download_proxy, lane) = {
                let lane = meowz_api::routes::CONFIG_MUTATION.lock().await;
                let raw = raw_config.read();
                let Some(source) = raw
                    .subscriptions
                    .as_deref()
                    .unwrap_or_default()
                    .iter()
                    .find(|source| source.name == queued_name && due(source))
                else {
                    continue;
                };
                let instance = tunnel.subscription_instance(&queued_name);
                if !Arc::ptr_eq(&instance, &queued_instance) {
                    continue;
                }
                let download_proxy = match meowz_config::internal_http::resolve_download_proxy(
                    &provider_dialer_registry,
                    source.proxy.as_deref(),
                ) {
                    Ok(proxy) => proxy,
                    Err(error) => {
                        warn!(subscription = %queued_name, %error, "Subscription proxy unavailable");
                        meowz_api::routes::subscription_failed(&queued_name, &format!("{error:#}"));
                        continue;
                    }
                };
                (
                    source.clone(),
                    raw.strict.unwrap_or(false),
                    tunnel.route_snapshot(),
                    instance.begin(),
                    download_proxy,
                    lane,
                )
            };
            let (name, url) = (&source.name, &source.url);
            let matches_source = |current: &&mut RawSubscription| {
                current.name == source.name
                    && current.url == source.url
                    && current.proxy == source.proxy
                    && current.interval == source.interval
                    && current.last_updated == source.last_updated
            };
            let refresh_is_current =
                || refresh.is_current() && Arc::ptr_eq(&route, &tunnel.route_snapshot());
            info!("Auto-refreshing subscription '{}'", name);
            // `strict` is a property of the daemon's live config, not the
            // fetched subscription payload — it gates both payload shape
            // errors in the parser and ECH pre-resolution below. A remote
            // payload defect (`PayloadDefect`) degrades: the iteration
            // stamps `last_updated`, retains the previously applied
            // contribution, and retries at `interval` — never a
            // daemon-wide kill switch over third-party bytes.
            let fetched = meowz_api::routes::dispatch_subscription_fetch(
                lane,
                meowz_config::subscription::fetch_subscription(
                    url,
                    strict,
                    download_proxy.as_ref(),
                ),
            )
            .await;
            match fetched {
                Ok(mut fetched) => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64;

                    // Pre-resolve any DNS-sourced ECH configs before taking the
                    // mutation lane — preresolve_ech is async network I/O and
                    // must not serialize other config commits.
                    if let Err(e) =
                        meowz_config::ech_dns::preresolve_ech(&mut fetched.proxies, strict).await
                    {
                        let _lane = meowz_api::routes::CONFIG_MUTATION.lock().await;
                        if !refresh_is_current() {
                            continue;
                        }
                        warn!(
                            "subscription '{}': ECH pre-resolution failed (strict mode): {}; \
                             skipping refresh",
                            name, e
                        );
                        meowz_api::routes::subscription_failed(
                            name,
                            &format!("ECH pre-resolution failed: {e}"),
                        );
                        // Same stamping as the rebuild-error arms below —
                        // a statically-defective payload shouldn't
                        // re-download every 60 s either (issue #533 review).
                        // In-lane so a sibling commit's clone→write can't
                        // silently drop the stamp.
                        let mut live = raw_config.write();
                        if let Some(sub) = live
                            .subscriptions
                            .as_mut()
                            .and_then(|subs| subs.iter_mut().find(matches_source))
                        {
                            sub.last_updated = Some(now);
                        }
                        continue;
                    }

                    // Issue #514: the commit runs inside the same
                    // `CONFIG_MUTATION` lane every API mutation uses, and
                    // builds the candidate on a CLONE — `raw_config` is only
                    // written after the rebuild succeeds. Previously the
                    // fetched payload was written into the live raw config
                    // first, so a failed rebuild left `GET /configs` and the
                    // next cold start carrying a rejected config while the
                    // running routing stayed old.
                    let _lane = meowz_api::routes::CONFIG_MUTATION.lock().await;
                    if !refresh_is_current() {
                        continue;
                    }
                    let candidate = {
                        let mut c = raw_config.read().clone();

                        // A `DELETE /api/subscriptions/{name}` landing while
                        // the fetch was in flight removes the entry under
                        // this lane — re-verify inside it so the fetched
                        // payload cannot resurrect a deleted subscription
                        // (same guard the manual refresh endpoint runs,
                        // issue #543 review).
                        // A same-name re-add or rewrite with a different
                        // URL is likewise stale — the fetched payload came
                        // from the old source (issue #543 review).
                        let Some(sub) = c
                            .subscriptions
                            .as_mut()
                            .and_then(|subs| subs.iter_mut().find(matches_source))
                        else {
                            info!(
                                "subscription '{name}' removed or changed while its \
                                 refresh was in flight; discarding fetched payload"
                            );
                            continue;
                        };
                        sub.last_updated = Some(now);

                        // Contribution merge (issue #640): the payload
                        // replaces only this subscription's tracked entries
                        // — local proxies/groups/rules and sibling
                        // subscriptions' content survive the refresh.
                        let counts = match meowz_config::subscription::try_apply_subscription(
                            &mut c, name, fetched,
                        ) {
                            Ok(Some(counts)) => counts,
                            Ok(None) => continue,
                            Err(error) => {
                                meowz_api::routes::subscription_failed(name, error);
                                continue;
                            }
                        };
                        debug!(
                            "subscription '{name}': committed \
                             {} proxies / {} groups / {} rules (merged totals)",
                            counts.proxies, counts.proxy_groups, counts.rules
                        );
                        c
                    };

                    let resolver = tunnel.resolver_slot();
                    // Rebuild against the live provider slots and the global
                    // selector store — the empty-providers variant would
                    // strand `use:`/`include-all` group members (and the
                    // dialer chains provider nodes declare, issue #489) on
                    // every subscription commit.
                    let rebuild = tokio::task::spawn_blocking({
                        let candidate = candidate.clone();
                        let cache_dir = cache_dir.clone();
                        let provider_dialer_registry = provider_dialer_registry.clone();
                        // Snapshot inside the mutation lane so the rebuild
                        // resolves `use:` against the committed provider set.
                        let proxy_providers: std::collections::HashMap<_, _> = proxy_providers
                            .iter()
                            .map(|e| (e.key().clone(), Arc::clone(e.value())))
                            .collect();
                        let selection = tunnel.selection_backing();
                        let dns_cell = tunnel.dns_outbound_cell();
                        let direct_policy = tunnel.direct_policy_cell();
                        move || {
                            // The runtime variant attaches the tunnel's
                            // selection backing so a `select` group in the
                            // fetched config keeps the user's persisted
                            // choice — the plain resolver variant would
                            // reset every selector to its first member on
                            // each refresh (issue #543). The candidate's
                            // provider set still loads fresh and is swapped
                            // into the live registry only once validated
                            // (issue #533).
                            meowz_config::rebuild_from_raw_runtime_with_direct_policy(
                                &candidate,
                                Some(&resolver),
                                &proxy_providers,
                                cache_dir.as_deref(),
                                &provider_dialer_registry,
                                &selection,
                                &dns_cell,
                                None,
                                Some(&direct_policy),
                                None,
                            )
                        }
                    })
                    .await;

                    match rebuild {
                        Ok(Ok(result)) => {
                            let meowz_config::RebuildResult {
                                proxies: new_proxies,
                                rules: new_rules,
                                sub_rules: new_sub_rules,
                                https,
                                dialer_registry: new_registry,
                                rule_providers: new_rule_providers,
                                proxy_providers: new_proxy_providers,
                                prefetched_payloads: new_prefetched_payloads,
                                dropped_providers,
                                tailscale_nodes,
                            } = result;
                            // Same guard as `apply_raw_to_tunnel`: a group
                            // warn-dropped under lenient parsing must not
                            // commit silently — rules still reference it
                            // and would dead-route (issue #543 review).
                            if let Some(missing) = candidate
                                .proxy_groups
                                .as_deref()
                                .unwrap_or_default()
                                .iter()
                                .map(|group| group.name.clone())
                                .find(|name| !new_proxies.contains_key(name.as_str()))
                            {
                                warn!(
                                    "subscription '{name}': proxy group '{missing}' \
                                     failed validation; NOT committing"
                                );
                                meowz_api::routes::subscription_failed(
                                    name,
                                    &format!("proxy group '{missing}' failed validation"),
                                );
                                let mut live = raw_config.write();
                                if let Some(sub) = live
                                    .subscriptions
                                    .as_mut()
                                    .and_then(|subs| subs.iter_mut().find(matches_source))
                                {
                                    sub.last_updated = Some(now);
                                }
                                continue;
                            }
                            // Same prospective-route sweep as
                            // `apply_raw_to_tunnel`: a refresh that drops a
                            // running listener's forced proxy or selected
                            // block must not publish — the inbound cannot
                            // be re-pointed without a restart.
                            if let Err((_status, msg)) =
                                meowz_api::routes::listener_route_deps_guard(
                                    &running_listeners,
                                    &candidate,
                                    &new_proxies,
                                    &new_sub_rules,
                                    &new_proxy_providers,
                                )
                            {
                                warn!("subscription '{name}': {msg}; NOT committing");
                                meowz_api::routes::subscription_failed(name, &msg);
                                let mut live = raw_config.write();
                                if let Some(sub) = live
                                    .subscriptions
                                    .as_mut()
                                    .and_then(|subs| subs.iter_mut().find(matches_source))
                                {
                                    sub.last_updated = Some(now);
                                }
                                continue;
                            }
                            // A swapped proxy set changes the objects a
                            // `#name` nameserver or `rule-set:` policy key
                            // references — reconcile BEFORE the raw write so
                            // the old-vs-candidate comparison still sees the
                            // previous raw (issue #514 review).
                            let dns = match meowz_api::routes::reconcile_dns_config(
                                &raw_config,
                                &candidate,
                                config_path.as_deref(),
                                &new_proxies,
                                Some(&new_rule_providers),
                                Some(&new_prefetched_payloads),
                                Some(tunnel.resolver()),
                                Some(&new_registry),
                            )
                            .await
                            {
                                Ok(dns) => dns,
                                Err((_status, msg)) => {
                                    // reconcile_dns_config's contract: Err
                                    // rejects the whole mutation. Committing
                                    // anyway would swap routing while the
                                    // retained resolver's `#name` adapters
                                    // lose their registry cell — dead refs
                                    // that fail closed forever (issue #533
                                    // review). Skip the commit entirely; the
                                    // next interval retries.
                                    warn!(
                                        "subscription '{name}': dns reconcile failed; \
                                         NOT committing: {msg}"
                                    );
                                    meowz_api::routes::subscription_failed(
                                        name,
                                        &format!("DNS reconcile failed: {msg}"),
                                    );
                                    let mut live = raw_config.write();
                                    if let Some(sub) = live
                                        .subscriptions
                                        .as_mut()
                                        .and_then(|subs| subs.iter_mut().find(matches_source))
                                    {
                                        sub.last_updated = Some(now);
                                    }
                                    continue;
                                }
                            };

                            // The named-TUN fake-IP guard from
                            // `commit_raw_candidate`: a refresh moving the
                            // pool under a running named device strands
                            // its pinned range — refuse before anything
                            // publishes (the next interval retries).
                            if let (Some(dns), Some(meowz_tunnel::TunOwner::Named(tun_name))) =
                                (&dns, tunnel.tun_owner())
                            {
                                if meowz_api::routes::tun_fake_ip_changed(
                                    &tunnel.resolver(),
                                    &dns.resolver,
                                ) {
                                    let msg = format!(
                                        "resolver change moves the fake-IP pool while \
                                         named `type: tun` listener '{tun_name}' is running \
                                         — the device pins the pool it started with; \
                                         restart meowz to apply it"
                                    );
                                    warn!("subscription '{name}': {msg}; NOT committing");
                                    meowz_api::routes::subscription_failed(name, &msg);
                                    let mut live = raw_config.write();
                                    if let Some(sub) = live
                                        .subscriptions
                                        .as_mut()
                                        .and_then(|subs| subs.iter_mut().find(matches_source))
                                    {
                                        sub.last_updated = Some(now);
                                    }
                                    continue;
                                }
                            }
                            if meowz_api::routes::shutdown_requested() {
                                info!(
                                    "Skipping subscription '{}' commit: server is shutting down",
                                    name
                                );
                                continue;
                            }
                            // Publish the rebuilt resolver to every
                            // consumer before the route swap drops the old
                            // registry cell — a `#name` upstream resolving
                            // through the standalone DNS server's or host
                            // hook's OLD resolver would fail closed until
                            // `publish_dns` runs (issue #533).
                            let publication = meowz_common::route_check::publishing();
                            if let Some(dns) = &dns {
                                meowz_api::routes::install_resolver_everywhere(
                                    &tunnel,
                                    dns_server.as_ref(),
                                    dns,
                                );
                            }
                            tunnel.update_routing_with_https(
                                new_proxies,
                                new_rules,
                                new_sub_rules,
                                new_registry,
                                https,
                            );
                            // `dns.respect-rules`: publish after the route
                            // swap so a rule-routed upstream dial can never
                            // read the new resolver against the old table.
                            if let Some(dns) = &dns {
                                meowz_api::routes::publish_respect_rules(dns, &tunnel);
                            }
                            // Commit point: the candidate's provider sets —
                            // already referenced by the rules and DNS
                            // `rule-set:` matchers — become the live
                            // registries (issue #533 review); the interval
                            // refresh loops follow the committed set
                            // (issue #543).
                            rule_provider_refresh
                                .commit_registry(&rule_providers, new_rule_providers);
                            meowz_api::routes::commit_proxy_providers(
                                &proxy_providers,
                                &new_proxy_providers,
                                candidate.strict.unwrap_or(false),
                                candidate.proxy_providers.as_ref(),
                                &proxy_provider_refresh,
                            );
                            dropped_providers.record();
                            meowz_api::routes::tailscale::commit_tailscale_generation(
                                &tunnel,
                                &candidate,
                                tailscale_nodes,
                            );
                            // Commit raw + routing together inside the lane:
                            // the on-disk/dashboard view and the running
                            // router can no longer diverge on failure.
                            // Keep the dashboard's live raw view with the
                            // running router. Persistence follows below and
                            // can be refused independently.
                            // NB: this bypasses `swap_config_and_reconcile_tun`
                            // — sound only because a fetched subscription can
                            // never alter `tun:`/`dns:`/`max-connections`, so
                            // no TUN/DNS reconcile can be owed. If a future
                            // merge widens the candidate's sections, route it
                            // through the reconcile instead (issue #543
                            // review).
                            let update = meowz_api::routes::subscription_update(
                                &raw_config.read(),
                                &candidate,
                                name,
                            );
                            *raw_config.write() = candidate.clone();
                            drop(publication);
                            if let Some(dns) = dns {
                                meowz_api::routes::publish_dns(&tunnel, dns_server.as_ref(), &dns)
                                    .await;
                            }
                            // Health-check tasks follow the new group set
                            // (issue #514).
                            tunnel.reconcile_health_checks(
                                &meowz_config::extract_health_check_specs_with_default(
                                    candidate.proxy_groups.as_deref().unwrap_or(&[]),
                                    meowz_config::effective_health_check_lazy(
                                        candidate.health_check_lazy,
                                    ),
                                ),
                            );
                            // Save while still in the lane: every other
                            // writer serializes its rename under
                            // `CONFIG_MUTATION`, so the file's last writer
                            // must follow commit order — otherwise an older
                            // candidate's rename can land last and
                            // resurrect stale state on restart (issue #543
                            // review). A `--config-string` run has no
                            // backing file — keep the in-memory refresh and
                            // skip the write instead of inventing
                            // `./config.yaml` (issue #717).
                            let persisted = match config_path.as_deref().filter(|p| !p.is_empty()) {
                                Some(path) => meowz_config::save_raw_config_checked_async(
                                    path,
                                    &candidate,
                                    config_revision.as_deref(),
                                )
                                .await
                                .map(|()| true),
                                None => Ok(false),
                            };
                            match persisted {
                                Ok(persisted) => {
                                    if persisted {
                                        info!(subscription = %name, runtime_applied = true, persisted, "Subscription refreshed and saved");
                                    } else {
                                        warn!(subscription = %name, runtime_applied = true, persisted, "Subscription refreshed in memory. No backing config file (--config-string)");
                                    }
                                    if let Some(update) = update {
                                        update
                                            .field("runtime_applied", true)
                                            .field("persisted", persisted)
                                            .record();
                                    }
                                }
                                Err(error) => {
                                    // The routing commit already landed. A failed
                                    // write must show up even when the feed was
                                    // unchanged, and must not clear the failure
                                    // state with a success event for this refresh.
                                    let error = error.to_string();
                                    warn!(subscription = %name, runtime_applied = true, persisted = false, %error, "Subscription refreshed in memory. Saving config failed");
                                    logbook::event(
                                        logbook::kind::SUBSCRIPTION_UPDATE,
                                        Level::Error,
                                        format!("Subscription '{name}' refreshed in memory. Saving config failed: {error}"),
                                    )
                                    .subject(name.as_str())
                                    .field("runtime_applied", true)
                                    .field("persisted", false)
                                    .field("error", error)
                                    .coalesce()
                                    .record();
                                }
                            }
                        }
                        Ok(Err(e)) => {
                            error!("Failed to rebuild after refreshing '{}': {}", name, e);
                            meowz_api::routes::subscription_failed(name, &format!("{e:#}"));
                            // Still stamp `last_updated` on the live raw —
                            // without it the next 60 s pass re-downloads and
                            // re-fails forever instead of honoring
                            // `interval` (issue #514 review).
                            let mut live = raw_config.write();
                            if let Some(sub) = live
                                .subscriptions
                                .as_mut()
                                .and_then(|subs| subs.iter_mut().find(matches_source))
                            {
                                sub.last_updated = Some(now);
                            }
                        }
                        Err(e) => {
                            error!(
                                "Failed to join rebuild task after refreshing '{}': {}",
                                name, e
                            );
                            meowz_api::routes::subscription_failed(
                                name,
                                &format!("the rebuild task failed: {e}"),
                            );
                            // Same stamping as the rebuild-error arm — a
                            // panicking task shouldn't re-download every
                            // 60 s either.
                            let mut live = raw_config.write();
                            if let Some(sub) = live
                                .subscriptions
                                .as_mut()
                                .and_then(|subs| subs.iter_mut().find(matches_source))
                            {
                                sub.last_updated = Some(now);
                            }
                        }
                    }
                }
                Err(e) => {
                    let _lane = meowz_api::routes::CONFIG_MUTATION.lock().await;
                    if !refresh_is_current() {
                        continue;
                    }
                    error!("Failed to refresh subscription '{}': {}", name, e);
                    meowz_api::routes::subscription_failed(name, &format!("{e:#}"));
                    // A payload defect is permanent until the publisher fixes
                    // it — stamp `last_updated` so the pass honors `interval`
                    // rather than re-downloading the same garbled body every
                    // 60 s (issue #533 review). Transport failures stay
                    // unstamped so a flaky network retries next pass.
                    if e.downcast_ref::<meowz_config::subscription::PayloadDefect>()
                        .is_some()
                    {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs() as i64;
                        let mut live = raw_config.write();
                        if let Some(sub) = live
                            .subscriptions
                            .as_mut()
                            .and_then(|subs| subs.iter_mut().find(matches_source))
                        {
                            sub.last_updated = Some(now);
                        }
                    }
                }
            }
        }

        drop(tunnel);
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}
