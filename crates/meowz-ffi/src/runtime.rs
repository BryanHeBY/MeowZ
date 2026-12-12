//! Runtime mutations for the owner of an embedded engine.

use std::sync::{mpsc, Arc};

use meowz_config::{raw::RawDns, DnsConfig};

use crate::{engine::Engine, Bytes, EngineHandle, Host, Status};

pub(crate) fn host_resolver(
    host: &Arc<Host>,
    dns: &DnsConfig,
) -> Option<Arc<dyn meowz_common::HostResolver>> {
    if !dns.enabled && host.dns.enabled() {
        let hook = Arc::clone(host);
        return Some(hook);
    }
    (dns.enabled || cfg!(any(target_os = "android", target_os = "ios"))).then(|| {
        Arc::new(meowz_dns::ResolverHostHook::new_with_proxy_resolver(
            Arc::clone(&dns.resolver),
            dns.proxy_resolver.clone(),
        )) as Arc<dyn meowz_common::HostResolver>
    })
}

/// # Safety
/// The C caller retains a live engine handle for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_network_changed(
    handle: *const EngineHandle,
    generation: u64,
) -> Status {
    let Some(engine) = (unsafe { handle.as_ref() }) else {
        return Status::Invalid;
    };
    let mut state = engine.state.lock();
    if engine.stop.is_cancelled() {
        return Status::Closed;
    }
    let Some(ready) = &state.ready else {
        return Status::Busy;
    };
    let _publication =
        (generation > engine.host.dns.generation()).then(meowz_common::route_check::publishing);
    let result = engine.host.dns.advance(generation);
    if result != Status::Ok || generation == state.network_generation {
        return result;
    }
    #[cfg(feature = "scoped-dns-ffi")]
    engine
        .host
        .scoped_dns
        .revoke(|| ready.tunnel.resolver().retire_reply_epoch());
    let provider_members: Vec<_> = ready
        .proxies
        .iter()
        .flat_map(|entry| entry.value().proxies())
        .collect();
    ready
        .tunnel
        .flush_for_outbound_interface_change(meowz_tunnel::TrackedTcp::Cancel, provider_members);
    state.network_generation = generation;
    Status::Ok
}

/// # Safety
/// The handle and output storage are valid throughout the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_get_network_generation(
    handle: *const EngineHandle,
    out: *mut u64,
) -> Status {
    let (Some(engine), Some(out)) = (unsafe { (handle.as_ref(), out.as_mut()) }) else {
        return Status::Invalid;
    };
    let state = engine.state.lock();
    if engine.stop.is_cancelled() {
        return Status::Closed;
    }
    if state.ready.is_none() {
        return Status::Busy;
    }
    *out = state.network_generation;
    Status::Ok
}

/// # Safety
/// The handle and output storage are valid throughout the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_get_dns_revision(
    handle: *const EngineHandle,
    out: *mut u64,
) -> Status {
    let (Some(engine), Some(out)) = (unsafe { (handle.as_ref(), out.as_mut()) }) else {
        return Status::Invalid;
    };
    let state = engine.state.lock();
    if engine.stop.is_cancelled() {
        return Status::Closed;
    }
    if state.ready.is_none() {
        return Status::Busy;
    }
    *out = state.dns_revision;
    Status::Ok
}

pub struct DnsCandidate {
    engine: std::sync::Weak<Engine>,
    revision: u64,
    network_generation: u64,
    route: std::sync::Weak<meowz_tunnel::tunnel::RouteTable>,
    raw: RawDns,
    dns: DnsConfig,
    verified_geoip: Option<meowz_config::PreparedFallbackGeoIp>,
    proxy_checks: meowz_config::DnsProxyChecks,
    summary: serde_json::Value,
    capture_changed: bool,
}

type PersistDns = unsafe extern "C" fn(*mut std::ffi::c_void) -> i32;

pub(crate) fn ready(engine: &Engine) -> Result<crate::engine::Ready, Status> {
    let state = engine.state.lock();
    if engine.stop.is_cancelled() {
        return Err(Status::Closed);
    }
    state.ready.clone().ok_or(Status::Busy)
}

/// # Safety
/// The live engine and writable output slots are valid for the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_get_provider_states(
    engine: *const EngineHandle,
    buffer: *mut std::ffi::c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    let Some(engine) = (unsafe { engine.as_ref() }) else {
        return Status::Invalid;
    };
    let ready = match ready(engine) {
        Ok(ready) => ready,
        Err(status) => return status,
    };
    let (proxy_names, rule_names): (Vec<_>, Vec<_>) = {
        let raw = ready.raw.read();
        (
            raw.proxy_providers
                .iter()
                .flat_map(|entries| entries.keys().cloned())
                .collect(),
            raw.rule_providers
                .iter()
                .flat_map(|entries| entries.keys().cloned())
                .collect(),
        )
    };
    let proxies = proxy_names
        .into_iter()
        .map(|name| {
            let state = ready
                .proxies
                .get(&name)
                .map_or("failed", |provider| provider.load_state());
            (name, state)
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let providers = ready.rule_providers.read();
    let rules = rule_names
        .into_iter()
        .map(|name| {
            let state = providers
                .get(&name)
                .map_or("failed", |provider| provider.load_state());
            (name, state)
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let states = serde_json::json!({ "proxyProviders": proxies, "ruleProviders": rules });
    drop(providers);
    unsafe { crate::history::write_result(Ok(states), buffer, capacity, required) }
}

fn prepare_dns(
    engine: &Arc<Engine>,
    expected_revision: u64,
    yaml: &str,
    proxy_checks: Option<meowz_config::DnsProxyChecks>,
) -> Result<DnsCandidate, (Status, String)> {
    let dns = meowz_config::parse_dns_yaml(yaml)
        .map_err(|error| (Status::Invalid, format!("{error:#}")))?;
    let ready = ready(engine).map_err(|status| (status, String::new()))?;
    let runtime = ready.runtime.clone();
    let proxy_checks = proxy_checks.unwrap_or(ready.dns_checks.proxy);
    let engine = Arc::clone(engine);
    let (sender, result) = mpsc::channel();
    runtime.spawn(async move {
        let result = tokio::select! {
            biased;
            () = engine.stop.cancelled() => Err((Status::Closed, String::new())),
            result = build_candidate(&engine, &ready, expected_revision, dns, proxy_checks) => result,
        };
        let _ = sender.send(result);
    });
    result
        .recv()
        .unwrap_or_else(|_| Err((Status::Closed, String::new())))
}

/// # Safety
/// The live engine, input bytes and writable output slots are valid for the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_prepare_dns(
    engine: *const EngineHandle,
    expected_revision: u64,
    yaml: Bytes,
    out: *mut *mut DnsCandidate,
    error: *mut std::ffi::c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    unsafe {
        prepare_dns_ffi(
            engine,
            expected_revision,
            yaml,
            None,
            out,
            error,
            capacity,
            required,
        )
    }
}

/// # Safety
/// The live engine, input bytes and writable output slots are valid for the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_prepare_dns_ex(
    engine: *const EngineHandle,
    expected_revision: u64,
    yaml: Bytes,
    proxy_flags: u32,
    out: *mut *mut DnsCandidate,
    error: *mut std::ffi::c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    let Some(proxy_checks) = crate::diagnostics::DnsChecks::proxy_from_flags(proxy_flags) else {
        if let Some(out) = unsafe { out.as_mut() } {
            *out = std::ptr::null_mut();
        }
        unsafe {
            crate::diagnostics::copy_message("invalid DNS proxy flags", error, capacity, required);
        };
        return Status::Invalid;
    };
    unsafe {
        prepare_dns_ffi(
            engine,
            expected_revision,
            yaml,
            Some(proxy_checks),
            out,
            error,
            capacity,
            required,
        )
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn prepare_dns_ffi(
    engine: *const EngineHandle,
    expected_revision: u64,
    yaml: Bytes,
    proxy_checks: Option<meowz_config::DnsProxyChecks>,
    out: *mut *mut DnsCandidate,
    error: *mut std::ffi::c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    let (Some(engine), Some(out)) = (unsafe { (engine.as_ref(), out.as_mut()) }) else {
        return Status::Invalid;
    };
    *out = std::ptr::null_mut();
    let result = unsafe { yaml.to_string(256 * 1024) }
        .ok_or_else(|| (Status::Invalid, "invalid DNS YAML input".into()))
        .and_then(|yaml| prepare_dns(engine, expected_revision, &yaml, proxy_checks));
    let (status, message) = match result {
        Ok(candidate) => {
            *out = Box::into_raw(Box::new(candidate));
            (Status::Ok, String::new())
        }
        Err(failure) => failure,
    };
    unsafe { crate::diagnostics::copy_message(&message, error, capacity, required) };
    status
}

/// # Safety
/// The host owns the live handle and calls outside any MeowZ callback.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_commit_dns(
    engine: *const EngineHandle,
    candidate: *const DnsCandidate,
    persist: Option<PersistDns>,
    context: *mut std::ffi::c_void,
    out: *mut u64,
) -> Status {
    let (Some(engine), Some(candidate), Some(out)) =
        (unsafe { (engine.as_ref(), candidate.as_ref(), out.as_mut()) })
    else {
        return Status::Invalid;
    };
    let result = apply_candidate(engine, candidate, || {
        persist.is_none_or(|callback| unsafe { callback(context) == 1 })
    });
    match result {
        Ok(revision) => {
            *out = revision;
            Status::Ok
        }
        Err(status) => status,
    }
}

/// # Safety
/// The caller exclusively owns the candidate and has finished all calls using it.
#[no_mangle]
pub unsafe extern "C" fn meowz_dns_candidate_release(candidate: *mut DnsCandidate) {
    if !candidate.is_null() {
        drop(unsafe { Box::from_raw(candidate) });
    }
}

/// # Safety
/// The live engine and writable output slots are valid for the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_get_dns_state(
    engine: *const EngineHandle,
    buffer: *mut std::ffi::c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    unsafe { engine_dns_state(engine, buffer, capacity, required, false) }
}

/// # Safety
/// The live engine and writable output slots are valid for the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_get_dns_details(
    engine: *const EngineHandle,
    buffer: *mut std::ffi::c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    unsafe { engine_dns_state(engine, buffer, capacity, required, true) }
}

unsafe fn engine_dns_state(
    engine: *const EngineHandle,
    buffer: *mut std::ffi::c_char,
    capacity: usize,
    required: *mut usize,
    include_upstreams: bool,
) -> Status {
    let Some(engine) = (unsafe { engine.as_ref() }) else {
        return Status::Invalid;
    };
    let state = engine.state.lock();
    let Some(ready) = &state.ready else {
        return if engine.stop.is_cancelled() {
            Status::Closed
        } else {
            Status::Busy
        };
    };
    if engine.stop.is_cancelled() {
        return Status::Closed;
    }
    let raw = ready.raw.read();
    let slot = ready.tunnel.resolver_slot();
    let dns = slot.read();
    let mut effective = dns_state(
        &raw,
        &dns.resolver,
        dns.enabled,
        state.dns_revision,
        state.network_generation,
    );
    if include_upstreams {
        effective["upstreams"] = meowz_config::dns_upstream_summary(&raw);
    }
    drop(dns);
    drop(raw);
    drop(state);
    unsafe { crate::history::write_result(Ok(effective), buffer, capacity, required) }
}

fn dns_state(
    raw: &meowz_config::raw::RawConfig,
    resolver: &meowz_dns::Resolver,
    enabled: bool,
    revision: u64,
    network_generation: u64,
) -> serde_json::Value {
    serde_json::json!({
        "revision": revision,
        "networkGeneration": network_generation,
        "enabled": enabled,
        "mode": resolver.mode().to_string(),
        "ipv6Lookups": raw.dns.as_ref().and_then(|dns| dns.ipv6).unwrap_or_else(|| meowz_config::effective_ipv6(raw.ipv6)),
        "ipv6Explicit": raw.dns.as_ref().is_some_and(|dns| dns.ipv6.is_some()),
        "fallbackGeoIp": resolver.fallback_geoip_reader().is_some(),
    })
}

/// # Safety
/// The candidate and output storage remain valid throughout the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_dns_candidate_get_details(
    candidate: *const DnsCandidate,
    buffer: *mut std::ffi::c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    let Some(candidate) = (unsafe { candidate.as_ref() }) else {
        return Status::Invalid;
    };
    unsafe {
        crate::history::write_result(Ok(candidate.summary.clone()), buffer, capacity, required)
    }
}

/// # Safety
/// The host calls from a control thread. The input is borrowed through the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_replace_dns(
    handle: *const EngineHandle,
    expected_revision: u64,
    yaml: Bytes,
    out: *mut u64,
) -> Status {
    let (Some(engine), Some(out), Some(yaml)) =
        (unsafe { (handle.as_ref(), out.as_mut(), yaml.to_string(256 * 1024)) })
    else {
        return Status::Invalid;
    };
    match prepare_dns(engine, expected_revision, &yaml, None)
        .map_err(|(status, _)| status)
        .and_then(|candidate| apply_candidate(engine, &candidate, || true))
    {
        Ok(revision) => {
            *out = revision;
            Status::Ok
        }
        Err(status) => status,
    }
}

async fn build_candidate(
    engine: &Arc<Engine>,
    ready: &crate::engine::Ready,
    revision: u64,
    raw: RawDns,
    proxy_checks: meowz_config::DnsProxyChecks,
) -> Result<DnsCandidate, (Status, String)> {
    #[cfg(feature = "scoped-dns-ffi")]
    if engine.host.scoped_dns.required() {
        return Err((
            Status::Unsupported,
            "restart the engine to change an active scoped DNS configuration".into(),
        ));
    }
    let _lane = meowz_api::routes::CONFIG_MUTATION.lock().await;
    let (network_generation, attached) = {
        let state = engine.state.lock();
        if state.dns_revision != revision {
            return Err((Status::Expired, "DNS revision changed".into()));
        }
        (state.network_generation, state.attachment.is_some())
    };
    let mut candidate = ready.raw.read().clone();
    let old = candidate.dns.as_ref();
    if raw.listen.as_ref() != old.and_then(|dns| dns.listen.as_ref()) {
        return Err((
            Status::Unsupported,
            "embedded DNS does not rebind a listener".into(),
        ));
    }
    let capture_changed = raw.fake_ip_range.as_ref()
        != old.and_then(|dns| dns.fake_ip_range.as_ref())
        || raw.fake_ip_range6.as_ref() != old.and_then(|dns| dns.fake_ip_range6.as_ref())
        || raw.store_fake_ip != old.and_then(|dns| dns.store_fake_ip);
    if capture_changed && attached {
        return Err((
            Status::RequiresReattach,
            "DNS pool change requires stopping the attachment".into(),
        ));
    }
    candidate.dns = Some(raw.clone());
    let previous = ready.tunnel.resolver();
    let route = ready.tunnel.route_snapshot();
    let rules = ready.rule_providers.read().clone();
    let geoip = ready.fallback_geoip.lock().clone();
    let invalid = |error| {
        (
            crate::diagnostics::config_status(&error),
            format!("{error:#}"),
        )
    };
    meowz_config::check_dns_proxy_capabilities(&candidate, &route.proxies, proxy_checks)
        .map_err(invalid)?;
    let verified_geoip = if ready.dns_checks.require_geoip {
        tokio::task::block_in_place(|| {
            meowz_config::prepare_required_fallback_geoip(
                &candidate,
                &ready.resources,
                geoip.as_ref(),
            )
        })
        .map_err(invalid)?
    } else {
        None
    };
    let dns = meowz_config::parse_dns_from_raw_with_fallback_geoip(
        &candidate,
        Some(&ready.resources),
        &route.proxies,
        Some(&rules),
        None,
        Some(&previous),
        Some(&route.dialer_registry),
        if ready.dns_checks.require_geoip {
            verified_geoip.as_ref()
        } else {
            geoip.as_ref()
        },
    )
    .await
    .map_err(invalid)?;
    if !capture_changed && !dns.resolver.retain_fakeip_mappings(&previous) {
        return Err((
            Status::RequiresReattach,
            "DNS candidate would replace a live fake-IP pool".into(),
        ));
    }
    let mut summary = dns_state(
        &candidate,
        &dns.resolver,
        dns.enabled,
        revision,
        network_generation,
    );
    summary["upstreams"] = meowz_config::dns_upstream_summary(&candidate);
    Ok(DnsCandidate {
        engine: Arc::downgrade(engine),
        revision,
        network_generation,
        route: Arc::downgrade(&route),
        raw,
        dns,
        verified_geoip,
        proxy_checks,
        summary,
        capture_changed,
    })
}

fn apply_candidate(
    engine: &Arc<Engine>,
    candidate: &DnsCandidate,
    persist: impl FnOnce() -> bool,
) -> Result<u64, Status> {
    use meowz_api::routes::{publish_respect_rules, CONFIG_MUTATION};

    if !candidate.engine.ptr_eq(&Arc::downgrade(engine)) {
        return Err(Status::Expired);
    }
    let _lane = CONFIG_MUTATION.try_lock().map_err(|_| Status::Busy)?;
    let mut state = engine.state.lock();
    if engine.stop.is_cancelled() {
        return Err(Status::Closed);
    }
    let ready = state.ready.as_ref().ok_or(Status::Busy)?;
    if state.dns_revision != candidate.revision
        || state.network_generation != candidate.network_generation
        || !candidate
            .route
            .ptr_eq(&Arc::downgrade(&ready.tunnel.route_snapshot()))
    {
        return Err(Status::Expired);
    }
    if candidate.capture_changed && state.attachment.is_some() {
        return Err(Status::RequiresReattach);
    }

    if !persist() {
        return Err(Status::Failed);
    }

    let _publication = meowz_common::route_check::publishing();
    let next = &candidate.dns;
    let previous = ready.tunnel.resolver();
    next.resolver.clear_cache();
    next.resolver
        .restore_reverse_cache(previous.reverse_cache_snapshot());
    publish_respect_rules(next, &ready.tunnel);
    engine.host.dns.retire_queries();
    ready
        .tunnel
        .set_resolver(Arc::clone(&next.resolver), next.enabled);
    ready
        .tunnel
        .publish_host_resolver(host_resolver(&engine.host, next));
    ready.tunnel.invalidate_owned_system_dns_cache();
    *ready.tunnel.dns_outbound_cell().write() = Some(ready.tunnel.resolver_slot());
    ready.raw.write().dns = Some(candidate.raw.clone());
    ready.tunnel.set_dns_proxy_checks(candidate.proxy_checks);
    let geoip = if ready.dns_checks.require_geoip {
        candidate.verified_geoip.clone()
    } else {
        meowz_config::PreparedFallbackGeoIp::from_resolver(&next.resolver)
    };
    if let Some(geoip) = geoip {
        *ready.fallback_geoip.lock() = Some(geoip);
    }
    state.dns_revision += 1;
    Ok(state.dns_revision)
}
