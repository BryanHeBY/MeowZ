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
    let result = engine.host.dns.advance(generation);
    if result != Status::Ok || generation == state.network_generation {
        return result;
    }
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

/// # Safety
/// The host calls from a control thread. The input is borrowed through the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_replace_dns(
    handle: *const EngineHandle,
    expected_revision: u64,
    yaml: Bytes,
    out: *mut u64,
) -> Status {
    let (Some(engine), Some(out)) = (unsafe { (handle.as_ref(), out.as_mut()) }) else {
        return Status::Invalid;
    };
    let Some(yaml) = (unsafe { yaml.to_string(256 * 1024) }) else {
        return Status::Invalid;
    };
    let Ok(dns) = serde_saphyr::from_str::<RawDns>(&yaml) else {
        return Status::Invalid;
    };
    if !dns.extra.is_empty()
        || !matches!(
            dns.enhanced_mode.as_deref(),
            None | Some("fake-ip" | "redir-host")
        )
    {
        return Status::Invalid;
    }
    let ready = {
        let state = engine.state.lock();
        if engine.stop.is_cancelled() {
            return Status::Closed;
        }
        let Some(ready) = state.ready.as_ref() else {
            return Status::Busy;
        };
        ready.clone()
    };
    let runtime = ready.runtime.clone();
    let engine = Arc::clone(engine);
    let (sender, result) = mpsc::channel();
    runtime.spawn(async move {
        let result = tokio::select! {
            biased;
            () = engine.stop.cancelled() => Err(Status::Closed),
            result = replace_dns(&engine, ready, expected_revision, dns) => result,
        };
        let _ = sender.send(result);
    });
    match result.recv() {
        Ok(Ok(revision)) => {
            *out = revision;
            Status::Ok
        }
        Ok(Err(status)) => status,
        Err(_) => Status::Closed,
    }
}

async fn replace_dns(
    engine: &Engine,
    ready: crate::engine::Ready,
    revision: u64,
    dns: RawDns,
) -> Result<u64, Status> {
    use meowz_api::routes::{publish_respect_rules, CONFIG_MUTATION};

    let _lane = CONFIG_MUTATION.lock().await;
    if engine.state.lock().dns_revision != revision {
        return Err(Status::Expired);
    }
    let mut candidate = ready.raw.read().clone();
    if dns.listen
        != candidate
            .dns
            .as_ref()
            .and_then(|previous| previous.listen.clone())
    {
        return Err(Status::Unsupported);
    }
    if let Some(previous) = &candidate.dns {
        // The embedder owns its DNS capture routes. Keep the pool envelope
        // stable even through a temporary switch away from fake-IP.
        if dns.fake_ip_range != previous.fake_ip_range
            || dns.fake_ip_range6 != previous.fake_ip_range6
            || dns.store_fake_ip != previous.store_fake_ip
        {
            return Err(Status::Unsupported);
        }
    } else if dns.fake_ip_range.is_some() || dns.fake_ip_range6.is_some() {
        return Err(Status::Unsupported);
    }
    candidate.dns = Some(dns);
    let previous = ready.tunnel.resolver();
    let route = ready.tunnel.route_snapshot();
    let rules = ready.rule_providers.read().clone();
    let next = meowz_config::parse_dns_from_raw(
        &candidate,
        Some(&ready.resources),
        &route.proxies,
        Some(&rules),
        None,
        Some(&previous),
        Some(&route.dialer_registry),
    )
    .await
    .map_err(|error| {
        tracing::debug!(%error, "rejected embedded DNS configuration");
        Status::Invalid
    })?;
    if !next.resolver.retain_fakeip_mappings(&previous) {
        return Err(Status::Unsupported);
    }

    let mut state = engine.state.lock();
    if engine.stop.is_cancelled() {
        return Err(Status::Closed);
    }
    let _publication = meowz_common::route_check::publishing();
    next.resolver.clear_cache();
    next.resolver
        .restore_reverse_cache(previous.reverse_cache_snapshot());
    publish_respect_rules(&next, &ready.tunnel);
    engine.host.dns.retire_queries();
    ready
        .tunnel
        .set_resolver(Arc::clone(&next.resolver), next.enabled);
    ready
        .tunnel
        .publish_host_resolver(host_resolver(&engine.host, &next));
    *ready.tunnel.dns_outbound_cell().write() = Some(ready.tunnel.resolver_slot());
    ready.raw.write().dns = candidate.dns;
    state.dns_revision += 1;
    Ok(state.dns_revision)
}
