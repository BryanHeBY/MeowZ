use std::{future::Future, io, sync::Arc, time::Duration};

use meowz_listener::tun::embedded::{BLOCK_UDP_443, DNS_HIJACK};
use meowz_listener::{tun::embedded::PacketDevice, TunListenerConfig, TunRouteScope, TunStack};
use meowz_tunnel::Tunnel;

use crate::engine::{self, AttachmentState, Engine};
use crate::packets::Queues;
use crate::{Attachment, AttachmentConfig, AttachmentHandle, Status};

pub(crate) struct Settings {
    pub(crate) tun: TunListenerConfig,
    pub(crate) stub: Option<std::net::IpAddr>,
    pub(crate) flags: u32,
    pub(crate) exit: Exit,
}

pub(crate) unsafe fn settings(config: *const AttachmentConfig) -> Result<Settings, Status> {
    if config.is_null()
        || (unsafe { config.cast::<u32>().read() } as usize)
            < std::mem::size_of::<AttachmentConfig>()
    {
        return Err(Status::Invalid);
    }
    let config = unsafe { &*config };
    if config.flags & !(DNS_HIJACK | BLOCK_UDP_443) != 0 || config.mtu < 1280 {
        return Err(Status::Invalid);
    }
    let Some(v4) = (unsafe { config.ipv4.to_string(64) }).and_then(|text| text.parse().ok()) else {
        return Err(Status::Invalid);
    };
    let Some(v6) = (unsafe { config.ipv6.to_string(128) }) else {
        return Err(Status::Invalid);
    };
    let v6 = if v6.is_empty() {
        None
    } else {
        let Ok(net) = v6.parse() else {
            return Err(Status::Invalid);
        };
        Some(net)
    };
    let stub = std::net::Ipv4Addr::from(config.dns_stub_ipv4);
    let local_dns = (!stub.is_unspecified()).then_some(stub.into());
    let tun = TunListenerConfig {
        device: None,
        mtu: config.mtu,
        inet4_address: v4,
        inet6_address: v6,
        auto_route: false,
        route_scope: TunRouteScope::FakeIp,
        outbound_interface: None,
        dns_hijack: config.flags & DNS_HIJACK != 0,
        udp_timeout: Duration::from_secs(60),
        max_connections: 1024,
        stack: TunStack::Lwip,
    };
    Ok(Settings {
        tun,
        stub: local_dns,
        flags: config.flags,
        exit: Exit {
            callback: config.on_exit,
            context: config.context.expose_provenance(),
        },
    })
}

pub(crate) struct ForwardingPolicy {
    envelope: (
        ipnet::Ipv4Net,
        Option<ipnet::Ipv6Net>,
        u16,
        Option<std::net::IpAddr>,
    ),
    flags: Arc<std::sync::atomic::AtomicU32>,
    allowed: u32,
    revision: parking_lot::Mutex<u64>,
}

impl ForwardingPolicy {
    pub(crate) fn new(settings: &Settings, dns_hijack_allowed: bool) -> Self {
        let allowed = BLOCK_UDP_443 | (u32::from(dns_hijack_allowed) * DNS_HIJACK);
        Self {
            envelope: Self::envelope(&settings.tun, settings.stub),
            flags: Arc::new(std::sync::atomic::AtomicU32::new(settings.flags & allowed)),
            allowed,
            revision: parking_lot::Mutex::new(1),
        }
    }
    fn envelope(
        tun: &TunListenerConfig,
        stub: Option<std::net::IpAddr>,
    ) -> (
        ipnet::Ipv4Net,
        Option<ipnet::Ipv6Net>,
        u16,
        Option<std::net::IpAddr>,
    ) {
        (tun.inet4_address, tun.inet6_address, tun.mtu, stub)
    }
}

/// # Safety
/// The handle and output are valid throughout the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_attachment_get_policy_revision(
    handle: *const AttachmentHandle,
    out: *mut u64,
) -> Status {
    let (Some(attachment), Some(out)) = (unsafe { (handle.as_ref(), out.as_mut()) }) else {
        return Status::Invalid;
    };
    if attachment.stop.is_cancelled()
        || !matches!(*attachment.state.borrow(), AttachmentState::Ready)
    {
        return Status::Closed;
    }
    *out = *attachment.policy.revision.lock();
    Status::Ok
}

/// # Safety
/// The handle, settings, referenced buffers and output are valid through the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_attachment_apply_policy(
    handle: *const AttachmentHandle,
    expected: u64,
    config: *const AttachmentConfig,
    out: *mut u64,
) -> Status {
    let (Some(attachment), Some(out)) = (unsafe { (handle.as_ref(), out.as_mut()) }) else {
        return Status::Invalid;
    };
    let settings = match unsafe { settings(config) } {
        Ok(settings) => settings,
        Err(status) => return status,
    };
    let mut revision = attachment.policy.revision.lock();
    if attachment.stop.is_cancelled()
        || !matches!(*attachment.state.borrow(), AttachmentState::Ready)
    {
        return Status::Closed;
    }
    if *revision != expected {
        return Status::Expired;
    }
    if attachment.policy.envelope != ForwardingPolicy::envelope(&settings.tun, settings.stub) {
        return Status::RequiresReattach;
    }
    #[cfg(feature = "scoped-dns-ffi")]
    if settings.flags & DNS_HIJACK == 0
        && attachment
            .engine
            .upgrade()
            .is_some_and(|engine| engine.host.scoped_dns.required())
    {
        return Status::Unsupported;
    }
    attachment.policy.flags.store(
        settings.flags & attachment.policy.allowed,
        std::sync::atomic::Ordering::Release,
    );
    *revision += 1;
    *out = *revision;
    Status::Ok
}

#[derive(Clone, Copy)]
pub(crate) struct Exit {
    callback: Option<crate::AttachmentExit>,
    context: usize,
}

pub(crate) fn launch<F>(
    engine: &Arc<Engine>,
    out: &mut *mut AttachmentHandle,
    exit: Exit,
    policy: ForwardingPolicy,
    packets: Option<Arc<Queues>>,
    run: impl FnOnce(Arc<Attachment>, Arc<Engine>, Tunnel) -> F + Send + 'static,
) -> Status
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let Exit { callback, context } = exit;
    let mut state = engine.state.lock();
    if state.attachment.is_some() || engine.stop.is_cancelled() {
        return Status::Busy;
    }
    let Some(ready) = &state.ready else {
        return Status::Closed;
    };
    #[cfg(feature = "scoped-dns-ffi")]
    if engine.host.scoped_dns.required()
        && (policy.envelope.3.is_none()
            || policy.flags.load(std::sync::atomic::Ordering::Acquire) & DNS_HIJACK == 0)
    {
        return Status::Unsupported;
    }
    #[cfg(feature = "scoped-dns-ffi")]
    let scope = match engine
        .host
        .scoped_dns
        .attachment_epoch(engine.host.dns.generation())
    {
        Ok(scope) => scope,
        Err(status) => return status,
    };
    #[cfg(not(feature = "scoped-dns-ffi"))]
    let scope = None;
    let attachment = Arc::new(Attachment {
        engine: Arc::downgrade(engine),
        stop: engine.stop.child_token(),
        scope,
        state: engine::attachment_state(),
        packets,
        policy,
        error: parking_lot::Mutex::new(None),
    });
    let worker = Arc::clone(&attachment);
    let owner = Arc::clone(engine);
    let tunnel = ready.tunnel.clone();
    ready.runtime.spawn(async move {
        let outcome = run(Arc::clone(&worker), Arc::clone(&owner), tunnel).await;
        #[cfg(feature = "scoped-dns-ffi")]
        owner.invalidate_scoped_dns(&owner.state.lock());
        let status = if let Err(error) = outcome {
            tracing::warn!(%error, "embedded TUN stopped with an error");
            *worker.error.lock() = Some(format!("TUN forwarding: {error}"));
            Status::Failed
        } else {
            Status::Ok
        };
        if !worker.stop.is_cancelled() {
            if let Some(callback) = callback {
                // SAFETY: the host retains the context through the stop acknowledgement.
                unsafe { callback(std::ptr::with_exposed_provenance_mut(context), status) };
            }
        }
        let mut state = owner.state.lock();
        worker.state.send_replace(AttachmentState::Stopped(status));
        state.attachment.take();
        owner.changed.notify_all();
    });
    state.children += 1;
    state.attachment = Some(Arc::clone(&attachment));
    *out = Box::into_raw(Box::new(attachment));
    Status::Ok
}

pub(crate) async fn forward(
    worker: &Attachment,
    owner: &Engine,
    tunnel: meowz_tunnel::Tunnel,
    config: TunListenerConfig,
    local_dns: Option<std::net::IpAddr>,
    device: impl PacketDevice,
    stop: &tokio_util::sync::CancellationToken,
) -> io::Result<()> {
    #[cfg(target_os = "android")]
    let mixed = {
        // The OS TUN already exists. An exact TUN address need not have
        // been present while the embedded engine was being started.
        let plan = owner
            .state
            .lock()
            .ready
            .as_ref()
            .and_then(|ready| ready.profile_mixed.clone());
        match plan {
            Some(plan) => Some(plan.bind(tunnel.clone()).await?),
            None => None,
        }
    };
    let (signal, readiness) = tokio::sync::oneshot::channel();
    let forwarding = meowz_listener::tun::embedded::run_with_scope(
        tunnel,
        config,
        meowz_listener::tun::embedded::Forwarding {
            stub: local_dns,
            flags: Arc::clone(&worker.policy.flags),
            wire_dns: owner
                .host
                .dns
                .raw_enabled()
                .then(|| Arc::clone(&owner.host) as Arc<dyn meowz_dns::server::WireResolver>),
        },
        device,
        stop.cancelled(),
        signal,
        worker.scope.clone(),
    );
    #[cfg(target_os = "android")]
    let forwarding = async {
        if let Some(mixed) = mixed {
            tokio::select! {
                result = forwarding => result,
                result = mixed.run() => result,
            }
        } else {
            forwarding.await
        }
    };
    let (_, result) = tokio::join!(
        async {
            if readiness.await.is_ok() {
                let _state = owner.state.lock();
                worker.state.send_replace(AttachmentState::Ready);
                owner.changed.notify_all();
            }
        },
        forwarding
    );
    result
}
