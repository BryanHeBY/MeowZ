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
        route_exclude_address: Vec::new(),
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

impl Attachment {
    fn with_ready_policy(&self, access: impl FnOnce(&mut u64) -> Status) -> Status {
        let Some(engine) = self.engine.upgrade() else {
            return Status::Closed;
        };
        // Scoped retirement and policy publication share the engine lane.
        // A legacy attachment has its own, short stop/policy lane instead.
        let _state = self.scope.as_ref().map(|_| engine.state.lock());
        let mut revision = self.policy.revision.lock();
        let _epoch = match &self.scope {
            Some(scope) => match scope.acquire() {
                Some(lease) => Some(lease),
                None => return Status::Closed,
            },
            None => None,
        };
        if self.ready_result() != Some(Status::Ok) {
            return Status::Closed;
        }
        access(&mut revision)
    }

    pub(crate) fn cancel_policy(&self) {
        let _revision = self.policy.revision.lock();
        self.stop.cancel();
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
    attachment.with_ready_policy(|revision| {
        *out = *revision;
        Status::Ok
    })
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
    attachment.with_ready_policy(|revision| {
        if *revision != expected {
            return Status::Expired;
        }
        if attachment.policy.envelope != ForwardingPolicy::envelope(&settings.tun, settings.stub) {
            return Status::RequiresReattach;
        }
        // A scoped attachment always has an epoch. Avoid taking the bridge
        // mutex while holding its epoch lease.
        if settings.flags & DNS_HIJACK == 0 && attachment.scope.is_some() {
            return Status::Unsupported;
        }
        attachment.policy.flags.store(
            settings.flags & attachment.policy.allowed,
            std::sync::atomic::Ordering::Release,
        );
        *revision += 1;
        *out = *revision;
        Status::Ok
    })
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
        #[cfg(any(target_os = "android", test))]
        mixed: parking_lot::Mutex::new(meowz_listener::mixed::MixedStatus::Starting),
    });
    let worker = Arc::clone(&attachment);
    let owner = Arc::clone(engine);
    let tunnel = ready.tunnel.clone();
    ready.runtime.spawn(async move {
        let outcome = run(Arc::clone(&worker), Arc::clone(&owner), tunnel).await;
        let status = if let Err(error) = outcome {
            tracing::warn!(%error, "embedded TUN stopped with an error");
            *worker.error.lock() = Some(format!("TUN forwarding: {error}"));
            Status::Failed
        } else {
            Status::Ok
        };
        {
            let state = owner.state.lock();
            {
                let _revision = worker.policy.revision.lock();
                worker
                    .state
                    .send_replace(AttachmentState::Finishing(status));
            }
            #[cfg(feature = "scoped-dns-ffi")]
            owner.invalidate_scoped_dns(&state);
            owner.notify_waiters();
            drop(state);
        }
        if !worker.stop.is_cancelled() {
            if let Some(callback) = callback {
                // SAFETY: the host retains the context through the stop acknowledgement.
                unsafe { callback(std::ptr::with_exposed_provenance_mut(context), status) };
            }
        }
        let mut state = owner.state.lock();
        worker.state.send_replace(AttachmentState::Stopped(status));
        state.attachment.take();
        owner.notify_waiters();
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
        start_mixed(plan, tunnel.clone(), &worker.mixed).await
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
        let result = if let Some((address, mixed)) = mixed {
            forward_with_mixed(forwarding, mixed.run(), address, &worker.mixed).await
        } else {
            forwarding.await
        };
        *worker.mixed.lock() = meowz_listener::mixed::MixedStatus::Inactive;
        result
    };
    let (_, result) = tokio::join!(
        async {
            if readiness.await.is_ok() {
                let _state = owner.state.lock();
                worker.state.send_replace(AttachmentState::Ready);
                owner.notify_waiters();
            }
        },
        forwarding
    );
    result
}

#[cfg(any(target_os = "android", test))]
pub(crate) async fn start_mixed(
    plan: Option<crate::mixed::MixedPlan>,
    tunnel: Tunnel,
    state: &parking_lot::Mutex<meowz_listener::mixed::MixedStatus>,
) -> Option<(std::net::SocketAddr, crate::mixed::BoundMixed)> {
    use meowz_listener::mixed::MixedStatus;
    let Some(plan) = plan else {
        *state.lock() = MixedStatus::Disabled;
        return None;
    };
    let requested = plan.address();
    match plan
        .bind(tunnel)
        .await
        .and_then(|bound| Ok((bound.local_addr()?, bound)))
    {
        Ok((address, bound)) => {
            *state.lock() = MixedStatus::Listening(address);
            Some((address, bound))
        }
        Err(error) => {
            tracing::warn!(address = %requested, errno = error.raw_os_error(), "Mixed bind failed");
            *state.lock() = MixedStatus::Failed {
                stage: "bind",
                address: requested,
                errno: error.raw_os_error(),
            };
            None
        }
    }
}

#[cfg(any(target_os = "android", test))]
async fn forward_with_mixed(
    forwarding: impl Future<Output = io::Result<()>>,
    mixed: impl Future<Output = io::Result<()>> + Send + 'static,
    address: std::net::SocketAddr,
    state: &parking_lot::Mutex<meowz_listener::mixed::MixedStatus>,
) -> io::Result<()> {
    use meowz_listener::mixed::MixedStatus;

    // Own the optional worker for exactly this attachment's lifetime. A
    // worker error or panic must not resolve the required forwarding future.
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(mixed);
    tokio::pin!(forwarding);
    tokio::select! {
        result = &mut forwarding => {
            tasks.shutdown().await;
            result
        }
        mixed = tasks.join_next() => {
            let errno = match mixed {
                Some(Ok(Err(error))) => error.raw_os_error(),
                _ => None,
            };
            tracing::warn!(%address, errno, "Mixed worker stopped");
            *state.lock() = MixedStatus::Failed { stage: "serve", address, errno };
            forwarding.await
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{Bytes, EngineConfig};
    use meowz_common::packet_epoch::PacketEpoch;
    use std::ptr;

    fn bytes(value: &'static [u8]) -> Bytes {
        Bytes {
            data: value.as_ptr(),
            len: value.len(),
        }
    }

    pub(crate) fn fixture(
        scope: Option<PacketEpoch>,
    ) -> (Arc<Engine>, AttachmentHandle, AttachmentConfig) {
        unsafe extern "C" fn protect(_: *mut std::ffi::c_void, _: i32) -> i32 {
            1
        }
        let mut engine = ptr::null_mut();
        let config = EngineConfig {
            struct_size: std::mem::size_of::<EngineConfig>() as u32,
            flags: 0,
            yaml: bytes(b"{}"),
            data_dir: bytes(b"unused-attachment-fixture"),
            credential: bytes(b""),
            controller_port: 0,
            context: ptr::null_mut(),
            protect: Some(protect),
            dns_start: None,
            dns_cancel: None,
        };
        // This allocates an engine handle. It does not start the engine.
        assert_eq!(
            unsafe { crate::meowz_engine_create(&config, &mut engine) },
            Status::Ok
        );
        let engine = *unsafe { Box::from_raw(engine) };
        let config = AttachmentConfig {
            struct_size: std::mem::size_of::<AttachmentConfig>() as u32,
            flags: DNS_HIJACK,
            ipv4: bytes(b"192.0.2.1/24"),
            ipv6: bytes(b""),
            mtu: 1500,
            dns_stub_ipv4: [192, 0, 2, 53],
            context: ptr::null_mut(),
            on_exit: None,
            on_packets_ready: None,
        };
        let settings = unsafe { settings(&config) }.unwrap();
        let attachment = Arc::new(Attachment {
            engine: Arc::downgrade(&engine),
            stop: engine.stop.child_token(),
            scope,
            state: engine::attachment_state(),
            packets: None,
            policy: ForwardingPolicy::new(&settings, true),
            error: parking_lot::Mutex::new(None),
            mixed: parking_lot::Mutex::new(meowz_listener::mixed::MixedStatus::Inactive),
        });
        (engine, attachment, config)
    }

    #[tokio::test]
    async fn mixed_worker_exit_does_not_finish_required_forwarding() {
        use meowz_listener::mixed::MixedStatus;
        let address = "127.0.0.1:7895".parse().unwrap();
        let shared = Arc::new(parking_lot::Mutex::new(MixedStatus::Listening(address)));
        let state = Arc::clone(&shared);
        let (stop, stop_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            forward_with_mixed(
                async move {
                    stop_rx.await.unwrap();
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "required forwarding failure",
                    ))
                },
                async { Err(io::Error::other("Mixed worker failure")) },
                address,
                &state,
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !matches!(*shared.lock(), MixedStatus::Failed { stage: "serve", .. }) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            !task.is_finished(),
            "Mixed failure must leave forwarding alive"
        );
        stop.send(()).unwrap();
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn policy_uses_attachment_epoch_through_revision_commit() {
        for scoped in [false, true] {
            let scope = scoped.then(PacketEpoch::default);
            let (_engine, attachment, mut config) = fixture(scope.clone());
            let handle = &attachment;
            attachment.state.send_replace(AttachmentState::Ready);
            let mut out = 0;
            assert_eq!(
                unsafe { meowz_attachment_get_policy_revision(handle, &mut out) },
                Status::Ok
            );
            assert_eq!(out, 1);
            config.flags |= BLOCK_UDP_443;
            assert_eq!(
                unsafe { meowz_attachment_apply_policy(handle, 0, &config, &mut out) },
                Status::Expired
            );
            assert_eq!(
                unsafe { meowz_attachment_apply_policy(handle, 1, &config, &mut out) },
                Status::Ok
            );
            assert_eq!(out, 2);

            if let Some(scope) = scope {
                scope.retire();
            } else {
                assert_eq!(
                    unsafe { crate::meowz_attachment_request_stop(handle) },
                    Status::Ok
                );
            }
            out = 99;
            config.flags &= !BLOCK_UDP_443;
            assert_eq!(
                unsafe { meowz_attachment_get_policy_revision(handle, &mut out) },
                Status::Closed
            );
            assert_eq!(
                unsafe { meowz_attachment_apply_policy(handle, 2, &config, &mut out) },
                Status::Closed
            );
            assert_eq!(out, 99);
            assert_eq!(*attachment.policy.revision.lock(), 2);
            assert_ne!(
                attachment
                    .policy
                    .flags
                    .load(std::sync::atomic::Ordering::Acquire)
                    & BLOCK_UDP_443,
                0
            );
        }
    }

    #[test]
    fn legacy_stop_and_policy_can_run_while_engine_lane_is_held() {
        let (engine, attachment, _) = fixture(None);
        attachment.state.send_replace(AttachmentState::Ready);
        let held = engine.state.lock();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut revision = 0;
            let before =
                unsafe { meowz_attachment_get_policy_revision(&attachment, &mut revision) };
            let stop = unsafe { crate::meowz_attachment_request_stop(&attachment) };
            let after = unsafe { meowz_attachment_get_policy_revision(&attachment, &mut revision) };
            tx.send((before, stop, after, revision)).unwrap();
        });
        let result = rx.recv_timeout(std::time::Duration::from_secs(2));
        drop(held);
        worker.join().unwrap();
        assert_eq!(result.unwrap(), (Status::Ok, Status::Ok, Status::Closed, 1));
    }

    #[test]
    fn readiness_observes_scope_retirement_during_engine_teardown() {
        let scope = PacketEpoch::default();
        let (engine, attachment, _) = fixture(Some(scope.clone()));
        attachment.state.send_replace(AttachmentState::Ready);
        let _held = engine.state.lock();
        assert_eq!(crate::wait_attachment(&attachment, true, 0), Status::Ok);

        scope.retire();
        for timeout in [0, 1] {
            assert_eq!(
                crate::wait_attachment(&attachment, true, timeout),
                Status::Closed
            );
            assert_eq!(
                crate::wait_attachment(&attachment, false, timeout),
                Status::Timeout
            );
        }
    }

    #[test]
    fn startup_failure_survives_scope_retirement_without_early_stop_ack() {
        let scope = PacketEpoch::default();
        let (_engine, attachment, _config) = fixture(Some(scope.clone()));
        attachment
            .state
            .send_replace(AttachmentState::Finishing(Status::Failed));
        scope.retire();
        assert_eq!(crate::wait_attachment(&attachment, true, 0), Status::Failed);
        assert_eq!(
            crate::wait_attachment(&attachment, false, 0),
            Status::Timeout
        );
        attachment
            .state
            .send_replace(AttachmentState::Stopped(Status::Failed));
        assert_eq!(crate::wait_attachment(&attachment, true, 0), Status::Failed);
        assert_eq!(
            crate::wait_attachment(&attachment, false, 0),
            Status::Failed
        );
        attachment
            .state
            .send_replace(AttachmentState::Stopped(Status::Ok));
        assert_eq!(crate::wait_attachment(&attachment, true, 0), Status::Closed);
        assert_eq!(crate::wait_attachment(&attachment, false, 0), Status::Ok);
    }
}
