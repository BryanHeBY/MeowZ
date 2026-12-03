use std::{future::Future, io, sync::Arc, time::Duration};

use meowz_listener::{tun::embedded::PacketDevice, TunListenerConfig, TunRouteScope, TunStack};
use meowz_tunnel::Tunnel;

use crate::engine::{self, AttachmentState, Engine};
use crate::packets::Queues;
use crate::{Attachment, AttachmentConfig, AttachmentHandle, Status};

pub(crate) unsafe fn settings(
    config: *const AttachmentConfig,
) -> Result<(TunListenerConfig, String, Exit), Status> {
    if config.is_null()
        || (unsafe { config.cast::<u32>().read() } as usize)
            < std::mem::size_of::<AttachmentConfig>()
    {
        return Err(Status::Invalid);
    }
    let config = unsafe { &*config };
    if config.flags & !1 != 0 || config.mtu < 1280 {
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
    let Some(overlay_json) = (unsafe { config.zerotier_json.to_string(256 * 1024) }) else {
        return Err(Status::Invalid);
    };
    let tun_config = TunListenerConfig {
        device: None,
        mtu: config.mtu,
        inet4_address: v4,
        inet6_address: v6,
        auto_route: false,
        route_scope: TunRouteScope::FakeIp,
        outbound_interface: None,
        dns_hijack: config.flags & 1 != 0,
        udp_timeout: Duration::from_secs(60),
        max_connections: 1024,
        stack: TunStack::Lwip,
    };
    Ok((
        tun_config,
        overlay_json,
        Exit {
            callback: config.on_exit,
            context: config.context.expose_provenance(),
        },
    ))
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
    let attachment = Arc::new(Attachment {
        engine: Arc::downgrade(engine),
        stop: engine.stop.child_token(),
        state: engine::attachment_state(),
        packets,
    });
    let worker = Arc::clone(&attachment);
    let owner = Arc::clone(engine);
    let tunnel = ready.tunnel.clone();
    ready.runtime.spawn(async move {
        let outcome = run(Arc::clone(&worker), Arc::clone(&owner), tunnel).await;
        let status = if let Err(error) = outcome {
            tracing::warn!(%error, "embedded TUN stopped with an error");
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
    device: impl PacketDevice,
) -> io::Result<()> {
    let (signal, readiness) = tokio::sync::oneshot::channel();
    let android_ip = std::net::Ipv4Addr::new(172, 19, 0, 1);
    let local_dns = (config.inet4_address.addr() == android_ip
        && config.inet4_address.prefix_len() == 30)
        .then(|| std::net::Ipv4Addr::new(172, 19, 0, 2).into());
    let forwarding = meowz_listener::tun::embedded::run(
        tunnel,
        config,
        local_dns,
        device,
        worker.stop.cancelled(),
        signal,
    );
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
