//! Android TUN composition and the optional ZeroTier host ABI.

use std::ffi::c_void;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use meowz_common::packet_epoch::PacketEpoch;
use meowz_listener::tun::embedded::PacketDevice;
use meowz_overlay_policy::{wire, Destination};
use tokio::sync::{mpsc, Mutex};

use crate::{
    attachment, packets::PacketQueues, tun_fd, AttachmentConfig, AttachmentHandle, Bytes, Endpoint,
    EngineHandle, Protect, Status,
};

use super::{client, config, worker, MAX_MOON_BYTES};
use worker::Worker;

type OwnerPackages = unsafe extern "C" fn(
    *mut c_void,
    u32,
    *const Endpoint,
    *const Endpoint,
    *mut u8,
    usize,
) -> usize;
type DirectPacket = unsafe extern "C" fn(*mut c_void, u64, Bytes);

pub(super) struct AdapterHost {
    context: usize,
    protect: Protect,
    owner_packages: Option<OwnerPackages>,
}

impl AdapterHost {
    pub(super) fn protect(&self, fd: i32) -> i32 {
        // SAFETY: the host retains the node context through destruction.
        i32::from(
            unsafe { (self.protect)(std::ptr::with_exposed_provenance_mut(self.context), fd) } == 1,
        )
    }

    fn packages(&self, packet: &[u8]) -> Vec<String> {
        let Some(callback) = self.owner_packages else {
            return Vec::new();
        };
        let Ok(flow) = wire::flow(packet) else {
            return Vec::new();
        };
        let protocol = match flow.protocol {
            wire::Transport::Tcp => 6,
            wire::Transport::Udp => 17,
            wire::Transport::Echo => return Vec::new(),
        };
        let source = Endpoint::from(SocketAddr::from((flow.src, flow.src_port)));
        let dest = Endpoint::from(SocketAddr::from((flow.dst, flow.dst_port)));
        let mut response = [0; 4096];
        // SAFETY: each buffer is valid for the synchronous host callback.
        let size = unsafe {
            callback(
                std::ptr::with_exposed_provenance_mut(self.context),
                protocol,
                &source,
                &dest,
                response.as_mut_ptr(),
                response.len(),
            )
        };
        response
            .get(..size)
            .filter(|bytes| bytes.last() == Some(&0))
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .map(|names| {
                names
                    .split_terminator('\0')
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }
}

static ACTIVE_NODE: AtomicBool = AtomicBool::new(false);

struct IdentityLease;

impl Drop for IdentityLease {
    fn drop(&mut self) {
        ACTIVE_NODE.store(false, Ordering::Release);
    }
}

struct Node {
    worker: Worker,
    replies: Mutex<mpsc::Receiver<worker::Packet>>,
    host: Arc<AdapterHost>,
    on_direct: parking_lot::Mutex<Option<DirectPacket>>,
    direct_tx: mpsc::Sender<worker::Packet>,
    direct_rx: Mutex<mpsc::Receiver<worker::Packet>>,
    dns_hijack: bool,
    _identity: IdentityLease,
}

struct Attached(Arc<Node>);

impl Drop for Attached {
    fn drop(&mut self) {
        let mut state = self.0.worker.policy().write();
        state.attached = false;
        state.revoke();
        drop(state);
        self.0.worker.wake();
    }
}

impl Node {
    async fn read(
        &self,
        fd: &tun_fd::TunFd,
        proxy: &PacketQueues,
        lease: &PacketEpoch,
    ) -> io::Result<()> {
        let mut buffer = vec![0; 65535];
        loop {
            let length = fd.recv(&mut buffer).await?;
            if length == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            let packet = &buffer[..length];
            let dns = self.worker.wants_dns(packet);
            let config = self.worker.config();
            let needs_owner = {
                let state = self.worker.policy().read();
                !state.filter.permits_owner(&[]) || !state.proxy_filter.permits_owner(&[])
            };
            let packages = if needs_owner {
                self.host.packages(packet)
            } else {
                Vec::new()
            };
            let names: Vec<_> = packages.iter().map(String::as_str).collect();

            let direct = {
                let state = self.worker.policy().read();
                if !lease.is_current() {
                    continue;
                }
                let ready = self.worker.ready();
                let target = if dns {
                    if ready && state.can_forward(state.epoch) {
                        Destination::ZeroTier
                    } else {
                        state.unavailable()
                    }
                } else {
                    state.classify(config, packet, ready)
                };
                let target = match target {
                    Destination::ZeroTier | Destination::ZeroTierDefault
                        if !state.filter.permits_owner(&names) =>
                    {
                        state.unavailable()
                    }
                    other => other,
                };
                match target {
                    Destination::ZeroTier | Destination::ZeroTierDefault => {
                        self.worker.transmit(state.epoch, packet.to_vec());
                        continue;
                    }
                    Destination::Clash
                        if state.proxy_enabled && state.proxy_filter.permits_owner(&names) =>
                    {
                        None
                    }
                    Destination::Clash | Destination::DropOverlayUnavailable
                        if state.use_host_direct(&names, dns, target) =>
                    {
                        Some(state.epoch)
                    }
                    Destination::DropOverlayUnavailable | Destination::Clash => continue,
                }
            };

            if let Some(epoch) = direct {
                let callback = *self.on_direct.lock();
                if let Some(callback) = callback {
                    let Some(_lease) = lease.acquire() else {
                        continue;
                    };
                    // Host handoff is synchronous. Late responses are accepted
                    // only through direct_reply with this epoch.
                    unsafe {
                        callback(
                            std::ptr::with_exposed_provenance_mut(self.host.context),
                            epoch,
                            Bytes {
                                data: packet.as_ptr(),
                                len: packet.len(),
                            },
                        );
                    }
                }
            } else {
                proxy.push(packet, || lease.acquire()).await;
            }
        }
    }

    async fn write(
        &self,
        fd: &tun_fd::TunFd,
        proxy: &PacketQueues,
        lease: &PacketEpoch,
    ) -> io::Result<()> {
        let mut replies = self.replies.lock().await;
        let mut direct = self.direct_rx.lock().await;
        loop {
            tokio::select! {
                packet = proxy.pop() => {
                    fd.send_guarded(&packet.data, || {
                        let proxy = lease.acquire()?;
                        let dns = match &packet.epoch {
                            Some(epoch) => Some(epoch.acquire()?),
                            None => None,
                        };
                        Some((proxy, dns))
                    }).await?;
                }
                Some((epoch, packet)) = replies.recv() => {
                    fd.send_guarded(&packet, || {
                        let state = self.worker.policy().read();
                        (state.can_forward(epoch) && self.worker.ready()).then_some(state)
                    }).await?;
                }
                Some((epoch, packet)) = direct.recv() => {
                    fd.send_guarded(&packet, || {
                        let state = self.worker.policy().read();
                        (state.epoch == epoch && state.attached && state.direct_enabled).then_some(state)
                    }).await?;
                }
            }
        }
    }
}

type NodeHandle = Arc<Node>;

#[repr(C)]
struct NodeConfig {
    struct_size: u32,
    json: Bytes,
    data_dir: Bytes,
    context: *mut c_void,
    protect: Option<Protect>,
    owner_packages: Option<OwnerPackages>,
}

#[repr(C)]
struct NodeStatus {
    revision: u64,
    network_id: u64,
    network_generation: u64,
    applied_network_generation: u64,
    flags: u32,
}

unsafe extern "C" fn create(config: *const NodeConfig, out: *mut *mut NodeHandle) -> Status {
    let Some(out) = (unsafe { out.as_mut() }) else {
        return Status::Invalid;
    };
    *out = std::ptr::null_mut();
    if config.is_null()
        || (unsafe { config.cast::<u32>().read() } as usize) < std::mem::size_of::<NodeConfig>()
    {
        return Status::Invalid;
    }
    let config = unsafe { &*config };
    let Some(protect) = config.protect else {
        return Status::Invalid;
    };
    let Some(json) = (unsafe { config.json.to_string(256 * 1024) }) else {
        return Status::Invalid;
    };
    let Some(path) = (unsafe { config.data_dir.to_string(4096) }) else {
        return Status::Invalid;
    };
    if path.is_empty() || path.contains('\0') {
        return Status::Invalid;
    }
    let Ok((Some(settings), forward_proxy, dns_hijack)) = config::parse_session(json.as_bytes())
    else {
        return Status::Invalid;
    };
    if ACTIVE_NODE.swap(true, Ordering::AcqRel) {
        return Status::Busy;
    }
    let identity = IdentityLease;
    let host = Arc::new(AdapterHost {
        context: config.context.expose_provenance(),
        protect,
        owner_packages: config.owner_packages,
    });
    let (sender, replies) = mpsc::channel(128);
    let Ok((worker, admission)) =
        Worker::start(settings, PathBuf::from(path), Arc::clone(&host), sender)
    else {
        return Status::Failed;
    };
    if !matches!(admission.recv(), Ok(Ok(()))) {
        return Status::Failed;
    }
    worker.policy().write().proxy_enabled = forward_proxy;
    let (direct_tx, direct_rx) = mpsc::channel(64);
    *out = Box::into_raw(Box::new(Arc::new(Node {
        worker,
        replies: Mutex::new(replies),
        host,
        on_direct: parking_lot::Mutex::default(),
        direct_tx,
        direct_rx: Mutex::new(direct_rx),
        dns_hijack: dns_hijack.0,
        _identity: identity,
    })));
    Status::Ok
}

unsafe extern "C" fn attach_fd(
    node: *const NodeHandle,
    engine: *const EngineHandle,
    fd: i32,
    config: *const AttachmentConfig,
    out: *mut *mut AttachmentHandle,
) -> Status {
    let Some(out) = (unsafe { out.as_mut() }) else {
        return Status::Invalid;
    };
    *out = std::ptr::null_mut();
    let (Some(node), Some(engine)) = (unsafe { (node.as_ref(), engine.as_ref()) }) else {
        return Status::Invalid;
    };
    let settings = match unsafe { attachment::settings(config) } {
        Ok(settings) => settings,
        Err(status) => return status,
    };
    let cfg = node.worker.config();
    let addresses = cfg.tun_addresses();
    let dns_stub = addresses.ipv4_dns.into();
    let explicit = cfg.tun_address_plan.is_some();
    let dns_mismatches = if explicit {
        settings.stub != Some(dns_stub)
    } else {
        settings.stub.is_some_and(|host_stub| host_stub != dns_stub)
    };
    if settings.tun.inet4_address != addresses.ipv4
        || (explicit && settings.tun.inet6_address != addresses.ipv6)
        || dns_mismatches
    {
        return Status::Invalid;
    }
    let fd = match unsafe { tun_fd::duplicate(fd) } {
        Ok(fd) => fd,
        Err(status) => return status,
    };
    {
        let mut state = node.worker.policy().write();
        if state.attached {
            return Status::Busy;
        }
        state.attached = true;
        state.revoke();
    }
    node.worker.wake();
    let attached = Attached(Arc::clone(node));
    let policy = attachment::ForwardingPolicy::new(&settings, node.dns_hijack);
    attachment::launch(
        engine,
        out,
        settings.exit,
        policy,
        None,
        move |worker, owner, tunnel| async move {
            let mut fd = tun_fd::TunFd::new(fd)?;
            if let Some(scope) = &worker.scope {
                fd.bind_scope(scope)?;
            }
            loop {
                let lease = attached.0.worker.policy().read().proxy_epoch.clone();
                let (core, host) = PacketQueues::pair();
                let stop = worker.stop.child_token();
                let core = attachment::forward(
                    &worker,
                    &owner,
                    tunnel.clone(),
                    settings.tun.clone(),
                    Some(dns_stub),
                    core,
                    &stop,
                );
                tokio::pin!(core);
                let io = async {
                    tokio::try_join!(
                        attached.0.read(&fd, &host, &lease),
                        attached.0.write(&fd, &host, &lease),
                    )
                    .map(|_| ())
                };
                // Retire the proxy queues and flows before forwarding under
                // the new epoch. The FD, controller and node stay live.
                tokio::select! {
                    result = &mut core => return result,
                    result = io => {
                        stop.cancel();
                        core.await?;
                        return result;
                    }
                    () = lease.retired() => {
                        stop.cancel();
                        core.await?;
                        if worker.stop.is_cancelled() {
                            return Ok(());
                        }
                    }
                }
            }
        },
    )
}

unsafe extern "C" fn get_status(node: *const NodeHandle, out: *mut NodeStatus) -> Status {
    let (Some(node), Some(out)) = (unsafe { (node.as_ref(), out.as_mut()) }) else {
        return Status::Invalid;
    };
    let state = node.worker.policy().read();
    *out = NodeStatus {
        revision: state.revision,
        network_id: node.worker.config().network.sdk_value(),
        network_generation: state.network_generation,
        applied_network_generation: state.applied_network_generation,
        flags: u32::from(node.worker.authorized())
            | (u32::from(state.forwarding) << 1)
            | (u32::from(state.attached) << 2)
            | (u32::from(state.can_forward(state.epoch) && node.worker.ready()) << 3)
            | (u32::from(node.worker.failed()) << 4)
            | (u32::from(state.proxy_enabled) << 5),
    };
    Status::Ok
}

unsafe extern "C" fn update(
    node: *const NodeHandle,
    expected_revision: u64,
    json: Bytes,
    revision: *mut u64,
) -> Status {
    let (Some(node), Some(revision)) = (unsafe { (node.as_ref(), revision.as_mut()) }) else {
        return Status::Invalid;
    };
    let Some(json) = (unsafe { json.to_string(256 * 1024) }) else {
        return Status::Invalid;
    };
    let Ok(patch) = serde_json::from_str(&json) else {
        return Status::Invalid;
    };
    let mut state = node.worker.policy().write();
    match state.update(expected_revision, patch) {
        Ok(applied) => {
            *revision = applied;
            drop(state);
            node.worker.wake();
            Status::Ok
        }
        Err(status) => status,
    }
}

unsafe extern "C" fn network_changed(node: *const NodeHandle, generation: u64) -> Status {
    let Some(node) = (unsafe { node.as_ref() }) else {
        return Status::Invalid;
    };
    if node.worker.failed() {
        return Status::Failed;
    }
    let status = node
        .worker
        .policy()
        .write()
        .network_changed(generation, None);
    if status == Status::Ok {
        node.worker.wake();
    }
    status
}

unsafe extern "C" fn network_changed_with_routes(
    node: *const NodeHandle,
    generation: u64,
    local_cidrs_json: Bytes,
) -> Status {
    let Some(node) = (unsafe { node.as_ref() }) else {
        return Status::Invalid;
    };
    if node.worker.failed() {
        return Status::Failed;
    }
    let Some(json) = (unsafe { local_cidrs_json.to_string(8192) }) else {
        return Status::Invalid;
    };
    let Ok(routes) = serde_json::from_str::<Vec<String>>(&json) else {
        return Status::Invalid;
    };
    let Ok(conflicts) = config::conflict_prefixes(&routes, node.worker.config().tun_addresses())
    else {
        return Status::Invalid;
    };
    let status = node
        .worker
        .policy()
        .write()
        .network_changed(generation, Some(conflicts));
    if status == Status::Ok {
        node.worker.wake();
    }
    status
}

unsafe extern "C" fn set_direct_handler(
    node: *const NodeHandle,
    callback: Option<DirectPacket>,
) -> Status {
    let Some(node) = (unsafe { node.as_ref() }) else {
        return Status::Invalid;
    };
    let state = node.worker.policy().read();
    if state.attached {
        return Status::Busy;
    }
    *node.on_direct.lock() = callback;
    Status::Ok
}

unsafe extern "C" fn direct_reply(node: *const NodeHandle, epoch: u64, packet: Bytes) -> Status {
    let Some(node) = (unsafe { node.as_ref() }) else {
        return Status::Invalid;
    };
    if packet.data.is_null() || !(20..=65_535).contains(&packet.len) {
        return Status::Invalid;
    }
    let data = unsafe { std::slice::from_raw_parts(packet.data, packet.len) };
    let state = node.worker.policy().read();
    if !state.attached || !state.direct_enabled || state.epoch != epoch {
        return Status::Expired;
    }
    match node.direct_tx.try_send((epoch, data.to_vec())) {
        Ok(()) => Status::Ok,
        Err(mpsc::error::TrySendError::Closed(_)) => Status::Closed,
        Err(mpsc::error::TrySendError::Full(_)) => Status::WouldBlock,
    }
}

unsafe extern "C" fn destroy(node: *mut NodeHandle) -> Status {
    let Some(current) = (unsafe { node.as_ref() }) else {
        return Status::Invalid;
    };
    if current.worker.policy().read().attached {
        return Status::Busy;
    }
    drop(unsafe { Box::from_raw(node) });
    Status::Ok
}

unsafe extern "C" fn validate_moon(encoded: Bytes, world: *mut u64) -> Status {
    let Some(world) = (unsafe { world.as_mut() }) else {
        return Status::Invalid;
    };
    *world = 0;
    if encoded.data.is_null() || !(1..=MAX_MOON_BYTES).contains(&encoded.len) {
        return Status::Invalid;
    }
    let bytes = unsafe { std::slice::from_raw_parts(encoded.data, encoded.len) };
    let Some(id) = client::moon_id(bytes) else {
        return Status::Invalid;
    };
    *world = id;
    Status::Ok
}

#[repr(C)]
pub struct Api {
    struct_size: u32,
    create: unsafe extern "C" fn(*const NodeConfig, *mut *mut NodeHandle) -> Status,
    attach_fd: unsafe extern "C" fn(
        *const NodeHandle,
        *const EngineHandle,
        i32,
        *const AttachmentConfig,
        *mut *mut AttachmentHandle,
    ) -> Status,
    get_status: unsafe extern "C" fn(*const NodeHandle, *mut NodeStatus) -> Status,
    update: unsafe extern "C" fn(*const NodeHandle, u64, Bytes, *mut u64) -> Status,
    network_changed: unsafe extern "C" fn(*const NodeHandle, u64) -> Status,
    destroy: unsafe extern "C" fn(*mut NodeHandle) -> Status,
    network_changed_with_routes: unsafe extern "C" fn(*const NodeHandle, u64, Bytes) -> Status,
    set_direct_handler: unsafe extern "C" fn(*const NodeHandle, Option<DirectPacket>) -> Status,
    direct_reply: unsafe extern "C" fn(*const NodeHandle, u64, Bytes) -> Status,
    validate_moon: unsafe extern "C" fn(Bytes, *mut u64) -> Status,
}

#[no_mangle]
pub extern "C" fn meowz_zerotier_api_v1() -> *const Api {
    static API: Api = Api {
        struct_size: std::mem::size_of::<Api>() as u32,
        create,
        attach_fd,
        get_status,
        update,
        network_changed,
        destroy,
        network_changed_with_routes,
        set_direct_handler,
        direct_reply,
        validate_moon,
    };
    &API
}
