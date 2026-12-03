//! Native host boundary. See `include/meowz_ffi.h` for ownership rules.

use std::ffi::{c_char, c_void};
#[cfg(target_os = "android")]
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use engine::{AttachmentState, Engine, Options};
use parking_lot::{Condvar, Mutex};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

mod attachment;
mod dns;
mod engine;
#[cfg(all(feature = "zerotier", target_os = "android"))]
mod overlay;
mod packets;
#[cfg(unix)]
mod tun_fd;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum Status {
    Ok = 0,
    Invalid = 1,
    Busy = 2,
    Timeout = 3,
    Closed = 4,
    Failed = 5,
    Unsupported = 6,
    WouldBlock = 7,
    BufferTooSmall = 8,
    Expired = 9,
}

const ABI_VERSION: u32 = 1 << 16;
const VERSION: &str = concat!(
    "meowz v",
    env!("CARGO_PKG_VERSION"),
    "+",
    env!("MEOWZ_SHORT_SHA"),
    "\0"
);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bytes {
    data: *const u8,
    len: usize,
}

impl Bytes {
    unsafe fn to_string(self, max: usize) -> Option<String> {
        if self.len == 0 {
            return Some(String::new());
        }
        if self.data.is_null() || self.len > max {
            return None;
        }
        // SAFETY: the C caller provides readable memory for this call.
        std::str::from_utf8(unsafe { std::slice::from_raw_parts(self.data, self.len) })
            .ok()
            .map(str::to_owned)
    }
}

type Protect = unsafe extern "C" fn(*mut c_void, i32) -> i32;
type AttachmentExit = unsafe extern "C" fn(*mut c_void, Status);
type OwnerPackages = unsafe extern "C" fn(
    *mut c_void,
    u32,
    *const Endpoint,
    *const Endpoint,
    *mut u8,
    usize,
) -> usize;

#[repr(C)]
pub struct Endpoint {
    address: [u8; 16],
    port: u16,
    family: u8,
    reserved: u8,
}

#[cfg(all(feature = "zerotier", target_os = "android"))]
impl From<std::net::SocketAddr> for Endpoint {
    fn from(value: std::net::SocketAddr) -> Self {
        let mut address = [0; 16];
        let family = match value.ip() {
            std::net::IpAddr::V4(ip) => {
                address[..4].copy_from_slice(&ip.octets());
                4
            }
            std::net::IpAddr::V6(ip) => {
                address = ip.octets();
                6
            }
        };
        Self {
            address,
            port: value.port(),
            family,
            reserved: 0,
        }
    }
}

#[repr(C)]
pub struct EngineConfig {
    struct_size: u32,
    flags: u32,
    yaml: Bytes,
    data_dir: Bytes,
    credential: Bytes,
    controller_port: u16,
    context: *mut c_void,
    protect: Option<Protect>,
    owner_packages: Option<OwnerPackages>,
    dns_start: Option<dns::Start>,
    dns_cancel: Option<dns::Cancel>,
}

#[repr(C)]
pub struct AttachmentConfig {
    struct_size: u32,
    flags: u32,
    ipv4: Bytes,
    ipv6: Bytes,
    mtu: u16,
    zerotier_json: Bytes,
    context: *mut c_void,
    on_exit: Option<AttachmentExit>,
    on_packets_ready: Option<packets::ReadyCallback>,
}

pub(crate) struct Host {
    context: usize,
    #[cfg(target_os = "android")]
    protect: Option<Protect>,
    #[cfg(all(feature = "zerotier", target_os = "android"))]
    owner_packages: Option<OwnerPackages>,
    active: Mutex<(bool, usize)>,
    finished: Condvar,
    dns: dns::Bridge,
}

impl Host {
    fn retire(&self) {
        self.dns.expire();
        let mut active = self.active.lock();
        active.0 = false;
        while active.1 > 0 {
            self.finished.wait(&mut active);
        }
    }

    fn invoke<T>(&self, call: impl FnOnce(*mut c_void) -> T) -> Option<T> {
        {
            let mut active = self.active.lock();
            if !active.0 {
                return None;
            }
            active.1 += 1;
        }
        let result = call(std::ptr::with_exposed_provenance_mut(self.context));
        let mut active = self.active.lock();
        active.1 -= 1;
        if active.1 == 0 {
            self.finished.notify_all();
        }
        Some(result)
    }

    #[cfg(all(feature = "zerotier", target_os = "android"))]
    fn owner_packages(
        &self,
        protocol: u32,
        source: std::net::SocketAddr,
        dest: std::net::SocketAddr,
    ) -> Vec<String> {
        let Some(callback) = self.owner_packages else {
            return Vec::new();
        };
        let mut response = [0; 4096];
        let source = Endpoint::from(source);
        let dest = Endpoint::from(dest);
        // SAFETY: the host retains its context; buffers are local to this call.
        let Some(size) = self.invoke(|context| unsafe {
            callback(
                context,
                protocol,
                &source,
                &dest,
                response.as_mut_ptr(),
                response.len(),
            )
        }) else {
            return Vec::new();
        };
        let Some(bytes) = response.get(..size) else {
            return Vec::new();
        };
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Vec::new();
        };
        text.split_terminator('\0')
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    }
}

#[cfg(target_os = "android")]
impl meowz_common::SocketProtector for Host {
    fn protect(&self, fd: i32) -> io::Result<()> {
        // SAFETY: invoke fences the callback context against engine stop.
        let result = self
            .protect
            .and_then(|callback| self.invoke(|context| unsafe { callback(context, fd) }));
        if result == Some(1) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "host refused VPN socket exemption",
            ))
        }
    }
}

pub struct Attachment {
    engine: Weak<Engine>,
    stop: CancellationToken,
    state: watch::Sender<AttachmentState>,
    packets: Option<Arc<packets::Queues>>,
}

pub type EngineHandle = Arc<Engine>;
pub type AttachmentHandle = Arc<Attachment>;

#[no_mangle]
pub extern "C" fn meowz_abi_version() -> u32 {
    ABI_VERSION
}

#[no_mangle]
pub extern "C" fn meowz_capabilities() -> u64 {
    u64::from(cfg!(unix))
        | (u64::from(cfg!(all(feature = "zerotier", target_os = "android"))) << 1)
        | 4
        | 8
}

#[no_mangle]
pub extern "C" fn meowz_native_version() -> *const c_char {
    VERSION.as_ptr().cast()
}

/// # Safety
/// The host supplies a valid config, its referenced buffers, and a writable output slot.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_create(
    config: *const EngineConfig,
    out: *mut *mut EngineHandle,
) -> Status {
    let Some(out) = (unsafe { out.as_mut() }) else {
        return Status::Invalid;
    };
    *out = std::ptr::null_mut();
    if config.is_null()
        || (unsafe { config.cast::<u32>().read() } as usize) < std::mem::size_of::<EngineConfig>()
    {
        return Status::Invalid;
    }
    let config = unsafe { &*config };
    if config.flags & !1 != 0 || (cfg!(target_os = "android") && config.protect.is_none()) {
        return Status::Invalid;
    }
    let Some(yaml) = (unsafe { config.yaml.to_string(8 * 1024 * 1024) }) else {
        return Status::Invalid;
    };
    let Some(home) = (unsafe { config.data_dir.to_string(4096) }) else {
        return Status::Invalid;
    };
    if home.is_empty() || home.contains('\0') {
        return Status::Invalid;
    }
    let controller = if config.flags == 1 {
        let Some(credential) = (unsafe { config.credential.to_string(256) }) else {
            return Status::Invalid;
        };
        if credential.len() < 32
            || !credential
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        {
            return Status::Invalid;
        }
        Some((config.controller_port, credential))
    } else {
        None
    };
    let host = Arc::new(Host {
        context: config.context.expose_provenance(),
        #[cfg(target_os = "android")]
        protect: config.protect,
        #[cfg(all(feature = "zerotier", target_os = "android"))]
        owner_packages: config.owner_packages,
        active: Mutex::new((true, 0)),
        finished: Condvar::new(),
        dns: dns::Bridge::new(config.dns_start, config.dns_cancel),
    });
    *out = Box::into_raw(Box::new(Engine::new(Options {
        yaml,
        home: PathBuf::from(home),
        controller,
        host,
    })));
    Status::Ok
}

/// # Safety
/// `handle` is a live engine handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_start(handle: *const EngineHandle) -> Status {
    unsafe { handle.as_ref() }.map_or(Status::Invalid, Engine::start)
}

/// # Safety
/// `handle` is a live engine handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_wait_ready(
    handle: *const EngineHandle,
    timeout_ms: u32,
) -> Status {
    unsafe { handle.as_ref() }.map_or(Status::Invalid, |engine| engine.wait(true, timeout_ms))
}

/// # Safety
/// `handle` is a live engine handle and `port` is writable for this call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_get_controller_port(
    handle: *const EngineHandle,
    port: *mut u16,
) -> Status {
    let (Some(engine), Some(port)) = (unsafe { handle.as_ref() }, unsafe { port.as_mut() }) else {
        return Status::Invalid;
    };
    let state = engine.state.lock();
    let Some(ready) = &state.ready else {
        return Status::Closed;
    };
    *port = ready.port;
    Status::Ok
}

/// # Safety
/// `handle` is a live engine handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_request_stop(handle: *const EngineHandle) -> Status {
    let Some(engine) = (unsafe { handle.as_ref() }) else {
        return Status::Invalid;
    };
    engine.request_stop();
    Status::Ok
}

/// # Safety
/// `handle` is a live engine handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_wait_stopped(
    handle: *const EngineHandle,
    timeout_ms: u32,
) -> Status {
    unsafe { handle.as_ref() }.map_or(Status::Invalid, |engine| engine.wait(false, timeout_ms))
}

/// # Safety
/// The caller has exclusive access to this live handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_destroy(handle: *mut EngineHandle) -> Status {
    let Some(engine) = (unsafe { handle.as_ref() }) else {
        return Status::Invalid;
    };
    {
        let state = engine.state.lock();
        if state.stopped.is_none() || state.children != 0 {
            return Status::Busy;
        }
    }
    drop(unsafe { Box::from_raw(handle) });
    Status::Ok
}

/// # Safety
/// The caller keeps `fd` and the config buffers live until this call returns.
#[no_mangle]
pub unsafe extern "C" fn meowz_attachment_from_fd(
    handle: *const EngineHandle,
    fd: i32,
    config: *const AttachmentConfig,
    out: *mut *mut AttachmentHandle,
) -> Status {
    let (Some(engine), Some(out)) = (unsafe { handle.as_ref() }, unsafe { out.as_mut() }) else {
        return Status::Invalid;
    };
    *out = std::ptr::null_mut();
    #[cfg(unix)]
    return unsafe { tun_fd::attach(engine, fd, config, out) };
    #[cfg(not(unix))]
    {
        let _ = (engine, fd, config);
        Status::Unsupported
    }
}

/// # Safety
/// `handle` is a live attachment handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_attachment_request_stop(handle: *const AttachmentHandle) -> Status {
    let Some(attachment) = (unsafe { handle.as_ref() }) else {
        return Status::Invalid;
    };
    attachment.stop.cancel();
    Status::Ok
}

fn wait_attachment(attachment: &Attachment, wait_ready: bool, timeout_ms: u32) -> Status {
    // The async watch is shared with the engine supervisor. The C wait uses
    // a deadline and checks the same state under the notification lock.
    let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
    let Some(engine) = attachment.engine.upgrade() else {
        return Status::Closed;
    };
    let mut lock = engine.state.lock();
    loop {
        match *attachment.state.borrow() {
            AttachmentState::Stopped(result) => {
                return if wait_ready && result == Status::Ok {
                    Status::Closed
                } else {
                    result
                }
            }
            AttachmentState::Ready if wait_ready && !attachment.stop.is_cancelled() => {
                return Status::Ok
            }
            _ => {}
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Status::Timeout;
        }
        engine.changed.wait_for(&mut lock, remaining);
    }
}

/// # Safety
/// `handle` is a live attachment handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_attachment_wait_ready(
    handle: *const AttachmentHandle,
    timeout_ms: u32,
) -> Status {
    unsafe { handle.as_ref() }.map_or(Status::Invalid, |attachment| {
        wait_attachment(attachment, true, timeout_ms)
    })
}

/// # Safety
/// `handle` is a live attachment handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_attachment_wait_stopped(
    handle: *const AttachmentHandle,
    timeout_ms: u32,
) -> Status {
    unsafe { handle.as_ref() }.map_or(Status::Invalid, |attachment| {
        wait_attachment(attachment, false, timeout_ms)
    })
}

/// # Safety
/// The caller has exclusive access to this live handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_attachment_destroy(handle: *mut AttachmentHandle) -> Status {
    let Some(attachment) = (unsafe { handle.as_ref() }) else {
        return Status::Invalid;
    };
    if !matches!(*attachment.state.borrow(), AttachmentState::Stopped(_)) {
        return Status::Busy;
    }
    if let Some(engine) = attachment.engine.upgrade() {
        engine.state.lock().children -= 1;
    }
    drop(unsafe { Box::from_raw(handle) });
    Status::Ok
}
