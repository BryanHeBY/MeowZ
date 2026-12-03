//! Bounded, cancellable measurements through a running engine's outbounds.

mod http;
mod stun;
mod udp;

use std::ffi::c_char;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use meowz_common::{ConnType, Metadata, Network, ProxyAdapter};
use parking_lot::{Condvar, Mutex};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use crate::{engine::Ready, runtime::ready, Bytes, EngineHandle, Status};

#[derive(Debug)]
struct ProbeError {
    code: &'static str,
    message: String,
}

impl ProbeError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn failed(message: impl Into<String>) -> Self {
        Self::new("failed", message)
    }

    fn timeout(message: impl Into<String>) -> Self {
        Self::new("timeout", message)
    }

    fn udp_unsupported() -> Self {
        Self::new("udp-unsupported", "the proxy does not relay UDP")
    }
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} ({})", self.message, self.code)
    }
}

type ProbeResult = Result<Value, ProbeError>;

fn tcp_metadata(host: &str, port: u16) -> Metadata {
    Metadata {
        network: Network::Tcp,
        conn_type: ConnType::Tunnel,
        host: host.into(),
        dst_port: port,
        ..Metadata::default()
    }
}

fn udp_metadata(dst: SocketAddr) -> Metadata {
    Metadata {
        network: Network::Udp,
        conn_type: ConnType::Tunnel,
        dst_ip: Some(dst.ip()),
        dst_port: dst.port(),
        ..Metadata::default()
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis())
        .unwrap_or(u64::MAX)
        .max(1)
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Kind {
    HttpGet,
    UdpLatency,
    Nat,
    Download,
    Upload,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    kind: Kind,
    proxy: Option<String>,
    provider: Option<String>,
    url: Option<String>,
    timeout_ms: u32,
}

impl Request {
    fn route(&self) -> Option<Metadata> {
        let mut metadata = match self.kind {
            Kind::HttpGet => {
                let (host, port) = http::Url::parse(self.url.as_deref()?)?.into_destination();
                tcp_metadata(&host, port)
            }
            Kind::Download | Kind::Upload => tcp_metadata(http::SPEED_HOST, 443),
            Kind::UdpLatency => udp_metadata(udp::DNS_SERVERS[0]),
            Kind::Nat => Metadata {
                network: Network::Udp,
                host: stun::ROUTED_SERVER.0.into(),
                dst_port: stun::ROUTED_SERVER.1,
                ..Metadata::default()
            },
        };
        metadata.conn_type = ConnType::Inner;
        Some(metadata)
    }

    async fn measure(&self, proxy: &dyn ProxyAdapter) -> ProbeResult {
        match self.kind {
            Kind::HttpGet => http::get(proxy, self.url.as_deref().unwrap_or_default()).await,
            Kind::UdpLatency => udp::latency(proxy).await,
            Kind::Nat => stun::nat_type(proxy).await,
            Kind::Download => http::download(proxy).await,
            Kind::Upload => http::upload(proxy).await,
        }
    }
}

async fn probe_through(ready: &Ready, request: &Request, mut metadata: Metadata) -> ProbeResult {
    let inner = ready.tunnel.inner();
    if let Some(name) = &request.proxy {
        let route = ready.tunnel.route_snapshot();
        let proxy = if let Some(provider) = &request.provider {
            let provider = ready
                .proxies
                .get(provider)
                .map(|entry| Arc::clone(entry.value()))
                .ok_or_else(|| ProbeError::new("no-provider", "unknown proxy provider"))?;
            provider
                .proxies()
                .iter()
                .find(|proxy| proxy.name() == name)
                .cloned()
        } else {
            route.proxies.get(name.as_str()).cloned()
        };
        let proxy = proxy.ok_or_else(|| ProbeError::new("no-proxy", "unknown proxy"))?;
        return request.measure(proxy.as_ref()).await;
    }
    inner.pre_resolve(&mut metadata).await;
    let target = inner
        .resolve_proxy(&metadata)
        .await
        .ok_or_else(|| ProbeError::new("no-route", "no route for the probe destination"))?;
    request.measure(target.adapter.as_ref()).await
}

pub struct Probe {
    cancel: CancellationToken,
    result: Mutex<Option<Value>>,
    changed: Condvar,
}

impl Probe {
    fn finish(&self, result: ProbeResult) {
        let mut answer = self.result.lock();
        if answer.is_none() {
            *answer = Some(result.unwrap_or_else(|error| {
                json!({
                    "code": error.code, "error": error.message,
                })
            }));
            self.changed.notify_all();
        }
    }
}

struct Job(Arc<Probe>);

impl Drop for Job {
    fn drop(&mut self) {
        self.0
            .finish(Err(ProbeError::new("engine-stopped", "the engine stopped")));
    }
}

/// # Safety
/// The engine handle, request bytes and output slot are live through the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_probe_start(
    engine: *const EngineHandle,
    request_json: Bytes,
    out: *mut *mut Arc<Probe>,
) -> Status {
    let (Some(engine), Some(out)) = (unsafe { (engine.as_ref(), out.as_mut()) }) else {
        return Status::Invalid;
    };
    *out = std::ptr::null_mut();
    let Some(json) = (unsafe { request_json.to_string(8192) }) else {
        return Status::Invalid;
    };
    let Ok(request) = serde_json::from_str::<Request>(&json) else {
        return Status::Invalid;
    };
    if !(1..=30_000).contains(&request.timeout_ms)
        || (request.provider.is_some() && request.proxy.is_none())
        || request.proxy.as_ref().is_some_and(String::is_empty)
        || request.provider.as_ref().is_some_and(String::is_empty)
    {
        return Status::Invalid;
    }
    let Some(metadata) = request.route() else {
        return Status::Invalid;
    };
    let ready = match ready(engine) {
        Ok(ready) => ready,
        Err(status) => return status,
    };
    let Ok(permit) = Arc::clone(&engine.probe_slots).try_acquire_owned() else {
        return Status::Busy;
    };
    let cancel = engine.stop.child_token();
    let probe = Arc::new(Probe {
        cancel,
        result: Mutex::default(),
        changed: Condvar::new(),
    });
    let job = Job(Arc::clone(&probe));
    let epoch = ready.tunnel.resolver().reply_epoch();
    let runtime = ready.runtime.clone();
    runtime.spawn(async move {
        let _permit = permit;
        let deadline = Duration::from_millis(u64::from(request.timeout_ms));
        let result = tokio::select! {
            biased;
            () = job.0.cancel.cancelled() => Err(ProbeError::new("cancelled", "the probe was cancelled")),
            () = epoch.retired() => Err(ProbeError::new("expired", "the network or resolver changed")),
            result = tokio::time::timeout(deadline, probe_through(&ready, &request, metadata)) => {
                result.unwrap_or_else(|_| Err(ProbeError::timeout("the probe timed out")))
            }
        };
        job.0.finish(result);
    });
    *out = Box::into_raw(Box::new(probe));
    Status::Ok
}

/// # Safety
/// The caller retains the probe handle and writable output slots for the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_probe_wait(
    probe: *const Arc<Probe>,
    timeout_ms: u32,
    buffer: *mut c_char,
    capacity: usize,
    required: *mut usize,
) -> Status {
    let Some(probe) = (unsafe { probe.as_ref() }) else {
        return Status::Invalid;
    };
    let end = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
    let mut result = probe.result.lock();
    while result.is_none() {
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Status::Timeout;
        }
        probe.changed.wait_for(&mut result, remaining);
    }
    unsafe { crate::history::write_result(Ok(result.as_ref()), buffer, capacity, required) }
}

/// # Safety
/// The caller retains a live probe handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_probe_cancel(probe: *const Arc<Probe>) -> Status {
    let Some(probe) = (unsafe { probe.as_ref() }) else {
        return Status::Invalid;
    };
    probe.cancel.cancel();
    Status::Ok
}

/// # Safety
/// The caller exclusively owns the live probe handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_probe_release(probe: *mut Arc<Probe>) {
    if !probe.is_null() {
        let probe = unsafe { Box::from_raw(probe) };
        probe.cancel.cancel();
    }
}
