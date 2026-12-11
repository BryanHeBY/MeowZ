//! Optional platform hostname resolution, with completion independent of the engine handle.

use std::ffi::c_void;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::{Bytes, Endpoint, EngineHandle, Host, Status};

pub(crate) type Start<T = Vec<IpAddr>> =
    unsafe extern "C" fn(*mut c_void, u64, u64, Bytes, *mut Arc<Request<T>>) -> i32;
pub(crate) type Cancel = unsafe extern "C" fn(*mut c_void, u64, u64);
pub type RequestHandle = Arc<Request<Vec<IpAddr>>>;
pub type WireRequestHandle = Arc<Request<Vec<u8>>>;
type Outcome<T = Vec<IpAddr>> = io::Result<T>;
type WireCallbacks = (Start<Vec<u8>>, Option<Cancel>);

pub struct Request<T> {
    pub(crate) id: u64,
    pub(crate) generation: u64,
    pub(crate) stale: CancellationToken,
    pub(crate) sender: Mutex<Option<oneshot::Sender<Outcome<T>>>>,
}

pub(crate) struct Bridge {
    start: Option<Start>,
    cancel: Option<Cancel>,
    raw: Mutex<Option<WireCallbacks>>,
    sequence: AtomicU64,
    epoch: Mutex<(u64, CancellationToken)>,
}

impl Bridge {
    pub(crate) fn new(start: Option<Start>, cancel: Option<Cancel>) -> Self {
        Self {
            start,
            cancel,
            raw: Mutex::default(),
            sequence: AtomicU64::new(1),
            epoch: Mutex::new((0, CancellationToken::new())),
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.start.is_some()
    }

    pub(crate) fn set_raw(&self, start: Option<Start<Vec<u8>>>, cancel: Option<Cancel>) {
        *self.raw.lock() = start.map(|start| (start, cancel));
    }

    pub(crate) fn raw_enabled(&self) -> bool {
        self.raw.lock().is_some()
    }

    #[cfg(feature = "scoped-dns-ffi")]
    pub(crate) fn generation(&self) -> u64 {
        self.epoch.lock().0
    }

    pub(crate) fn retire_queries(&self) {
        let mut epoch = self.epoch.lock();
        if !epoch.1.is_cancelled() {
            epoch.1.cancel();
            epoch.1 = CancellationToken::new();
        }
    }

    pub(crate) fn expire(&self) {
        self.epoch.lock().1.cancel();
    }

    pub(crate) fn advance(&self, generation: u64) -> Status {
        let mut epoch = self.epoch.lock();
        if epoch.1.is_cancelled() {
            return Status::Closed;
        }
        if generation < epoch.0 {
            return Status::Expired;
        }
        if generation > epoch.0 {
            epoch.1.cancel();
            *epoch = (generation, CancellationToken::new());
        }
        Status::Ok
    }
}

struct Pending<'a, T> {
    host: &'a Host,
    request: Arc<Request<T>>,
    accepted: bool,
    cancel: Option<Cancel>,
}

impl<T> Drop for Pending<'_, T> {
    fn drop(&mut self) {
        let pending = self.request.sender.lock().take().is_some();
        if pending && self.accepted {
            if let Some(cancel) = self.cancel {
                // SAFETY: invoke checks that the host context is still live.
                self.host.invoke(|context| unsafe {
                    cancel(context, self.request.id, self.request.generation);
                });
            }
        }
    }
}

#[async_trait::async_trait]
impl meowz_common::HostResolver for Host {
    async fn resolve(&self, host: &str) -> io::Result<IpAddr> {
        self.resolve_all(host)
            .await?
            .into_iter()
            .next()
            .ok_or_else(no_answer)
    }

    async fn resolve_all(&self, host: &str) -> Outcome {
        let start = self.dns.start.ok_or_else(no_answer)?;
        self.resolve_request(host.as_bytes(), start, self.dns.cancel)
            .await
    }
}

impl meowz_dns::server::WireResolver for Host {
    fn resolve_wire<'a>(
        &'a self,
        query: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Outcome<Vec<u8>>> + Send + 'a>> {
        Box::pin(async move {
            let (start, cancel) = self.dns.raw.lock().ok_or_else(no_answer)?;
            self.resolve_request(query, start, cancel).await
        })
    }
}

impl Host {
    async fn resolve_request<T>(
        &self,
        query: &[u8],
        start: Start<T>,
        cancel: Option<Cancel>,
    ) -> Outcome<T> {
        let epoch = self.dns.epoch.lock().clone();
        self.start_dns_request(query, start, cancel, epoch).await
    }

    pub(crate) async fn start_dns_request<T>(
        &self,
        query: &[u8],
        start: Start<T>,
        cancel: Option<Cancel>,
        (generation, stale): (u64, CancellationToken),
    ) -> Outcome<T> {
        if stale.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let (sender, result) = oneshot::channel();
        let mut pending = Pending {
            host: self,
            request: Arc::new(Request {
                id: self.dns.sequence.fetch_add(1, Ordering::Relaxed),
                generation,
                stale: stale.clone(),
                sender: Mutex::new(Some(sender)),
            }),
            accepted: false,
            cancel,
        };
        {
            let token = Box::into_raw(Box::new(Arc::clone(&pending.request)));
            let name = Bytes {
                data: query.as_ptr(),
                len: query.len(),
            };
            // SAFETY: the context is fenced by invoke. The host may take the token,
            // and the query is valid through the synchronous start callback.
            pending.accepted = self.invoke(|context| unsafe {
                start(context, pending.request.id, generation, name, token)
            }) == Some(1);
            if !pending.accepted {
                drop(unsafe { Box::from_raw(token) });
                return Err(no_answer());
            }
        }
        let result = tokio::select! {
            biased;
            () = stale.cancelled() => Err(io::ErrorKind::Interrupted.into()),
            result = tokio::time::timeout(Duration::from_secs(3), result) => {
                result.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
                    .map_err(|_| no_answer())?
            }
        };
        if stale.is_cancelled() {
            Err(io::ErrorKind::Interrupted.into())
        } else {
            result
        }
    }
}

/// # Safety
/// The caller retains a live engine handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_set_raw_dns(
    engine: *const EngineHandle,
    start: Option<Start<Vec<u8>>>,
    cancel: Option<Cancel>,
) -> Status {
    let Some(engine) = (unsafe { engine.as_ref() }) else {
        return Status::Invalid;
    };
    engine.set_raw_dns(start, cancel)
}

/// # Safety
/// The caller owns the raw DNS token and keeps response bytes valid for this call.
#[no_mangle]
pub unsafe extern "C" fn meowz_dns_wire_complete(
    token: *const WireRequestHandle,
    result: i32,
    response: Bytes,
) -> Status {
    let Some(request) = (unsafe { token.as_ref() }) else {
        return Status::Invalid;
    };
    let mut sender = request.sender.lock();
    if sender.is_none() || request.stale.is_cancelled() {
        return Status::Expired;
    }
    let outcome = if result == 0 {
        if response.data.is_null() || !(12..=65_535).contains(&response.len) {
            return Status::Invalid;
        }
        Ok(unsafe { std::slice::from_raw_parts(response.data, response.len) }.to_vec())
    } else if response.len == 0 {
        Err(no_answer())
    } else {
        return Status::Invalid;
    };
    if sender
        .take()
        .is_some_and(|sender| sender.send(outcome).is_ok())
    {
        Status::Ok
    } else {
        Status::Expired
    }
}

/// # Safety
/// The caller exclusively owns the live raw DNS token.
#[no_mangle]
pub unsafe extern "C" fn meowz_dns_wire_request_release(token: *mut WireRequestHandle) {
    if !token.is_null() {
        drop(unsafe { Box::from_raw(token) });
    }
}

fn no_answer() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "platform DNS returned no addresses",
    )
}

/// # Safety
/// The caller provides a live engine handle.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_set_network_generation(
    engine: *const EngineHandle,
    generation: u64,
) -> Status {
    let Some(engine) = (unsafe { engine.as_ref() }) else {
        return Status::Invalid;
    };
    let _guard = engine.state.lock();
    #[cfg(feature = "scoped-dns-ffi")]
    let previous = engine.host.dns.generation();
    let status = engine.host.dns.advance(generation);
    #[cfg(feature = "scoped-dns-ffi")]
    if status == Status::Ok && previous != generation {
        engine.invalidate_scoped_dns(&_guard);
    }
    status
}

/// # Safety
/// The caller owns the token and supplies readable address records for this call.
#[no_mangle]
pub unsafe extern "C" fn meowz_dns_complete(
    token: *const RequestHandle,
    result: i32,
    addresses: *const Endpoint,
    count: usize,
) -> Status {
    let Some(request) = (unsafe { token.as_ref() }) else {
        return Status::Invalid;
    };
    let mut sender = request.sender.lock();
    if sender.is_none() || request.stale.is_cancelled() {
        return Status::Expired;
    }
    if count > 32 || (count > 0 && (addresses.is_null() || result != 0)) {
        return Status::Invalid;
    }
    let outcome = if count == 0 {
        Err(no_answer())
    } else {
        let addresses = unsafe { std::slice::from_raw_parts(addresses, count) };
        let mut values = Vec::with_capacity(count);
        for address in addresses {
            match address.family {
                4 => values.push(
                    Ipv4Addr::new(
                        address.address[0],
                        address.address[1],
                        address.address[2],
                        address.address[3],
                    )
                    .into(),
                ),
                6 => values.push(Ipv6Addr::from(address.address).into()),
                _ => return Status::Invalid,
            }
        }
        Ok(values)
    };
    if sender
        .take()
        .is_some_and(|sender| sender.send(outcome).is_ok())
    {
        Status::Ok
    } else {
        Status::Expired
    }
}

/// # Safety
/// The caller exclusively owns this live token.
#[no_mangle]
pub unsafe extern "C" fn meowz_dns_request_release(token: *mut RequestHandle) {
    if !token.is_null() {
        drop(unsafe { Box::from_raw(token) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(bridge: &Bridge) -> (RequestHandle, oneshot::Receiver<Outcome>) {
        let (generation, stale) = bridge.epoch.lock().clone();
        let (sender, receiver) = oneshot::channel();
        (
            Arc::new(Request {
                id: 1,
                generation,
                stale,
                sender: Mutex::new(Some(sender)),
            }),
            receiver,
        )
    }

    #[test]
    fn completion_survives_owner_destruction_and_rejects_old_generations() {
        let bridge = Bridge::new(None, None);
        let (old, _old_result) = request(&bridge);
        assert_eq!(bridge.advance(3), Status::Ok);
        let (new, mut result) = request(&bridge);
        let addr = Endpoint {
            address: [1; 16],
            port: 0,
            family: 4,
            reserved: 0,
        };
        assert_eq!(
            unsafe { meowz_dns_complete(&old, 0, &addr, 1) },
            Status::Expired
        );
        assert_eq!(unsafe { meowz_dns_complete(&new, 0, &addr, 1) }, Status::Ok);
        assert_eq!(
            result.try_recv().unwrap().unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
        );
        assert_eq!(
            unsafe { meowz_dns_complete(&new, 0, &addr, 1) },
            Status::Expired
        );
        let (pending, _result) = request(&bridge);
        bridge.expire();
        drop(bridge);
        assert_eq!(
            unsafe { meowz_dns_complete(&pending, 0, &addr, 1) },
            Status::Expired
        );
    }
}
