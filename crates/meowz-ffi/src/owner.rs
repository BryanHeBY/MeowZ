//! Optional bounded host lookup for owners of embedded TUN flows.

use std::ffi::c_void;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use meowz_common::{Network, ProcessInfo};
use meowz_tunnel::ConnectionOwnerLookup;
use tokio::sync::Semaphore;
use tokio_util::task::AbortOnDropHandle;

use crate::{Endpoint, EngineHandle, Host, Status};

const MAX_LOOKUPS: usize = 64;
const LOOKUP_TIMEOUT: Duration = Duration::from_millis(100);
const TEXT_CAPACITY: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OwnerResult {
    uid: u32,
    name_len: u32,
    path_len: u32,
}

pub type Callback = unsafe extern "C" fn(
    context: *mut c_void,
    protocol: u32,
    source: *const Endpoint,
    destination: *const Endpoint,
    result: *mut OwnerResult,
    text: *mut u8,
    capacity: usize,
) -> i32;

pub(crate) struct Lookup {
    host: Arc<Host>,
    callback: Callback,
    permits: Arc<Semaphore>,
}

impl Lookup {
    pub(crate) fn new(host: Arc<Host>, callback: Callback) -> Self {
        Self {
            host,
            callback,
            permits: Arc::new(Semaphore::new(MAX_LOOKUPS)),
        }
    }
}

#[async_trait::async_trait]
impl ConnectionOwnerLookup for Lookup {
    async fn lookup(
        &self,
        network: Network,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Option<ProcessInfo> {
        let protocol = match network {
            Network::Tcp => 6,
            Network::Udp => 17,
        };
        let permit = Arc::clone(&self.permits).try_acquire_owned().ok()?;
        let host = Arc::clone(&self.host);
        let callback = self.callback;
        let job = AbortOnDropHandle::new(tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let source = Endpoint::from(source);
            let destination = Endpoint::from(destination);
            let mut result = OwnerResult {
                uid: u32::MAX,
                name_len: 0,
                path_len: 0,
            };
            let mut text = [0; TEXT_CAPACITY];
            // SAFETY: the engine retains the host context; local storage is
            // valid only for the duration of this synchronous call.
            let accepted = host.invoke(|context| unsafe {
                callback(
                    context,
                    protocol,
                    &source,
                    &destination,
                    &mut result,
                    text.as_mut_ptr(),
                    text.len(),
                )
            });
            (accepted == Some(1))
                .then(|| decode(result, &text))
                .flatten()
        }));
        // A timed-out or cancelled lookup drops the queued job. If the
        // callback already started, it retains the permit until it returns.
        tokio::time::timeout(LOOKUP_TIMEOUT, job).await.ok()?.ok()?
    }
}

fn decode(result: OwnerResult, text: &[u8]) -> Option<ProcessInfo> {
    let (name, rest) = text.split_at_checked(result.name_len as usize)?;
    let path = rest.get(..result.path_len as usize)?;
    let name = std::str::from_utf8(name).ok()?;
    let path = std::str::from_utf8(path).ok()?;
    let uid = (result.uid != u32::MAX).then_some(result.uid);
    if (uid.is_none() && name.is_empty() && path.is_empty())
        || name.contains('\0')
        || path.contains('\0')
    {
        return None;
    }
    Some(ProcessInfo {
        name: name.into(),
        path: path.into(),
        uid,
    })
}

/// # Safety
/// The caller retains a valid engine handle and callback until engine stop.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_set_connection_owner_lookup(
    handle: *const EngineHandle,
    callback: Option<Callback>,
) -> Status {
    unsafe { handle.as_ref() }.map_or(Status::Invalid, |engine| engine.set_owner_lookup(callback))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_uid_only_and_rejects_malformed_or_empty_results() {
        let owner = decode(
            OwnerResult {
                uid: 10001,
                name_len: 0,
                path_len: 0,
            },
            b"",
        )
        .unwrap();
        assert_eq!(owner.uid, Some(10001));
        assert!(decode(
            OwnerResult {
                uid: u32::MAX,
                name_len: 0,
                path_len: 0
            },
            b""
        )
        .is_none());
        assert!(decode(
            OwnerResult {
                uid: 10001,
                name_len: 100,
                path_len: 0
            },
            b"short"
        )
        .is_none());
        assert!(decode(
            OwnerResult {
                uid: 10001,
                name_len: 1,
                path_len: 0
            },
            &[0xff]
        )
        .is_none());
        assert!(decode(
            OwnerResult {
                uid: 10001,
                name_len: 1,
                path_len: 0
            },
            &[0]
        )
        .is_none());
    }
}
