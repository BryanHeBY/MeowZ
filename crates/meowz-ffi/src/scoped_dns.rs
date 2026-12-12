//! Optional host DNS authority. No SDK handles or transport live here.
use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use meowz_common::packet_epoch::PacketEpoch;
use meowz_dns::{HostOrIp, NameServerEntry, NameServerUrl, ScopedDns, ScopedDnsAnswer};
use parking_lot::Mutex;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::dns::{Cancel, Request, Start};
use crate::{Bytes, EngineHandle, Host, Status};

const MAX_PENDING: usize = 16;
const MAX_WIRE: usize = u16::MAX as usize;
type ScopedStart = Start<ScopedDnsAnswer>;
pub type ScopedRequestHandle = Arc<Request<ScopedDnsAnswer>>;

pub(crate) struct Bridge {
    state: Mutex<State>,
    pending: Semaphore,
}

#[derive(Default)]
struct State {
    required: bool,
    callbacks: Option<(ScopedStart, Cancel)>,
    generation: u64,
    live: Option<LiveScope>,
}

struct LiveScope {
    network: u64,
    requests: CancellationToken,
    ingress: PacketEpoch,
}

impl Default for Bridge {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            pending: Semaphore::new(MAX_PENDING),
        }
    }
}

impl State {
    fn revoke(&mut self) {
        if let Some(live) = self.live.take() {
            live.ingress.retire();
            live.requests.cancel();
        }
    }
}

impl Bridge {
    fn configure(&self, start: Option<ScopedStart>, cancel: Option<Cancel>, raw: bool) -> Status {
        let mut state = self.state.lock();
        state.revoke();
        state.required = true;
        state.callbacks = if raw { None } else { start.zip(cancel) };
        if state.callbacks.is_some() {
            Status::Ok
        } else {
            Status::Unsupported
        }
    }

    pub(crate) fn required(&self) -> bool {
        self.state.lock().required
    }

    pub(crate) fn available(&self) -> bool {
        self.state.lock().live.is_some()
    }

    // Called in the engine mutation lane. The whole attachment (including
    // its device queue and TCP stack) belongs to this one scope.
    pub(crate) fn attachment_epoch(&self, network: u64) -> Result<Option<PacketEpoch>, Status> {
        let state = self.state.lock();
        if !state.required {
            return Ok(None);
        }
        state
            .live
            .as_ref()
            .filter(|live| live.network == network)
            .map(|live| Some(live.ingress.clone()))
            .ok_or(Status::Unsupported)
    }

    pub(crate) fn status_available(&self) -> bool {
        self.state
            .try_lock()
            .is_some_and(|state| state.live.is_some())
    }

    pub(crate) fn revoke(&self, retire_replies: impl FnOnce()) {
        let mut state = self.state.lock();
        if state.required {
            retire_replies();
            state.revoke();
        }
    }

    fn update(
        &self,
        generation: u64,
        network: u64,
        available: bool,
        attached: bool,
        retire_replies: impl FnOnce(),
    ) -> Status {
        let mut state = self.state.lock();
        if state.callbacks.is_none() {
            return Status::Unsupported;
        }
        if generation <= state.generation {
            return Status::Expired;
        }
        // Fence TUN delivery before cancellation wakes the old queries.
        // Hold the scope lock so new queries cannot borrow the old owner
        // after the resolver rotates its reply epoch.
        retire_replies();
        state.revoke();
        if available && attached {
            // There is no new authority until the old stack, its workers
            // and all its buffered input have finished teardown. A caller
            // can retry this grant after observing Stopped.
            return Status::RequiresReattach;
        }
        state.generation = generation;
        state.live = available.then(|| LiveScope {
            network,
            requests: CancellationToken::new(),
            ingress: PacketEpoch::default(),
        });
        Status::Ok
    }
}

#[async_trait::async_trait]
impl ScopedDns for Host {
    async fn query(&self, wire: &[u8]) -> io::Result<ScopedDnsAnswer> {
        if !(12..=MAX_WIRE).contains(&wire.len()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let _permit = self
            .scoped_dns
            .pending
            .try_acquire()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        let (start, cancel, generation, live) = {
            let state = self.scoped_dns.state.lock();
            let ((start, cancel), live) = state
                .callbacks
                .zip(state.live.as_ref())
                .filter(|(_, live)| {
                    live.network == self.dns.generation()
                        && meowz_dns::scoped_ingress_matches(&live.ingress)
                })
                .ok_or(io::ErrorKind::Unsupported)?;
            (start, cancel, state.generation, live.requests.clone())
        };
        self.start_dns_request(wire, start, Some(cancel), (generation, live))
            .await
    }
}

#[no_mangle]
pub extern "C" fn meowz_scoped_dns_abi_version() -> u32 {
    1
}

/// # Safety
/// The engine handle and registered function pointers remain valid.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_set_scoped_dns_v1(
    engine: *const EngineHandle,
    start: Option<ScopedStart>,
    cancel: Option<Cancel>,
) -> Status {
    let Some(engine) = (unsafe { engine.as_ref() }) else {
        return Status::Invalid;
    };
    engine.set_scoped_dns(|host| {
        host.scoped_dns
            .configure(start, cancel, host.dns.raw_enabled())
    })
}

/// The config builder can resolve upstream hostnames, ECH and providers
/// before the engine publishes its resolver. Admit only a profile that
/// does none of that work until these entry points accept an authority.
pub(crate) fn validate_startup(
    options: &crate::engine::Options,
    raw: &meowz_config::raw::RawConfig,
) -> anyhow::Result<()> {
    use anyhow::ensure;
    ensure!(
        options.host.scoped_dns.available(),
        "required scoped DNS host is unavailable"
    );
    ensure!(
        (options.controller.is_none() || options.scoped_status_only)
            && options.dashboard.is_none()
            && !options.dns_checks.require_geoip
            && raw.proxies.as_ref().is_none_or(Vec::is_empty)
            && raw.proxy_groups.as_ref().is_none_or(Vec::is_empty)
            && raw.proxy_providers.as_ref().is_none_or(HashMap::is_empty)
            && raw.rule_providers.as_ref().is_none_or(HashMap::is_empty)
            && raw.rules.as_ref().is_none_or(Vec::is_empty)
            && raw.sub_rules.as_ref().is_none_or(HashMap::is_empty)
            && raw.geodata.is_none(),
        "scoped DNS host profile does not support the full controller or proxy/provider/rule bootstrap"
    );
    let dns = raw
        .dns
        .as_ref()
        .filter(|dns| dns.enable == Some(true))
        .ok_or_else(|| anyhow::anyhow!("scoped DNS requires the enabled built-in resolver"))?;
    ensure!(
        dns.nameserver.as_ref().is_some_and(|v| !v.is_empty()),
        "scoped DNS requires explicit ordinary nameservers"
    );
    let policy_urls = dns.nameserver_policy.iter().flat_map(|policy| {
        policy
            .values()
            .flat_map(meowz_config::raw::RawNspValue::as_urls)
    });
    ensure!(
        dns.nameserver
            .iter()
            .chain(&dns.default_nameserver)
            .chain(&dns.fallback)
            .flatten()
            .map(String::as_str)
            .chain(policy_urls)
            .all(explicit_numeric_upstream),
        "scoped DNS host profile requires literal, untagged UDP or TCP nameservers"
    );
    ensure!(
        dns.listen.as_deref().is_none_or(str::is_empty)
            && dns.respect_rules != Some(true)
            && dns
                .proxy_server_nameserver
                .as_ref()
                .is_none_or(Vec::is_empty)
            && dns
                .proxy_server_nameserver_policy
                .iter()
                .flatten()
                .next()
                .is_none()
            && dns.direct_nameserver.as_ref().is_none_or(Vec::is_empty)
            && dns.fallback_filter.is_none(),
        "scoped DNS host profile has an unsupported alternate resolver or bootstrap path"
    );
    if let Some(policy) = &dns.nameserver_policy {
        ensure!(
            policy
                .keys()
                .all(|key| { !key.contains(':') || key.parse::<std::net::Ipv6Addr>().is_ok() }),
            "scoped DNS named upstreams require literal domain policies"
        );
    }
    Ok(())
}

fn explicit_numeric_upstream(value: &str) -> bool {
    NameServerEntry::parse(value).is_ok_and(|entry| {
        entry.proxy.is_none()
            && matches!(
                entry.url,
                NameServerUrl::Udp {
                    addr: HostOrIp::Ip(_),
                    ..
                } | NameServerUrl::Tcp {
                    addr: HostOrIp::Ip(_),
                    ..
                }
            )
    })
}

/// # Safety
/// The caller retains a live engine handle throughout the call.
#[no_mangle]
pub unsafe extern "C" fn meowz_engine_scoped_dns_set_epoch_v1(
    engine: *const EngineHandle,
    scope_generation: u64,
    network_generation: u64,
    available: u32,
) -> Status {
    let Some(engine) = (unsafe { engine.as_ref() }) else {
        return Status::Invalid;
    };
    if scope_generation == 0 || available > 1 {
        return Status::Invalid;
    }
    let state = engine.state.lock();
    if engine.stop.is_cancelled() {
        return Status::Closed;
    }
    if engine.host.dns.generation() != network_generation {
        return Status::Expired;
    }
    engine.host.scoped_dns.update(
        scope_generation,
        network_generation,
        available == 1,
        state.attachment.is_some(),
        || {
            if let Some(ready) = &state.ready {
                ready.tunnel.resolver().clear_cache();
            }
        },
    )
}

/// # Safety
/// The token is live and any response bytes are readable during this call.
#[no_mangle]
pub unsafe extern "C" fn meowz_scoped_dns_complete_v1(
    token: *const ScopedRequestHandle,
    result: i32,
    response: Bytes,
) -> Status {
    let Some(request) = (unsafe { token.as_ref() }) else {
        return Status::Invalid;
    };
    let mut sender = request.sender.lock();
    if request.stale.is_cancelled() || sender.is_none() {
        return Status::Expired;
    }
    let (outcome, status) = match result {
        0 if response.len == 0 => (Ok(ScopedDnsAnswer::Unowned), Status::Ok),
        1 if !response.data.is_null() && (12..=MAX_WIRE).contains(&response.len) => (
            Ok(ScopedDnsAnswer::Wire(
                unsafe { std::slice::from_raw_parts(response.data, response.len) }.to_vec(),
            )),
            Status::Ok,
        ),
        2 if response.len == 0 => (Err(io::ErrorKind::PermissionDenied.into()), Status::Ok),
        3 if response.len == 0 => (Err(io::ErrorKind::Unsupported.into()), Status::Ok),
        _ => (Err(io::ErrorKind::InvalidData.into()), Status::Invalid),
    };
    if sender
        .take()
        .is_some_and(|sender| sender.send(outcome).is_ok())
    {
        status
    } else {
        Status::Expired
    }
}

/// # Safety
/// The host releases its accepted token exactly once.
#[no_mangle]
pub unsafe extern "C" fn meowz_scoped_dns_request_release_v1(token: *mut ScopedRequestHandle) {
    if !token.is_null() {
        let request = unsafe { Box::from_raw(token) };
        request.sender.lock().take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;
    use std::time::Duration;
    use tokio::sync::mpsc;

    #[test]
    fn ordinary_upstreams_require_untagged_numeric_udp_or_tcp() {
        for entry in [
            "127.0.0.1",
            "127.0.0.1:5300",
            "::1",
            "udp://[::1]:5300",
            "tcp://127.0.0.1:5300",
        ] {
            assert!(explicit_numeric_upstream(entry), "{entry}");
        }
        for entry in [
            "system",
            "udp://system",
            "resolver.test",
            "tcp://resolver.test:5300",
            "tcp://127.0.0.1#DIRECT",
            "udp://127.0.0.1?proxy=DIRECT",
            "tls://127.0.0.1",
            "https://127.0.0.1/dns-query",
            "rcode://success",
        ] {
            assert!(!explicit_numeric_upstream(entry), "{entry}");
        }
    }

    struct Work {
        id: u64,
        generation: u64,
        token: usize,
    }

    impl Work {
        fn complete(&self, result: i32, wire: &[u8]) -> Status {
            unsafe {
                meowz_scoped_dns_complete_v1(
                    ptr::with_exposed_provenance(self.token),
                    result,
                    Bytes {
                        data: wire.as_ptr(),
                        len: wire.len(),
                    },
                )
            }
        }
    }

    impl Drop for Work {
        fn drop(&mut self) {
            unsafe {
                meowz_scoped_dns_request_release_v1(ptr::with_exposed_provenance_mut(self.token));
            }
        }
    }

    struct Context {
        pending: mpsc::UnboundedSender<Work>,
        cancelled: Mutex<Vec<(u64, u64)>>,
    }

    unsafe extern "C" fn start(
        context: *mut c_void,
        id: u64,
        generation: u64,
        _query: Bytes,
        token: *mut ScopedRequestHandle,
    ) -> i32 {
        let ctx = unsafe { &*context.cast::<Context>() };
        // This test harness keeps its receiver open until every query has
        // ended, so every accepted work item owns exactly one token.
        ctx.pending
            .send(Work {
                id,
                generation,
                token: token.expose_provenance(),
            })
            .unwrap();
        1
    }

    unsafe extern "C" fn cancel(context: *mut c_void, id: u64, generation: u64) {
        let ctx = unsafe { &*context.cast::<Context>() };
        ctx.cancelled.lock().push((id, generation));
    }

    fn fixture() -> (Arc<Host>, Box<Context>, mpsc::UnboundedReceiver<Work>) {
        let (pending, receiver) = mpsc::unbounded_channel();
        let mut ctx = Box::new(Context {
            pending,
            cancelled: Mutex::new(Vec::new()),
        });
        let host = Arc::new(Host {
            context: ptr::from_mut(&mut *ctx).expose_provenance(),
            #[cfg(target_os = "android")]
            protect: None,
            active: Mutex::new((true, 0)),
            finished: parking_lot::Condvar::new(),
            dns: crate::dns::Bridge::new(None, None),
            scoped_dns: Bridge::default(),
        });
        assert_eq!(
            host.scoped_dns.configure(Some(start), Some(cancel), false),
            Status::Ok
        );
        assert_eq!(host.scoped_dns.update(1, 0, true, false, || {}), Status::Ok);
        (host, ctx, receiver)
    }

    fn start_query(host: &Arc<Host>) -> tokio::task::JoinHandle<io::Result<ScopedDnsAnswer>> {
        let host = Arc::clone(host);
        tokio::spawn(async move { host.query(&[0; 12]).await })
    }

    #[tokio::test]
    async fn queued_ingress_keeps_its_original_authority_through_dispatch() {
        let (host, _context, mut receiver) = fixture();
        let old = host.scoped_dns.attachment_epoch(0).unwrap().unwrap();
        assert_eq!(
            host.scoped_dns.update(2, 0, true, true, || {}),
            Status::RequiresReattach
        );
        assert!(!old.is_current());
        assert!(host.scoped_dns.attachment_epoch(0).is_err());
        assert_eq!(host.dns.advance(1), Status::Ok);
        assert_eq!(host.scoped_dns.update(2, 1, true, false, || {}), Status::Ok);
        assert!(host.scoped_dns.attachment_epoch(0).is_err());
        let current = host.scoped_dns.attachment_epoch(1).unwrap().unwrap();

        // Dispatch a job already stamped by the former input queue.
        let stale = meowz_dns::with_scoped_ingress(Some(old), host.query(&[0; 12])).await;
        assert!(stale.is_err());
        assert!(receiver.try_recv().is_err());
        let task = {
            let host = Arc::clone(&host);
            tokio::spawn(async move {
                meowz_dns::with_scoped_ingress(Some(current), host.query(&[0; 12])).await
            })
        };
        let work = receiver.recv().await.unwrap();
        assert_eq!(work.generation, 2);
        assert_eq!(work.complete(0, &[]), Status::Ok);
        assert!(matches!(task.await.unwrap(), Ok(ScopedDnsAnswer::Unowned)));
    }

    #[tokio::test]
    async fn revoked_or_replaced_scope_cannot_complete_late() {
        let (host, ctx, mut receiver) = fixture();
        let query = start_query(&host);
        let stale = receiver.recv().await.unwrap();
        assert_eq!(stale.generation, 1);
        let packet = meowz_common::packet_epoch::PacketEpoch::default();
        let token = ptr::with_exposed_provenance::<ScopedRequestHandle>(stale.token);
        let old_request = unsafe { token.as_ref() }.unwrap();
        assert_eq!(
            host.scoped_dns.update(2, 0, false, false, || {
                assert!(!old_request.stale.is_cancelled());
                packet.retire();
            }),
            Status::Ok
        );
        assert!(!packet.is_current());
        assert_eq!(stale.complete(0, &[]), Status::Expired);
        assert!(matches!(query.await.unwrap(), Err(e) if e.kind() == io::ErrorKind::Interrupted));
        assert_eq!(*ctx.cancelled.lock(), [(stale.id, 1)]);
        assert!(
            matches!(host.query(&[0; 12]).await, Err(e) if e.kind() == io::ErrorKind::Unsupported)
        );
        assert_eq!(
            host.scoped_dns.update(1, 0, true, false, || panic!(
                "expired epoch must not retire replies"
            )),
            Status::Expired
        );
        assert_eq!(host.scoped_dns.update(3, 0, true, false, || {}), Status::Ok);
        let query = start_query(&host);
        let current = receiver.recv().await.unwrap();
        assert_ne!(current.id, stale.id);
        assert_eq!(current.generation, 3);
        assert_eq!(current.complete(0, &[]), Status::Ok);
        assert_eq!(current.complete(0, &[]), Status::Expired);
        assert!(matches!(query.await.unwrap(), Ok(ScopedDnsAnswer::Unowned)));
    }

    #[tokio::test]
    async fn missing_raw_reply_and_timeout_are_terminal_and_timeout_cancels() {
        let (host, ctx, mut receiver) = fixture();
        let query = start_query(&host);
        let missing = receiver.recv().await.unwrap();
        assert_eq!(missing.complete(1, &[]), Status::Invalid);
        assert!(matches!(query.await.unwrap(), Err(e) if e.kind() == io::ErrorKind::InvalidData));
        let query = start_query(&host);
        let waiting = receiver.recv().await.unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(5), query).await.unwrap().unwrap(),
            Err(e) if e.kind() == io::ErrorKind::TimedOut
        ));
        assert_eq!(*ctx.cancelled.lock(), [(waiting.id, 1)]);
        assert_eq!(waiting.complete(0, &[]), Status::Expired);
    }

    #[tokio::test]
    async fn capacity_is_bounded_and_cancelled_work_releases_slots() {
        let (host, ctx, mut receiver) = fixture();
        let mut requests = Vec::new();
        for _ in 0..MAX_PENDING {
            let task = start_query(&host);
            requests.push((task, receiver.recv().await.unwrap()));
        }
        assert!(
            matches!(host.query(&[0; 12]).await, Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        );
        assert!(receiver.try_recv().is_err());
        let (task, work) = requests.pop().unwrap();
        task.abort();
        assert!(matches!(task.await, Err(error) if error.is_cancelled()));
        assert_eq!(work.complete(0, &[]), Status::Expired);
        assert_eq!(*ctx.cancelled.lock(), [(work.id, 1)]);
        let next = start_query(&host);
        let ready = receiver.recv().await.unwrap();
        assert_eq!(ready.complete(2, &[]), Status::Ok);
        assert!(
            matches!(next.await.unwrap(), Err(e) if e.kind() == io::ErrorKind::PermissionDenied)
        );

        host.scoped_dns.revoke(|| {});
        for (task, _) in requests {
            assert!(
                matches!(task.await.unwrap(), Err(e) if e.kind() == io::ErrorKind::Interrupted)
            );
        }
    }
}
