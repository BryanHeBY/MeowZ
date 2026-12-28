//! Userspace forwarding over an L3 packet device owned by an embedder.

use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::{
    atomic::{AtomicU32, AtomicUsize},
    Arc,
};

use futures::{SinkExt, StreamExt};
use meowz_common::packet_epoch::PacketEpoch;
use meowz_dns::server::WireResolver;
use meowz_tunnel::Tunnel;
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio::task::JoinSet;

use super::{acquire_lwip, direct_udp, handle_tcp_flow, sniff_first_payload, tcp_loop_guard, udp};
use crate::TunListenerConfig;

pub const DNS_HIJACK: u32 = 1;
pub const BLOCK_UDP_443: u32 = 2;

/// Stage-classified error embedded inside the [`io::Error`] returned by
/// [`run`] and [`run_with_scope`], preserving the original [`io::ErrorKind`]
/// and error source without breaking the `io::Result<()>` signature.
#[non_exhaustive]
#[derive(Debug)]
pub enum EmbeddedTunError {
    /// lwIP initialization or waiting on the predecessor core failed.
    LwipInit(io::Error),
    /// Reading a packet from the embedder-supplied [`PacketDevice`] failed
    /// (including EOF / out-of-range length reported by `recv`).
    DeviceRecv(io::Error),
    /// Writing a packet or DNS reply back to [`PacketDevice`] failed.
    DeviceSend(io::Error),
    /// The lwIP stack packet channel, TCP listener, UDP loop, or pump task
    /// closed or failed unexpectedly.
    StackIo(io::Error),
    /// Waiting for lwIP core teardown did not complete cleanly.
    Teardown(io::Error),
}

impl EmbeddedTunError {
    /// Returns the underlying [`io::Error`] for this failure stage.
    pub fn inner(&self) -> &io::Error {
        match self {
            Self::LwipInit(err)
            | Self::DeviceRecv(err)
            | Self::DeviceSend(err)
            | Self::StackIo(err)
            | Self::Teardown(err) => err,
        }
    }

    /// Wraps this error inside an [`io::Error`] while preserving the
    /// underlying [`io::ErrorKind`].
    pub fn into_io(self) -> io::Error {
        io::Error::new(self.inner().kind(), self)
    }

    /// Extracts the [`EmbeddedTunError`] carried by an [`io::Error`] returned
    /// from [`run`] or [`run_with_scope`], if present.
    pub fn from_io(err: &io::Error) -> Option<&Self> {
        err.get_ref()?.downcast_ref::<Self>()
    }
}

impl fmt::Display for EmbeddedTunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LwipInit(err) => write!(f, "lwIP initialization failed: {err}"),
            Self::DeviceRecv(err) => write!(f, "embedded TUN device receive failed: {err}"),
            Self::DeviceSend(err) => write!(f, "embedded TUN device send failed: {err}"),
            Self::StackIo(err) => write!(f, "embedded TUN lwIP stack I/O failed: {err}"),
            Self::Teardown(err) => write!(f, "embedded TUN teardown failed: {err}"),
        }
    }
}

impl Error for EmbeddedTunError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.inner())
    }
}

pub struct Forwarding {
    pub stub: Option<IpAddr>,
    pub flags: Arc<AtomicU32>,
    pub wire_dns: Option<Arc<dyn WireResolver>>,
}

/// Each operation receives or writes one plain IP packet, without a link header.
pub trait PacketDevice: Send + Sync + 'static {
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send;

    /// A buffering device carries the epoch through to its actual delivery.
    fn send_dns(
        &self,
        packet: &[u8],
        epoch: PacketEpoch,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            tokio::select! {
                biased;
                () = epoch.retired() => Ok(()),
                result = self.send(packet) => result,
            }
        }
    }
}

// Scoped core retirement can finish before the parent polls stop, and
// aborting that parent only schedules pump cancellation. Both pumps must
// drop their device handles before handing admission to the next owner.
// Declaration order releases the device before the lock.
struct AdmittedDevice<D> {
    io: D,
    _admission: super::LwipAdmission,
}

/// Use the same lwIP admission barrier and forwarding as the managed TUN.
/// The embedder owns address assignment and routing for its device.
pub async fn run(
    tunnel: Tunnel,
    config: TunListenerConfig,
    forwarding: Forwarding,
    device: impl PacketDevice,
    stop: impl Future<Output = ()> + Send,
    ready: oneshot::Sender<()>,
) -> io::Result<()> {
    run_with_scope(tunnel, config, forwarding, device, stop, ready, None).await
}

/// Run the embedded lwIP forwarding loop scoped to a single optional
/// [`PacketEpoch`]. When `scope` is `Some`, all packet I/O, DNS replies, and
/// TCP streams are gated on that epoch and shut down cleanly once it retires,
/// waiting for the lwIP core's teardown signal before returning so an embedder
/// can safely attach a successor generation. A stop or retirement while
/// waiting for admission closes `ready` without publishing readiness.
/// Prefer signalling stop and awaiting this future: aborting the task does
/// not synchronously join its pumps or acknowledge teardown.
pub async fn run_with_scope(
    tunnel: Tunnel,
    config: TunListenerConfig,
    forwarding: Forwarding,
    device: impl PacketDevice,
    stop: impl Future<Output = ()> + Send,
    ready: oneshot::Sender<()>,
    scope: Option<PacketEpoch>,
) -> io::Result<()> {
    let mut stop = std::pin::pin!(stop);
    let retired = async {
        match &scope {
            Some(scope) => scope.retired().await,
            None => std::future::pending().await,
        }
    };
    let mut retired = std::pin::pin!(retired);
    let (stack, mut tcp, udp_socket, admission) = tokio::select! {
        biased;
        () = &mut stop => return Ok(()),
        () = &mut retired => return Ok(()),
        stack = acquire_lwip(config.mtu, scope.clone()) => {
            stack.map_err(|err| EmbeddedTunError::LwipInit(err).into_io())?
        }
    };
    let mut core_done = stack.core_done();
    let (mut stack_tx, mut stack_rx) = stack.split_packets();
    let device = Arc::new(AdmittedDevice {
        io: device,
        _admission: admission,
    });
    let recv_device = Arc::clone(&device);
    let nets = udp::TunNets {
        v4: config.inet4_address,
        v6: config.inet6_address,
        nat: None,
    };
    let (dns_tx, mut dns_rx) = mpsc::channel::<udp::GuardedReply>(64);
    let capture = udp::DnsCapture::live(
        forwarding.stub,
        forwarding.flags,
        dns_tx,
        forwarding.wire_dns,
        scope.clone(),
    );
    let udp_capture = capture.clone();

    let mut pumps = JoinSet::new();
    let input_scope = scope.clone();
    let (input_err_tx, mut input_err_rx) = oneshot::channel::<io::Error>();
    pumps.spawn(async move {
        let mut packet = vec![0; 65535];
        let err = loop {
            let size = match recv_device.io.recv(&mut packet).await {
                Ok(size) => size,
                Err(err) => break EmbeddedTunError::DeviceRecv(err).into_io(),
            };
            if size == 0 || size > packet.len() {
                break EmbeddedTunError::DeviceRecv(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "packet input closed",
                ))
                .into_io();
            }
            if nets.v6.is_none() && packet[0] >> 4 == 6 {
                continue;
            }
            if input_scope
                .as_ref()
                .is_some_and(|scope| !scope.is_current())
            {
                return Ok(());
            }
            if let Err(err) = stack_tx.send(packet[..size].to_vec()).await {
                break EmbeddedTunError::StackIo(io::Error::other(err)).into_io();
            }
        };
        // Publish the input failure before dropping `stack_tx`, which triggers
        // lwIP core exit and closes `tcp`, `stack_rx`, and `udp_socket`.
        let _ = input_err_tx.send(err);
        drop(stack_tx);
        Ok(())
    });
    let output_scope = scope.clone();
    pumps.spawn(async move {
        let mut dns_packet = Vec::new();
        let mut ip_id = 0;
        loop {
            tokio::select! {
                Some(((response, source, dest), epoch)) = dns_rx.recv() => {
                    if direct_udp::build(&mut dns_packet, false, &response, source, dest, &mut ip_id) {
                        device.io
                            .send_dns(&dns_packet, epoch)
                            .await
                            .map_err(|err| EmbeddedTunError::DeviceSend(err).into_io())?;
                    }
                }
                packet = stack_rx.recv() => {
                    let Some(packet) = packet else { break };
                    if let Some(epoch) = output_scope.clone().or(packet.epoch) {
                        device.io
                            .send_dns(&packet.data, epoch)
                            .await
                            .map_err(|err| EmbeddedTunError::DeviceSend(err).into_io())?;
                    } else {
                        device.io
                            .send(&packet.data)
                            .await
                            .map_err(|err| EmbeddedTunError::DeviceSend(err).into_io())?;
                    }
                }
            }
        }
        Err(EmbeddedTunError::StackIo(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "lwIP output closed",
        ))
        .into_io())
    });
    pumps.spawn({
        let tunnel = tunnel.clone();
        async move {
            udp::run_udp(
                tunnel,
                udp::UdpIo::Lwip(udp_socket),
                udp_capture,
                Some(config.mtu),
                config.udp_timeout,
                "embedded-tun".to_owned(),
                nets,
                Arc::new(AtomicUsize::new(0)),
                None,
                None,
            )
            .await;
            Err(EmbeddedTunError::StackIo(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "lwIP UDP closed",
            ))
            .into_io())
        }
    });

    let mut flows = JoinSet::new();
    let dns_budget = Arc::new(Semaphore::new(64));
    let max_connections = if config.max_connections == 0 {
        1024
    } else {
        config.max_connections
    };
    if let Some(scope) = &scope {
        if let Some(_current) = scope.acquire() {
            let _ = ready.send(());
        }
    } else {
        let _ = ready.send(());
    }
    let result = loop {
        tokio::select! {
            () = &mut stop => break Ok(()),
            () = &mut retired => break Ok(()),
            Some(pump) = pumps.join_next() => {
                let pump_res = pump.unwrap_or_else(|err| {
                    Err(EmbeddedTunError::StackIo(io::Error::other(err)).into_io())
                });
                break match input_err_rx.try_recv() {
                    Ok(err) => Err(err),
                    Err(_) => pump_res,
                };
            }
            Some(_) = flows.join_next() => {},
            accepted = tcp.next(), if flows.len() < max_connections => {
                let Some((mut stream, source, dest)) = accepted else {
                    break Err(input_err_rx.try_recv().unwrap_or_else(|_| {
                        EmbeddedTunError::StackIo(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "lwIP TCP closed",
                        ))
                        .into_io()
                    }));
                };
                let dns = capture.matches(dest);
                if tcp_loop_guard(dest, dns, nets) {
                    continue;
                }
                let tunnel = tunnel.clone();
                let dns_budget = Arc::clone(&dns_budget);
                let wire_dns = capture.wire.clone().filter(|_| dns);
                let scope = scope.clone();
                flows.spawn(async move {
                    if scope.as_ref().is_some_and(|scope| !scope.is_current()) {
                        return;
                    }
                    if dns {
                        let (query, enabled, epoch) = {
                            let slot = tunnel.resolver_slot();
                            let current = slot.read();
                            (current.snapshot_query(), current.enabled,
                                scope.clone().unwrap_or_else(|| current.resolver.reply_epoch()))
                        };
                        if stream.guard_delivery(epoch.clone()).is_ok() {
                            let serve = meowz_dns::server::serve_embedded_tcp(
                                stream, query, enabled, epoch, dns_budget, wire_dns.as_deref(),
                            );
                            let _ = meowz_dns::with_scoped_ingress(scope, serve).await;
                        }
                    } else {
                        let Ok(prefix) = sniff_first_payload(&mut stream).await else { return };
                        handle_tcp_flow(tunnel, stream, prefix, source, dest, "embedded-tun", None, None, udp::is_local_tun_addr(source.ip(),nets)).await;
                    }
                });
            }
        }
    };
    flows.shutdown().await;
    pumps.shutdown().await;
    drop(tcp);
    // The UDP flow supervisor owns further tasks. Wait for the last stack
    // handle to retire before allowing the host to attach a successor.
    let cleared = core_done.wait_for(|done| *done).await.is_ok();
    if !cleared {
        return Err(
            EmbeddedTunError::Teardown(io::Error::other("lwIP teardown did not complete"))
                .into_io(),
        );
    }
    if scope.as_ref().is_some_and(|scope| !scope.is_current()) {
        Ok(())
    } else {
        result
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io::{self, ErrorKind};
    use std::sync::{atomic::AtomicU32, Arc, Mutex};
    use std::time::Duration;

    use meowz_common::packet_epoch::PacketEpoch;
    use meowz_tunnel::Tunnel;
    use tokio::sync::{oneshot, Notify};

    use super::{run_with_scope, EmbeddedTunError, Forwarding, PacketDevice};
    use crate::tun::{TunListenerConfig, TunRouteScope, TunStack};

    // All tests that construct an lwIP core must serialize across runtimes.
    static ADMISSION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct MockDevice {
        start_recv: Arc<Notify>,
        recv_result: Mutex<Option<io::Result<usize>>>,
    }

    impl PacketDevice for MockDevice {
        async fn recv(&self, _buf: &mut [u8]) -> io::Result<usize> {
            self.start_recv.notified().await;
            let result = self.recv_result.lock().unwrap().take();
            match result {
                Some(result) => result,
                None => Ok(0),
            }
        }

        async fn send(&self, _packet: &[u8]) -> io::Result<()> {
            Ok(())
        }
    }

    fn test_tunnel() -> Tunnel {
        let resolver = Arc::new(meowz_dns::Resolver::new(
            vec![],
            vec![],
            meowz_common::DnsMode::Normal,
            meowz_trie::DomainTrie::new(),
            false,
            true,
        ));
        Tunnel::new(resolver)
    }

    fn test_config() -> TunListenerConfig {
        TunListenerConfig {
            device: None,
            mtu: 1500,
            inet4_address: "172.19.0.1/30".parse().unwrap(),
            inet6_address: None,
            auto_route: false,
            route_scope: TunRouteScope::Global,
            route_exclude_address: Vec::new(),
            outbound_interface: None,
            dns_hijack: false,
            udp_timeout: Duration::from_secs(60),
            max_connections: 0,
            stack: TunStack::Lwip,
        }
    }

    #[test]
    fn embedded_tun_error_preserves_kind_display_and_source() {
        let cases = [
            (
                EmbeddedTunError::LwipInit(io::Error::new(ErrorKind::TimedOut, "init timeout")),
                ErrorKind::TimedOut,
                "lwIP initialization failed: init timeout",
                "init timeout",
            ),
            (
                EmbeddedTunError::DeviceRecv(io::Error::new(ErrorKind::BrokenPipe, "recv broke")),
                ErrorKind::BrokenPipe,
                "embedded TUN device receive failed: recv broke",
                "recv broke",
            ),
            (
                EmbeddedTunError::DeviceSend(io::Error::new(ErrorKind::WriteZero, "send zero")),
                ErrorKind::WriteZero,
                "embedded TUN device send failed: send zero",
                "send zero",
            ),
            (
                EmbeddedTunError::StackIo(io::Error::new(ErrorKind::UnexpectedEof, "stack eof")),
                ErrorKind::UnexpectedEof,
                "embedded TUN lwIP stack I/O failed: stack eof",
                "stack eof",
            ),
            (
                EmbeddedTunError::Teardown(io::Error::other("teardown incomplete")),
                ErrorKind::Other,
                "embedded TUN teardown failed: teardown incomplete",
                "teardown incomplete",
            ),
        ];

        for (err, expected_kind, expected_display, expected_source) in cases {
            let io_err = err.into_io();
            assert_eq!(io_err.kind(), expected_kind);
            let typed = EmbeddedTunError::from_io(&io_err).expect("typed error missing");
            assert_eq!(typed.inner().kind(), expected_kind);
            assert_eq!(typed.to_string(), expected_display);
            assert_eq!(
                typed.source().expect("source missing").to_string(),
                expected_source
            );
        }

        let plain = io::Error::new(ErrorKind::PermissionDenied, "plain");
        assert!(EmbeddedTunError::from_io(&plain).is_none());
    }

    fn forwarding() -> Forwarding {
        Forwarding {
            stub: None,
            flags: Arc::new(AtomicU32::new(0)),
            wire_dns: None,
        }
    }

    fn blocked_device() -> MockDevice {
        MockDevice {
            start_recv: Arc::new(Notify::new()),
            recv_result: Mutex::new(None),
        }
    }

    async fn run_blocked(
        ready: oneshot::Sender<()>,
        stop: impl std::future::Future<Output = ()> + Send,
        scope: Option<PacketEpoch>,
    ) -> io::Result<()> {
        run_with_scope(
            test_tunnel(),
            test_config(),
            forwarding(),
            blocked_device(),
            stop,
            ready,
            scope,
        )
        .await
    }

    #[tokio::test(start_paused = true)]
    async fn admission_requires_explicit_teardown_even_without_scope() {
        let _admission = ADMISSION.lock().await;
        // Model a core that is wedged, then exited without acknowledging
        // teardown. No test should actually create a second live core.
        let (done, rx) = tokio::sync::watch::channel(false);
        let slot = &super::super::PREVIOUS_CORE;
        let saved = slot.lock().await.replace(rx);
        let (tx, waited) = oneshot::channel();
        let timeout = run_blocked(
            tx,
            tokio::time::sleep(super::super::PREVIOUS_CORE_TEARDOWN_WAIT * 2),
            None,
        )
        .await;
        drop(done);
        let (tx, retried) = oneshot::channel();
        let retry = run_blocked(tx, tokio::time::sleep(Duration::from_secs(1)), None).await;
        *slot.lock().await = saved;
        assert_eq!(timeout.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(matches!(
            EmbeddedTunError::from_io(&retry.unwrap_err()),
            Some(EmbeddedTunError::LwipInit(_))
        ));
        assert!(waited.await.is_err() && retried.await.is_err());
    }

    #[tokio::test]
    async fn failed_build_and_precancelled_start_never_publish_ready() {
        let _admission = ADMISSION.lock().await;
        for scope in [None, Some(PacketEpoch::default())] {
            let mut invalid = test_config();
            invalid.mtu = 1279;
            let (ready_tx, ready_rx) = oneshot::channel();
            let error = run_with_scope(
                test_tunnel(),
                invalid,
                forwarding(),
                blocked_device(),
                std::future::pending(),
                ready_tx,
                scope.clone(),
            )
            .await
            .unwrap_err();
            assert!(matches!(
                EmbeddedTunError::from_io(&error),
                Some(EmbeddedTunError::LwipInit(_))
            ));
            assert!(ready_rx.await.is_err());

            let (ready_tx, ready_rx) = oneshot::channel();
            run_blocked(ready_tx, std::future::ready(()), scope)
                .await
                .unwrap();
            assert!(ready_rx.await.is_err(), "cancelled start published ready");
        }

        let scope = PacketEpoch::default();
        scope.retire();
        let (ready_tx, ready_rx) = oneshot::channel();
        run_blocked(ready_tx, std::future::pending(), Some(scope))
            .await
            .unwrap();
        assert!(ready_rx.await.is_err(), "retired start published ready");
    }

    #[tokio::test(start_paused = true)]
    async fn predecessor_must_release_packet_device_before_successor_ready() {
        let _admission = ADMISSION.lock().await;
        let (tx, ready) = oneshot::channel();
        let scope = PacketEpoch::default();
        let mut first =
            std::pin::pin!(run_blocked(tx, std::future::pending(), Some(scope.clone())));
        tokio::select! {
            result = &mut first => panic!("first owner exited before ready: {result:?}"),
            signal = ready => signal.unwrap(),
        }
        // Keep the parent unpolled while its core exits. Its input pump
        // is still waiting inside recv, with access to the old device.
        scope.retire();
        let (tx, mut ready) = oneshot::channel();
        let stop = Arc::new(Notify::new());
        let next = tokio::spawn(run_blocked(tx, Arc::clone(&stop).notified_owned(), None));
        let early = tokio::time::timeout(Duration::from_secs(1), &mut ready).await;
        first.await.unwrap();
        if early.is_err() {
            ready.await.unwrap();
        }
        stop.notify_one();
        next.await.unwrap().unwrap();
        assert!(
            early.is_err(),
            "new owner admitted before old device release"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stop_interrupts_admission_and_an_aborted_owner_can_be_replaced() {
        let _admission = ADMISSION.lock().await;
        let (tx, ready) = oneshot::channel();
        let owner = tokio::spawn(run_blocked(tx, std::future::pending(), None));
        ready.await.unwrap();

        let stop = Notify::new();
        let (tx, ready) = oneshot::channel();
        let mut waiting = std::pin::pin!(run_blocked(
            tx,
            stop.notified(),
            Some(PacketEpoch::default()),
        ));
        assert!(futures::poll!(&mut waiting).is_pending());
        stop.notify_one();
        let result = tokio::time::timeout(Duration::from_secs(1), &mut waiting).await;

        owner.abort();
        assert!(owner.await.unwrap_err().is_cancelled());
        if result.is_err() {
            waiting.await.unwrap();
        }
        let (tx, successor_ready) = oneshot::channel();
        let stop = Arc::new(Notify::new());
        let successor = tokio::spawn(run_blocked(
            tx,
            Arc::clone(&stop).notified_owned(),
            Some(PacketEpoch::default()),
        ));
        successor_ready.await.unwrap();
        stop.notify_one();
        successor.await.unwrap().unwrap();
        result.expect("stop while waiting for predecessor").unwrap();
        assert!(ready.await.is_err(), "cancelled waiter published ready");
    }

    #[tokio::test]
    async fn run_with_scope_classifies_device_recv_and_eof_errors() {
        let _admission = ADMISSION.lock().await;
        for (scoped, expected_kind) in [
            (false, ErrorKind::BrokenPipe),
            (false, ErrorKind::UnexpectedEof),
            (true, ErrorKind::BrokenPipe),
            (true, ErrorKind::UnexpectedEof),
        ] {
            let recv_result = if expected_kind == ErrorKind::UnexpectedEof {
                Ok(0)
            } else {
                Err(io::Error::new(expected_kind, "mock recv error"))
            };
            let start_recv = Arc::new(Notify::new());
            let device = MockDevice {
                start_recv: Arc::clone(&start_recv),
                recv_result: Mutex::new(Some(recv_result)),
            };
            let (ready_tx, ready_rx) = oneshot::channel();
            let task = tokio::spawn(run_with_scope(
                test_tunnel(),
                test_config(),
                forwarding(),
                device,
                std::future::pending(),
                ready_tx,
                scoped.then(PacketEpoch::default),
            ));

            ready_rx.await.expect("embedded TUN should report ready");
            start_recv.notify_one();

            let err = task
                .await
                .expect("embedded TUN task should not panic")
                .expect_err("device recv failure should return Err");
            assert_eq!(err.kind(), expected_kind);
            assert!(
                matches!(
                    EmbeddedTunError::from_io(&err),
                    Some(EmbeddedTunError::DeviceRecv(inner)) if inner.kind() == expected_kind
                ),
                "unexpected error classification: {err:?}"
            );
        }
    }
}
