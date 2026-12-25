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
    /// Waiting for scoped lwIP core teardown did not complete cleanly.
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
/// can safely attach a successor generation.
pub async fn run_with_scope(
    tunnel: Tunnel,
    config: TunListenerConfig,
    forwarding: Forwarding,
    device: impl PacketDevice,
    stop: impl Future<Output = ()> + Send,
    ready: oneshot::Sender<()>,
    scope: Option<PacketEpoch>,
) -> io::Result<()> {
    let (stack, mut tcp, udp_socket) = acquire_lwip(config.mtu, scope.clone())
        .await
        .map_err(|err| EmbeddedTunError::LwipInit(err).into_io())?;
    let mut core_done = stack.core_done();
    let (mut stack_tx, mut stack_rx) = stack.split_packets();
    let device = Arc::new(device);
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
            let size = match recv_device.recv(&mut packet).await {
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
                        device
                            .send_dns(&dns_packet, epoch)
                            .await
                            .map_err(|err| EmbeddedTunError::DeviceSend(err).into_io())?;
                    }
                }
                packet = stack_rx.recv() => {
                    let Some(packet) = packet else { break };
                    if let Some(epoch) = output_scope.clone().or(packet.epoch) {
                        device
                            .send_dns(&packet.data, epoch)
                            .await
                            .map_err(|err| EmbeddedTunError::DeviceSend(err).into_io())?;
                    } else {
                        device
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
    let mut stop = std::pin::pin!(stop);
    let retired = async {
        match &scope {
            Some(scope) => scope.retired().await,
            None => std::future::pending().await,
        }
    };
    let mut retired = std::pin::pin!(retired);
    let _ = ready.send(());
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
                        handle_tcp_flow(tunnel, stream, prefix, source, dest, "embedded-tun", None, None).await;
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
    if scope.is_some() && !cleared {
        return Err(EmbeddedTunError::Teardown(io::Error::other(
            "scoped lwIP teardown did not complete",
        ))
        .into_io());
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

    use meowz_tunnel::Tunnel;
    use tokio::sync::{oneshot, Notify};

    use super::{run_with_scope, EmbeddedTunError, Forwarding, PacketDevice};
    use crate::tun::{TunListenerConfig, TunRouteScope, TunStack};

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

    #[tokio::test]
    async fn run_with_scope_classifies_device_recv_and_eof_errors() {
        // Sequential because `PREVIOUS_CORE` in `tun/mod.rs` is process-global.
        let scenarios = [
            (
                Err(io::Error::new(ErrorKind::BrokenPipe, "mock recv error")),
                ErrorKind::BrokenPipe,
            ),
            (Ok(0), ErrorKind::UnexpectedEof),
        ];

        for (recv_result, expected_kind) in scenarios {
            let start_recv = Arc::new(Notify::new());
            let device = MockDevice {
                start_recv: Arc::clone(&start_recv),
                recv_result: Mutex::new(Some(recv_result)),
            };
            let forwarding = Forwarding {
                stub: None,
                flags: Arc::new(AtomicU32::new(0)),
                wire_dns: None,
            };
            let (ready_tx, ready_rx) = oneshot::channel();
            let task = tokio::spawn(run_with_scope(
                test_tunnel(),
                test_config(),
                forwarding,
                device,
                std::future::pending(),
                ready_tx,
                None,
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
