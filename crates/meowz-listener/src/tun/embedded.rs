//! Userspace forwarding over an L3 packet device owned by an embedder.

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
    let (stack, mut tcp, udp_socket) = acquire_lwip(config.mtu, scope.clone()).await?;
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
    pumps.spawn(async move {
        let mut packet = vec![0; 65535];
        loop {
            let size = recv_device.recv(&mut packet).await?;
            if size == 0 || size > packet.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "packet input closed",
                ));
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
            stack_tx
                .send(packet[..size].to_vec())
                .await
                .map_err(io::Error::other)?;
        }
    });
    let output_scope = scope.clone();
    pumps.spawn(async move {
        let mut dns_packet = Vec::new();
        let mut ip_id = 0;
        loop {
            tokio::select! {
                Some(((response, source, dest), epoch)) = dns_rx.recv() => {
                    if direct_udp::build(&mut dns_packet, false, &response, source, dest, &mut ip_id) {
                        device.send_dns(&dns_packet, epoch).await?;
                    }
                }
                packet = stack_rx.recv() => {
                    let Some(packet) = packet else { break };
                    if let Some(epoch) = output_scope.clone().or(packet.epoch) {
                        device.send_dns(&packet.data, epoch).await?;
                    } else {
                        device.send(&packet.data).await?;
                    }
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "lwIP output closed",
        ))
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
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "lwIP UDP closed",
            ))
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
            Some(pump) = pumps.join_next() => break pump.unwrap_or_else(|err| Err(io::Error::other(err))),
            Some(_) = flows.join_next() => {},
            accepted = tcp.next(), if flows.len() < max_connections => {
                let Some((mut stream, source, dest)) = accepted else {
                    break Err(io::Error::new(io::ErrorKind::UnexpectedEof, "lwIP TCP closed"));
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
        return Err(io::Error::other("scoped lwIP teardown did not complete"));
    }
    if scope.as_ref().is_some_and(|scope| !scope.is_current()) {
        Ok(())
    } else {
        result
    }
}
