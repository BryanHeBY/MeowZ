//! Userspace forwarding over an L3 packet device owned by an embedder.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize},
    Arc, Mutex,
};

use futures::{SinkExt, StreamExt};
use meowz_tunnel::Tunnel;
use tokio::sync::{oneshot, Semaphore};
use tokio::task::JoinSet;

use super::{acquire_lwip, handle_tcp_flow, sniff_first_payload, tcp_loop_guard, udp, TunTcpConn};
use crate::TunListenerConfig;

/// Each operation receives or writes one plain IP packet, without a link header.
pub trait PacketDevice: Send + Sync + 'static {
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
}

/// Use the same lwIP admission barrier and forwarding as the managed TUN.
/// The embedder owns address assignment and routing for its device.
pub async fn run(
    tunnel: Tunnel,
    config: TunListenerConfig,
    capture: (Option<IpAddr>, Arc<AtomicBool>),
    device: impl PacketDevice,
    stop: impl Future<Output = ()> + Send,
    ready: oneshot::Sender<()>,
) -> io::Result<()> {
    let (stack, mut tcp, udp_socket) = acquire_lwip(config.mtu).await?;
    let mut core_done = stack.core_done();
    let (mut stack_tx, mut stack_rx) = stack.split();
    let device = Arc::new(device);
    let recv_device = Arc::clone(&device);
    let nets = udp::TunNets {
        v4: config.inet4_address,
        v6: config.inet6_address,
        nat: None,
    };
    let capture = udp::DnsCapture::live(capture.0, capture.1);
    let udp_capture = capture.clone();

    let mut pumps = JoinSet::new();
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
            stack_tx
                .send(packet[..size].to_vec())
                .await
                .map_err(io::Error::other)?;
        }
    });
    pumps.spawn(async move {
        while let Some(packet) = stack_rx.next().await {
            device.send(&packet.map_err(io::Error::other)?).await?;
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
    let _ = ready.send(());
    let result = loop {
        tokio::select! {
            () = &mut stop => break Ok(()),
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
                flows.spawn(async move {
                    let Ok(prefix) = sniff_first_payload(&mut stream).await else { return };
                    if dns {
                        let stream = TunTcpConn { prefix, pos: 0, inner: Mutex::new(stream) };
                        let _ = meowz_dns::server::serve_tcp_stream(stream, tunnel.resolver_slot(), dns_budget).await;
                    } else {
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
    let _ = core_done.wait_for(|done| *done).await;
    result
}
