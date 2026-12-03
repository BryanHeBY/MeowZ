//! ZeroTier packet dispatch from the Android VPN adapter at aff6dce.

use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;

use meowz_listener::tun::embedded::PacketDevice;
use meowz_overlay_policy::{wire, Destination};
use serde::Deserialize;
use tokio::sync::{mpsc, Mutex};

use crate::Host;

mod client;
mod config;
mod wake;
mod worker;

pub(crate) use config::Config;

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(transparent)]
pub(crate) struct DnsHijackPolicy(pub(crate) bool);

impl Default for DnsHijackPolicy {
    fn default() -> Self {
        Self(true)
    }
}

pub(crate) fn parse(json: &str) -> Result<(Option<Config>, bool, bool), &'static str> {
    config::parse_session(json.as_bytes())
        .map(|(overlay, forwarding, dns)| (overlay, forwarding, dns.0))
}

pub(crate) struct OverlayDevice<D> {
    device: D,
    worker: worker::Worker,
    replies: Mutex<mpsc::Receiver<Vec<u8>>>,
    host: Arc<Host>,
    forward_proxy: bool,
}

impl<D: PacketDevice> OverlayDevice<D> {
    pub(crate) async fn open(
        device: D,
        config: Config,
        root: PathBuf,
        host: Arc<Host>,
        forward_proxy: bool,
    ) -> io::Result<Self> {
        let (sender, replies) = mpsc::channel(128);
        let (worker, admission) = worker::Worker::start(config, root, sender)?;
        admission
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        Ok(Self {
            device,
            worker,
            replies: Mutex::new(replies),
            host,
            forward_proxy,
        })
    }

    fn permits(&self, packet: &[u8], filter: &meowz_overlay_policy::apps::AppFilter) -> bool {
        if filter.permits_owner(&[]) {
            return true;
        }
        let Ok(flow) = wire::flow(packet) else {
            return false;
        };
        let protocol = match flow.protocol {
            wire::Transport::Tcp => 6,
            wire::Transport::Udp => 17,
            wire::Transport::Echo => return false,
        };
        let packages = self.host.owner_packages(
            protocol,
            SocketAddr::V4(SocketAddrV4::new(flow.src, flow.src_port)),
            SocketAddr::V4(SocketAddrV4::new(flow.dst, flow.dst_port)),
        );
        let refs: Vec<_> = packages.iter().map(String::as_str).collect();
        filter.permits_owner(&refs)
    }
}

impl<D: PacketDevice> PacketDevice for OverlayDevice<D> {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut replies = self.replies.lock().await;
        loop {
            tokio::select! {
                reply = replies.recv() => {
                    let packet = reply.ok_or_else(|| io::Error::other("ZeroTier worker exited"))?;
                    self.device.send(&packet).await?;
                }
                received = self.device.recv(buf) => {
                    let size = received?;
                    if size == 0 { return Ok(0); }
                    let packet = &buf[..size];
                    let initial = self.worker.classify(packet);
                    let dns = self.worker.wants_dns(packet);
                    if initial == Destination::DropOverlayUnavailable { continue; }
                    let allowed = (initial != Destination::Clash || dns) && self.permits(packet, &self.worker.config.filter);
                    // Membership can change while the host resolves a flow owner.
                    let current = self.worker.classify(packet);
                    match (initial, current, allowed) {
                        (_, Destination::DropOverlayUnavailable, _) => {},
                        (_, Destination::ZeroTier | Destination::ZeroTierDefault, true) => self.worker.transmit(packet.to_vec()),
                        (_, _, true) if dns => self.worker.transmit(packet.to_vec()),
                        (Destination::ZeroTier, _, _) | (_, Destination::ZeroTier, _) => {},
                        _ if self.forward_proxy && self.permits(packet, &self.worker.config.clash_filter) => return Ok(size),
                        _ => {},
                    }
                }
            }
        }
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.device.send(packet).await
    }
}
