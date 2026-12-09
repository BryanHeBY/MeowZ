//! Runs one native node independently of the Android TUN attachment.
use super::{
    client::{self, Client, Frame, NetworkView},
    config::{Config, DnsMode},
    policy::Policy,
    wake::Wake,
    AdapterHost,
};
use meowz_overlay_policy::{
    bridge::{Bridge, Ethernet},
    routes::{next_hop_with_default, NextHop},
    wire, Destination, OverlayPolicy, Prefix,
};
use serde::Serialize;
use std::{
    collections::HashMap,
    fs,
    io::Read,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender, TryRecvError},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const MAX_DNS_FLOWS: usize = 128;
// ZT_VirtualNetworkStatus::ZT_NETWORK_STATUS_OK in the pinned SDK.
const NETWORK_STATUS_OK: i32 = 1;
const MAINTENANCE: Duration = Duration::from_secs(1);
const MAX_FRAME_BATCH: usize = 128;

#[derive(Clone, Serialize, PartialEq, Eq)]
struct MoonRootStatus {
    address: String,
    recent_rx: bool,
}

#[derive(Clone, Serialize, PartialEq, Eq)]
struct MoonStatus {
    world: String,
    roots: Vec<MoonRootStatus>,
}

#[derive(Clone, Serialize, PartialEq, Eq)]
struct PeerStatus {
    address: String,
    role: &'static str,
    latency_ms: Option<i32>,
    recent_rx: bool,
}

#[derive(Clone, Serialize, PartialEq, Eq)]
struct Status {
    phase: &'static str,
    network: String,
    node: Option<String>,
    ip: Option<Ipv4Addr>,
    error: Option<&'static str>,
    moons: Vec<MoonStatus>,
    managed_routes: Vec<String>,
    effective_routes: Vec<String>,
    nameservers: Vec<Ipv4Addr>,
    #[serde(flatten)]
    network_view: NetworkPresentation,
    peers: Vec<PeerStatus>,
}

/// Display fields only: route and ready decisions consume the live SDK view
/// before this cache is consulted.
#[derive(Clone, Default, Serialize, PartialEq, Eq)]
struct NetworkPresentation {
    sdk_status: Option<i32>,
    mac: Option<String>,
    mtu: Option<u32>,
    name: Option<String>,
    public: Option<bool>,
    broadcast: Option<bool>,
    bridging: Option<bool>,
}

impl NetworkPresentation {
    fn update(&mut self, previous: &mut Option<NetworkView>, view: Option<NetworkView>) {
        if *previous == view {
            return;
        }
        *previous = view;
        let Some(view) = view else {
            *self = Self::default();
            return;
        };
        let [_, _, a, b, c, d, e, f] = view.mac.to_be_bytes();
        let name_len = view
            .name
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(view.name.len());
        let confirmed = view.status == NETWORK_STATUS_OK;
        *self = Self {
            sdk_status: Some(view.status),
            mac: Some(format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")),
            mtu: (view.mtu != 0).then_some(view.mtu),
            name: (name_len != 0)
                .then(|| String::from_utf8_lossy(&view.name[..name_len]).into_owned()),
            public: confirmed.then_some(view.flags & 1 != 0),
            broadcast: confirmed.then_some(view.flags & 2 != 0),
            bridging: confirmed.then_some(view.flags & 4 != 0),
        };
    }
}

type Admission = mpsc::Receiver<Result<(), &'static str>>;

pub(super) type Packet = (u64, Vec<u8>);

struct Shared {
    config: Config,
    ready: AtomicBool,
    authorized: AtomicBool,
    failed: AtomicBool,
    quit: AtomicBool,
    policy: parking_lot::RwLock<Policy>,
    wake: Wake,
    host: Arc<AdapterHost>,
}

pub(super) struct Worker {
    shared: Arc<Shared>,
    packets: SyncSender<Packet>,
    task: Option<JoinHandle<()>>,
}

impl Worker {
    pub fn start(
        config: Config,
        root: PathBuf,
        host: Arc<AdapterHost>,
        tun_out: tokio::sync::mpsc::Sender<Packet>,
    ) -> std::io::Result<(Self, Admission)> {
        let (admitted, admission) = mpsc::channel();
        let policy = parking_lot::RwLock::new(Policy::new(&config));
        let shared = Arc::new(Shared {
            config,
            ready: AtomicBool::new(false),
            authorized: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            quit: AtomicBool::new(false),
            policy,
            wake: Wake::new()?,
            host,
        });
        let (packets, incoming) = mpsc::sync_channel(128);
        let thread = Arc::clone(&shared);
        let task = thread::Builder::new()
            .name("meowz-zerotier".into())
            .spawn(move || run(&thread, &root, &incoming, &tun_out, admitted))?;
        Ok((
            Self {
                shared,
                packets,
                task: Some(task),
            },
            admission,
        ))
    }

    pub fn config(&self) -> &Config {
        &self.shared.config
    }

    pub fn policy(&self) -> &parking_lot::RwLock<Policy> {
        &self.shared.policy
    }

    pub fn ready(&self) -> bool {
        self.shared.ready.load(Ordering::Acquire)
    }

    pub fn authorized(&self) -> bool {
        self.shared.authorized.load(Ordering::Acquire)
    }

    pub fn failed(&self) -> bool {
        self.shared.failed.load(Ordering::Acquire)
    }

    pub fn wake(&self) {
        self.shared.wake.signal();
    }

    pub fn wants_dns(&self, packet: &[u8]) -> bool {
        self.config().dns_mode != DnsMode::Off
            && system_dns(packet, self.config().tun_addresses().ipv4_dns).is_some()
    }

    pub fn transmit(&self, epoch: u64, packet: Vec<u8>) {
        if self.packets.try_send((epoch, packet)).is_ok() {
            self.wake();
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.shared.ready.store(false, Ordering::Release);
        self.shared.quit.store(true, Ordering::Release);
        self.wake();
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}

fn system_dns(packet: &[u8], dns_stub: Ipv4Addr) -> Option<wire::Flow> {
    let f = wire::flow(packet).ok()?;
    (f.dst == dns_stub
        && f.dst_port == 53
        && matches!(f.protocol, wire::Transport::Tcp | wire::Transport::Udp))
    .then_some(f)
}

fn route_dns(
    mut packet: Vec<u8>,
    query: wire::Flow,
    servers: &[Ipv4Addr],
    flows: &mut HashMap<wire::Flow, Instant>,
    now: Instant,
    next_hop: impl Fn(Ipv4Addr) -> Option<NextHop>,
) -> Option<(Vec<u8>, Option<Ipv4Addr>)> {
    let key = |server| {
        wire::Flow {
            dst: server,
            ..query
        }
        .reverse()
    };
    let existing = servers
        .iter()
        .copied()
        .find(|server| flows.get(&key(*server)).is_some_and(|until| *until > now));
    let server = existing.or_else(|| servers.iter().copied().find(|ip| next_hop(*ip).is_some()))?;
    if flows.len() >= MAX_DNS_FLOWS && existing.is_none() {
        return None;
    }
    let gateway = match next_hop(server)? {
        NextHop::OnLink => None,
        NextHop::Gateway(ip) => Some(ip),
    };
    wire::translate(&mut packet, false, query.dst, server).ok()?;
    flows.insert(key(server), now + Duration::from_secs(60));
    Some((packet, gateway))
}

fn publish(path: &Path, last: &mut Option<Status>, status: &Status) {
    if last.as_ref() == Some(status) {
        return;
    }
    let temp = path.with_extension("tmp");
    if let Ok(bytes) = serde_json::to_vec(status) {
        if fs::write(&temp, bytes).is_ok() && fs::rename(&temp, path).is_ok() {
            *last = Some(status.clone());
        }
    }
}

fn read_moon(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(super::MAX_MOON_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn remove_moon_file(path: &Path) -> std::io::Result<()> {
    fs::remove_file(path).or_else(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            Ok(())
        } else {
            Err(err)
        }
    })
}

fn run(
    shared: &Shared,
    root: &Path,
    incoming: &mpsc::Receiver<Packet>,
    tun_out: &tokio::sync::mpsc::Sender<Packet>,
    admitted: mpsc::Sender<Result<(), &'static str>>,
) {
    let Shared {
        config,
        ready,
        authorized,
        failed,
        quit,
        policy,
        wake,
        host,
    } = shared;
    let mut admission = Some(admitted);
    let state_path = root.join("state");
    let status_path = root.join("status.json");
    let mut status = Status {
        phase: "starting",
        network: config.network.to_string(),
        node: None,
        ip: None,
        error: None,
        moons: Vec::new(),
        managed_routes: Vec::new(),
        effective_routes: Vec::new(),
        nameservers: Vec::new(),
        network_view: NetworkPresentation::default(),
        peers: Vec::new(),
    };
    let mut last = None;
    publish(&status_path, &mut last, &status);
    let result = (|| -> Result<(), &'static str> {
        fs::create_dir_all(&state_path).map_err(|_| "could not create node state")?;
        let mut client = Client::open(&state_path, Arc::clone(host))?;
        status.node = Some(format!("{:010x}", client.address()));
        let network = config.network.sdk_value();
        let status_code = client.join(network);
        if status_code != 0 {
            return Err("native join request failed");
        }
        let desired: std::collections::BTreeSet<_> =
            config.moons.iter().map(|moon| moon.sdk_args().0).collect();
        for entry in fs::read_dir(&state_path)
            .map_err(|_| "could not read node state")?
            .flatten()
        {
            let name = entry.file_name();
            let retired = name
                .to_str()
                .and_then(|name| name.strip_prefix("moon-"))
                .filter(|raw| raw.len() == 16)
                .and_then(|raw| u64::from_str_radix(raw, 16).ok())
                .filter(|world| *world != 0 && !desired.contains(world));
            if let Some(world) = retired {
                if client.deorbit(world) != 0 {
                    return Err("could not retire cached Moon");
                }
                remove_moon_file(&state_path.join(format!("import-anchor-{world:016x}")))
                    .map_err(|_| "could not retire Moon trust anchor")?;
            }
        }
        for moon in &config.moons {
            let (world, seed) = moon.sdk_args();
            let anchor = state_path.join(format!("import-anchor-{world:016x}"));
            if seed == 0 {
                let path = root.join(format!("imported-{world:016x}.moon"));
                let bytes = read_moon(&path).map_err(|_| "could not read imported Moon")?;
                let changed = read_moon(&anchor).ok().as_ref() != Some(&bytes);
                // A newly approved import must not reuse a cache rooted in an
                // earlier definition with the same ID. Unchanged anchors keep
                // the SDK's authenticated updates instead of resetting to the file.
                if changed && client.deorbit(world) != 0 {
                    return Err("could not replace stale Moon definition");
                }
                if !client.install_moon(world, &bytes) {
                    return Err("imported Moon is not valid for this World ID");
                }
                if changed {
                    let temp = anchor.with_extension("tmp");
                    fs::write(&temp, &bytes)
                        .and_then(|_| fs::rename(&temp, &anchor))
                        .map_err(|_| "could not remember approved Moon definition")?;
                }
            } else if anchor.is_file() {
                if client.deorbit(world) != 0 {
                    return Err("could not retire imported Moon");
                }
                remove_moon_file(&anchor).map_err(|_| "could not retire Moon trust anchor")?;
            }
            if client.orbit(world, seed) != 0 {
                return Err("native Moon orbit request failed");
            }
        }
        // This is local SDK admission, not evidence of public network membership.
        if admission
            .take()
            .is_some_and(|sender| sender.send(Ok(())).is_err())
        {
            return Ok(());
        }
        let mut bridge = None;
        let mut current = None;
        let mut last_expire = Instant::now();
        let mut routes = Vec::new();
        let mut last_routes = None;
        let mut last_moons = None;
        let mut dns = Vec::new();
        let mut dns_flows = HashMap::new();
        let mut last_network_view = None;
        let mut bridge_epoch = 0;
        while !quit.load(Ordering::Acquire) {
            let network_generation = {
                let state = policy.read();
                (state.network_generation != state.applied_network_generation)
                    .then_some(state.network_generation)
            };
            if network_generation.is_some() {
                ready.store(false, Ordering::Release);
                if !client.rebind() {
                    wake.clear()
                        .map_err(|_| "could not clear ZeroTier wake signal")?;
                    if !quit.load(Ordering::Acquire) {
                        wake.wait([-1, -1], MAINTENANCE)
                            .map_err(|_| "could not wait for ZeroTier network")?;
                    }
                    continue;
                }
                while client.receive().is_ok() {}
                current = None;
                last_routes = None;
            }
            if client.step() != 0 {
                return Err("native ZeroTier transport stopped");
            }
            let view = client.network(network);
            authorized.store(
                view.is_some_and(|view| view.status == NETWORK_STATUS_OK),
                Ordering::Release,
            );
            let online = client.online();
            let usable =
                view.filter(|v| online && v.status == NETWORK_STATUS_OK && v.first_ipv4 != 0);
            let next = usable.and_then(|v| {
                let ip = Ipv4Addr::from(v.first_ipv4);
                let subnet = Prefix::new(ip, v.first_ipv4_prefix.try_into().ok()?)?;
                Some((ip, subnet, v.mac, v.mtu as usize))
            });
            let clock = Instant::now();
            let mut routing_changed = false;
            if next.is_none() {
                routes.clear();
                dns.clear();
                status.nameservers.clear();
                last_routes = None;
            } else if next != current
                || last_routes.is_none_or(|t| clock.duration_since(t) >= Duration::from_secs(1))
            {
                let updated = client.routes(network);
                routing_changed = updated != routes;
                routes = updated;
                let new_dns = match config.dns_mode {
                    DnsMode::Off => Vec::new(),
                    DnsMode::Network => client.dns_ipv4(network),
                    DnsMode::Custom => config.dns_servers.clone(),
                };
                dns = new_dns
                    .into_iter()
                    .filter(|server| policy.read().acceptable_address(*server))
                    .collect();
                status.nameservers.clone_from(&dns);
                last_routes = Some(clock);
            }
            if next != current || routing_changed {
                ready.store(false, Ordering::Release);
                dns_flows.clear();
                if let Some((_, subnet, _, _)) = next {
                    status.managed_routes = std::iter::once(subnet)
                        .chain(routes.iter().map(|r| r.target))
                        .map(|p| p.to_string())
                        .collect();
                    let mut state = policy.write();
                    let managed = Config::managed_policy(&state.conflicts, subnet, &routes);
                    state.set_managed(managed);
                } else {
                    status.effective_routes.clear();
                    policy.write().set_managed(OverlayPolicy::membership_only());
                }
                current = next;
            }
            {
                let state = policy.read();
                if bridge_epoch != state.epoch {
                    bridge_epoch = state.epoch;
                    dns_flows.clear();
                    bridge = next.and_then(|(ip, _, mac, mtu)| {
                        if !state.acceptable_address(ip)
                            || client.subscribe_arp(network, u32::from(ip)) != 0
                        {
                            return None;
                        }
                        Bridge::new(config.tun_addresses().ipv4.addr(), ip, mac, mtu)
                    });
                    while client.receive().is_ok() {}
                    let effective = if state.use_managed {
                        &state.managed
                    } else {
                        &state.routes
                    };
                    status.effective_routes = if bridge.is_some() {
                        effective
                            .prefixes()
                            .iter()
                            .map(ToString::to_string)
                            .collect()
                    } else {
                        Vec::new()
                    };
                }
            }
            if let Some(generation) = network_generation {
                let mut state = policy.write();
                if state.network_generation == generation {
                    state.applied_network_generation = generation;
                }
            }
            ready.store(bridge.is_some(), Ordering::Release);
            if last_moons.is_none_or(|then| clock.duration_since(then) >= Duration::from_secs(5)) {
                let wall = client::now() as u64;
                status.peers = client
                    .peers()
                    .into_iter()
                    .map(|p| PeerStatus {
                        address: format!("{:010x}", p.address),
                        role: match p.role {
                            2 => "PLANET",
                            1 => "MOON",
                            _ => "LEAF",
                        },
                        latency_ms: (p.latency_ms >= 0).then_some(p.latency_ms),
                        recent_rx: p.last_receive_ms != 0
                            && p.last_receive_ms <= wall
                            && wall - p.last_receive_ms <= 120_000,
                    })
                    .collect();
                status.moons = config
                    .moons
                    .iter()
                    .map(|moon| {
                        let (world, _) = moon.sdk_args();
                        let roots = client
                            .moon_roots(world)
                            .iter()
                            .map(|root| MoonRootStatus {
                                address: format!("{:010x}", root.address),
                                recent_rx: root.last_receive_ms != 0
                                    && root.last_receive_ms <= wall
                                    && wall - root.last_receive_ms <= 120_000,
                            })
                            .collect();
                        MoonStatus {
                            world: format!("{world:016x}"),
                            roots,
                        }
                    })
                    .collect();
                last_moons = Some(clock);
            }
            status.phase = if bridge.is_some() { "ready" } else { "waiting" };
            status.ip = usable.map(|v| Ipv4Addr::from(v.first_ipv4));
            status.network_view.update(&mut last_network_view, view);

            publish(&status_path, &mut last, &status);

            let mut more_frames = false;
            let state = policy.read();
            if let Some(bridge) = bridge.as_mut().filter(|_| state.can_forward(bridge_epoch)) {
                let now = Instant::now();
                if now.duration_since(last_expire) >= Duration::from_secs(1) {
                    bridge.expire(now);
                    dns_flows.retain(|_, expiry| *expiry > now);
                    last_expire = now;
                }
                for request in bridge.retry_arp(now) {
                    send(&mut client, network, request);
                }
                for i in 0..MAX_FRAME_BATCH {
                    let Ok(frame) = client.receive() else { break };
                    more_frames = i + 1 == MAX_FRAME_BATCH;
                    if frame.network != network {
                        continue;
                    }
                    let incoming = bridge.receive(
                        Ethernet {
                            from: frame.from,
                            to: frame.to,
                            kind: frame.kind,
                            payload: frame.data,
                        },
                        now,
                    );
                    if let Some(mut pkt) = incoming.tun {
                        if wire::flow(&pkt).is_ok_and(|flow| {
                            dns_flows.get(&flow).is_some_and(|expiry| *expiry > now)
                                && wire::translate(
                                    &mut pkt,
                                    true,
                                    flow.src,
                                    config.tun_addresses().ipv4_dns,
                                )
                                .is_err()
                        }) {
                            continue;
                        }
                        let _ = tun_out.try_send((bridge_epoch, pkt));
                    }
                    for reply in incoming.frames {
                        send(&mut client, network, reply);
                    }
                }
            } else {
                // No stale frame may cross an authorization or config boundary.
                while client.receive().is_ok() {}
            }

            drop(state);
            if quit.load(Ordering::Acquire) {
                break;
            }
            let mut message = incoming.try_recv();
            if matches!(message, Err(TryRecvError::Empty)) && !more_frames {
                // No syscalls while draining a burst. Rearm and recheck
                // before poll so enqueue or shutdown cannot be lost.
                wake.clear()
                    .map_err(|_| "could not clear ZeroTier wake signal")?;
                if quit.load(Ordering::Acquire) {
                    break;
                }
                if policy.read().epoch != bridge_epoch {
                    continue;
                }
                message = incoming.try_recv();
            }
            match message {
                Ok((epoch, packet)) => {
                    let state = policy.read();
                    if epoch != bridge_epoch || !state.can_forward(epoch) {
                        continue;
                    }
                    let Some(bridge) = bridge.as_mut() else {
                        continue;
                    };
                    let Some((local, subnet, _, _)) = current else {
                        continue;
                    };
                    let next_hop = |ip| {
                        next_hop_with_default(local, subnet, &routes, ip, config.allow_default)
                    };
                    if let Some(query) = system_dns(&packet, config.tun_addresses().ipv4_dns)
                        .filter(|_| config.dns_mode != DnsMode::Off)
                    {
                        let now = Instant::now();
                        if let Some(frame) =
                            route_dns(packet, query, &dns, &mut dns_flows, now, next_hop)
                                .and_then(|(packet, gateway)| bridge.transmit(packet, gateway, now))
                        {
                            send(&mut client, network, frame);
                        }
                        continue;
                    }
                    if !matches!(
                        state.classify(config, &packet, true),
                        Destination::ZeroTier | Destination::ZeroTierDefault
                    ) {
                        continue;
                    }
                    let Ok(flow) = wire::flow(&packet) else {
                        continue;
                    };
                    let gateway = match next_hop(flow.dst) {
                        Some(NextHop::OnLink) => None,
                        Some(NextHop::Gateway(ip)) => Some(ip),
                        None => continue,
                    };
                    if let Some(frame) = bridge.transmit(packet, gateway, Instant::now()) {
                        send(&mut client, network, frame);
                    }
                }
                Err(TryRecvError::Empty) if !more_frames => {
                    let (sockets, sdk_wait) = client.poll_state();
                    let bridge_wait = bridge
                        .as_ref()
                        .and_then(|bridge| bridge.next_arp_retry(Instant::now()))
                        .map_or(MAINTENANCE, |at| {
                            at.saturating_duration_since(Instant::now())
                        });
                    wake.wait(sockets, sdk_wait.min(MAINTENANCE).min(bridge_wait))
                        .map_err(|_| "could not wait for ZeroTier socket readiness")?;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => break,
            }
        }
        Ok(())
    })();
    if let Some(admission) = admission {
        let _ = admission.send(result);
    }
    ready.store(false, Ordering::Release);
    authorized.store(false, Ordering::Release);
    failed.store(result.is_err(), Ordering::Release);
    status.phase = if result.is_ok() { "stopped" } else { "failed" };
    status.ip = None;
    status.moons.clear();
    status.peers.clear();
    status.effective_routes.clear();
    status.nameservers.clear();
    status.error = result.err();
    publish(&status_path, &mut last, &status);
}

fn send(client: &mut Client, network: u64, frame: Ethernet) {
    let _ = client.send(&Frame {
        network,
        from: frame.from,
        to: frame.to,
        kind: frame.kind,
        data: frame.payload,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchanged_view_reuses_display_strings_and_removal_clears_them() {
        let mut status = NetworkPresentation::default();
        let mut previous = None;
        let mut view = NetworkView {
            status: NETWORK_STATUS_OK,
            mac: 0xabcd_ef01_2345,
            mtu: 1400,
            flags: 3,
            ..NetworkView::default()
        };
        view.name[..4].copy_from_slice(b"test");

        status.update(&mut previous, Some(view));
        assert_eq!(status.mac.as_deref(), Some("ab:cd:ef:01:23:45"));
        assert_eq!(status.name.as_deref(), Some("test"));
        assert_eq!(status.mtu, Some(1400));
        assert_eq!(status.public, Some(true));
        assert_eq!(status.broadcast, Some(true));
        assert_eq!(status.bridging, Some(false));
        let mac = status.mac.as_ref().unwrap().as_ptr();
        let name = status.name.as_ref().unwrap().as_ptr();

        status.update(&mut previous, Some(view));
        assert_eq!(status.mac.as_ref().unwrap().as_ptr(), mac);
        assert_eq!(status.name.as_ref().unwrap().as_ptr(), name);

        view.status = 2;
        view.name = [0; 128];
        view.mtu = 0;
        status.update(&mut previous, Some(view));
        assert_eq!(status.sdk_status, Some(2));
        assert_eq!(status.name, None);
        assert_eq!(status.mtu, None);
        assert_eq!(status.public, None);
        assert_eq!(status.broadcast, None);
        assert_eq!(status.bridging, None);

        status.update(&mut previous, None);
        assert_eq!(status.sdk_status, None);
        assert_eq!(status.mac, None);
        assert_eq!(previous, None);
    }
}
