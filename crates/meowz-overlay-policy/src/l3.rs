//! Policy for one platform-owned TUN and multiple independently authenticated L3 links.
//! A link's route advertisements do not authorize source addresses or grant transit.
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Prefix {
    network: IpAddr,
    length: u8,
}

impl Prefix {
    /// Normalize host bits; both address families, including /0, are supported.
    pub fn new(address: IpAddr, length: u8) -> Option<Self> {
        let (bits, width) = address_bits(address);
        if length > width {
            return None;
        }
        let masked = network_bits(bits, width, length);
        let network = match address {
            IpAddr::V4(_) => IpAddr::from((masked as u32).to_be_bytes()),
            IpAddr::V6(_) => IpAddr::from(masked.to_be_bytes()),
        };
        Some(Self { network, length })
    }

    pub fn contains(self, address: IpAddr) -> bool {
        let (bits, width) = address_bits(address);
        let (network, net_width) = address_bits(self.network);
        width == net_width && network_bits(bits, width, self.length) == network
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }

    pub fn is_default(self) -> bool {
        self.length == 0
    }
}

fn address_bits(address: IpAddr) -> (u128, u8) {
    match address {
        IpAddr::V4(address) => (u32::from(address) as u128, 32),
        IpAddr::V6(address) => (u128::from(address), 128),
    }
}

fn network_bits(bits: u128, width: u8, length: u8) -> u128 {
    if length == 0 {
        0
    } else {
        let shift = width - length;
        (bits >> shift) << shift
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct InterfaceId(u64);

static NEXT_INTERFACE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkEpoch {
    pub interface: InterfaceId,
    epoch: u64,
}

impl LinkEpoch {
    /// Opaque tags carried by the adapter ABI, never supplied by a remote peer.
    /// The host compares them with the current typed epoch before doing I/O.
    pub fn adapter_tags(self) -> (u64, u64) {
        (self.interface.0, self.epoch)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LinkSpec {
    /// Addresses assigned to this node by the provider (e.g. an overlay /32 or /128).
    pub local_addresses: BTreeSet<IpAddr>,
    /// Destination prefixes accepted by this provider for outbound traffic.
    pub routes: Vec<Prefix>,
    /// Independent source authorization for packets the adapter has already authenticated.
    pub ingress_sources: Vec<Prefix>,
    /// Android-owned addresses this provider can reach, checked against the host address plan.
    pub reachable_host_addresses: BTreeSet<IpAddr>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    UnknownOrStaleLink,
    CounterExhausted,
    TooManyRetiredPrefixes,
    UnsupportedDefaultRoute,
    LinksAlreadyRegistered,
    AddressConflict,
    UnassignedHostAddress,
    InvalidAddress,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Policy {
    /// MeowZ rejected the packet: do not attempt any fallback.
    Reject,
    /// MeowZ chose an explicit outbound. An overlay-scoped destination must not use a public one.
    Proxy,
    /// MeowZ chose direct routing. Select the registered link before public egress.
    Route,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outbound {
    Drop,
    AndroidLocal,
    /// The tag is mandatory on the follow-up protected outbound for overlay destinations.
    MeowZProxy {
        scope: Option<LinkEpoch>,
    },
    Link(LinkEpoch),
    Public,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Inbound {
    Drop,
    AndroidLocal,
}

struct Link {
    generation: u64,
    active: bool,
    spec: LinkSpec,
}

/// Updates are whole-snapshot replacements. An inactive link keeps its routes until removed
/// by policy, so disconnecting a VPN cannot turn a private destination into public traffic.
pub struct Router {
    host_addresses: BTreeSet<IpAddr>,
    reserved: Vec<Prefix>,
    meowz_claims: Vec<Prefix>,
    links: BTreeMap<InterfaceId, Link>,
    retired: BTreeSet<Prefix>,
}

impl Router {
    pub fn new(
        host_addresses: impl IntoIterator<Item = IpAddr>,
        reserved: Vec<Prefix>,
    ) -> Result<Self, PlanError> {
        let host_addresses: BTreeSet<_> = host_addresses.into_iter().collect();
        if host_addresses
            .iter()
            .any(|&address| !usable_address(address))
            || host_addresses
                .iter()
                .any(|&address| !reserved.iter().any(|&prefix| prefix.contains(address)))
        {
            return Err(PlanError::InvalidAddress);
        }
        if reserved.iter().any(|&prefix| prefix.is_default()) {
            return Err(PlanError::UnsupportedDefaultRoute);
        }
        Ok(Self {
            host_addresses,
            reserved,
            meowz_claims: Vec::new(),
            links: BTreeMap::new(),
            retired: BTreeSet::new(),
        })
    }

    /// Reserve synthetic, non-host addresses owned by the MeowZ data plane,
    /// e.g. a DNS stub within the OS TUN subnet or a fake-IP pool on its own prefix.
    /// Freeze the address envelope once providers register.
    pub fn reserve_for_meowz(&mut self, prefix: Prefix) -> Result<(), PlanError> {
        if !self.links.is_empty() {
            return Err(PlanError::LinksAlreadyRegistered);
        }
        if prefix.is_default() {
            return Err(PlanError::UnsupportedDefaultRoute);
        }
        if self
            .host_addresses
            .iter()
            .any(|&address| prefix.contains(address))
        {
            return Err(PlanError::AddressConflict);
        }
        if !self.meowz_claims.contains(&prefix) {
            self.meowz_claims.push(prefix);
        }
        Ok(())
    }

    pub fn add(&mut self, spec: LinkSpec) -> Result<LinkEpoch, PlanError> {
        self.validate(None, &spec)?;
        // A new VpnService/TUN must never renew an old adapter's owner tag.
        let mut candidate = NEXT_INTERFACE_ID.load(Ordering::Relaxed);
        let interface = loop {
            let next = candidate
                .checked_add(1)
                .ok_or(PlanError::CounterExhausted)?;
            match NEXT_INTERFACE_ID.compare_exchange_weak(
                candidate,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(owner) => break InterfaceId(owner),
                Err(actual) => candidate = actual,
            }
        };
        self.links.insert(
            interface,
            Link {
                generation: 1,
                active: true,
                spec,
            },
        );
        Ok(LinkEpoch {
            interface,
            epoch: 1,
        })
    }

    pub fn replace(&mut self, handle: LinkEpoch, spec: LinkSpec) -> Result<LinkEpoch, PlanError> {
        let link = self.get(handle).ok_or(PlanError::UnknownOrStaleLink)?;
        self.validate(Some(handle.interface), &spec)?;
        let retired: Vec<_> = link
            .spec
            .routes
            .iter()
            .copied()
            .chain(link.spec.local_addresses.iter().copied().map(|address| {
                Prefix::new(address, address_bits(address).1).expect("valid host prefix")
            }))
            .filter(|&prefix| {
                !spec.routes.contains(&prefix)
                    && !spec.local_addresses.iter().any(|&address| {
                        prefix.length == address_bits(address).1 && prefix.contains(address)
                    })
            })
            .collect();
        const MAX_RETIRED_PREFIXES: usize = 4096;
        if self.retired.len()
            + retired
                .iter()
                .filter(|prefix| !self.retired.contains(prefix))
                .count()
            > MAX_RETIRED_PREFIXES
        {
            return Err(PlanError::TooManyRetiredPrefixes);
        }
        let updated = self.change(handle, Some(spec))?;
        self.retired.extend(retired);
        Ok(updated)
    }

    /// Close this generation's data plane immediately, keeping its routes fail-closed.
    pub fn suspend(&mut self, handle: LinkEpoch) -> Result<LinkEpoch, PlanError> {
        self.change(handle, None)
    }

    fn change(
        &mut self,
        handle: LinkEpoch,
        spec: Option<LinkSpec>,
    ) -> Result<LinkEpoch, PlanError> {
        let link = self
            .links
            .get_mut(&handle.interface)
            .filter(|link| link.generation == handle.epoch)
            .ok_or(PlanError::UnknownOrStaleLink)?;
        link.generation = link
            .generation
            .checked_add(1)
            .ok_or(PlanError::CounterExhausted)?;
        link.active = spec.is_some();
        if let Some(spec) = spec {
            link.spec = spec;
        }
        Ok(LinkEpoch {
            interface: handle.interface,
            epoch: link.generation,
        })
    }

    fn get(&self, handle: LinkEpoch) -> Option<&Link> {
        self.links
            .get(&handle.interface)
            .filter(|link| link.generation == handle.epoch)
    }

    fn non_provider_prefixes(&self) -> impl Iterator<Item = &Prefix> {
        self.reserved.iter().chain(&self.meowz_claims)
    }

    fn validate(&self, own: Option<InterfaceId>, spec: &LinkSpec) -> Result<(), PlanError> {
        if !spec
            .reachable_host_addresses
            .is_subset(&self.host_addresses)
        {
            return Err(PlanError::UnassignedHostAddress);
        }
        if spec
            .routes
            .iter()
            .chain(&spec.ingress_sources)
            .any(|&p| p.is_default())
        {
            return Err(PlanError::UnsupportedDefaultRoute);
        }
        if spec
            .local_addresses
            .iter()
            .any(|&address| !usable_address(address))
        {
            return Err(PlanError::InvalidAddress);
        }
        // No provider owns the Android TUN subnet or source identity.
        if spec
            .routes
            .iter()
            .chain(&spec.ingress_sources)
            .any(|&route| {
                self.non_provider_prefixes()
                    .any(|&prefix| route.overlaps(prefix))
            })
            || spec.local_addresses.iter().any(|&address| {
                self.non_provider_prefixes()
                    .any(|&prefix| prefix.contains(address))
            })
        {
            return Err(PlanError::AddressConflict);
        }
        for (&id, link) in &self.links {
            if own == Some(id) {
                continue;
            }
            if !link.spec.local_addresses.is_disjoint(&spec.local_addresses)
                || spec.routes.iter().any(|&candidate| {
                    link.spec
                        .routes
                        .iter()
                        .any(|&route| candidate.overlaps(route))
                        || link
                            .spec
                            .local_addresses
                            .iter()
                            .any(|&addr| candidate.contains(addr))
                })
                || spec.local_addresses.iter().any(|&address| {
                    link.spec
                        .routes
                        .iter()
                        .any(|&prefix| prefix.contains(address))
                })
            {
                return Err(PlanError::AddressConflict);
            }
        }
        Ok(())
    }

    /// A platform-originated packet. The caller passes the already-computed MeowZ policy result.
    pub fn outbound(&self, destination: IpAddr, policy: Policy) -> Outbound {
        if policy == Policy::Reject || !usable_address(destination) {
            return Outbound::Drop;
        }
        if self.host_addresses.contains(&destination) {
            return Outbound::AndroidLocal;
        }
        if self
            .meowz_claims
            .iter()
            .any(|&prefix| prefix.contains(destination))
        {
            return Outbound::MeowZProxy { scope: None };
        }
        if self
            .reserved
            .iter()
            .any(|&prefix| prefix.contains(destination))
        {
            // Neither proxy nor public egress may claim an unknown address on the local subnet.
            return Outbound::Drop;
        }
        for (&interface, link) in &self.links {
            if link.spec.local_addresses.contains(&destination) {
                return if link.active {
                    Outbound::AndroidLocal
                } else {
                    Outbound::Drop
                };
            }
            if link
                .spec
                .routes
                .iter()
                .any(|&prefix| prefix.contains(destination))
            {
                if !link.active {
                    return Outbound::Drop;
                }
                let scope = LinkEpoch {
                    interface,
                    epoch: link.generation,
                };
                return match policy {
                    Policy::Proxy => Outbound::MeowZProxy { scope: Some(scope) },
                    Policy::Route => Outbound::Link(scope),
                    Policy::Reject => Outbound::Drop,
                };
            }
        }
        if self
            .retired
            .iter()
            .any(|&prefix| prefix.contains(destination))
        {
            return Outbound::Drop;
        }
        match policy {
            Policy::Proxy => Outbound::MeowZProxy { scope: None },
            Policy::Route => Outbound::Public,
            Policy::Reject => Outbound::Drop,
        }
    }

    /// An adapter/worker must revalidate a MeowZ-scoped direct handoff under
    /// the I/O generation guard: a decision can be stale by the time it queues.
    pub fn permits_scoped_egress(&self, handle: LinkEpoch, destination: IpAddr) -> bool {
        usable_address(destination)
            && self.get(handle).is_some_and(|link| {
                link.active
                    && !link.spec.local_addresses.contains(&destination)
                    && link
                        .spec
                        .routes
                        .iter()
                        .any(|&prefix| prefix.contains(destination))
            })
    }

    /// Apply after ingress authentication. This delivers to IP, never scans a listening port,
    /// terminates a transport connection, or bypasses Android's socket binding rules.
    pub fn inbound(&self, handle: LinkEpoch, source: IpAddr, destination: IpAddr) -> Inbound {
        let Some(link) = self.get(handle).filter(|link| link.active) else {
            return Inbound::Drop;
        };
        if !usable_address(source)
            || self.host_addresses.contains(&source)
            || self
                .links
                .values()
                .any(|other| other.spec.local_addresses.contains(&source))
            || !link
                .spec
                .ingress_sources
                .iter()
                .any(|&prefix| prefix.contains(source))
            || !link
                .spec
                .routes
                .iter()
                .any(|&prefix| prefix.contains(source))
        {
            return Inbound::Drop;
        }
        if link.spec.local_addresses.contains(&destination)
            || link.spec.reachable_host_addresses.contains(&destination)
        {
            Inbound::AndroidLocal
        } else {
            Inbound::Drop
        }
    }
}

/// A raw packet's routing inputs. Intentionally no TCP/UDP parsing: fragments and
/// non-transport protocols are still routed identically at L3.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketAddresses {
    pub source: IpAddr,
    pub destination: IpAddr,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketError {
    UnsupportedVersion,
    InvalidLength,
}

impl PacketAddresses {
    /// Accept exactly one IPv4/IPv6 packet from a packet device, with no L2 header.
    pub fn parse(packet: &[u8]) -> Result<Self, PacketError> {
        match packet.first().map(|byte| byte >> 4) {
            Some(4) => {
                let header = packet.get(..20).ok_or(PacketError::InvalidLength)?;
                let header_len = usize::from(header[0] & 15) * 4;
                let total = usize::from(u16::from_be_bytes([header[2], header[3]]));
                if header_len < 20 || total < header_len || packet.len() != total {
                    return Err(PacketError::InvalidLength);
                }
                Ok(Self {
                    source: IpAddr::from([header[12], header[13], header[14], header[15]]),
                    destination: IpAddr::from([header[16], header[17], header[18], header[19]]),
                })
            }
            Some(6) => {
                let header = packet.get(..40).ok_or(PacketError::InvalidLength)?;
                let payload = usize::from(u16::from_be_bytes([header[4], header[5]]));
                if packet.len() != 40 + payload || packet.len() > usize::from(u16::MAX) {
                    // Jumbograms are not supported by the one-TUN attachment.
                    return Err(PacketError::InvalidLength);
                }
                let source: [u8; 16] = header[8..24].try_into().expect("checked IPv6 header");
                let destination: [u8; 16] = header[24..40].try_into().expect("checked IPv6 header");
                Ok(Self {
                    source: IpAddr::from(source),
                    destination: IpAddr::from(destination),
                })
            }
            Some(_) => Err(PacketError::UnsupportedVersion),
            None => Err(PacketError::InvalidLength),
        }
    }
}

/// An admitted local packet and its backend authorization guard. Hold this
/// value through the nonblocking TUN write so credential revocation cannot
/// race admission. Acquire it *after* each wait/queue, not before.
pub struct LocalDelivery<'a, Guard> {
    packet: &'a [u8],
    _guard: Guard,
}

impl<Guard> LocalDelivery<'_, Guard> {
    pub fn packet(&self) -> &[u8] {
        self.packet
    }
}

impl Router {
    /// Production ingress seam. The adapter must check packet-bound authenticated
    /// identity and ownership; a route snapshot, source address, or MAC is not proof.
    /// The caller holds the current Router/session read guard through the TUN write.
    pub fn admit_local_packet<'a, Guard>(
        &'a self,
        link: LinkEpoch,
        packet: &'a [u8],
        acquire: impl FnOnce(PacketAddresses, &'a [u8]) -> Option<Guard>,
    ) -> Option<LocalDelivery<'a, Guard>> {
        let addresses = PacketAddresses::parse(packet).ok()?;
        if self.inbound(link, addresses.source, addresses.destination) != Inbound::AndroidLocal {
            return None;
        }
        Some(LocalDelivery {
            packet,
            _guard: acquire(addresses, packet)?,
        })
    }

    pub fn route_outbound_packet(&self, packet: &[u8], policy: Policy) -> Outbound {
        PacketAddresses::parse(packet).map_or(Outbound::Drop, |addresses| {
            self.outbound(addresses.destination, policy)
        })
    }

    pub fn route_inbound_packet(&self, link: LinkEpoch, packet: &[u8]) -> Inbound {
        PacketAddresses::parse(packet).map_or(Inbound::Drop, |addresses| {
            self.inbound(link, addresses.source, addresses.destination)
        })
    }
}

fn usable_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            !address.is_loopback()
                && !address.is_unspecified()
                && !address.is_multicast()
                && !address.is_broadcast()
        }
        IpAddr::V6(address) => {
            !address.is_loopback()
                && !address.is_unspecified()
                && !address.is_multicast()
                && address.to_ipv4_mapped().is_none()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn net(value: &str, length: u8) -> Prefix {
        Prefix::new(ip(value), length).unwrap()
    }

    fn host() -> IpAddr {
        ip("172.19.0.1")
    }

    fn router() -> Router {
        Router::new(
            [host(), ip("fd5f::1")],
            vec![net("172.19.0.0", 30), net("fd5f::", 126)],
        )
        .unwrap()
    }

    fn spec() -> LinkSpec {
        LinkSpec {
            local_addresses: [ip("100.88.1.8"), ip("fd7a::8")].into(),
            routes: vec![net("100.88.0.0", 16), net("fd7a::", 64)],
            ingress_sources: vec![net("100.88.1.0", 24), net("fd7a::", 64)],
            reachable_host_addresses: [host()].into(),
        }
    }

    #[test]
    fn meowz_policy_precedes_link_without_scope_escape() {
        let mut router = router();
        let link = router.add(spec()).unwrap();
        let peer = ip("100.88.1.9");
        assert_eq!(router.outbound(peer, Policy::Reject), Outbound::Drop);
        assert_eq!(
            router.outbound(peer, Policy::Proxy),
            Outbound::MeowZProxy { scope: Some(link) }
        );
        assert_eq!(router.outbound(peer, Policy::Route), Outbound::Link(link));
        assert_eq!(
            router.outbound(ip("198.51.100.9"), Policy::Route),
            Outbound::Public
        );
        assert_eq!(
            router.outbound(ip("198.51.100.9"), Policy::Proxy),
            Outbound::MeowZProxy { scope: None }
        );
        assert_eq!(
            router.outbound(host(), Policy::Route),
            Outbound::AndroidLocal
        );
        assert_eq!(
            router.outbound(ip("172.19.0.3"), Policy::Route),
            Outbound::Drop
        );
    }

    #[test]
    fn meowz_virtual_addresses_are_not_public_or_provider_routes() {
        let mut router = router();
        let dns = ip("172.19.0.2");
        router.reserve_for_meowz(net("172.19.0.2", 32)).unwrap();
        router.reserve_for_meowz(net("28.0.0.0", 8)).unwrap();
        assert_eq!(
            router.outbound(dns, Policy::Route),
            Outbound::MeowZProxy { scope: None }
        );
        assert_eq!(
            router.outbound(ip("28.0.0.2"), Policy::Route),
            Outbound::MeowZProxy { scope: None }
        );
        assert_eq!(router.outbound(dns, Policy::Reject), Outbound::Drop);
        let mut spec = spec();
        spec.routes.push(net("28.2.0.0", 16));
        assert_eq!(router.add(spec), Err(PlanError::AddressConflict));
    }

    #[test]
    fn ingress_does_not_grant_transit_or_reinterpret_loopback() {
        let mut router = router();
        let a = router.add(spec()).unwrap();
        let b = router
            .add(LinkSpec {
                local_addresses: [ip("192.0.2.8")].into(),
                routes: vec![net("192.0.2.0", 24)],
                ingress_sources: vec![net("192.0.2.0", 24)],
                ..LinkSpec::default()
            })
            .unwrap();
        let peer = ip("100.88.1.9");
        assert_eq!(router.inbound(a, peer, host()), Inbound::AndroidLocal);
        assert_eq!(
            router.inbound(a, peer, ip("100.88.1.8")),
            Inbound::AndroidLocal
        );
        assert_eq!(router.inbound(a, peer, ip("192.0.2.8")), Inbound::Drop);
        assert_eq!(router.inbound(a, peer, ip("198.51.100.8")), Inbound::Drop);
        assert_eq!(router.inbound(a, peer, ip("127.0.0.1")), Inbound::Drop);
        assert_eq!(router.inbound(a, ip("100.88.2.9"), host()), Inbound::Drop);
        assert_eq!(router.inbound(a, ip("100.88.1.8"), host()), Inbound::Drop);
        assert_eq!(router.inbound(b, ip("192.0.2.9"), host()), Inbound::Drop);
    }

    #[test]
    fn lifecycle_discards_stale_frames_and_does_not_fallback() {
        let mut router = router();
        let a = router.add(spec()).unwrap();
        let peer = ip("100.88.1.9");
        assert_ne!(a.adapter_tags().0, 0);
        assert_eq!(a.adapter_tags().1, 1);
        assert!(router.permits_scoped_egress(a, peer));
        assert!(!router.permits_scoped_egress(a, ip("198.51.100.8")));
        let offline = router.suspend(a).unwrap();
        assert!(!router.permits_scoped_egress(a, peer));
        assert!(!router.permits_scoped_egress(offline, peer));
        assert_eq!(router.outbound(peer, Policy::Proxy), Outbound::Drop);
        assert_eq!(router.outbound(peer, Policy::Route), Outbound::Drop);
        assert_eq!(router.inbound(a, peer, host()), Inbound::Drop);
        assert_eq!(router.inbound(offline, peer, host()), Inbound::Drop);
        assert_eq!(
            router.replace(a, spec()),
            Err(PlanError::UnknownOrStaleLink)
        );
        let live = router.replace(offline, spec()).unwrap();
        assert_eq!(router.outbound(peer, Policy::Route), Outbound::Link(live));
        assert_eq!(router.inbound(live, peer, host()), Inbound::AndroidLocal);
    }

    #[test]
    fn restarting_the_tun_does_not_reuse_owner_tags() {
        let mut first = router();
        let old = first.add(spec()).unwrap();
        let mut second = router();
        let fresh = second.add(spec()).unwrap();
        assert_ne!(old.adapter_tags().0, fresh.adapter_tags().0);
        assert!(!second.permits_scoped_egress(old, ip("100.88.1.9")));
        assert_eq!(second.inbound(old, ip("100.88.1.9"), host()), Inbound::Drop);
    }

    #[test]
    fn revoked_prefix_does_not_become_public() {
        let mut router = router();
        let link = router.add(spec()).unwrap();
        router.replace(link, LinkSpec::default()).unwrap();
        assert_eq!(
            router.outbound(ip("fd7a::9"), Policy::Route),
            Outbound::Drop
        );
        assert_eq!(
            router.outbound(ip("100.88.1.8"), Policy::Proxy),
            Outbound::Drop
        );
    }

    #[test]
    fn conflicting_replacement_is_atomic() {
        let mut router = router();
        let a = router.add(spec()).unwrap();
        let b = router
            .add(LinkSpec {
                routes: vec![net("192.0.2.0", 24)],
                ..LinkSpec::default()
            })
            .unwrap();
        for overlap in [
            net("192.0.2.8", 32),
            net("172.19.0.0", 16),
            net("fd5f::", 128),
        ] {
            let mut changed = spec();
            changed.routes.push(overlap);
            assert_eq!(router.replace(a, changed), Err(PlanError::AddressConflict));
        }
        assert_eq!(
            router.outbound(ip("192.0.2.8"), Policy::Route),
            Outbound::Link(b)
        );
        assert_eq!(
            router.outbound(ip("100.88.1.9"), Policy::Route),
            Outbound::Link(a)
        );
        assert_eq!(
            router.add(LinkSpec {
                routes: vec![net("::", 0)],
                ..LinkSpec::default()
            }),
            Err(PlanError::UnsupportedDefaultRoute)
        );
        assert_eq!(
            router.add(LinkSpec {
                reachable_host_addresses: [ip("198.51.100.8")].into(),
                ..LinkSpec::default()
            }),
            Err(PlanError::UnassignedHostAddress)
        );
    }

    #[test]
    fn adapter_routing_is_a_raw_l3_round_trip_including_fragments() {
        let mut router = router();
        let link = router.add(spec()).unwrap();
        let mut packet = [0u8; 24];
        packet[0] = 0x45;
        packet[3] = 24;
        packet[7] = 1; // non-initial fragment; no TCP or UDP header to inspect
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[172, 19, 0, 1]);
        packet[16..20].copy_from_slice(&[100, 88, 1, 9]);
        assert_eq!(
            router.route_outbound_packet(&packet, Policy::Route),
            Outbound::Link(link)
        );
        packet[12..16].copy_from_slice(&[100, 88, 1, 9]);
        packet[16..20].copy_from_slice(&[172, 19, 0, 1]);
        assert_eq!(
            router.route_inbound_packet(link, &packet),
            Inbound::AndroidLocal
        );
        assert_eq!(
            router.route_inbound_packet(link, &packet[..23]),
            Inbound::Drop
        );
        assert_eq!(
            router.route_outbound_packet(&packet[..21], Policy::Route),
            Outbound::Drop
        );
        packet[0] = 0x47;
        assert_eq!(
            router.route_outbound_packet(&packet, Policy::Route),
            Outbound::Drop
        );
    }

    #[test]
    fn local_delivery_requires_packet_bound_evidence_until_writer_returns() {
        use std::cell::Cell;
        struct Guard<'a>(&'a Cell<bool>);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }

        let live = Cell::new(false);
        let mut router = router();
        let link = router.add(spec()).unwrap();
        let mut packet = [0; 20];
        packet[0] = 0x45;
        packet[3] = 20;
        packet[12..16].copy_from_slice(&[100, 88, 1, 9]);
        packet[16..20].copy_from_slice(&[172, 19, 0, 1]);
        assert!(
            router
                .admit_local_packet(link, &packet, |_, _| None::<()>)
                .is_none()
        );
        {
            let delivery = router
                .admit_local_packet(link, &packet, |addresses, payload| {
                    assert_eq!(addresses.source, ip("100.88.1.9"));
                    assert_eq!(addresses.destination, host());
                    assert!(std::ptr::eq(payload, packet.as_slice()));
                    live.set(true);
                    Some(Guard(&live))
                })
                .unwrap();
            assert_eq!(delivery.packet(), &packet);
            assert!(live.get());
        }
        assert!(!live.get());
        router.suspend(link).unwrap();
        assert!(
            router
                .admit_local_packet::<()>(link, &packet, |_, _| panic!("stale link cannot acquire"))
                .is_none()
        );
    }

    #[test]
    fn ipv6_extension_headers_do_not_require_transport_parser() {
        let mut router = router();
        let link = router.add(spec()).unwrap();
        let source: std::net::Ipv6Addr = "fd7a::9".parse().unwrap();
        let destination: std::net::Ipv6Addr = "fd7a::8".parse().unwrap();
        let mut packet = [0u8; 48];
        packet[0] = 0x60;
        packet[5] = 8;
        packet[6] = 44; // fragment header; the next-header fields are opaque at L3
        packet[8..24].copy_from_slice(&source.octets());
        packet[24..40].copy_from_slice(&destination.octets());
        assert_eq!(
            router.route_inbound_packet(link, &packet),
            Inbound::AndroidLocal
        );
        assert_eq!(
            router.route_inbound_packet(link, &packet[..40]),
            Inbound::Drop
        );
    }

    #[test]
    fn ipv6_routes_and_addresses_are_distinct_from_v4() {
        let mut router = router();
        let link = router.add(spec()).unwrap();
        assert_eq!(
            router.outbound(ip("fd7a::9"), Policy::Route),
            Outbound::Link(link)
        );
        assert_eq!(
            router.inbound(link, ip("fd7a::9"), ip("fd7a::8")),
            Inbound::AndroidLocal
        );
        assert_eq!(
            router.inbound(link, ip("fd7a::9"), ip("fd5f::1")),
            Inbound::Drop
        );
        assert!(Prefix::new(ip("::"), 129).is_none());
        assert!(Prefix::new(ip("0.0.0.0"), 33).is_none());
        assert!(net("::", 0).contains(ip("fd7a::9")));
        assert!(!net("::", 0).contains(ip("100.88.1.9")));
    }
}
