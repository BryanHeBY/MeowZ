//! Policy routing for global route scope on Linux.
//!
//! Split default routes in the main table (`0.0.0.0/1` + `128.0.0.0/1`)
//! send every packet the host routes into the device — including the
//! replies on connections the host *accepted* from another network, which
//! then never reach the peer: an SSH session, a server on the host, meowz's
//! own `external-controller`. On Linux the device's default routes live in
//! a table of their own ([`TABLE`]) instead, and rules send to it only the
//! flows this host originates before it has chosen a source address:
//!
//! | pref | IPv4 | IPv6 |
//! |------|------|------|
//! | 9199 | `to <excluded CIDR> goto 9205` when configured | same |
//! | 9200 | `not dport 53 lookup main suppress_prefixlength 0` | same |
//! | 9201 | `iif lo from <device subnet> lookup TABLE` | same |
//! | 9202 | `iif lo from 0.0.0.0/32 lookup TABLE` | `iif lo from ::/1 goto 9205` |
//! | 9203 | | `iif lo from 8000::/1 goto 9205` |
//! | 9204 | | `iif lo lookup TABLE` |
//! | 9205 | `nop` when IPv4 exclusions exist | `nop` |
//!
//! - Rule 9199 skips all device rules for excluded destinations, including
//!   DNS queries, so later host rules determine the route.
//! - 9200: a main-table route more specific than its default — the LAN, a
//!   Docker bridge, a static route, the fake-IP range — keeps winning,
//!   except for DNS, so a query to a LAN resolver still reaches
//!   `dns-hijack`.
//! - The lookup an unbound socket makes on `connect` / `sendto` has no
//!   source yet; it goes to the device, the kernel picks the device's
//!   address as the source, and later lookups for the flow (9201) stay on
//!   the device.
//! - A flow that already has another source — the reply on an accepted
//!   connection, a socket bound to a physical address — falls through to
//!   the main table. IPv4 rules match the source as a plain value, so the
//!   unbound lookup is `from 0.0.0.0/32`. An IPv6 rule with a source
//!   prefix never matches a lookup without a source, so IPv6 instead skips
//!   every flow that has one (9202, 9203) and sends the rest to the device
//!   (9204).
//! - Only `iif lo`: traffic the host forwards (containers, VMs, a
//!   gateway's LAN clients) keeps the main table, where the fake-IP route
//!   still catches its domain flows. A forwarded reply is indistinguishable
//!   from any other forwarded packet here, so sending forwarded traffic to
//!   the device would break every DNAT'd service — a published Docker port
//!   — for remote clients.
//!
//! meowz's own sockets are bound to the physical interface
//! (`outbound_binding`): their lookup in [`TABLE`] finds no route through
//! that interface and falls through to the main table.
//!
//! Each source-selection rule has a priority of its own: the kernel's IPv6 rules treat a
//! rule without a source as a duplicate of one with a source and otherwise
//! equal fields (`EEXIST` on add), and a delete matches loosely enough to
//! take the wrong one of two rules sharing a priority.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use netlink_packet_core::{
    NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP,
    NLM_F_DUMP_INTR, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST,
};
use netlink_packet_route::route::{
    RouteAttribute, RouteFlags, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::rule::{
    RuleAction, RuleAttribute, RuleFlags, RuleMessage, RulePortRange,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};
use tracing::{debug, warn};

/// The routing table holding the device's default routes ("meowz" in
/// ASCII; any id above 255 is free of the reserved tables).
pub(super) const TABLE: u32 = 0x6d65_6f77;
/// The base rules take `PRIORITY..=NOP`, with exclusions at `PRIORITY - 1`, clear of
/// mihomo's and sing-box's default 9000 block.
const PRIORITY: u32 = 9200;
/// Target for IPv6 source-selection jumps and destination exclusions.
const NOP: u32 = PRIORITY + 5;
const RT_TABLE_MAIN: u8 = 254;

/// The generation whose rules are installed. A config reload starts the
/// next listener while the previous one may still be tearing down; the
/// newer generation replaces the rules, and only the generation that owns
/// them removes them.
static RULES_OWNER: AtomicU64 = AtomicU64::new(0);
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Selector {
    /// `not dport 53`
    NotDns,
    Destination(IpNet),
    /// `iif lo`, plus `from <net>` when given.
    Local(Option<IpNet>),
    /// Every packet.
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    /// `lookup main suppress_prefixlength 0`: the main table's routes
    /// except its default.
    MainWithoutDefault,
    /// `lookup TABLE`
    Device,
    /// `goto NOP`
    SkipDevice,
    Nop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rule {
    priority: u32,
    v6: bool,
    selector: Selector,
    action: Action,
}

/// The rules for a device on `v4`, and on `v6` when it has an IPv6
/// address (see the module docs).
fn rules(v4: Ipv4Net, v6: Option<Ipv6Net>) -> Vec<Rule> {
    let rule = |offset, v6, selector, action| Rule {
        priority: PRIORITY + offset,
        v6,
        selector,
        action,
    };
    let from = |net: IpNet| Selector::Local(Some(net));
    let unbound_v4 = Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 32);
    let mut rules = vec![
        rule(0, false, Selector::NotDns, Action::MainWithoutDefault),
        rule(1, false, from(v4.trunc().into()), Action::Device),
        rule(2, false, from(unbound_v4.into()), Action::Device),
    ];
    if let Some(v6) = v6 {
        let lower = Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 1);
        let upper = Ipv6Net::new_assert(Ipv6Addr::from(1u128 << 127), 1);
        rules.extend([
            rule(0, true, Selector::NotDns, Action::MainWithoutDefault),
            rule(1, true, from(v6.trunc().into()), Action::Device),
            rule(2, true, from(lower.into()), Action::SkipDevice),
            rule(3, true, from(upper.into()), Action::SkipDevice),
            rule(4, true, Selector::Local(None), Action::Device),
            rule(5, true, Selector::All, Action::Nop),
        ]);
    }
    rules
}

// Skip our entire rule block, then let the host's later rules choose the path.
fn add_exclusions(rules: &mut Vec<Rule>, excluded: &[IpNet], has_v6: bool) {
    if excluded.iter().any(|net| matches!(net, IpNet::V4(_))) {
        rules.push(Rule {
            priority: NOP,
            v6: false,
            selector: Selector::All,
            action: Action::Nop,
        });
    }
    for net in excluded {
        let v6 = matches!(net, IpNet::V6(_));
        if !v6 || has_v6 {
            rules.push(Rule {
                priority: PRIORITY - 1,
                v6,
                selector: Selector::Destination(*net),
                action: Action::SkipDevice,
            });
        }
    }
}

impl Rule {
    fn message(&self) -> RuleMessage {
        let mut msg = RuleMessage::default();
        msg.header.family = family(self.v6);
        msg.attributes.push(RuleAttribute::Priority(self.priority));
        match self.selector {
            Selector::NotDns => {
                msg.header.flags = RuleFlags::Invert;
                msg.attributes
                    .push(RuleAttribute::DestinationPortRange(RulePortRange {
                        start: 53,
                        end: 53,
                    }));
            }
            Selector::Local(from) => {
                msg.attributes.push(RuleAttribute::Iifname("lo".into()));
                if let Some(net) = from {
                    msg.header.src_len = net.prefix_len();
                    msg.attributes.push(RuleAttribute::Source(net.network()));
                }
            }
            Selector::Destination(net) => {
                msg.header.dst_len = net.prefix_len();
                msg.attributes
                    .push(RuleAttribute::Destination(net.network()));
            }
            Selector::All => {}
        }
        match self.action {
            Action::MainWithoutDefault => {
                msg.header.action = RuleAction::ToTable;
                msg.header.table = RT_TABLE_MAIN;
                msg.attributes.push(RuleAttribute::SuppressPrefixLen(0));
            }
            Action::Device => {
                // A table id above 255 goes in FRA_TABLE, the header's
                // field staying RT_TABLE_UNSPEC.
                msg.header.action = RuleAction::ToTable;
                msg.attributes.push(RuleAttribute::Table(TABLE));
            }
            Action::SkipDevice => {
                msg.header.action = RuleAction::Goto;
                msg.attributes.push(RuleAttribute::Goto(NOP));
            }
            Action::Nop => msg.header.action = RuleAction::Nop,
        }
        msg
    }
}

/// Whether a rule read back from the kernel is one of ours — left behind
/// by a crashed run or by the previous generation. Matches the priority
/// block plus what our rules do there, so a foreign rule that happens to
/// share a priority survives.
fn is_ours(msg: &RuleMessage) -> bool {
    let mut priority = None;
    let mut table = u32::from(msg.header.table);
    let mut goto = None;
    let mut suppress = None;
    for attr in &msg.attributes {
        match attr {
            RuleAttribute::Priority(p) => priority = Some(*p),
            RuleAttribute::Table(t) => table = *t,
            RuleAttribute::Goto(g) => goto = Some(*g),
            RuleAttribute::SuppressPrefixLen(s) => suppress = Some(*s),
            _ => {}
        }
    }
    if priority == Some(PRIORITY - 1) {
        return msg.header.action == RuleAction::Goto
            && goto == Some(NOP)
            && msg
                .attributes
                .iter()
                .any(|attr| matches!(attr, RuleAttribute::Destination(_)));
    }
    let Some(priority) = priority.filter(|p| (PRIORITY..=NOP).contains(p)) else {
        return false;
    };
    match msg.header.action {
        RuleAction::ToTable => {
            table == TABLE || (table == u32::from(RT_TABLE_MAIN) && suppress == Some(0))
        }
        RuleAction::Goto => goto == Some(NOP),
        RuleAction::Nop => priority == NOP,
        _ => false,
    }
}

/// The device's default route for one family, in [`TABLE`].
fn default_route(v6: bool, if_index: u32) -> RouteMessage {
    let mut msg = RouteMessage::default();
    msg.header.address_family = family(v6);
    msg.header.protocol = RouteProtocol::Static;
    msg.header.scope = RouteScope::Universe;
    msg.header.kind = RouteType::Unicast;
    msg.attributes.push(RouteAttribute::Table(TABLE));
    msg.attributes.push(RouteAttribute::Oif(if_index));
    msg
}

fn family(v6: bool) -> AddressFamily {
    if v6 {
        AddressFamily::Inet6
    } else {
        AddressFamily::Inet
    }
}

/// The installed policy routing of one TUN listener; dropping it removes
/// it. Dropped before the device (`TunDevice` field order).
pub(super) struct PolicyRoutes {
    generation: u64,
    rules: Vec<Rule>,
    routes: Vec<RouteMessage>,
}

pub(super) enum PolicySetupError {
    BeforeMutation(io::Error),
    MutationPossible(io::Error),
}

/// Keep evidence from Linux policy setup with the device through cleanup.
pub(super) enum PolicySetup {
    Installed(PolicyRoutes),
    NotAcquired,
    Unknown,
}

impl PolicySetup {
    pub(super) fn from_error(error: PolicySetupError) -> (io::Error, Self) {
        match error {
            PolicySetupError::BeforeMutation(error) => (error, Self::NotAcquired),
            PolicySetupError::MutationPossible(error) => (error, Self::Unknown),
        }
    }

    pub(super) fn installed(&self) -> bool {
        matches!(self, Self::Installed(_))
    }

    pub(super) fn release(&mut self) -> super::linux_cleanup::OwnedRelease {
        use super::linux_cleanup::OwnedRelease;
        match self {
            Self::Installed(guard) => OwnedRelease::Attempted(guard.release()),
            Self::NotAcquired => OwnedRelease::NotAcquired,
            Self::Unknown => OwnedRelease::Unknown,
        }
    }
}

fn setup_with_socket<S, T>(
    open: impl FnOnce() -> io::Result<S>,
    install: impl FnOnce(S) -> io::Result<T>,
) -> Result<T, PolicySetupError> {
    // Before this gate no policy lookup, generation publication, or
    // mutation was submitted. Any subsequent error can be partial.
    let socket = open().map_err(PolicySetupError::BeforeMutation)?;
    install(socket).map_err(PolicySetupError::MutationPossible)
}

impl PolicyRoutes {
    /// Route everything the host originates into device `if_index` on
    /// `v4` (and `v6`). Rules a previous run left behind are replaced.
    /// An unsupported kernel or failed command leaves either no owned
    /// effects or a partially failed setup; only the former is clean.
    pub(super) fn setup(
        if_index: u32,
        v4: Ipv4Net,
        v6: Option<Ipv6Net>,
        excluded: &[IpNet],
    ) -> Result<Self, PolicySetupError> {
        setup_with_socket(Netlink::open, |nl| {
            Self::install(nl, if_index, v4, v6, excluded)
        })
    }

    fn install(
        mut nl: Netlink,
        if_index: u32,
        v4: Ipv4Net,
        v6: Option<Ipv6Net>,
        excluded: &[IpNet],
    ) -> io::Result<Self> {
        let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
        RULES_OWNER.store(generation, Ordering::Relaxed);
        let mut this = Self {
            generation,
            rules: Vec::new(),
            routes: Vec::new(),
        };
        nl.purge_rules()?;
        // Replace, not create: a previous generation's device may still
        // hold the table's default route while it tears down.
        for v6 in [false].into_iter().chain(v6.map(|_| true)) {
            let route = default_route(v6, if_index);
            nl.request(
                RouteNetlinkMessage::NewRoute(route.clone()),
                NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            )?;
            this.routes.push(route);
        }
        // The `nop` target goes in before the rules that jump to it.
        let mut wanted = rules(v4, v6);
        add_exclusions(&mut wanted, excluded, v6.is_some());
        wanted.sort_by_key(|r| r.action != Action::Nop);
        for rule in wanted {
            nl.request(
                RouteNetlinkMessage::NewRule(rule.message()),
                NLM_F_ACK | NLM_F_CREATE,
            )?;
            this.rules.push(rule);
        }
        // A kernel without the `dport` selector (before Linux 4.17) drops
        // it and keeps the first rule as one that never matches, which
        // would send the LAN into the device too.
        if !nl.port_selector_kept()? {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the kernel has no `dport` rule selector (Linux 4.17+)",
            ));
        }
        debug!(
            "tun auto-route: {} policy rules and {} routes in table {TABLE} via if_index {if_index}",
            this.rules.len(),
            this.routes.len(),
        );
        Ok(this)
    }
}

impl PolicyRoutes {
    /// The caller must retain admission ownership for this generation.
    /// An ACK timeout or a lost owner is not proof of removal.
    pub(super) fn release(&mut self) -> io::Result<()> {
        let rules = std::mem::take(&mut self.rules);
        let routes = std::mem::take(&mut self.routes);
        let owner = RULES_OWNER
            .compare_exchange(self.generation, 0, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok();
        if rules.is_empty() && routes.is_empty() {
            return Ok(());
        }
        let mut nl = Netlink::open()?;
        let mut first_error = (!owner && !rules.is_empty())
            .then(|| io::Error::other("policy routing ownership changed before removal"));
        if owner {
            for rule in rules.iter().rev() {
                if let Err(error) =
                    nl.request(RouteNetlinkMessage::DelRule(rule.message()), NLM_F_ACK)
                {
                    warn!("tun auto-route: failed to remove rule {rule:?}: {error}");
                    first_error.get_or_insert(error);
                }
            }
        }
        // Matches our device only; never delete a replacement's route.
        for route in routes {
            if let Err(error) = nl.request(RouteNetlinkMessage::DelRoute(route), NLM_F_ACK) {
                debug!("tun auto-route: table {TABLE} route release not confirmed: {error}");
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

impl Drop for PolicyRoutes {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            warn!("tun auto-route: policy routing release not confirmed: {error}");
        }
    }
}

/// Auto-select a main-table uplink, preferring IPv4 over IPv6. The owner
/// binds both families to one interface; it cannot model per-flow policy
/// routing or infer a VRF. Set tun.outbound-interface for those cases.
pub(super) fn main_default_route() -> io::Result<Option<super::route::LinuxDefaultRoute>> {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_millis(100);
    let mut nl = Netlink::open()?;
    prefer_ipv4(|family| {
        let mut query = RouteMessage::default();
        query.header.address_family = family;
        let replies = nl.request_until(
            RouteNetlinkMessage::GetRoute(query),
            NLM_F_DUMP,
            Some(deadline),
        )?;
        select_main_default(
            family,
            replies.iter().filter_map(|message| match message {
                RouteNetlinkMessage::NewRoute(route) => Some(route),
                _ => None,
            }),
            default_interface_name,
        )
    })
}

fn prefer_ipv4<T>(
    mut lookup: impl FnMut(AddressFamily) -> io::Result<Option<T>>,
) -> io::Result<Option<T>> {
    match lookup(AddressFamily::Inet)? {
        Some(route) => Ok(Some(route)),
        None => lookup(AddressFamily::Inet6),
    }
}

fn default_interface_name(ifindex: u32) -> Option<String> {
    let mut name = [0; libc::IF_NAMESIZE];
    // SAFETY: if_indextoname fills the IF_NAMESIZE-byte buffer and
    // null-terminates it on success.
    if unsafe { libc::if_indextoname(ifindex, name.as_mut_ptr()) }.is_null() {
        return None; // The interface disappeared after the route dump.
    }
    // SAFETY: if_indextoname succeeded and the name is null-terminated.
    unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
        .to_str()
        .ok()
        .map(str::to_owned)
}

#[derive(Debug, PartialEq, Eq)]
enum DefaultEgress {
    Interface(u32),
    Ambiguous,
}

fn select_main_default<'a>(
    family: AddressFamily,
    routes: impl IntoIterator<Item = &'a RouteMessage>,
    mut name_for_index: impl FnMut(u32) -> Option<String>,
) -> io::Result<Option<super::route::LinuxDefaultRoute>> {
    let best = routes
        .into_iter()
        .filter_map(|route| main_default_candidate(family, route))
        .filter_map(|(metric, egress)| match egress {
            DefaultEgress::Interface(ifindex) => name_for_index(ifindex)
                .filter(|name| name != "lo")
                .map(|name| {
                    (
                        metric,
                        Some(super::route::LinuxDefaultRoute { name, ifindex }),
                    )
                }),
            DefaultEgress::Ambiguous => Some((metric, None)),
        })
        // Keep the kernel's order for metric ties between simple rows.
        // Do not silently prefer a simple row over an equally ranked
        // ambiguous one just because it happened to arrive first.
        .min_by_key(|(metric, route)| (*metric, route.is_some()));
    match best {
        Some((_, None)) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cannot infer one interface for the main-table multipath/nexthop default; set tun.outbound-interface",
        )),
        Some((_, route)) => Ok(route),
        None => Ok(None),
    }
}

fn main_default_candidate(
    family: AddressFamily,
    route: &RouteMessage,
) -> Option<(u32, DefaultEgress)> {
    let header = &route.header;
    if header.address_family != family
        || header.destination_prefix_length != 0
        || header.source_prefix_length != 0
        // A single interface must serve ordinary sockets regardless of ToS.
        || header.tos != 0
        || header.kind != RouteType::Unicast
        || header
            .flags
            .intersects(RouteFlags::Dead | RouteFlags::Linkdown)
    {
        return None;
    }
    let mut table = u32::from(header.table);
    let mut metric = 0;
    let mut index = None;
    let mut multipath = false;
    let mut nexthop_id = false;
    for attr in &route.attributes {
        match attr {
            RouteAttribute::Table(value) => table = *value,
            RouteAttribute::Priority(value) => metric = *value,
            RouteAttribute::Oif(value) => index = Some(*value),
            RouteAttribute::MultiPath(_) => multipath = true,
            RouteAttribute::NhId(_) => nexthop_id = true,
            _ => {}
        }
    }
    if table != u32::from(RT_TABLE_MAIN) {
        return None;
    }
    let index = index.filter(|index| *index != 0);
    // A kernel compatibility dump can provide a direct OIF with NH_ID.
    // Do not guess when it supplies only the ID or a multipath group.
    if multipath || (nexthop_id && index.is_none()) {
        return Some((metric, DefaultEgress::Ambiguous));
    }
    index.map(|index| (metric, DefaultEgress::Interface(index)))
}

fn bounded_dump_datagram_len(len: usize, capacity: usize) -> io::Result<usize> {
    if len > capacity {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "netlink route dump datagram was truncated",
        ));
    }
    Ok(len)
}

fn validate_route_dump_message(
    flags: u16,
    payload: &NetlinkPayload<RouteNetlinkMessage>,
    matching_sequence: bool,
) -> io::Result<()> {
    if matches!(payload, NetlinkPayload::Overrun(_)) {
        return Err(io::Error::other("netlink route dump overrun"));
    }
    if !matching_sequence {
        return Ok(());
    }
    if flags & NLM_F_DUMP_INTR != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "netlink route dump interrupted",
        ));
    }
    if let NetlinkPayload::Done(done) = payload {
        if done.code != 0 {
            return Err(io::Error::other(format!(
                "netlink route dump terminated with status {}",
                done.code
            )));
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) enum MainRouteMutation {
    Add,
    Delete,
}

/// Exact mutation receipt. Only the kernel ACK decides accepted/rejected;
/// a transport/parse error after submission does not answer that question.
#[derive(Debug)]
pub(super) enum MainRouteAck {
    Accepted,
    Rejected(io::Error),
    Unknown(io::Error),
}

impl MainRouteAck {
    pub(super) fn into_result(self) -> io::Result<()> {
        match self {
            Self::Accepted => Ok(()),
            Self::Rejected(error) | Self::Unknown(error) => Err(error),
        }
    }
}

pub(super) fn main_route_message(net: &IpNet, if_index: u32) -> RouteMessage {
    let mut route = RouteMessage::default();
    route.header.address_family = family(net.network().is_ipv6());
    route.header.destination_prefix_length = net.prefix_len();
    route.header.protocol = RouteProtocol::Static;
    route.header.scope = RouteScope::Universe;
    route.header.kind = RouteType::Unicast;
    route.header.table = RT_TABLE_MAIN;
    route
        .attributes
        .push(RouteAttribute::Destination(net.network().into()));
    route.attributes.push(RouteAttribute::Oif(if_index));
    route
}

fn classify_main_route_ack(
    bytes: &[u8],
    sender: SocketAddr,
    sequence: u32,
    request_type: u16,
) -> MainRouteAck {
    let bad_data = || io::Error::new(io::ErrorKind::InvalidData, "missing matching route ACK");
    if sender.port_number() != 0 {
        return MainRouteAck::Unknown(bad_data());
    }
    let mut remaining = bytes;
    while !remaining.is_empty() {
        let Ok(msg) = NetlinkMessage::<RouteNetlinkMessage>::deserialize(remaining) else {
            break;
        };
        let len = msg.header.length as usize;
        if len < 16 || len > remaining.len() {
            break;
        }
        if let (true, NetlinkPayload::Error(ack)) =
            (msg.header.sequence_number == sequence, msg.payload)
        {
            // The embedded original request header remains present even
            // when Linux caps the rest of the echo (NLM_F_CAPPED).
            if ack.header.len() < 16
                || ack.header[4..6] != request_type.to_ne_bytes()
                || ack.header[8..12] != sequence.to_ne_bytes()
            {
                return MainRouteAck::Unknown(bad_data());
            }
            return match ack.raw_code() {
                0 => MainRouteAck::Accepted,
                code @ -4095..=-1 => MainRouteAck::Rejected(io::Error::from_raw_os_error(-code)),
                _ => MainRouteAck::Unknown(bad_data()),
            };
        }
        let Some(next) = remaining.get(((len + 3) & !3)..) else {
            break;
        };
        remaining = next;
    }
    MainRouteAck::Unknown(bad_data())
}

pub(super) fn mutate_main_route(route: &RouteMessage, op: MainRouteMutation) -> MainRouteAck {
    let nl = match Netlink::open() {
        Ok(nl) => nl,
        Err(error) => return MainRouteAck::Rejected(error),
    };
    const SEQUENCE: u32 = 1;
    let mut header = NetlinkHeader::default();
    header.sequence_number = SEQUENCE;
    header.flags = NLM_F_REQUEST | NLM_F_ACK;
    let payload = match op {
        MainRouteMutation::Add => {
            header.flags |= NLM_F_CREATE | NLM_F_EXCL;
            RouteNetlinkMessage::NewRoute(route.clone())
        }
        MainRouteMutation::Delete => RouteNetlinkMessage::DelRoute(route.clone()),
    };
    let mut packet = NetlinkMessage::new(header, NetlinkPayload::from(payload));
    packet.finalize();
    let mut bytes = vec![0; packet.header.length as usize];
    packet.serialize(&mut bytes);
    match nl.socket.send(&bytes, libc::MSG_DONTWAIT) {
        Ok(sent) if sent == bytes.len() => {}
        Ok(_) => return MainRouteAck::Unknown(io::ErrorKind::WriteZero.into()),
        // A failed datagram send didn't submit the mutation.
        Err(error) => return MainRouteAck::Rejected(error),
    }
    let deadline = std::time::Instant::now() + MAIN_ROUTE_ACK_BUDGET;
    receive_main_route_ack_until(&nl.socket, deadline, SEQUENCE, packet.header.message_type)
}

const MAIN_ROUTE_ACK_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

fn main_route_ack_poll_timeout(
    deadline: std::time::Instant,
    now: std::time::Instant,
) -> io::Result<libc::c_int> {
    let remaining = deadline.saturating_duration_since(now);
    if remaining.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    // poll takes integer milliseconds; rounding down to zero would
    // busy-spin near the absolute deadline.
    let millis = remaining.as_nanos().div_ceil(1_000_000);
    Ok(libc::c_int::try_from(millis).unwrap_or(libc::c_int::MAX))
}

fn receive_main_route_ack_until(
    socket: &Socket,
    deadline: std::time::Instant,
    sequence: u32,
    request_type: u16,
) -> MainRouteAck {
    use std::os::fd::AsRawFd;
    // Only the bounded echoed request with optional extended ACK attributes
    // is expected; reject oversized datagrams rather than parsing a prefix.
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let timeout = match main_route_ack_poll_timeout(deadline, std::time::Instant::now()) {
            Ok(millis) => millis,
            Err(error) => return MainRouteAck::Unknown(error),
        };
        let mut fd = libc::pollfd {
            fd: socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: fd points to one initialized pollfd; the socket outlives the call.
        let ready = unsafe { libc::poll(&raw mut fd, 1, timeout) };
        if ready == 0 {
            return MainRouteAck::Unknown(io::ErrorKind::TimedOut.into());
        }
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return MainRouteAck::Unknown(error);
        }
        if fd.revents & libc::POLLIN == 0 {
            return MainRouteAck::Unknown(io::Error::other("route ACK socket not readable"));
        }
        match socket.recv_from(&mut &mut buffer[..], libc::MSG_DONTWAIT | libc::MSG_TRUNC) {
            Ok((len, sender)) if len <= buffer.len() => {
                return classify_main_route_ack(&buffer[..len], sender, sequence, request_type);
            }
            Ok(_) => {
                return MainRouteAck::Unknown(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "route ACK datagram truncated",
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => return MainRouteAck::Unknown(error),
        }
    }
}

/// A blocking rtnetlink socket.
struct Netlink {
    socket: Socket,
    sequence: u32,
}

impl Netlink {
    fn open() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        socket.connect(&SocketAddr::new(0, 0))?;
        Ok(Self {
            socket,
            sequence: 0,
        })
    }

    fn dump_rules(&mut self, family: AddressFamily) -> io::Result<Vec<RuleMessage>> {
        let mut query = RuleMessage::default();
        query.header.family = family;
        Ok(self
            .request(RouteNetlinkMessage::GetRule(query), NLM_F_DUMP)?
            .into_iter()
            .filter_map(|msg| match msg {
                RouteNetlinkMessage::NewRule(rule) => Some(rule),
                _ => None,
            })
            .collect())
    }

    /// Delete the rules [`is_ours`] recognises, in both families.
    fn purge_rules(&mut self) -> io::Result<()> {
        for family in [AddressFamily::Inet, AddressFamily::Inet6] {
            let stale: Vec<RuleMessage> = self
                .dump_rules(family)?
                .into_iter()
                .filter(is_ours)
                .collect();
            for rule in stale {
                debug!("tun auto-route: removing a stale policy rule: {rule:?}");
                self.request(RouteNetlinkMessage::DelRule(rule), NLM_F_ACK)?;
            }
        }
        Ok(())
    }

    /// Whether the installed IPv4 `not dport 53` rule kept its selector.
    fn port_selector_kept(&mut self) -> io::Result<bool> {
        Ok(self.dump_rules(AddressFamily::Inet)?.iter().any(|rule| {
            rule.attributes.contains(&RuleAttribute::Priority(PRIORITY))
                && rule
                    .attributes
                    .iter()
                    .any(|a| matches!(a, RuleAttribute::DestinationPortRange(_)))
        }))
    }

    /// Send one request and collect its reply: the messages of a dump, or
    /// nothing for an acknowledged change.
    fn request(
        &mut self,
        payload: RouteNetlinkMessage,
        flags: u16,
    ) -> io::Result<Vec<RouteNetlinkMessage>> {
        self.request_until(payload, flags, None)
    }

    fn request_until(
        &mut self,
        payload: RouteNetlinkMessage,
        flags: u16,
        deadline: Option<std::time::Instant>,
    ) -> io::Result<Vec<RouteNetlinkMessage>> {
        self.sequence += 1;
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | flags;
        header.sequence_number = self.sequence;
        let mut packet = NetlinkMessage::new(header, NetlinkPayload::from(payload));
        packet.finalize();
        let mut buf = vec![0; packet.header.length as usize];
        packet.serialize(&mut buf);
        let send_flags = if deadline.is_some() {
            libc::MSG_DONTWAIT
        } else {
            0
        };
        self.socket.send(&buf, send_flags)?;

        let mut replies = Vec::new();
        // The kernel sizes a dump's messages to at most 32 KiB.
        let mut buf = vec![0; 64 * 1024];
        loop {
            let len = if let Some(deadline) = deadline {
                use std::os::fd::AsRawFd;
                loop {
                    let millis = deadline
                        .saturating_duration_since(std::time::Instant::now())
                        .as_millis();
                    if millis == 0 {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    let mut fd = libc::pollfd {
                        fd: self.socket.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    // SAFETY: fd points to one initialized pollfd.
                    let ready = unsafe { libc::poll(&raw mut fd, 1, millis as libc::c_int) };
                    if ready < 0 {
                        let error = io::Error::last_os_error();
                        if error.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(error);
                    }
                    if ready == 0 {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    match self
                        .socket
                        .recv(&mut &mut buf[..], libc::MSG_DONTWAIT | libc::MSG_TRUNC)
                    {
                        Ok(len) => break bounded_dump_datagram_len(len, buf.len())?,
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                            ) => {}
                        Err(error) => return Err(error),
                    }
                }
            } else {
                self.socket.recv(&mut &mut buf[..], 0)?
            };
            let mut offset = 0;
            while offset < len {
                let msg = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&buf[offset..len])
                    .map_err(|e| io::Error::other(format!("netlink: {e}")))?;
                let msg_len = msg.header.length as usize;
                if msg_len == 0 {
                    break;
                }
                // Netlink messages are 4-byte aligned.
                offset += (msg_len + 3) & !3;
                let matching_sequence = msg.header.sequence_number == self.sequence;
                if deadline.is_some() {
                    validate_route_dump_message(msg.header.flags, &msg.payload, matching_sequence)?;
                }
                if !matching_sequence {
                    continue;
                }
                match msg.payload {
                    NetlinkPayload::Done(_) => return Ok(replies),
                    NetlinkPayload::Error(e) => {
                        // A successful ACK is not the end of a multipart dump.
                        if deadline.is_some() && e.code.is_none() {
                            continue;
                        }
                        return match e.code {
                            None => Ok(replies),
                            Some(_) => Err(e.to_io()),
                        };
                    }
                    NetlinkPayload::InnerMessage(msg) => replies.push(msg),
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn policy_open_failure_is_untouched_but_inflight_failure_is_unconfirmed() {
        use super::super::linux_cleanup::{host_cleanup, LinuxHostCleanup, OwnedRelease};
        let mut calls = 0;
        let untouched = setup_with_socket(
            || Err::<(), _>(io::ErrorKind::PermissionDenied.into()),
            |()| {
                calls += 1;
                Ok(())
            },
        );
        let Err(error) = untouched else {
            panic!("socket open rejection must fail setup");
        };
        assert_eq!(calls, 0);
        let (error, mut state) = PolicySetup::from_error(error);
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            host_cleanup(
                &OwnedRelease::NotAcquired,
                &state.release(),
                &OwnedRelease::NotAcquired
            ),
            LinuxHostCleanup::Released
        );

        let ambiguous = setup_with_socket(
            || Ok(()),
            |()| {
                calls += 1;
                Err::<(), _>(io::ErrorKind::TimedOut.into())
            },
        );
        let Err(error) = ambiguous else {
            panic!("lost apply acknowledgment must fail setup");
        };
        assert_eq!(calls, 1);
        let (error, mut state) = PolicySetup::from_error(error);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            host_cleanup(
                &OwnedRelease::NotAcquired,
                &state.release(),
                &OwnedRelease::NotAcquired
            ),
            LinuxHostCleanup::Unconfirmed
        );
    }

    #[test]
    fn main_route_ack_budget_rounds_without_extending_after_retry() {
        use std::time::{Duration, Instant};
        let begin = Instant::now();
        let deadline = begin + MAIN_ROUTE_ACK_BUDGET;
        assert_eq!(main_route_ack_poll_timeout(deadline, begin).unwrap(), 2000);
        let retry = begin + Duration::from_millis(1250);
        assert_eq!(main_route_ack_poll_timeout(deadline, retry).unwrap(), 750);
        let last = deadline - Duration::from_micros(1);
        assert_eq!(main_route_ack_poll_timeout(deadline, last).unwrap(), 1);
        assert_eq!(
            main_route_ack_poll_timeout(deadline, deadline)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn main_route_ack_requires_matching_kernel_reply_and_preserves_errno() {
        use netlink_packet_core::ErrorMessage;
        use std::num::NonZeroI32;
        fn ack(sequence: u32, code: i32) -> Vec<u8> {
            let mut header = NetlinkHeader::default();
            header.sequence_number = sequence;
            let mut error = ErrorMessage::default();
            error.code = NonZeroI32::new(-code);
            error.header = vec![0; 16];
            error.header[4..6].copy_from_slice(&24_u16.to_ne_bytes());
            error.header[8..12].copy_from_slice(&sequence.to_ne_bytes());
            let mut packet =
                NetlinkMessage::<RouteNetlinkMessage>::new(header, NetlinkPayload::Error(error));
            packet.finalize();
            let mut bytes = vec![0; packet.header.length as usize];
            packet.serialize(&mut bytes);
            bytes
        }
        let kernel = SocketAddr::new(0, 0);
        assert!(matches!(
            classify_main_route_ack(&ack(1, 0), kernel, 1, 24),
            MainRouteAck::Accepted
        ));
        for errno in [libc::EEXIST, libc::ENETUNREACH, libc::EPERM] {
            let MainRouteAck::Rejected(error) =
                classify_main_route_ack(&ack(1, errno), kernel, 1, 24)
            else {
                panic!("matched kernel rejection was not recognized");
            };
            assert_eq!(error.raw_os_error(), Some(errno));
        }
        for (data, origin) in [
            (ack(2, 0), kernel),
            (ack(1, 0), SocketAddr::new(123, 0)),
            (ack(1, 0)[..10].to_vec(), kernel),
            (ack(1, -5), kernel),
            (
                {
                    let mut wrong_request = ack(1, 0);
                    wrong_request[24..26].copy_from_slice(&25_u16.to_ne_bytes());
                    wrong_request
                },
                kernel,
            ),
            (Vec::new(), kernel),
        ] {
            assert!(matches!(
                classify_main_route_ack(&data, origin, 1, 24),
                MainRouteAck::Unknown(_)
            ));
        }
    }

    fn main_default(family: AddressFamily, index: u32, metric: u32) -> RouteMessage {
        let mut route = default_route(family == AddressFamily::Inet6, index);
        route.header.table = RT_TABLE_MAIN;
        route
            .attributes
            .retain(|attr| !matches!(attr, RouteAttribute::Table(_)));
        route.attributes.push(RouteAttribute::Priority(metric));
        route
    }

    fn fixture_name(index: u32) -> Option<String> {
        (index != 0).then(|| format!("uplink{index}"))
    }

    #[test]
    fn main_default_excludes_other_tables_and_ineligible_defaults() {
        for family in [AddressFamily::Inet, AddressFamily::Inet6] {
            let valid = main_default(family, 7, 600);
            let mut wrong_table = main_default(family, 8, 0);
            wrong_table.attributes.push(RouteAttribute::Table(TABLE));
            let mut split = main_default(family, 8, 0);
            split.header.destination_prefix_length = 1;
            let mut sourced = main_default(family, 8, 0);
            sourced.header.source_prefix_length = 1;
            let mut reject = main_default(family, 8, 0);
            reject.header.kind = RouteType::Unreachable;
            let mut throw = main_default(family, 8, 0);
            throw.header.kind = RouteType::Throw;
            let mut dead = main_default(family, 8, 0);
            dead.header.flags.insert(RouteFlags::Dead);
            let mut linkdown = main_default(family, 8, 0);
            linkdown.header.flags.insert(RouteFlags::Linkdown);
            let mut no_oif = main_default(family, 8, 0);
            no_oif
                .attributes
                .retain(|attr| !matches!(attr, RouteAttribute::Oif(_)));
            let invalid = [
                &wrong_table,
                &split,
                &sourced,
                &reject,
                &throw,
                &dead,
                &linkdown,
                &no_oif,
            ];
            assert_eq!(
                select_main_default(family, invalid, fixture_name).unwrap(),
                None
            );
            assert_eq!(
                select_main_default(family, invalid.into_iter().chain([&valid]), fixture_name)
                    .unwrap()
                    .unwrap()
                    .ifindex,
                7,
            );
        }
    }

    #[test]
    fn main_default_picks_best_live_interface_and_keeps_tie_order() {
        let family = AddressFamily::Inet;
        let gone = main_default(family, 5, 10);
        let wired = main_default(family, 7, 100);
        let tie = main_default(family, 8, 100);
        let wireless = main_default(family, 9, 600);
        for rows in [
            [&gone, &wired, &tie, &wireless],
            [&wireless, &gone, &wired, &tie],
        ] {
            let route = select_main_default(family, rows, |index| {
                (index != 5).then(|| format!("uplink{index}"))
            })
            .unwrap()
            .unwrap();
            assert_eq!(route.ifindex, 7);
        }
        assert_eq!(
            select_main_default(family, [&tie, &wired], fixture_name)
                .unwrap()
                .unwrap()
                .ifindex,
            8
        );
    }

    #[test]
    fn main_default_ignores_routes_for_specific_traffic_classes() {
        let family = AddressFamily::Inet;
        let ordinary = main_default(family, 7, 300);
        let mut traffic_class = main_default(family, 8, 10);
        traffic_class.header.tos = 0x10;

        assert_eq!(
            select_main_default(family, [&traffic_class], fixture_name).unwrap(),
            None
        );
        assert_eq!(
            select_main_default(family, [&traffic_class, &ordinary], fixture_name)
                .unwrap()
                .unwrap()
                .ifindex,
            7
        );
    }

    #[test]
    fn prefers_ipv4_and_falls_back_only_on_absence() {
        let ipv4 = main_default(AddressFamily::Inet, 7, 200);
        let ipv6 = main_default(AddressFamily::Inet6, 8, 10);
        assert_eq!(
            prefer_ipv4(|family| {
                assert_eq!(family, AddressFamily::Inet);
                select_main_default(family, [&ipv4], fixture_name)
            })
            .unwrap()
            .unwrap()
            .ifindex,
            7
        );
        assert_eq!(
            prefer_ipv4(|family| select_main_default(family, [&ipv6], fixture_name))
                .unwrap()
                .unwrap()
                .ifindex,
            8
        );
        assert!(
            prefer_ipv4::<super::super::route::LinuxDefaultRoute>(|family| {
                assert_eq!(family, AddressFamily::Inet);
                Err(io::ErrorKind::Interrupted.into())
            })
            .is_err()
        );
    }

    #[test]
    fn main_default_does_not_guess_ambiguous_best_egress() {
        let family = AddressFamily::Inet;
        let normal = main_default(family, 7, 100);
        for attr in [
            RouteAttribute::MultiPath(Vec::new()),
            RouteAttribute::NhId(4),
        ] {
            let mut ambiguous = main_default(family, 8, 100);
            ambiguous
                .attributes
                .retain(|attr| !matches!(attr, RouteAttribute::Oif(_)));
            ambiguous.attributes.push(attr);
            let err = select_main_default(family, [&normal, &ambiguous], fixture_name).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
            assert!(err.to_string().contains("tun.outbound-interface"));
            ambiguous
                .attributes
                .retain(|attr| !matches!(attr, RouteAttribute::Priority(_)));
            ambiguous.attributes.push(RouteAttribute::Priority(200));
            assert_eq!(
                select_main_default(family, [&ambiguous, &normal], fixture_name)
                    .unwrap()
                    .unwrap()
                    .ifindex,
                7
            );
        }
    }

    #[test]
    fn main_default_accepts_nexthop_id_with_resolved_direct_interface() {
        let family = AddressFamily::Inet6;
        let mut route = main_default(family, 7, 100);
        route.attributes.push(RouteAttribute::NhId(4));
        assert_eq!(
            select_main_default(family, [&route], fixture_name)
                .unwrap()
                .unwrap()
                .ifindex,
            7,
        );
    }

    #[test]
    fn bounded_route_dump_rejects_a_truncated_datagram_before_parsing() {
        assert_eq!(bounded_dump_datagram_len(4096, 4096).unwrap(), 4096);
        assert_eq!(
            bounded_dump_datagram_len(4097, 4096).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn bounded_route_dump_rejects_incomplete_results() {
        let mut done = netlink_packet_core::DoneMessage::default();
        assert!(validate_route_dump_message(0, &NetlinkPayload::Done(done.clone()), true).is_ok());
        let route =
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(default_route(true, 7)));
        assert_eq!(
            validate_route_dump_message(NLM_F_DUMP_INTR, &route, true)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert!(validate_route_dump_message(NLM_F_DUMP_INTR, &route, false).is_ok());
        done.code = -libc::EINTR;
        assert!(validate_route_dump_message(0, &NetlinkPayload::Done(done), true).is_err());
        assert!(
            validate_route_dump_message(0, &NetlinkPayload::Overrun(Vec::new()), false).is_err()
        );
    }

    #[test]
    fn destination_bypass_precedes_dns_and_has_an_owned_target() {
        let nets = [
            "192.0.2.0/24".parse().unwrap(),
            "2001:db8::/48".parse().unwrap(),
        ];
        let mut plan = rules(v4(), Some(v6()));
        add_exclusions(&mut plan, &nets, true);
        for net in nets {
            let rule = plan
                .iter()
                .find(|r| r.selector == Selector::Destination(net))
                .unwrap();
            let msg = rule.message();
            assert!(is_ours(&msg));
            assert!(rule.priority < PRIORITY);
            assert_eq!(msg.header.dst_len, net.prefix_len());
            assert!(msg
                .attributes
                .contains(&RuleAttribute::Destination(net.network())));
            assert!(msg.attributes.contains(&RuleAttribute::Goto(NOP)));
            assert!(plan
                .iter()
                .any(|r| r.v6 == rule.v6 && r.action == Action::Nop && r.priority == NOP));
        }
    }

    fn v4() -> Ipv4Net {
        "198.18.0.1/30".parse().unwrap()
    }

    fn v6() -> Ipv6Net {
        "fdfe:dcba:9876::1/126".parse().unwrap()
    }

    fn source(msg: &RuleMessage) -> Option<(IpAddr, u8)> {
        msg.attributes.iter().find_map(|a| match a {
            RuleAttribute::Source(ip) => Some((*ip, msg.header.src_len)),
            _ => None,
        })
    }

    /// Each rule has a priority of its own (the kernel's duplicate check
    /// ignores a missing source), inside the block `is_ours` purges.
    #[test]
    fn every_rule_has_its_own_priority_in_the_block() {
        let rules = rules(v4(), Some(v6()));
        for v6 in [false, true] {
            let mut priorities: Vec<u32> = rules
                .iter()
                .filter(|r| r.v6 == v6)
                .map(|r| r.priority)
                .collect();
            let count = priorities.len();
            priorities.dedup();
            assert_eq!(priorities.len(), count, "v6={v6}: {rules:?}");
            assert!(priorities.iter().all(|p| (PRIORITY..=NOP).contains(p)));
        }
        assert_eq!(rules.iter().filter(|r| !r.v6).count(), 3);
        assert_eq!(rules.iter().filter(|r| r.v6).count(), 6);
        // No inet6-address: IPv4 only.
        assert!(super::rules(v4(), None).iter().all(|r| !r.v6));
    }

    /// The device subnet rule names the network, not the host address, and
    /// the unbound IPv4 lookup is `from 0.0.0.0/32`.
    #[test]
    fn source_rules_name_networks() {
        let sources: Vec<_> = rules(v4(), Some(v6()))
            .iter()
            .filter_map(|r| source(&r.message()))
            .collect();
        let expect = |net: &str| {
            let net: IpNet = net.parse().unwrap();
            (net.network(), net.prefix_len())
        };
        assert_eq!(
            sources,
            [
                expect("198.18.0.0/30"),
                expect("0.0.0.0/32"),
                expect("fdfe:dcba:9876::/126"),
                expect("::/1"),
                expect("8000::/1"),
            ]
        );
    }

    /// Rules carry the table id the kernel needs: ours (above 255) in
    /// FRA_TABLE, main in the header with the default suppressed.
    #[test]
    fn rule_messages_encode_the_actions() {
        let msgs: Vec<RuleMessage> = rules(v4(), Some(v6())).iter().map(Rule::message).collect();
        let not_dns = &msgs[0];
        assert_eq!(not_dns.header.action, RuleAction::ToTable);
        assert_eq!(not_dns.header.table, RT_TABLE_MAIN);
        assert!(not_dns.header.flags.contains(RuleFlags::Invert));
        assert!(not_dns
            .attributes
            .contains(&RuleAttribute::SuppressPrefixLen(0)));
        assert!(not_dns
            .attributes
            .contains(&RuleAttribute::DestinationPortRange(RulePortRange {
                start: 53,
                end: 53
            })));

        let device = &msgs[1];
        assert_eq!(device.header.action, RuleAction::ToTable);
        assert_eq!(device.header.table, 0);
        assert!(device.attributes.contains(&RuleAttribute::Table(TABLE)));
        assert!(device
            .attributes
            .contains(&RuleAttribute::Iifname("lo".into())));

        let skip = msgs
            .iter()
            .find(|m| m.header.action == RuleAction::Goto)
            .unwrap();
        assert!(skip.attributes.contains(&RuleAttribute::Goto(NOP)));
        assert!(msgs.iter().any(|m| m.header.action == RuleAction::Nop
            && m.attributes.contains(&RuleAttribute::Priority(NOP))));
    }

    /// Everything we install is recognised as ours for the purge; a
    /// foreign rule sharing the block, or ours outside it, is not.
    #[test]
    fn purge_recognises_only_our_rules() {
        for rule in rules(v4(), Some(v6())) {
            assert!(is_ours(&rule.message()), "{rule:?}");
        }
        let mut foreign = RuleMessage::default();
        foreign.header.action = RuleAction::ToTable;
        foreign.header.table = 100;
        foreign
            .attributes
            .push(RuleAttribute::Priority(PRIORITY + 1));
        assert!(!is_ours(&foreign));
        // Plain `lookup main` (no suppression) at our priority: not ours.
        let mut main = foreign.clone();
        main.header.table = RT_TABLE_MAIN;
        assert!(!is_ours(&main));
        // Our table, but outside the block.
        let mut elsewhere = RuleMessage::default();
        elsewhere.header.action = RuleAction::ToTable;
        elsewhere.attributes.push(RuleAttribute::Table(TABLE));
        elsewhere
            .attributes
            .push(RuleAttribute::Priority(PRIORITY - 1));
        assert!(!is_ours(&elsewhere));
    }

    #[test]
    fn default_routes_go_in_our_table() {
        for v6 in [false, true] {
            let route = default_route(v6, 7);
            assert_eq!(route.header.address_family, family(v6));
            assert_eq!(route.header.destination_prefix_length, 0);
            assert!(route.attributes.contains(&RouteAttribute::Table(TABLE)));
            assert!(route.attributes.contains(&RouteAttribute::Oif(7)));
        }
    }
}
