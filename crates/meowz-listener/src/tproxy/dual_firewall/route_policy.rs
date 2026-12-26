//! rtnetlink policy-routing rules and `local` default routes for TPROXY delivery.
//!
//! Uses `netlink-packet-core` 0.9, `netlink-packet-route` 0.33, and `netlink-sys` 0.8
//! (matching `tun/policy_route.rs`).

use std::io;

use netlink_packet_core::{
    NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP,
    NLM_F_DUMP_INTR, NLM_F_EXCL, NLM_F_REQUEST,
};
use netlink_packet_route::route::RoutePreference;
use netlink_packet_route::route::{
    RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};

const fn family(v6: bool) -> AddressFamily {
    if v6 {
        AddressFamily::Inet6
    } else {
        AddressFamily::Inet
    }
}

fn lo_ifindex() -> io::Result<u32> {
    // SAFETY: `c"lo"` is a valid NUL-terminated C string literal.
    let idx = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    if idx == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "interface 'lo' not found (if_nametoindex returned 0)",
        ));
    }
    Ok(idx)
}

fn build_rule_message(
    v6: bool,
    priority: u32,
    intercept_val: u32,
    intercept_mask: u32,
    table_id: u32,
) -> RuleMessage {
    let mut msg = RuleMessage::default();
    msg.header.family = family(v6);
    // Keep `header.table` as RT_TABLE_UNSPEC (0) and store the full u32 in FRA_TABLE.
    msg.header.action = RuleAction::ToTable;
    msg.attributes.push(RuleAttribute::Priority(priority));
    msg.attributes.push(RuleAttribute::FwMark(intercept_val));
    msg.attributes.push(RuleAttribute::FwMask(intercept_mask));
    msg.attributes.push(RuleAttribute::Table(table_id));
    msg
}

fn build_local_default_route(v6: bool, table_id: u32, lo_idx: u32) -> RouteMessage {
    let mut msg = RouteMessage::default();
    msg.header.address_family = family(v6);

    // IPv4 `local 0.0.0.0/0 dev lo` uses RT_SCOPE_HOST; IPv6 uses RT_SCOPE_UNIVERSE.
    msg.header.scope = if v6 {
        RouteScope::Universe
    } else {
        RouteScope::Host
    };
    msg.header.kind = RouteType::Local;
    msg.attributes.push(RouteAttribute::Table(table_id));
    msg.attributes.push(RouteAttribute::Oif(lo_idx));
    msg
}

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
}
trait Transport {
    fn request(
        &mut self,
        payload: RouteNetlinkMessage,
        flags: u16,
    ) -> io::Result<Vec<RouteNetlinkMessage>>;
}

impl Transport for Netlink {
    fn request(
        &mut self,
        payload: RouteNetlinkMessage,
        flags: u16,
    ) -> io::Result<Vec<RouteNetlinkMessage>> {
        let dump = flags & NLM_F_DUMP == NLM_F_DUMP;

        self.sequence = self.sequence.wrapping_add(1);
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | flags;
        header.sequence_number = self.sequence;
        let mut packet = NetlinkMessage::new(header, NetlinkPayload::from(payload));
        packet.finalize();
        let mut buf = vec![0; packet.header.length as usize];
        packet.serialize(&mut buf);
        self.socket.send(&buf, 0)?;

        // Keep a negative ACK distinct from a lost ACK. A receive or
        // decode error after a successful send cannot prove rejection.
        match self.reply(dump) {
            Ok(reply) => reply,
            Err(e) if flags & NLM_F_CREATE != 0 => Err(super::unconfirmed(e)),
            Err(e) => Err(e),
        }
    }
}

impl Netlink {
    fn reply(&self, dump: bool) -> io::Result<io::Result<Vec<RouteNetlinkMessage>>> {
        let mut rows = Vec::new();
        loop {
            let (recv_buf, sender) = match self.socket.recv_from_full() {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                reply => reply?,
            };
            if sender.port_number() != 0 {
                continue;
            }
            let len = recv_buf.len();
            let mut offset = 0;
            while offset < len {
                let msg =
                    NetlinkMessage::<RouteNetlinkMessage>::deserialize(&recv_buf[offset..len])
                        .map_err(|e| io::Error::other(format!("netlink: {e}")))?;
                let msg_len = msg.header.length as usize;
                if msg_len < 16 || offset + msg_len > len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated netlink reply message",
                    ));
                }
                offset += (msg_len + 3) & !3;
                if msg.header.sequence_number != self.sequence {
                    continue;
                }
                if msg.header.flags & NLM_F_DUMP_INTR != 0 {
                    return Err(io::Error::other("interrupted netlink dump"));
                }
                match msg.payload {
                    NetlinkPayload::InnerMessage(row) if dump => rows.push(row),
                    NetlinkPayload::Done(done) if dump && done.code == 0 => return Ok(Ok(rows)),
                    NetlinkPayload::Done(_) | NetlinkPayload::Overrun(_) => {
                        return Err(io::Error::other("incomplete netlink reply"))
                    }
                    NetlinkPayload::Error(e) => {
                        return match e.code {
                            None if !dump => Ok(Ok(rows)),
                            None => Err(io::Error::other("missing dump completion")),
                            Some(_) => Ok(Err(e.to_io())),
                        };
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Read-only check verifying that `lo` exists and the kernel supports policy-routing
/// rule queries for the requested family (`RTM_GETRULE` dump fails with
/// `EAFNOSUPPORT`/`EOPNOTSUPP` when `CONFIG_IPV6_MULTIPLE_TABLES=n`).
///
/// This probe does not mutate any live routing table or rule.
pub(super) fn probe_family_policy_routing(v6: bool) -> io::Result<()> {
    let _ = lo_ifindex()?;
    let mut nl = Netlink::open()?;
    let mut query = RuleMessage::default();
    query.header.family = family(v6);
    let dump = nl.request(RouteNetlinkMessage::GetRule(query), NLM_F_DUMP)?;
    require_protocol(&dump, v6)
}

fn require_protocol(dump: &[RouteNetlinkMessage], v6: bool) -> io::Result<()> {
    if dump.iter().any(|m|matches!(m,RouteNetlinkMessage::NewRule(r)
        if r.header.family==family(v6) && r.attributes.iter().any(|a|matches!(a,RuleAttribute::Protocol(_))))) {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::Unsupported,"cannot verify FRA_PROTOCOL support"))
    }
}

// The bits are ACK receipts, not a desired state. A successful dump alone
// (even a byte-for-byte match) never adds an object to this set.
const ROUTE: u8 = 1;
const RULE: u8 = 2;
// Never treat a lost ACK as a receipt. Keep dependencies until an
// independent dump confirms the unacknowledged object is absent.
const UNKNOWN: u8 = 4;
const CREATE: u16 = NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RoutePolicyGuard {
    pub(super) table: u32,
    pub(super) priority: u32,
    pub(super) mark: (u32, u32),
    pub(super) lo: u32,
    pub(super) nonce: u32,
    pub(super) owned: [u8; 2],
}

fn conflict(v6: bool, what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "{} TPROXY {what} occupied or ownership changed",
            if v6 { "IPv6" } else { "IPv4" }
        ),
    )
}

fn same_attributes<T: Eq>(a: &[T], b: &[T]) -> bool {
    a.len() == b.len() && b.iter().all(|item| a.contains(item))
}

fn route_table(r: &RouteMessage) -> u32 {
    r.attributes
        .iter()
        .find_map(|a| match a {
            RouteAttribute::Table(id) => Some(*id),
            _ => None,
        })
        .unwrap_or(r.header.table.into())
}

fn rule_table(r: &RuleMessage) -> u32 {
    r.attributes
        .iter()
        .find_map(|a| match a {
            RuleAttribute::Table(id) => Some(*id),
            _ => None,
        })
        .unwrap_or(r.header.table.into())
}

// Compare the full selector, not just fields accepted by DEL (which can
// behave like wildcards). Allow only the kernel's dump-only defaults.
fn same_route(mut found: RouteMessage, expected: &RouteMessage) -> bool {
    let table = route_table(&found);
    found.header.table = 0;
    found.attributes.retain(|a| {
        !matches!(a,
        RouteAttribute::CacheInfo(info) if info.expires == 0 && info.error == 0)
    });
    if found.header.address_family == AddressFamily::Inet6 {
        found
            .attributes
            .retain(|a| !matches!(a, RouteAttribute::Preference(RoutePreference::Medium)));
    }
    if !found
        .attributes
        .iter()
        .any(|a| matches!(a, RouteAttribute::Table(_)))
    {
        found.attributes.push(RouteAttribute::Table(table));
    }
    found.header == expected.header && same_attributes(&found.attributes, &expected.attributes)
}

fn same_rule(mut found: RuleMessage, expected: &RuleMessage) -> bool {
    let table = rule_table(&found);
    found.header.table = 0;
    found
        .attributes
        .retain(|a| !matches!(a, RuleAttribute::SuppressPrefixLen(u32::MAX)));
    if !found
        .attributes
        .iter()
        .any(|a| matches!(a, RuleAttribute::Table(_)))
    {
        found.attributes.push(RuleAttribute::Table(table));
    }
    found.header == expected.header && same_attributes(&found.attributes, &expected.attributes)
}

impl RoutePolicyGuard {
    pub(super) fn new(plan: &super::TproxyFirewallPlan) -> io::Result<Self> {
        Ok(Self {
            table: plan.route_table,
            priority: plan.route_rule_priority,
            mark: plan.intercept_mark,
            lo: lo_ifindex()?,
            nonce: super::random_id()?,
            owned: [0; 2],
        })
    }

    // The per-install metric distinguishes generations. Protocol also narrows
    // the kernel's delete selector. Neither field alone authorizes deletion.
    fn protocol(&self) -> RouteProtocol {
        RouteProtocol::Other(193 + (self.nonce % 60) as u8)
    }

    fn route(&self, v6: bool) -> RouteMessage {
        let mut r = build_local_default_route(v6, self.table, self.lo);
        r.header.protocol = self.protocol();
        r.attributes.push(RouteAttribute::Priority(self.nonce));
        r
    }

    fn rule(&self, v6: bool) -> RuleMessage {
        let mut r = build_rule_message(v6, self.priority, self.mark.0, self.mark.1, self.table);
        r.attributes.push(RuleAttribute::Protocol(self.protocol()));
        r
    }

    fn routes(&self, nl: &mut impl Transport, v6: bool) -> io::Result<Vec<RouteMessage>> {
        let mut query = RouteMessage::default();
        query.header.address_family = family(v6);
        let dump = nl.request(RouteNetlinkMessage::GetRoute(query), NLM_F_DUMP)?;
        Ok(dump
            .into_iter()
            .filter_map(|msg| match msg {
                RouteNetlinkMessage::NewRoute(r)
                    if r.header.address_family == family(v6) && route_table(&r) == self.table =>
                {
                    Some(r)
                }
                _ => None,
            })
            .collect())
    }

    fn rules(&self, nl: &mut impl Transport, v6: bool) -> io::Result<Vec<RuleMessage>> {
        let mut query = RuleMessage::default();
        query.header.family = family(v6);
        let dump = nl.request(RouteNetlinkMessage::GetRule(query), NLM_F_DUMP)?;
        require_protocol(&dump, v6)?;
        let mut rules = Vec::new();
        for msg in dump {
            if let RouteNetlinkMessage::NewRule(r) = msg {
                if r.header.family != family(v6) {
                    continue;
                }
                if rule_table(&r) == self.table
                    || r.attributes
                        .contains(&RuleAttribute::Priority(self.priority))
                {
                    rules.push(r);
                }
            }
        }
        Ok(rules)
    }

    pub(super) fn install(
        &mut self,
        want: [bool; 2],
        checkpoint: impl FnMut(Option<&Self>) -> io::Result<()>,
    ) -> io::Result<()> {
        self.install_on(&mut Netlink::open()?, want, checkpoint)
    }

    fn install_on(
        &mut self,
        nl: &mut impl Transport,
        want: [bool; 2],
        mut checkpoint: impl FnMut(Option<&Self>) -> io::Result<()>,
    ) -> io::Result<()> {
        for (i, enabled) in want.into_iter().enumerate() {
            if !enabled {
                continue;
            }
            let v6 = i == 1;
            if !self.routes(nl, v6)?.is_empty() {
                return Err(conflict(v6, "routing table"));
            }
            if !self.rules(nl, v6)?.is_empty() {
                return Err(conflict(v6, "policy rule"));
            }
        }
        for (i, enabled) in want.into_iter().enumerate() {
            if !enabled {
                continue;
            }
            let v6 = i == 1;
            checkpoint(None)?;
            if let Err(e) = nl.request(RouteNetlinkMessage::NewRoute(self.route(v6)), CREATE) {
                if super::is_unconfirmed(&e) {
                    self.owned[i] |= UNKNOWN;
                }
                return Err(e);
            }
            self.owned[i] |= ROUTE;
            checkpoint(Some(self))?;
            self.check_route(nl, v6)?;
            checkpoint(None)?;
            if let Err(e) = nl.request(RouteNetlinkMessage::NewRule(self.rule(v6)), CREATE) {
                if super::is_unconfirmed(&e) {
                    self.owned[i] |= UNKNOWN;
                }
                return Err(e);
            }
            self.owned[i] |= RULE;
            checkpoint(Some(self))?;
        }
        self.verify_on(nl)
    }

    fn check_route(&self, nl: &mut impl Transport, v6: bool) -> io::Result<()> {
        let mut routes = self.routes(nl, v6)?;
        if routes.len() != 1 || !same_route(routes.remove(0), &self.route(v6)) {
            return Err(conflict(v6, "local route"));
        }
        Ok(())
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        self.verify_on(&mut Netlink::open()?)
    }

    fn verify_on(&self, nl: &mut impl Transport) -> io::Result<()> {
        for (i, &bits) in self.owned.iter().enumerate() {
            if bits == 0 {
                continue;
            }
            let v6 = i == 1;
            self.check_route(nl, v6)?;
            let mut rules = self.rules(nl, v6)?;
            if bits != ROUTE | RULE
                || rules.len() != 1
                || !same_rule(rules.remove(0), &self.rule(v6))
            {
                return Err(conflict(v6, "policy rule"));
            }
        }
        Ok(())
    }

    pub(super) fn release(&mut self) -> io::Result<()> {
        if self.is_torn_down() {
            return Ok(());
        }
        self.release_on(&mut Netlink::open()?)
    }

    fn owned_route_present(&self, nl: &mut impl Transport, v6: bool) -> io::Result<bool> {
        let mut routes = self.routes(nl, v6)?;
        if routes.is_empty() {
            return Ok(false);
        }
        // EXCL is scoped to a metric. A concurrent writer may have
        // created a different metric between preflight and our ACK.
        routes.retain(|r| r.attributes.contains(&RouteAttribute::Priority(self.nonce)));
        if routes.len() != 1 || !same_route(routes.remove(0), &self.route(v6)) {
            return Err(conflict(v6, "local route"));
        }
        Ok(true)
    }

    fn release_family(&mut self, nl: &mut impl Transport, i: usize) -> io::Result<()> {
        let v6 = i == 1;
        if self.owned[i] == 0 {
            return Ok(());
        }
        if self.owned[i] & UNKNOWN != 0 {
            if self.owned[i] & ROUTE == 0 {
                if !self.routes(nl, v6)?.is_empty() {
                    return Err(conflict(v6, "unconfirmed route"));
                }
                self.owned[i] = 0;
                return Ok(());
            }
            if !self.rules(nl, v6)?.is_empty() {
                return Err(conflict(v6, "unconfirmed rule"));
            }
            self.owned[i] &= !UNKNOWN;
        }
        let present = self.owned_route_present(nl, v6)?;
        if self.owned[i] & RULE != 0 {
            let mut rules = self.rules(nl, v6)?;
            if !rules.is_empty() {
                if !present || rules.len() != 1 || !same_rule(rules.remove(0), &self.rule(v6)) {
                    return Err(conflict(v6, "policy rule"));
                }
                delete(nl, RouteNetlinkMessage::DelRule(self.rule(v6)))?;
            }
            self.owned[i] &= !RULE;
        }
        // A replacement may have arrived during the rule ACK.
        if present && self.owned_route_present(nl, v6)? {
            delete(nl, RouteNetlinkMessage::DelRoute(self.route(v6)))?;
        }
        self.owned[i] = 0;
        Ok(())
    }

    fn release_on(&mut self, nl: &mut impl Transport) -> io::Result<()> {
        let mut error = None;
        for i in [1, 0] {
            if let Err(e) = self.release_family(nl, i) {
                error.get_or_insert(e);
            }
        }
        error.map_or(Ok(()), Err)
    }

    pub(super) fn awaiting_ack(&self) -> bool {
        self.owned.iter().any(|bits| bits & UNKNOWN != 0)
    }

    pub(super) fn is_torn_down(&self) -> bool {
        self.owned == [0; 2]
    }
}

fn delete(nl: &mut impl Transport, msg: RouteNetlinkMessage) -> io::Result<()> {
    match nl.request(msg, NLM_F_ACK) {
        Ok(_) => Ok(()),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests;
