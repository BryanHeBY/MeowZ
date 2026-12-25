//! rtnetlink policy-routing rules and `local` default routes for TPROXY delivery.
//!
//! Uses `netlink-packet-core` 0.9, `netlink-packet-route` 0.33, and `netlink-sys` 0.8
//! (matching `tun/policy_route.rs`).

use std::io;

#[cfg(any(target_os = "linux", target_os = "android"))]
use netlink_packet_core::{
    NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL,
    NLM_F_REPLACE, NLM_F_REQUEST,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use netlink_packet_route::route::{
    RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
#[cfg(any(target_os = "linux", target_os = "android"))]
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
#[cfg(any(target_os = "linux", target_os = "android"))]
use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};
#[cfg(any(target_os = "linux", target_os = "android"))]
use tracing::{debug, warn};

#[cfg(any(target_os = "linux", target_os = "android"))]
const fn family(v6: bool) -> AddressFamily {
    if v6 {
        AddressFamily::Inet6
    } else {
        AddressFamily::Inet
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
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

#[cfg(any(target_os = "linux", target_os = "android"))]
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

#[cfg(any(target_os = "linux", target_os = "android"))]
fn build_local_default_route(v6: bool, table_id: u32, lo_idx: u32) -> RouteMessage {
    let mut msg = RouteMessage::default();
    msg.header.address_family = family(v6);
    msg.header.protocol = RouteProtocol::Static;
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

#[cfg(any(target_os = "linux", target_os = "android"))]
struct Netlink {
    socket: Socket,
    sequence: u32,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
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

    fn request(&mut self, payload: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
        self.sequence = self.sequence.wrapping_add(1);
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | flags;
        header.sequence_number = self.sequence;
        let mut packet = NetlinkMessage::new(header, NetlinkPayload::from(payload));
        packet.finalize();
        let mut buf = vec![0; packet.header.length as usize];
        packet.serialize(&mut buf);
        self.socket.send(&buf, 0)?;

        let mut recv_buf = vec![0; 64 * 1024];
        loop {
            let len = self.socket.recv(&mut &mut recv_buf[..], 0)?;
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
                match msg.payload {
                    NetlinkPayload::Done(_) => return Ok(()),
                    NetlinkPayload::Error(e) => {
                        return match e.code {
                            None => Ok(()),
                            Some(_) => Err(e.to_io()),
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
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn probe_family_policy_routing(
    v6: bool,
    _table_id: u32,
    _priority: u32,
) -> io::Result<()> {
    let _ = lo_ifindex()?;
    let mut nl = Netlink::open()?;
    let mut query = RuleMessage::default();
    query.header.family = family(v6);
    nl.request(RouteNetlinkMessage::GetRule(query), NLM_F_DUMP)
}

/// Owns the per-family fwmark `ip rule` and `local` default route via `lo`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) struct RoutePolicyGuard {
    rules: Vec<RuleMessage>,
    routes: Vec<RouteMessage>,
}

/// Treat missing rules/routes as already cleaned on both families, and treat
/// missing kernel IPv6 policy-routing support as a no-op during IPv6 cleanup.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn is_absent_or_unsupported_cleanup_err(is_v6: bool, raw_os_error: Option<i32>) -> bool {
    match raw_os_error {
        Some(libc::ENOENT | libc::ESRCH) => true,
        Some(libc::EAFNOSUPPORT | libc::EOPNOTSUPP | libc::ENOPROTOOPT) => is_v6,
        _ => false,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl RoutePolicyGuard {
    /// Best-effort removal of stale policy-routing rules and `local` default
    /// routes matching `(intercept_mark, table_id, priority)` across IPv4/IPv6.
    pub(super) fn cleanup_stale(
        (intercept_val, intercept_mask): (u32, u32),
        table_id: u32,
        priority: u32,
    ) -> io::Result<()> {
        let lo_idx = lo_ifindex()?;
        let mut nl = Netlink::open()?;
        let mut first_error: Option<io::Error> = None;

        for is_v6 in [false, true] {
            let rule = build_rule_message(is_v6, priority, intercept_val, intercept_mask, table_id);
            for _ in 0..16 {
                match nl.request(RouteNetlinkMessage::DelRule(rule.clone()), NLM_F_ACK) {
                    Ok(()) => {}
                    Err(e) if is_absent_or_unsupported_cleanup_err(is_v6, e.raw_os_error()) => {
                        break;
                    }
                    Err(e) => {
                        warn!(
                            "stale tproxy {} policy rule removal failed: {e}",
                            if is_v6 { "ip6" } else { "ip" }
                        );
                        first_error.get_or_insert(e);
                        break;
                    }
                }
            }

            let route = build_local_default_route(is_v6, table_id, lo_idx);
            match nl.request(RouteNetlinkMessage::DelRoute(route), NLM_F_ACK) {
                Ok(()) => {}
                Err(e) if is_absent_or_unsupported_cleanup_err(is_v6, e.raw_os_error()) => {}
                Err(e) => {
                    warn!(
                        "stale tproxy {} local route removal failed: {e}",
                        if is_v6 { "ip6" } else { "ip" }
                    );
                    first_error.get_or_insert(e);
                }
            }
        }

        first_error.map_or(Ok(()), Err)
    }

    pub(super) fn install(
        v4: bool,
        v6: bool,
        (intercept_val, intercept_mask): (u32, u32),
        table_id: u32,
        priority: u32,
    ) -> io::Result<Self> {
        let mut guard = Self {
            rules: Vec::new(),
            routes: Vec::new(),
        };
        if !v4 && !v6 {
            return Ok(guard);
        }
        let lo_idx = lo_ifindex()?;
        let mut nl = Netlink::open()?;

        for is_v6 in [false, true] {
            if (is_v6 && !v6) || (!is_v6 && !v4) {
                continue;
            }
            let route = build_local_default_route(is_v6, table_id, lo_idx);
            if let Err(e) = nl.request(
                RouteNetlinkMessage::NewRoute(route.clone()),
                NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            ) {
                let _ = guard.release();
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "install {} local route in table {table_id}: {e}",
                        if is_v6 { "ip6" } else { "ip" }
                    ),
                ));
            }
            guard.routes.push(route);

            let rule = build_rule_message(is_v6, priority, intercept_val, intercept_mask, table_id);
            match nl.request(
                RouteNetlinkMessage::NewRule(rule.clone()),
                NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            ) {
                Ok(()) => guard.rules.push(rule),
                // Exact duplicate leftover from a prior crash: adopt it so teardown removes it.
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                    debug!(
                        "tproxy policy rule already exists for {} prio {priority} table {table_id}; adopting",
                        if is_v6 { "ip6" } else { "ip" }
                    );
                    guard.rules.push(rule);
                }
                Err(e) => {
                    let _ = guard.release();
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "install {} policy rule prio {priority} table {table_id}: {e}",
                            if is_v6 { "ip6" } else { "ip" }
                        ),
                    ));
                }
            }
        }
        Ok(guard)
    }

    pub(super) fn release(&mut self) -> io::Result<()> {
        if self.rules.is_empty() && self.routes.is_empty() {
            return Ok(());
        }
        let mut nl = Netlink::open()?;
        let mut first_error: Option<io::Error> = None;

        let mut remaining_rules = Vec::new();
        for rule in self.rules.drain(..) {
            match nl.request(RouteNetlinkMessage::DelRule(rule.clone()), NLM_F_ACK) {
                Ok(()) => {}
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {}
                Err(e) => {
                    warn!("tproxy policy rule removal failed: {e}");
                    first_error.get_or_insert(e);
                    remaining_rules.push(rule);
                }
            }
        }
        self.rules = remaining_rules;

        let mut remaining_routes = Vec::new();
        for route in self.routes.drain(..) {
            match nl.request(RouteNetlinkMessage::DelRoute(route.clone()), NLM_F_ACK) {
                Ok(()) => {}
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => {}
                Err(e) => {
                    warn!("tproxy local route removal failed: {e}");
                    first_error.get_or_insert(e);
                    remaining_routes.push(route);
                }
            }
        }
        self.routes = remaining_routes;

        first_error.map_or(Ok(()), Err)
    }

    pub(super) fn is_torn_down(&self) -> bool {
        self.rules.is_empty() && self.routes.is_empty()
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) fn probe_family_policy_routing(
    _v6: bool,
    _table_id: u32,
    _priority: u32,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TPROXY policy routing is only supported on Linux/Android",
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) struct RoutePolicyGuard;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl RoutePolicyGuard {
    pub(super) fn cleanup_stale(
        _intercept_mark: (u32, u32),
        _table_id: u32,
        _priority: u32,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TPROXY policy routing is only supported on Linux/Android",
        ))
    }

    pub(super) fn install(
        _v4: bool,
        _v6: bool,
        _intercept_mark: (u32, u32),
        _table_id: u32,
        _priority: u32,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TPROXY policy routing is only supported on Linux/Android",
        ))
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "matches Linux/Android RoutePolicyGuard API"
    )]
    pub(super) fn release(&mut self) -> io::Result<()> {
        Ok(())
    }

    pub(super) fn is_torn_down(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_error_classifier_handles_absent_and_v6_unsupported() {
        assert!(is_absent_or_unsupported_cleanup_err(
            false,
            Some(libc::ENOENT)
        ));
        assert!(is_absent_or_unsupported_cleanup_err(
            true,
            Some(libc::ESRCH)
        ));
        assert!(is_absent_or_unsupported_cleanup_err(
            true,
            Some(libc::EAFNOSUPPORT)
        ));
        assert!(is_absent_or_unsupported_cleanup_err(
            true,
            Some(libc::EOPNOTSUPP)
        ));
        assert!(!is_absent_or_unsupported_cleanup_err(
            false,
            Some(libc::EAFNOSUPPORT)
        ));
        assert!(!is_absent_or_unsupported_cleanup_err(
            false,
            Some(libc::EOPNOTSUPP)
        ));
        assert!(!is_absent_or_unsupported_cleanup_err(
            true,
            Some(libc::EPERM)
        ));
        assert!(!is_absent_or_unsupported_cleanup_err(false, None));
    }
}
