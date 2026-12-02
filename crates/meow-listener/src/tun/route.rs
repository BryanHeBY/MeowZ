//! RAII route installation for the TUN inbound's `auto-route`.
//!
//! Main-table routes into the device: the fake-IP range, or global scope's
//! split defaults (see the module docs in `mod.rs` for which and why;
//! Linux global scope uses `policy_route.rs` instead). Routes are added
//! with the blocking `route_manager` API at listener startup and removed on
//! drop; a failed add is a warning, not a fatal error, because the device
//! subnet's own on-link route frequently already covers the range (in which
//! case some platforms report "route exists").

use ipnet::IpNet;
#[cfg(not(target_os = "linux"))]
use route_manager::{Route, RouteManager};
use tracing::{debug, warn};

#[cfg(target_os = "linux")]
use super::{
    policy_route::{main_route_message, mutate_main_route, MainRouteAck, MainRouteMutation},
    startup_host::AcquisitionEvidence,
};

pub(super) struct RouteGuard {
    #[cfg(not(target_os = "linux"))]
    manager: RouteManager,
    #[cfg(not(target_os = "linux"))]
    installed: Vec<Route>,
    #[cfg(target_os = "linux")]
    installed: Vec<netlink_packet_route::route::RouteMessage>,
    #[cfg(target_os = "linux")]
    acquisition: AcquisitionEvidence,
}

impl RouteGuard {
    /// Install one route per net. Ignore explicit rejections, but keep
    /// uncertain acquisition evidence for Linux cooperative cleanup.
    #[cfg_attr(
        target_os = "linux",
        allow(
            clippy::unnecessary_wraps,
            reason = "same setup signature as the other platform adapters"
        )
    )]
    pub(super) fn setup(if_index: u32, nets: &[IpNet]) -> std::io::Result<Self> {
        let mut guard = Self {
            #[cfg(not(target_os = "linux"))]
            manager: RouteManager::new()?,
            installed: Vec::with_capacity(nets.len()),
            #[cfg(target_os = "linux")]
            acquisition: AcquisitionEvidence::default(),
        };
        for net in nets {
            guard.add(if_index, net);
        }
        Ok(guard)
    }

    #[cfg(not(target_os = "linux"))]
    fn add(&mut self, if_index: u32, net: &IpNet) {
        let route = Route::new(net.network(), net.prefix_len()).with_if_index(if_index);
        match self.manager.add(&route) {
            Ok(()) => {
                debug!("tun auto-route: added {net} via if_index {if_index}");
                self.installed.push(route);
            }
            Err(e) => warn!(
                "tun auto-route: failed to add {net} via if_index {if_index}: {e} \
                 (continuing — the device subnet may already cover it)"
            ),
        }
    }

    #[cfg(target_os = "linux")]
    fn add(&mut self, if_index: u32, net: &IpNet) {
        let route = main_route_message(net, if_index);
        match mutate_main_route(&route, MainRouteMutation::Add) {
            MainRouteAck::Accepted => {
                debug!("tun auto-route: added {net} via if_index {if_index}");
                self.installed.push(route);
            }
            MainRouteAck::Rejected(error) => {
                warn!("tun auto-route: add {net} via if_index {if_index} rejected: {error}");
            }
            MainRouteAck::Unknown(error) => {
                warn!("tun auto-route: add {net} via if_index {if_index} unconfirmed: {error}");
                self.acquisition.record_uncertain(error);
            }
        }
    }

    pub(super) fn release(&mut self) -> std::io::Result<()> {
        let mut first_error = None;
        for route in self.installed.drain(..) {
            #[cfg(not(target_os = "linux"))]
            let result = self.manager.delete(&route);
            #[cfg(target_os = "linux")]
            let result = mutate_main_route(&route, MainRouteMutation::Delete).into_result();
            if let Err(error) = result {
                warn!("tun auto-route: failed to remove owned route {route:?}: {error}");
                first_error.get_or_insert(error);
            }
        }
        let release = first_error.map_or(Ok(()), Err);
        #[cfg(target_os = "linux")]
        let release = self.acquisition.finish(release);
        release
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// Detect the physical interface carrying the default route, for
/// global route scope's outbound-socket binding (#375).
///
/// - Linux reads `/proc/net/route` and returns the interface of the first
///   lowest-metric UP `0.0.0.0/0` entry, falling back to an ordinary
///   main-table IPv6 default only if IPv4 is absent.
/// - macOS prefers the legacy unscoped IPv4 default, then falls back to
///   an unscoped, forwarding IPv6 default.
/// - Windows lists both families (`route_manager`) and prefer
///   an eligible IPv4 default, falling back to IPv6 when none exists — see
///   [`pick_default_interface`]. On Windows the name is the interface
///   alias (`Ethernet`, `Wi-Fi`, …).
///
/// The TUN's own split defaults are never the answer, even when they are
/// installed: a config reload detects the new configuration's interface
/// while the old global-scope listener's routes still exist (issue #695),
/// and the kernel lists `0.0.0.0/1` *before* the real default — so the
/// mask must be `/0`, not just the destination.
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub(super) fn default_interface() -> std::io::Result<String> {
    #[cfg(target_os = "macos")]
    {
        let routes = RouteManager::new()?.list()?;
        pick_macos_default(routes.iter().map(default_candidate), macos_link_snapshot)?.ok_or_else(
            || {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no eligible IPv4 or IPv6 default route found in the routing table",
                )
            },
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "default-interface auto-detection is not implemented on this platform \
             (Linux, macOS and Windows only; #375)",
        ))
    }
}

/// Select the physical Windows default and keep the index from the same
/// provider row so a reused alias cannot silently redirect installation.
#[cfg(target_os = "windows")]
pub(super) fn windows_default_route() -> std::io::Result<(String, Option<u32>)> {
    let routes = RouteManager::new()?.list()?;
    pick_default_candidate(routes.iter().map(default_candidate))
        .and_then(|row| row.if_name.map(|name| (name, row.if_index)))
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no eligible IPv4 or IPv6 default route found in the routing table",
            )
        })
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct LinuxDefaultRoute {
    pub(super) name: String,
    pub(super) ifindex: u32,
}

/// Distinguish normal absence during DHCP startup from failure to read
/// the kernel's routing table. Only the former is eligible for retry.
#[cfg(target_os = "linux")]
pub(super) fn linux_default_route() -> std::io::Result<Option<LinuxDefaultRoute>> {
    let table = std::fs::read_to_string("/proc/net/route")?;
    prefer_ipv4_default(
        &table,
        |name| {
            let c_name = std::ffi::CString::new(name.as_str())?;
            // SAFETY: c_name is a valid NUL-terminated string for this call.
            let ifindex = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
            Ok((ifindex != 0).then_some(LinuxDefaultRoute { name, ifindex }))
        },
        super::policy_route::main_ipv6_default_route,
    )
}

#[cfg(any(target_os = "linux", test))]
fn prefer_ipv4_default<T>(
    ipv4_table: &str,
    resolve: impl FnOnce(String) -> std::io::Result<Option<T>>,
    ipv6: impl FnOnce() -> std::io::Result<Option<T>>,
) -> std::io::Result<Option<T>> {
    match parse_default_interface(ipv4_table)
        .map(resolve)
        .transpose()?
        .flatten()
    {
        Some(candidate) => Ok(Some(candidate)),
        None => ipv6(),
    }
}

/// The fields of a routing-table entry that decide default-interface
/// detection on macOS and Windows, lifted out of `route_manager::Route`
/// (whose platform-specific accessors only exist on their own target) so
/// the selection is unit-testable on every host.
#[cfg(any(target_os = "macos", target_os = "windows", test))]
#[derive(Debug, Clone)]
struct DefaultCandidate {
    destination: std::net::IpAddr,
    prefix: u8,
    if_name: Option<String>,
    /// Native route interface index. Missing stays unknown.
    if_index: Option<u32>,
    /// macOS `RTF_IFSCOPE`: a default that only applies to sockets already
    /// scoped to its interface — every non-primary interface has one.
    scoped: bool,
    /// Windows IPv6 needs a usable interface row; macOS IPv6 needs a
    /// unicast route.
    eligible: bool,
    /// Effective per-family metric, lower wins. Windows: route metric plus
    /// interface metric. macOS has no metric; the table order decides.
    metric: u32,
}

#[cfg(target_os = "macos")]
fn default_candidate(route: &Route) -> DefaultCandidate {
    DefaultCandidate {
        destination: route.destination(),
        prefix: route.prefix(),
        if_name: route.if_name().cloned(),
        if_index: route.if_index(),
        scoped: route.if_scope(),
        eligible: matches!(route.kind(), route_manager::RouteKind::Unicast),
        metric: 0,
    }
}

#[cfg(target_os = "windows")]
fn default_candidate(route: &Route) -> DefaultCandidate {
    let mut candidate = DefaultCandidate {
        destination: route.destination(),
        prefix: route.prefix(),
        if_name: route.if_name().cloned(),
        if_index: route.if_index(),
        scoped: false,
        eligible: false,
        metric: route.metric().unwrap_or(0),
    };
    // Only complete defaults enter selection; avoid a native metadata
    // lookup for every ordinary routed prefix on hosts with large tables.
    let interface_metric = if candidate.prefix == 0 && candidate.destination.is_unspecified() {
        candidate.if_index.and_then(|index| {
            if candidate.destination.is_ipv6() {
                meow_common::outbound_iface::interface_metric_v6(index)
            } else {
                meow_common::outbound_iface::interface_metric_v4(index)
            }
        })
    } else {
        None
    };
    // Keep the established IPv4 fallback on a missing metric. Do not
    // admit an IPv6-only interface whose AF_INET6 row disappeared.
    candidate.eligible = candidate.destination.is_ipv4() || interface_metric.is_some();
    candidate.metric = candidate
        .metric
        .saturating_add(interface_metric.unwrap_or(0));
    candidate
}

/// Prefer IPv4 defaults, then IPv6 defaults. Metrics compare routes only
/// within a family; the first listed wins a tie. A split default (/1), a
/// scoped/non-forwarding route, or a route without an alias is not eligible.
#[cfg(test)]
fn pick_default_interface(routes: impl IntoIterator<Item = DefaultCandidate>) -> Option<String> {
    pick_default_candidate(routes).and_then(|route| route.if_name)
}

// Keep the winning provider row intact; its name is a compatibility
// projection, not enough to identify a later physical route change.
#[cfg(any(target_os = "windows", test))]
fn pick_default_candidate(
    routes: impl IntoIterator<Item = DefaultCandidate>,
) -> Option<DefaultCandidate> {
    routes
        .into_iter()
        .filter(|route| {
            route.eligible
                && !route.scoped
                && route.prefix == 0
                && route.destination.is_unspecified()
                && route
                    .if_name
                    .as_deref()
                    .is_some_and(|name| !name.is_empty() && !name.contains('\0'))
        })
        .min_by_key(|route| (route.destination.is_ipv6(), route.metric))
}

#[cfg(any(target_os = "macos", test))]
struct MacosLink {
    index: u32,
    name: String,
    up: bool,
    loopback: bool,
}

#[cfg(any(target_os = "macos", test))]
fn pick_macos_default(
    routes: impl Iterator<Item = DefaultCandidate> + Clone,
    links: impl FnOnce() -> std::io::Result<Vec<MacosLink>>,
) -> std::io::Result<Option<String>> {
    // Preserve legacy IPv4 exactly. Its success does not need another
    // native snapshot, and an interface snapshot failure affects only IPv6.
    if let Some(ipv4) = pick_macos_ipv4_default(routes.clone()) {
        return Ok(Some(ipv4));
    }
    let links = links()?;
    Ok(routes
        .filter(|r| {
            r.eligible
                && !r.scoped
                && r.prefix == 0
                && r.destination == std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        })
        .find_map(|route| {
            let index = route.if_index.filter(|index| *index != 0)?;
            let name = route
                .if_name
                .filter(|name| !name.is_empty() && !name.contains('\0'))?;
            let mut matches = links.iter().filter(|link| link.index == index);
            let eligible = |link: &MacosLink| link.name == name && link.up && !link.loopback;
            let first = matches.next()?;
            (eligible(first) && matches.all(eligible)).then_some(name)
        }))
}

#[cfg(target_os = "macos")]
fn macos_link_snapshot() -> std::io::Result<Vec<MacosLink>> {
    use std::ffi::CStr;
    use std::mem::{offset_of, size_of};
    use std::ptr;

    struct IfAddrs(*mut libc::ifaddrs);
    impl Drop for IfAddrs {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: exactly the head returned by successful getifaddrs.
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }

    let mut head = ptr::null_mut();
    // SAFETY: writable pointer slot. Successful result is owned below.
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let head = IfAddrs(head);
    let mut links = Vec::new();
    let mut node = head.0;
    while !node.is_null() {
        // SAFETY: list and pointed-to metadata remain valid while head is held.
        let entry = unsafe { &*node };
        node = entry.ifa_next;
        if entry.ifa_addr.is_null() || entry.ifa_name.is_null() {
            continue;
        }
        // SAFETY: an ifa_addr from getifaddrs has its Darwin sockaddr prefix.
        let (len, family) = unsafe { ((*entry.ifa_addr).sa_len, (*entry.ifa_addr).sa_family) };
        const INDEX_OFFSET: usize = offset_of!(libc::sockaddr_dl, sdl_index);
        if i32::from(family) != libc::AF_LINK || usize::from(len) < INDEX_OFFSET + size_of::<u16>()
        {
            continue;
        }
        // SAFETY: the checked AF_LINK length covers only the index; do not
        // form a full sockaddr_dl reference to a variable-sized sockaddr.
        let index = unsafe {
            entry
                .ifa_addr
                .cast::<u8>()
                .add(INDEX_OFFSET)
                .cast::<u16>()
                .read_unaligned()
        };
        // SAFETY: getifaddrs provides a NUL-terminated interface name.
        let Ok(name) = (unsafe { CStr::from_ptr(entry.ifa_name) }).to_str() else {
            continue;
        };
        links.push(MacosLink {
            index: u32::from(index),
            name: name.to_owned(),
            up: entry.ifa_flags & libc::IFF_UP as libc::c_uint != 0,
            loopback: entry.ifa_flags & libc::IFF_LOOPBACK as libc::c_uint != 0,
        });
    }
    Ok(links)
}

#[cfg(any(target_os = "macos", test))]
fn pick_macos_ipv4_default(routes: impl IntoIterator<Item = DefaultCandidate>) -> Option<String> {
    routes
        .into_iter()
        .filter(|r| {
            r.prefix == 0
                && r.destination == std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                && !r.scoped
        })
        .filter_map(|r| r.if_name.map(|name| (r.metric, name)))
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, name)| name)
}

/// Pure parser behind [`default_interface`], split out for unit testing on
/// every host (hence `test` in the cfg — only Linux uses it at runtime).
/// `/proc/net/route` columns: Iface, Destination (hex LE),
/// Gateway, Flags (hex), RefCnt, Use, Metric, Mask, … A
/// default route has destination `00000000`, mask `00000000` (a split
/// `0.0.0.0/1` shares the destination but has mask `00000080`) and the UP
/// flag set, without RTF_REJECT.
#[cfg(any(target_os = "linux", test))]
fn parse_default_interface(table: &str) -> Option<String> {
    // Values from Linux uapi/linux/route.h; kept portable for parser tests.
    const RTF_UP: u32 = 0x0001;
    const RTF_REJECT: u32 = 0x0200;

    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut cols = line.split_whitespace();
            let iface = cols.next()?;
            let dest = cols.next()?;
            let flags = u32::from_str_radix(cols.nth(1)?, 16).ok()?; // skip Gateway
            let metric = cols.nth(2)?.parse::<u32>().ok()?; // skip RefCnt, Use
            let mask = cols.next()?;
            (dest == "00000000"
                && mask == "00000000"
                && flags & RTF_UP != 0
                && flags & RTF_REJECT == 0)
                .then_some((metric, iface))
        })
        // Stable for equal metrics, as on the route_manager platforms.
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, iface)| iface.to_owned())
}

#[cfg(test)]
mod tests {
    use super::{parse_default_interface, pick_default_interface, DefaultCandidate};

    #[test]
    fn default_lookup_uses_ipv6_only_if_ipv4_is_absent() {
        let v4 = "header\neth0 00000000 010200C0 0003 0 0 600 00000000";
        assert_eq!(
            super::prefer_ipv4_default(
                v4,
                |name| Ok(Some(name)),
                || panic!("IPv6 lookup should be skipped")
            )
            .unwrap(),
            Some("eth0".into())
        );
        assert_eq!(
            super::prefer_ipv4_default(v4, |_| Ok(None), || Ok(Some("eth6".to_owned()))).unwrap(),
            Some("eth6".into())
        );
    }

    #[test]
    fn linux_reject_route_is_not_eligible() {
        let reject = "header\nreject0 00000000 00000000 0201 0 0 0 00000000";
        let table = format!("{reject}\neth0 00000000 010200C0 0003 0 0 600 00000000");
        assert_eq!(parse_default_interface(&table).as_deref(), Some("eth0"));
        assert_eq!(
            super::prefer_ipv4_default(reject, |name| Ok(Some(name)), || Ok(Some("eth6".into())))
                .unwrap()
                .as_deref(),
            Some("eth6"),
        );
    }

    fn candidate(net: &str, if_name: &str, scoped: bool, metric: u32) -> DefaultCandidate {
        let net: ipnet::IpNet = net.parse().unwrap();
        DefaultCandidate {
            destination: net.addr(),
            prefix: net.prefix_len(),
            if_name: Some(if_name.to_string()),
            scoped,
            if_index: None,
            eligible: true,
            metric,
        }
    }

    #[test]
    fn linux_picks_the_lowest_valid_default_metric_independent_of_order() {
        let wifi = "wlan0 00000000 010200C0 0003 0 0 600 00000000";
        let wired = "eth0 00000000 0100000A 0003 0 0 100 00000000";
        let tie = "eth1 00000000 0100000A 0003 0 0 100 00000000";
        let split = "meow0 00000000 00000000 0001 0 0 0 00000080";
        let down = "down0 00000000 0100000A 0002 0 0 0 00000000";
        let invalid = "invalid0 00000000 0100000A 0003 0 0 invalid 00000000";
        for ordered in [[wifi, wired], [wired, wifi]] {
            let table = ["HEADER", split, down, invalid, ordered[0], ordered[1]].join("\n");
            assert_eq!(parse_default_interface(&table).as_deref(), Some("eth0"));
        }
        let table = ["HEADER", tie, wired].join("\n");
        assert_eq!(parse_default_interface(&table).as_deref(), Some("eth1"));
        let table = ["HEADER", split, down, invalid].join("\n");
        assert_eq!(parse_default_interface(&table), None);
    }

    /// A macOS table with two uplinks: the primary's default is unscoped,
    /// the secondary's carries `RTF_IFSCOPE` (`netstat -rn` flags `UGScg`
    /// vs `UGScIg`).
    #[test]
    fn macos_picks_the_unscoped_default() {
        let table = [
            candidate("0.0.0.0/0", "en0", true, 0),
            candidate("0.0.0.0/0", "en1", false, 0),
            candidate("127.0.0.0/8", "lo0", false, 0),
            candidate("192.168.0.0/24", "en1", false, 0),
            candidate("::/0", "utun0", false, 0),
        ];
        assert_eq!(
            super::pick_macos_ipv4_default(table).as_deref(),
            Some("en1")
        );
    }

    #[test]
    fn macos_prefers_legacy_ipv4_then_first_forwarding_ipv6_default() {
        let route = |network, name, index| DefaultCandidate {
            if_index: Some(index),
            ..candidate(network, name, false, 0)
        };
        let v6 = route("::/0", "en2", 8);
        let v4 = route("0.0.0.0/0", "en1", 7);
        assert_eq!(
            super::pick_macos_default([v6.clone(), v4].into_iter(), || panic!(
                "IPv4 needs no link snapshot"
            ))
            .unwrap()
            .as_deref(),
            Some("en1")
        );
        let not_forwarding = DefaultCandidate {
            eligible: false,
            ..route("::/0", "discard", 2)
        };
        let scoped = DefaultCandidate {
            scoped: true,
            ..route("::/0", "scoped", 3)
        };
        let split = route("::/1", "utun0", 4);
        let down = route("::/0", "down0", 5);
        let loopback = route("::/0", "lo0", 6);
        let stale_alias = route("::/0", "en-old", 10);
        let link = |index, name: &str, up, loopback| super::MacosLink {
            index,
            name: name.into(),
            up,
            loopback,
        };
        let links = || {
            Ok(vec![
                link(2, "discard", true, false),
                link(3, "scoped", true, false),
                link(4, "utun0", true, false),
                link(5, "down0", false, false),
                link(6, "lo0", true, true),
                link(8, "en2", true, false),
                link(9, "en3", true, false),
                link(10, "en-new", true, false),
            ])
        };
        let invalid = [not_forwarding, scoped, split, down, loopback, stale_alias];
        assert_eq!(
            super::pick_macos_default(invalid.clone().into_iter(), links).unwrap(),
            None
        );
        assert_eq!(
            super::pick_macos_default(
                invalid.into_iter().chain([v6, route("::/0", "en3", 9)]),
                links
            )
            .unwrap()
            .as_deref(),
            Some("en2")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_default_refresh_tracks_ipv6_only_handoff_and_recovery() {
        let route = |network, name, index| DefaultCandidate {
            if_index: Some(index),
            ..candidate(network, name, false, 0)
        };
        let primary = route("0.0.0.0/0", "en1", 7);
        let fallback = route("::/0", "en2", 8);
        let replacement = route("::/0", "en3", 9);
        let split = route("::/1", "utun0", 10);

        for (routes, old_link_up, expected) in [
            (vec![primary.clone(), fallback.clone()], true, Some("en1")),
            (vec![fallback.clone(), split.clone()], true, Some("en2")),
            (
                vec![fallback.clone(), replacement.clone(), split.clone()],
                false,
                Some("en3"),
            ),
            (vec![fallback.clone(), split], false, None),
            (vec![primary, replacement], false, Some("en1")),
        ] {
            let links = || {
                Ok(vec![
                    super::MacosLink {
                        index: 8,
                        name: "en2".into(),
                        up: old_link_up,
                        loopback: false,
                    },
                    super::MacosLink {
                        index: 9,
                        name: "en3".into(),
                        up: true,
                        loopback: false,
                    },
                ])
            };
            assert_eq!(
                super::pick_macos_default(routes.into_iter(), links)
                    .unwrap()
                    .as_deref(),
                expected
            );
        }
    }

    /// Windows ranks defaults by route metric + interface metric; with
    /// automatic metrics the route metric ties at 0 and the interface
    /// decides.
    #[test]
    fn windows_picks_the_lowest_effective_metric() {
        let table = [
            candidate("0.0.0.0/0", "Wi-Fi", false, 35),
            candidate("0.0.0.0/0", "Ethernet", false, 25),
            candidate("::/0", "Ethernet 2", false, 5),
        ];
        assert_eq!(pick_default_interface(table).as_deref(), Some("Ethernet"));
        // A tie keeps table order.
        let tie = [
            candidate("0.0.0.0/0", "Ethernet", false, 25),
            candidate("0.0.0.0/0", "Wi-Fi", false, 25),
        ];
        assert_eq!(pick_default_interface(tie).as_deref(), Some("Ethernet"));
    }

    #[test]
    fn windows_default_selection_retains_the_winning_provider_row() {
        let table = [
            DefaultCandidate {
                if_index: Some(9),
                ..candidate("0.0.0.0/0", "Uplink", false, 35)
            },
            DefaultCandidate {
                if_index: Some(17),
                ..candidate("0.0.0.0/0", "Uplink", false, 25)
            },
            DefaultCandidate {
                if_index: Some(8),
                ..candidate("::/0", "Uplink", false, 5)
            },
        ];
        let selected = super::pick_default_candidate(table.clone()).unwrap();
        assert_eq!(selected.if_index, Some(17));
        assert!(selected.destination.is_ipv4());
        assert_eq!(selected.metric, 25);
        assert_eq!(
            pick_default_interface(table.clone()).as_deref(),
            Some("Uplink")
        );
        let ipv6 = super::pick_default_candidate(table.into_iter().skip(2)).unwrap();
        assert_eq!(ipv6.if_index, Some(8));
        assert!(ipv6.destination.is_ipv6());
    }

    #[test]
    fn fallback_uses_an_eligible_ipv6_default_and_its_stable_metric_order() {
        let table = [
            candidate("0.0.0.0/0", "", false, 0),
            candidate("0.0.0.0/0", "scoped-v4", true, 0),
            candidate("::/0", "backup-v6", false, 40),
            candidate("::/0", "scoped-v6", true, 0),
            DefaultCandidate {
                eligible: false,
                ..candidate("::/0", "not-an-egress", false, 0)
            },
            candidate("::/1", "meow-split", false, 0),
            candidate("::/0", "primary-v6", false, 20),
            candidate("::/0", "tied-v6", false, 20),
        ];
        assert_eq!(pick_default_interface(table).as_deref(), Some("primary-v6"));
    }

    #[test]
    fn fallback_fails_closed_without_an_eligible_default() {
        let table = [
            candidate("::/1", "meow-split", false, 0),
            candidate("8000::/1", "meow-split", false, 0),
            candidate("::/0", "scoped", true, 0),
            DefaultCandidate {
                eligible: false,
                ..candidate("::/0", "unavailable", false, 0)
            },
            candidate("::/0", "", false, 0),
        ];
        assert_eq!(pick_default_interface(table), None);
    }

    /// Issue #695, on the route-table platforms: a reload detects the
    /// interface while the running global listener's split defaults are
    /// installed. They share the default's destination (and on Windows may
    /// undercut its metric) but are `/1`, never `/0`.
    #[test]
    fn route_table_detection_skips_the_tun_split_default_routes() {
        let table = [
            candidate("0.0.0.0/1", "utun7", false, 0),
            candidate("128.0.0.0/1", "utun7", false, 0),
            candidate("::/1", "utun7", false, 0),
            candidate("8000::/1", "utun7", false, 0),
            candidate("0.0.0.0/0", "en0", false, 10),
        ];
        assert_eq!(
            pick_default_interface(table.clone()).as_deref(),
            Some("en0")
        );
        // Only the split routes left (no real default): nothing to bind to.
        let only_split = table.into_iter().filter(|r| r.prefix == 1);
        assert_eq!(pick_default_interface(only_split), None);
        // A default whose interface has no resolvable name is unusable.
        let nameless = DefaultCandidate {
            if_name: None,
            ..candidate("0.0.0.0/0", "x", false, 0)
        };
        assert_eq!(pick_default_interface([nameless]), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_route_snapshot_preserves_native_identity_and_eligibility() {
        use route_manager::{Route, RouteKind};

        let native = Route::new("::".parse().unwrap(), 0)
            .with_if_name("en7".into())
            .with_if_index(9);
        let selected = super::default_candidate(&native);
        assert_eq!(selected.if_name.as_deref(), Some("en7"));
        assert_eq!(selected.if_index, Some(9));
        assert!(selected.eligible);
        assert!(!selected.scoped);

        let unusable = native.with_kind(RouteKind::Blackhole).with_if_scope(true);
        let rejected = super::default_candidate(&unusable);
        assert!(!rejected.eligible);
        assert!(rejected.scoped);
    }

    /// The real routing table, unprivileged: listing routes needs no root.
    /// An offline CI host may have neither usable default family.
    /// Anything detected must be a real interface.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_detects_a_real_interface_from_the_live_table() {
        match super::default_interface() {
            Ok(name) => {
                let c_name = std::ffi::CString::new(name.clone()).unwrap();
                // SAFETY: `c_name` is a valid NUL-terminated string.
                let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
                assert_ne!(index, 0, "detected interface '{name}' must exist");
                println!("detected default interface: {name} (index {index})");
            }
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "{e}"),
        }
    }

    const SAMPLE: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";

    #[test]
    fn picks_the_up_default_route_interface() {
        assert_eq!(parse_default_interface(SAMPLE).as_deref(), Some("eth0"));
    }

    #[test]
    fn ignores_down_defaults_and_empty_tables() {
        // Same default entry but with the UP bit clear → not a candidate.
        let down = SAMPLE.replace("00000000\t0101A8C0\t0003", "00000000\t0101A8C0\t0002");
        assert_eq!(parse_default_interface(&down), None);
        assert_eq!(parse_default_interface("Iface\tDestination\n"), None);
        assert_eq!(parse_default_interface(""), None);
    }

    /// Issue #695: a reload detects the interface while the running global
    /// listener's split defaults are installed, and the kernel lists
    /// `0.0.0.0/1` ahead of the real default (captured from a live table
    /// with `0.0.0.0/1` + `128.0.0.0/1` on the TUN).
    #[test]
    fn skips_the_tun_split_default_routes() {
        let table = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
meow-tun\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0
eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0
meow-tun\t00000080\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0
eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
";
        assert_eq!(parse_default_interface(table).as_deref(), Some("eth0"));
        // Only the split routes left (no real default): nothing to bind to.
        let only_split: String = table
            .lines()
            .filter(|l| !l.starts_with("eth0"))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(parse_default_interface(&only_split), None);
    }
}
