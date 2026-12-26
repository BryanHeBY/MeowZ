//! Platform-neutral firewall plan types, validation, and pure normalization helpers
//! for dual-backend (nftables / iptables) TPROXY management.

use std::io;
#[cfg(any(target_os = "linux", target_os = "android", test))]
use std::net::Ipv4Addr;
use std::net::{Ipv6Addr, SocketAddrV4, SocketAddrV6};

use ipnet::{Ipv4Net, Ipv6Net};

/// Transport protocol selector for port-based rules (such as DoT blocking).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L4Proto {
    Tcp,
    Udp,
}

/// UID matching mode for locally originated traffic in `OUTPUT`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UidFilter {
    /// Intercept all matching traffic (subject to `include_root`).
    #[default]
    All,
    /// Intercept only the listed inclusive `(start, end)` UID ranges (plus UID 0 if `include_root`).
    Allow(Vec<(u32, u32)>),
    /// Intercept everything except the listed inclusive `(start, end)` UID ranges (and UID 0 if `!include_root`).
    Exclude(Vec<(u32, u32)>),
}

/// Concrete kernel packet-filter backend selected for an address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallBackend {
    Nftables,
    Iptables,
}

/// Backend selection policy applied independently per address family (IPv4 / IPv6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FirewallBackendPreference {
    #[default]
    AutoNftFirst,
    AutoIptablesFirst,
    IptablesOnly,
    NftablesOnly,
}

/// Result of probing policy routing and firewall backends independently for IPv4 and IPv6.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TproxyCapabilities {
    pub v4: Option<FirewallBackend>,
    pub v6: Option<FirewallBackend>,
    pub diagnostics: Vec<String>,
}

/// Complete desired state for dual-stack TPROXY firewall and policy-routing rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TproxyFirewallPlan {
    pub v4_listen: Option<SocketAddrV4>,
    pub v6_listen: Option<SocketAddrV6>,
    /// `(value, mask)` exempted at step 1 of `OUTPUT` (and `prerouting_lan`).
    pub bypass_mark: (u32, u32),
    /// `(value, mask)` applied to intercepted flows and matched by policy routing.
    pub intercept_mark: (u32, u32),
    pub route_table: u32,
    pub route_rule_priority: u32,
    pub dns_hijack: bool,
    /// Optional positive socket-UID scope for OUTPUT DNS/fake-IP shortcuts.
    /// None preserves gateway/shared-resolver semantics. Some(empty) captures none.
    /// Forwarded LAN traffic has no socket UID and is unaffected.
    pub special_uid_ranges: Option<Vec<(u32, u32)>>,
    pub block_ports: Vec<(L4Proto, u16)>,
    pub fake_ip_v4: Option<Ipv4Net>,
    pub fake_ip_v6: Option<Ipv6Net>,
    pub bypass_ifaces: Vec<String>,
    pub bypass_cidrs_v4: Vec<Ipv4Net>,
    pub bypass_cidrs_v6: Vec<Ipv6Net>,
    pub uid_filter: UidFilter,
    pub include_root: bool,
    pub lan_ifaces: Vec<String>,
}

/// RFC 4291 `fe80::/10` check (stable across Rust versions without unstable methods).
const fn is_ipv6_unicast_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

pub(super) fn validate_mark(name: &str, (value, mask): (u32, u32)) -> io::Result<()> {
    if mask == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} mask must be non-zero"),
        ));
    }
    if value == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} value must be non-zero"),
        ));
    }
    if (value & !mask) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} value 0x{value:x} has bits outside mask 0x{mask:x}"),
        ));
    }
    Ok(())
}

impl TproxyFirewallPlan {
    /// Validate invariants required before installing or updating firewall rules.
    pub fn validate(&self) -> io::Result<()> {
        if self.v4_listen.is_none() && self.v6_listen.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one of v4_listen or v6_listen must be set",
            ));
        }

        if let Some(addr) = self.v4_listen {
            if addr.port() == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "v4_listen port must be non-zero",
                ));
            }
        }

        if let Some(addr) = self.v6_listen {
            if addr.port() == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "v6_listen port must be non-zero",
                ));
            }
            if addr.scope_id() != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "v6_listen must not carry a zone/scope_id",
                ));
            }
            let ip = *addr.ip();
            if ip.to_ipv4_mapped().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "v6_listen must not be an IPv4-mapped address",
                ));
            }
            if is_ipv6_unicast_link_local(ip) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "v6_listen must not be a link-local address (fe80::/10)",
                ));
            }
        }

        validate_mark("bypass_mark", self.bypass_mark)?;
        validate_mark("intercept_mark", self.intercept_mark)?;

        if (self.bypass_mark.1 & self.intercept_mark.1) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "bypass_mark mask 0x{:x} and intercept_mark mask 0x{:x} must be disjoint",
                    self.bypass_mark.1, self.intercept_mark.1
                ),
            ));
        }

        if self.route_table == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "route_table must be non-zero",
            ));
        }
        if self.route_rule_priority == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "route_rule_priority must be non-zero",
            ));
        }

        for iface in &self.bypass_ifaces {
            if !is_valid_iface_pattern(iface) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid bypass_ifaces pattern: {iface:?}"),
                ));
            }
        }

        for iface in &self.lan_ifaces {
            if !is_valid_iface_pattern(iface) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid lan_ifaces pattern: {iface:?}"),
                ));
            }
            if matches!(iface.as_str(), "lo" | "lo*" | "lo+") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("lan_ifaces must not match loopback interface: {iface:?}"),
                ));
            }
        }

        match &self.uid_filter {
            UidFilter::All => {}
            UidFilter::Allow(ranges) | UidFilter::Exclude(ranges) => {
                for &(start, end) in ranges {
                    if start > end {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("invalid UID range {start}-{end}: start > end"),
                        ));
                    }
                }
            }
        }

        for &(_, port) in &self.block_ports {
            if port == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "block_ports entry must have port > 0",
                ));
            }
        }

        Ok(())
    }

    /// Reject hot-updates that alter immutable binding, mark, or policy-routing fields.
    pub(crate) fn check_updatable_to(&self, next: &Self) -> io::Result<()> {
        if self.v4_listen != next.v4_listen || self.v6_listen != next.v6_listen {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "changing listen address/port or active IP families requires teardown and apply",
            ));
        }
        if self.bypass_mark != next.bypass_mark || self.intercept_mark != next.intercept_mark {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "changing bypass_mark or intercept_mark requires teardown and apply",
            ));
        }
        if self.route_table != next.route_table
            || self.route_rule_priority != next.route_rule_priority
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "changing route_table or route_rule_priority requires teardown and apply",
            ));
        }
        Ok(())
    }

    /// Helper used by backend probes for well-known loopback listeners.
    #[cfg(any(target_os = "linux", target_os = "android", test))]
    pub(crate) const fn probe_loopback_v4() -> Ipv4Addr {
        Ipv4Addr::LOCALHOST
    }

    /// Helper used by backend probes for well-known loopback listeners.
    #[cfg(any(target_os = "linux", target_os = "android", test))]
    pub(crate) const fn probe_loopback_v6() -> Ipv6Addr {
        Ipv6Addr::LOCALHOST
    }
}

/// Sort and merge overlapping or adjacent inclusive UID ranges (`end + 1 >= next_start`).
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn coalesce_uid_ranges(ranges: &[(u32, u32)]) -> Vec<(u32, u32)> {
    if ranges.is_empty() {
        return Vec::new();
    }
    let mut sorted = ranges.to_vec();
    sorted.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(sorted.len());
    for (start, end) in sorted {
        let norm_end = end.max(start);
        if let Some((_, last_end)) = merged.last_mut() {
            if last_end.saturating_add(1) >= start {
                *last_end = (*last_end).max(norm_end);
                continue;
            }
        }
        merged.push((start, norm_end));
    }
    merged
}

/// Iterate over interface patterns excluding exact `"lo"` (which is handled explicitly at step 6).
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn non_loopback_ifaces(ifaces: &[String]) -> impl Iterator<Item = &str> {
    ifaces.iter().map(String::as_str).filter(|s| *s != "lo")
}

/// Normalize an interface pattern for nftables (trailing `+` becomes `*`).
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn nft_iface_pattern(s: &str) -> String {
    match s.strip_suffix('+') {
        Some(stem) => format!("{stem}*"),
        None => s.to_owned(),
    }
}

/// Normalize an interface pattern for iptables (trailing `*` becomes `+`).
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn iptables_iface_pattern(s: &str) -> String {
    match s.strip_suffix('*') {
        Some(stem) => format!("{stem}+"),
        None => s.to_owned(),
    }
}

/// Multicast and broadcast destinations exempted from `:53` hijack.
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(super) const DNS_EXEMPT_V4: &[&str] = &["224.0.0.0/4", "255.255.255.255/32"];
/// IPv6 multicast and link-local (`fe80::/10`) destinations exempted from `:53`
/// hijack so router-advertised link-local resolvers (e.g. `fe80::1:53`) are not
/// steered into transparent UDP sockets that reject link-local destinations.
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(super) const DNS_EXEMPT_V6: &[&str] = &["ff00::/8", "fe80::/10"];

#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(super) const fn dns_exempt_cidrs(v6: bool) -> &'static [&'static str] {
    if v6 {
        DNS_EXEMPT_V6
    } else {
        DNS_EXEMPT_V4
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(super) const fn loopback_cidr(v6: bool) -> &'static str {
    if v6 {
        "::1/128"
    } else {
        "127.0.0.0/8"
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(super) const fn proto_name(proto: L4Proto) -> &'static str {
    match proto {
        L4Proto::Tcp => "tcp",
        L4Proto::Udp => "udp",
    }
}

/// Validate a Linux interface name or single-trailing-wildcard pattern (`1..=15` bytes).
pub(crate) fn is_valid_iface_pattern(s: &str) -> bool {
    if s.is_empty() || s.len() > 15 {
        return false;
    }
    let stem = s.strip_suffix(['*', '+']).unwrap_or(s);
    if stem.is_empty() {
        return false;
    }
    stem.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample_plan() -> TproxyFirewallPlan {
        TproxyFirewallPlan {
            v4_listen: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7893)),
            v6_listen: Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 7893, 0, 0)),
            bypass_mark: (0x1000_0000, 0x1000_0000),
            intercept_mark: (0x2000_0000, 0x2000_0000),
            route_table: 100,
            route_rule_priority: 1000,
            dns_hijack: true,
            special_uid_ranges: None,
            block_ports: vec![(L4Proto::Tcp, 853)],
            fake_ip_v4: Some("198.18.0.0/15".parse().unwrap()),
            fake_ip_v6: Some("fc00::/18".parse().unwrap()),
            bypass_ifaces: vec!["tun+".into(), "lo".into()],
            bypass_cidrs_v4: vec!["10.0.0.0/8".parse().unwrap()],
            bypass_cidrs_v6: vec!["fd00::/8".parse().unwrap()],
            uid_filter: UidFilter::All,
            include_root: false,
            lan_ifaces: Vec::new(),
        }
    }

    #[test]
    fn valid_plan_passes() {
        sample_plan().validate().unwrap();
    }

    #[test]
    fn requires_at_least_one_family() {
        let mut plan = sample_plan();
        plan.v4_listen = None;
        plan.v6_listen = None;
        assert!(plan.validate().is_err());
    }

    #[test]
    fn rejects_zero_ports_and_bad_v6_listen() {
        let mut p = sample_plan();
        p.v4_listen = Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        assert!(p.validate().is_err());

        let mut p = sample_plan();
        p.v6_listen = Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0));
        assert!(p.validate().is_err());

        let mut p = sample_plan();
        p.v6_listen = Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 7893, 0, 3));
        assert!(p.validate().is_err());

        let mut p = sample_plan();
        let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        p.v6_listen = Some(SocketAddrV6::new(mapped, 7893, 0, 0));
        assert!(p.validate().is_err());

        let mut p = sample_plan();
        let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
        p.v6_listen = Some(SocketAddrV6::new(link_local, 7893, 0, 0));
        assert!(p.validate().is_err());
    }

    #[test]
    fn rejects_invalid_or_overlapping_marks() {
        let mut p = sample_plan();
        p.bypass_mark = (0, 0x10);
        assert!(p.validate().is_err());

        let mut p = sample_plan();
        p.bypass_mark = (0x10, 0);
        assert!(p.validate().is_err());

        let mut p = sample_plan();
        p.bypass_mark = (0x30, 0x10);
        assert!(p.validate().is_err());

        let mut p = sample_plan();
        p.intercept_mark = (0, 0x20);
        assert!(p.validate().is_err());

        let mut p = sample_plan();
        p.intercept_mark = (0x20, 0);
        assert!(p.validate().is_err());

        let mut p = sample_plan();
        p.intercept_mark = (0x21, 0x20);
        assert!(p.validate().is_err());

        let mut p = sample_plan();
        p.bypass_mark = (0x10, 0x30);
        p.intercept_mark = (0x20, 0x20);
        assert!(p.validate().is_err());
    }

    #[test]
    fn rejects_zero_table_priority_and_block_port() {
        let mut p = sample_plan();
        p.route_table = 0;
        assert!(p.validate().is_err());

        let mut p = sample_plan();
        p.route_rule_priority = 0;
        assert!(p.validate().is_err());

        let mut p = sample_plan();
        p.block_ports = vec![(L4Proto::Udp, 0)];
        assert!(p.validate().is_err());
    }

    #[test]
    fn validates_iface_patterns_and_lan_loopback() {
        for good in [
            "eth0",
            "wlan+",
            "tun*",
            "br-lan.1",
            "a_b-c.d",
            "abcdefghijklmno",
        ] {
            assert!(is_valid_iface_pattern(good), "expected valid: {good}");
        }
        for bad in [
            "",
            "*",
            "+",
            "eth**",
            "eth*+",
            "e*th0",
            "eth 0",
            "eth\n0",
            "eth\"0",
            "eth;0",
            "abcdefghijklmnop",
            "tun0/",
        ] {
            assert!(!is_valid_iface_pattern(bad), "expected invalid: {bad:?}");
        }

        for bad_lan in ["lo", "lo*", "lo+"] {
            let mut p = sample_plan();
            p.lan_ifaces = vec![bad_lan.into()];
            assert!(
                p.validate().is_err(),
                "expected lan_ifaces error for {bad_lan}"
            );
        }

        let mut p = sample_plan();
        p.bypass_ifaces = vec!["bad;name".into()];
        assert!(p.validate().is_err());
    }

    #[test]
    fn validates_uid_ranges_and_coalesces() {
        let mut p = sample_plan();
        p.uid_filter = UidFilter::Allow(vec![(1001, 1000)]);
        assert!(p.validate().is_err());

        let mut p = sample_plan();
        p.uid_filter = UidFilter::Exclude(vec![(10, 5)]);
        assert!(p.validate().is_err());

        assert_eq!(
            coalesce_uid_ranges(&[(10, 12), (5, 7), (8, 9), (12, 15), (20, 20)]),
            vec![(5, 15), (20, 20)]
        );
        assert_eq!(
            coalesce_uid_ranges(&[(u32::MAX - 1, u32::MAX), (u32::MAX, u32::MAX)]),
            vec![(u32::MAX - 1, u32::MAX)]
        );
        assert!(coalesce_uid_ranges(&[]).is_empty());
    }

    #[test]
    fn iface_helpers_normalize_wildcards_and_skip_lo() {
        assert_eq!(nft_iface_pattern("wlan+"), "wlan*");
        assert_eq!(nft_iface_pattern("wlan*"), "wlan*");
        assert_eq!(nft_iface_pattern("eth0"), "eth0");
        assert_eq!(iptables_iface_pattern("wlan*"), "wlan+");
        assert_eq!(iptables_iface_pattern("wlan+"), "wlan+");
        assert_eq!(iptables_iface_pattern("eth0"), "eth0");

        let list = vec!["lo".into(), "tun+".into(), "lo".into(), "wg0".into()];
        let out: Vec<&str> = non_loopback_ifaces(&list).collect();
        assert_eq!(out, vec!["tun+", "wg0"]);
    }

    #[test]
    fn check_updatable_rejects_immutable_fields() {
        let base = sample_plan();
        let mut mutable = base.clone();
        mutable.dns_hijack = false;
        mutable.include_root = true;
        mutable.uid_filter = UidFilter::Allow(vec![(1000, 1000)]);
        mutable.lan_ifaces = vec!["wlan+".into()];
        base.check_updatable_to(&mutable).unwrap();

        let mut bad = base.clone();
        bad.v4_listen = None;
        assert!(base.check_updatable_to(&bad).is_err());

        let mut bad = base.clone();
        bad.v6_listen = Some(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 7894, 0, 0));
        assert!(base.check_updatable_to(&bad).is_err());

        let mut bad = base.clone();
        bad.bypass_mark = (0x0100_0000, 0x0100_0000);
        assert!(base.check_updatable_to(&bad).is_err());

        let mut bad = base.clone();
        bad.intercept_mark = (0x0200_0000, 0x0200_0000);
        assert!(base.check_updatable_to(&bad).is_err());

        let mut bad = base.clone();
        bad.route_table = 101;
        assert!(base.check_updatable_to(&bad).is_err());

        let mut bad = base.clone();
        bad.route_rule_priority = 1001;
        assert!(base.check_updatable_to(&bad).is_err());
    }
}
