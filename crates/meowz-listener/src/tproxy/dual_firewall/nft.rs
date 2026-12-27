//! Per-family (`table ip` / `table ip6`) nftables backend for dual-stack TPROXY.
//!
//! Separate `ip` and `ip6` tables are used instead of `inet` because `type route`
//! hooks in `inet` require Linux 5.10+.

#[cfg(any(target_os = "linux", target_os = "android", test))]
use std::fmt::Write as _;
use std::io;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::process::{Command, Output, Stdio};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::Ordering;
#[cfg(any(target_os = "linux", target_os = "android"))]
use tracing::info;

use super::plan::TproxyFirewallPlan;
#[cfg(any(target_os = "linux", target_os = "android", test))]
use super::plan::{
    coalesce_uid_ranges, dns_exempt_cidrs, loopback_cidr, nft_iface_pattern, non_loopback_ifaces,
    proto_name, UidFilter,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::{random_id, run_cmd_with_android_fallback, INSTANCE_SEQ, SETUP_LOCK};

#[cfg(any(target_os = "linux", target_os = "android"))]
const NFT_TABLE_V4_PREFIX: &str = "meowz_tproxy4";
#[cfg(any(target_os = "linux", target_os = "android"))]
const NFT_TABLE_V6_PREFIX: &str = "meowz_tproxy6";
#[cfg(any(target_os = "linux", target_os = "android"))]
const NFT_PROBE_V4_PREFIX: &str = "meowz_tproxy4_probe";
#[cfg(any(target_os = "linux", target_os = "android"))]
const NFT_PROBE_V6_PREFIX: &str = "meowz_tproxy6_probe";

#[cfg(any(target_os = "linux", target_os = "android", test))]
const fn nft_family(v6: bool) -> &'static str {
    if v6 {
        "ip6"
    } else {
        "ip"
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
const fn l3_daddr(v6: bool) -> &'static str {
    if v6 {
        "ip6 daddr"
    } else {
        "ip daddr"
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn mark_match(val: u32, mask: u32) -> String {
    format!("meta mark & 0x{mask:x} == 0x{val:x}")
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn mark_set(val: u32, mask: u32) -> String {
    let inv_mask = !mask;
    format!("meta mark set meta mark & 0x{inv_mask:x} | 0x{val:x}")
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn write_rule(out: &mut String, table: &str, rule: std::fmt::Arguments<'_>) {
    // nft normalizes expressions on readback. Label each rule so a third-party
    // insertion in an otherwise owned chain is detectable even after a crash.
    let _ = writeln!(out, "    {rule} comment \"{table}\"");
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn write_tproxy_pair(out: &mut String, table: &str, listen: &str, set_mark: &str) {
    for proto in ["tcp", "udp"] {
        write_rule(
            out,
            table,
            format_args!("meta l4proto {proto} {set_mark} tproxy to {listen} accept"),
        );
    }
}

/// Build the atomic `nft -f -` script exclusively creating `table ip/ip6 <table>`.
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn build_nft_ruleset(table: &str, v6: bool, plan: &TproxyFirewallPlan) -> String {
    let fam = nft_family(v6);
    let daddr = l3_daddr(v6);
    let listen = if v6 {
        plan.v6_listen.map_or_else(String::new, |a| a.to_string())
    } else {
        plan.v4_listen.map_or_else(String::new, |a| a.to_string())
    };
    let (bp_val, bp_mask) = plan.bypass_mark;
    let (in_val, in_mask) = plan.intercept_mark;
    let bp_match = mark_match(bp_val, bp_mask);
    let in_match = mark_match(in_val, in_mask);
    let in_set = mark_set(in_val, in_mask);
    let fake_ip = if v6 {
        plan.fake_ip_v6.map(|n| n.to_string())
    } else {
        plan.fake_ip_v4.map(|n| n.to_string())
    };
    let has_lan = !plan.lan_ifaces.is_empty();

    let mut s = String::new();
    macro_rules! rule {
        ($($args:tt)*) => {
            write_rule(&mut s, table, format_args!($($args)*))
        };
    }
    let _ = writeln!(s, "create table {fam} {table}");
    let _ = writeln!(s, "table {fam} {table} {{");
    let _ = writeln!(s, "  chain owner_{table} {{");
    let _ = writeln!(s, "  }}");

    // Helper chain for OUTPUT `:53`: excludes multicast/broadcast (and fe80::/10 on v6)
    // via `accept` so those packets never fall through to step 10 even if omitted from bypass_cidrs.
    if plan.dns_hijack {
        let _ = writeln!(s, "  chain dns_out {{");
        for cidr in dns_exempt_cidrs(v6) {
            rule!("{daddr} {cidr} accept");
        }
        rule!("{in_set} accept");
        let _ = writeln!(s, "  }}");
    }

    if has_lan && plan.dns_hijack {
        let _ = writeln!(s, "  chain dns_lan {{");
        for cidr in dns_exempt_cidrs(v6) {
            rule!("{daddr} {cidr} accept");
        }
        write_tproxy_pair(&mut s, table, &listen, &in_set);
        let _ = writeln!(s, "  }}");
    }

    // 10-step OUTPUT chain (first match wins).
    let _ = writeln!(s, "  chain output {{");
    let _ = writeln!(
        s,
        "    type route hook output priority mangle; policy accept;"
    );
    // 1. bypass_mark
    rule!("{bp_match} accept");
    // 2. non-TCP/UDP
    rule!("meta l4proto != tcp meta l4proto != udp accept");
    // 3. non-lo bypass_ifaces
    for iface in non_loopback_ifaces(&plan.bypass_ifaces) {
        let pat = nft_iface_pattern(iface);
        rule!("oifname \"{pat}\" accept");
    }
    // 4/5. Positive socket UID predicates keep scoped DNS/fake-IP
    // shortcuts from intercepting exempt applications or shared resolvers.
    let scopes: Vec<String> = match &plan.special_uid_ranges {
        None => vec![String::new()],
        Some(ranges) => coalesce_uid_ranges(ranges)
            .into_iter()
            .map(|(start, end)| {
                if start == end {
                    format!("meta skuid {start} ")
                } else {
                    format!("meta skuid {start}-{end} ")
                }
            })
            .collect(),
    };
    for scope in &scopes {
        if let Some(ref net) = fake_ip {
            rule!("{scope}{daddr} {net} {in_set} accept");
        }
        if plan.dns_hijack {
            rule!("{scope}tcp dport 53 jump dns_out");
            rule!("{scope}udp dport 53 jump dns_out");
        }
    }
    // 6. loopback: clear intercept_mask on `oif lo` before accepting so
    // kernel-reflected replies (Android `fwmark_reflect=1` / `tcp_fwmark_accept=1`
    // RST, TIME_WAIT ACK, or unmarked SYN-ACK) do not re-enter PREROUTING with
    // `intercept_mark` and get NF_DROP'd by TPROXY. Steps 4 (fake-IP) and 5
    // (`:53` hijack) have already exited; clearing only `in_mask` preserves
    // Android `netd`'s low-20-bit fwmark.
    let inv_in_mask = !in_mask;
    rule!("oifname \"lo\" {in_match} meta mark set meta mark & 0x{inv_in_mask:x} accept");
    rule!("oifname \"lo\" accept");
    rule!("{daddr} {} accept", loopback_cidr(v6));
    // 7. bypass_cidrs
    if v6 {
        for cidr in &plan.bypass_cidrs_v6 {
            rule!("{daddr} {cidr} accept");
        }
    } else {
        for cidr in &plan.bypass_cidrs_v4 {
            rule!("{daddr} {cidr} accept");
        }
    }
    // 8. block_ports before `!include_root` / `uid_filter` so root-owned DNS
    // clients (e.g. Android `netd` UID 0 Private DNS over TCP/853) cannot
    // bypass the block; our own upstreams already exited at step 1 via bypass_mark.
    for &(proto, port) in &plan.block_ports {
        rule!("{} dport {port} drop", proto_name(proto));
    }
    // Scoped positives have already terminated. Do not let an unmatched
    // DNS/fake-IP packet fall through to an ordinary UID/default mark.
    // Retain loopback mark cleanup and explicit drops before these accepts.
    if plan.special_uid_ranges.is_some() {
        if let Some(ref net) = fake_ip {
            rule!("{daddr} {net} accept");
        }
        if plan.dns_hijack {
            rule!("tcp dport 53 accept");
            rule!("udp dport 53 accept");
        }
    }
    // 9. uid_filter + include_root
    if !plan.include_root {
        rule!("meta skuid 0 accept");
    }
    match &plan.uid_filter {
        UidFilter::All => {
            // 10. default mark
            rule!("{in_set} accept");
        }
        UidFilter::Exclude(ranges) => {
            for (start, end) in coalesce_uid_ranges(ranges) {
                if start == end {
                    rule!("meta skuid {start} accept");
                } else {
                    rule!("meta skuid {start}-{end} accept");
                }
            }
            // 10. default mark
            rule!("{in_set} accept");
        }
        UidFilter::Allow(ranges) => {
            let coalesced = coalesce_uid_ranges(ranges);
            if plan.include_root && coalesced.first().is_none_or(|(start, _)| *start != 0) {
                rule!("meta skuid 0 {in_set} accept");
            }
            for (start, end) in coalesced {
                if start == end {
                    rule!("meta skuid {start} {in_set} accept");
                } else {
                    rule!("meta skuid {start}-{end} {in_set} accept");
                }
            }
            // 10. default accept
            rule!("accept");
        }
    }
    let _ = writeln!(s, "  }}");

    // Non-UID PREROUTING chain for forwarded/LAN interfaces.
    if has_lan {
        let _ = writeln!(s, "  chain prerouting_lan {{");
        // 1. bypass_mark
        rule!("{bp_match} accept");
        // 2. non-TCP/UDP
        rule!("meta l4proto != tcp meta l4proto != udp accept");
        // 3. fake_ip
        if let Some(ref net) = fake_ip {
            for proto in ["tcp", "udp"] {
                rule!("meta l4proto {proto} {daddr} {net} {in_set} tproxy to {listen} accept");
            }
        }
        // 4. dns_hijack
        if plan.dns_hijack {
            rule!("tcp dport 53 jump dns_lan");
            rule!("udp dport 53 jump dns_lan");
        }
        // 5. bypass_cidrs
        if v6 {
            for cidr in &plan.bypass_cidrs_v6 {
                rule!("{daddr} {cidr} accept");
            }
        } else {
            for cidr in &plan.bypass_cidrs_v4 {
                rule!("{daddr} {cidr} accept");
            }
        }
        // 6. block_ports
        for &(proto, port) in &plan.block_ports {
            rule!("{} dport {port} drop", proto_name(proto));
        }
        // 7. default TPROXY (sets intercept_mark so routing delivers locally)
        write_tproxy_pair(&mut s, table, &listen, &in_set);
        let _ = writeln!(s, "  }}");
    }

    // PREROUTING base chain.
    let _ = writeln!(s, "  chain prerouting {{");
    let _ = writeln!(
        s,
        "    type filter hook prerouting priority mangle; policy accept;"
    );
    for proto in ["tcp", "udp"] {
        rule!("iifname \"lo\" meta l4proto {proto} {in_match} tproxy to {listen} accept");
    }
    for iface in &plan.lan_ifaces {
        let pat = nft_iface_pattern(iface);
        rule!("iifname \"{pat}\" jump prerouting_lan");
    }
    let _ = writeln!(s, "  }}");
    let _ = writeln!(s, "}}");
    s
}

/// Build the capability probe ruleset for `table ip/ip6`.
///
/// When `live_fallback` is true, each base chain opens with `return` so real traffic is
/// never touched while the kernel still validates every hook/match/target expression.
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn build_nft_probe_ruleset(table: &str, v6: bool, live_fallback: bool) -> String {
    let fam = nft_family(v6);
    let listen = if v6 {
        format!("[{}]:1", TproxyFirewallPlan::probe_loopback_v6())
    } else {
        format!("{}:1", TproxyFirewallPlan::probe_loopback_v4())
    };
    let mut s = String::new();
    let _ = writeln!(s, "create table {fam} {table}");
    let _ = writeln!(s, "table {fam} {table} {{");
    let _ = writeln!(s, "  chain output {{");
    let _ = writeln!(
        s,
        "    type route hook output priority mangle; policy accept;"
    );
    if live_fallback {
        let _ = writeln!(s, "    return");
    }
    let _ = writeln!(s, "    meta mark & 0x10000000 == 0x10000000 accept");
    write_rule(&mut s, table, format_args!("meta skuid 0-0 accept"));
    let _ = writeln!(
        s,
        "    meta mark set meta mark & 0xdfffffff | 0x20000000 accept"
    );
    let _ = writeln!(s, "  }}");
    let _ = writeln!(s, "  chain prerouting {{");
    let _ = writeln!(
        s,
        "    type filter hook prerouting priority mangle; policy accept;"
    );
    if live_fallback {
        let _ = writeln!(s, "    return");
    }
    let _ = writeln!(s, "    meta l4proto tcp tproxy to {listen} accept");
    let _ = writeln!(s, "    meta l4proto udp tproxy to {listen} accept");
    let _ = writeln!(s, "  }}");
    let _ = writeln!(s, "}}");
    if live_fallback {
        // One transaction: a collision aborts creation AND deletion. Even
        // an interrupted probe cannot leave behind an installed table.
        let _ = writeln!(s, "delete table {fam} {table}");
    }
    s
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn stderr_rejects_check_flag(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    (lower.contains("-c") || lower.contains("'c'") || lower.contains("--check"))
        && (lower.contains("unknown option")
            || lower.contains("invalid option")
            || lower.contains("unrecognized option"))
}

/// Accept only our empty ownership marker, known chains and labelled rules.
/// An identically named table alone is never evidence of ownership.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn owned_listing(fam: &str, table: &str, listing: &str) -> bool {
    let mut lines = listing.lines().map(str::trim).filter(|l| !l.is_empty());
    let header = format!("table {fam} {table} {{");
    if lines.next() != Some(header.as_str()) {
        return false;
    }

    let owner = format!("owner_{table}");
    let label = format!(" comment \"{table}\"");
    let mut chains = std::collections::HashSet::new();
    while let Some(line) = lines.next() {
        if line == "}" {
            return lines.next().is_none()
                && chains.contains(owner.as_str())
                && chains.contains("output")
                && chains.contains("prerouting");
        }
        let Some(name) = line
            .strip_prefix("chain ")
            .and_then(|s| s.strip_suffix(" {"))
        else {
            return false;
        };
        if !chains.insert(name) {
            return false;
        }
        let hook = match name {
            n if n == owner => {
                if lines.next() != Some("}") {
                    return false;
                }
                continue;
            }
            "output" => Some("type route hook output priority "),
            "prerouting" => Some("type filter hook prerouting priority "),
            "dns_out" | "dns_lan" | "prerouting_lan" => None,
            _ => return false,
        };
        if let Some(prefix) = hook {
            let priority = lines.next().and_then(|s| s.strip_prefix(prefix));
            if !matches!(
                priority,
                Some("mangle; policy accept;" | "-150; policy accept;")
            ) {
                return false;
            }
        }
        let mut has_rule = false;
        for rule in lines.by_ref() {
            if rule == "}" {
                break;
            }
            if !rule.ends_with(&label) {
                return false;
            }
            has_rule = true;
        }
        if !has_rule {
            return false;
        }
    }
    false
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn run_nft(args: &[&str], script: Option<&str>) -> io::Result<Output> {
    let Some(script) = script else {
        return run_cmd_with_android_fallback("nft", |bin| {
            Command::new(bin).env("LC_ALL", "C").args(args).output()
        });
    };
    let child = run_cmd_with_android_fallback("nft", |bin| {
        Command::new(bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    })?;
    super::finish_batch(child, script)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn require_success(output: &Output, action: &str) -> io::Result<()> {
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "nft {action} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) struct NftFamilyGuard {
    table: String,
    v6: bool,
    pid: u32,
    seq: u32,
    torn_down: bool,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl NftFamilyGuard {
    pub(super) fn setup(v6: bool, plan: &TproxyFirewallPlan) -> io::Result<Self> {
        let _setup = SETUP_LOCK.lock();
        let guard = Self::from_identity(v6, std::process::id(), random_id()?);
        let table = &guard.table;
        let fam = nft_family(v6);
        let script = build_nft_ruleset(table, v6, plan);
        let output = run_nft(&["-f", "-"], Some(&script))?;
        require_success(&output, &format!("create {fam} {table}"))?;
        info!("nftables table '{fam} {table}' applied");
        Ok(guard)
    }

    pub(super) fn identity(&self) -> (u32, u32) {
        (self.pid, self.seq)
    }

    pub(super) fn from_identity(v6: bool, pid: u32, seq: u32) -> Self {
        let prefix = if v6 {
            NFT_TABLE_V6_PREFIX
        } else {
            NFT_TABLE_V4_PREFIX
        };
        Self {
            table: format!("{prefix}_{pid}_{seq}"),
            v6,
            pid,
            seq,
            torn_down: false,
        }
    }

    /// Only a missing table is idempotently clean. A failed read or foreign
    /// replacement must leave the guard (and its receipt) available for retry.
    fn present(
        &self,
        run: &mut impl FnMut(&[&str], Option<&str>) -> io::Result<Output>,
    ) -> io::Result<bool> {
        if self.torn_down {
            return Ok(false);
        }
        let fam = nft_family(self.v6);
        let table = &self.table;
        let output = run(&["list", "table", fam, table], None)?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.lines().any(|line| {
                line.starts_with("Error: No such file or directory")
                    || line == "Error: Could not process rule: No such file or directory"
            }) {
                return Ok(false);
            }
            require_success(&output, &format!("list table {fam} {table}"))?;
        }
        if !std::str::from_utf8(&output.stdout).is_ok_and(|s| owned_listing(fam, table, s)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing to modify unverified nft table {fam} {table}"),
            ));
        }
        Ok(true)
    }

    fn missing(&self) -> io::Error {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("missing nft table {} {}", nft_family(self.v6), self.table),
        )
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        if self.present(&mut run_nft)? {
            Ok(())
        } else {
            Err(self.missing())
        }
    }

    pub(super) fn update(&mut self, plan: &TproxyFirewallPlan) -> io::Result<()> {
        self.change(Some(plan), run_nft)
    }

    pub(super) fn teardown(&mut self) -> io::Result<()> {
        self.change(None, run_nft)
    }

    fn change(
        &mut self,
        next: Option<&TproxyFirewallPlan>,
        mut run: impl FnMut(&[&str], Option<&str>) -> io::Result<Output>,
    ) -> io::Result<()> {
        let fam = nft_family(self.v6);
        let table = &self.table;
        if !self.present(&mut run)? {
            if next.is_some() {
                return Err(self.missing());
            }
            self.torn_down = true;
            return Ok(());
        }
        // Recheck the marker inside the same transaction as the destructive
        // operation. A name reused after the listing lacks our marker, so the
        // entire batch fails without touching the replacement.
        let mut script =
            format!("delete chain {fam} {table} owner_{table}\ndelete table {fam} {table}\n");
        if let Some(plan) = next {
            script.push_str(&build_nft_ruleset(table, self.v6, plan));
        }
        let output = run(&["-f", "-"], Some(&script))?;
        require_success(&output, &format!("change {fam} {table}"))?;
        if next.is_none() {
            self.torn_down = true;
            info!("nftables table '{fam} {table}' deleted");
        }
        Ok(())
    }

    pub(super) fn is_torn_down(&self) -> bool {
        self.torn_down
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn probe(v6: bool) -> io::Result<()> {
    let seq = INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let prefix = if v6 {
        NFT_PROBE_V6_PREFIX
    } else {
        NFT_PROBE_V4_PREFIX
    };
    let table = format!("{prefix}_{}_{seq}", std::process::id());
    probe_with(&table, v6, run_nft)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn probe_with(
    table: &str,
    v6: bool,
    mut run: impl FnMut(&[&str], Option<&str>) -> io::Result<Output>,
) -> io::Result<()> {
    let fam = nft_family(v6);
    let dry_script = build_nft_probe_ruleset(table, v6, false);
    let dry_out = run(&["-c", "-f", "-"], Some(&dry_script))?;
    if dry_out.status.success() {
        return Ok(());
    }
    if !stderr_rejects_check_flag(&String::from_utf8_lossy(&dry_out.stderr)) {
        return require_success(&dry_out, &format!("{fam} capability probe"));
    }

    // Older nft binaries lack `-c`. Never follow a failed create with cleanup.
    let live_script = build_nft_probe_ruleset(table, v6, true);
    let live_out = run(&["-f", "-"], Some(&live_script))?;
    require_success(&live_out, &format!("{fam} live fallback probe"))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) struct NftFamilyGuard;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl NftFamilyGuard {
    pub(super) fn setup(_v6: bool, _plan: &TproxyFirewallPlan) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "nftables TPROXY firewall is only supported on Linux/Android",
        ))
    }

    pub(super) fn update(&mut self, _plan: &TproxyFirewallPlan) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "nftables TPROXY firewall is only supported on Linux/Android",
        ))
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "matches Linux/Android NftFamilyGuard API"
    )]
    pub(super) fn teardown(&mut self) -> io::Result<()> {
        Ok(())
    }

    pub(super) fn is_torn_down(&self) -> bool {
        true
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) fn probe(_v6: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "nftables TPROXY firewall is only supported on Linux/Android",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tproxy::dual_firewall::plan::tests::sample_plan;

    fn idx(s: &str, needle: &str) -> usize {
        s.find(needle)
            .unwrap_or_else(|| panic!("missing {needle:?} in:\n{s}"))
    }

    #[test]
    fn scoped_shortcuts_require_positive_socket_uid_in_both_families() {
        let mut plan = sample_plan();
        plan.uid_filter = UidFilter::Allow(vec![(10124, 10124)]);
        plan.special_uid_ranges = Some(vec![(10124, 10124)]);
        plan.block_ports.clear();
        for v6 in [false, true] {
            let rules = build_nft_ruleset("scope_test", v6, &plan);
            let out = &rules[idx(&rules, "chain output {")..idx(&rules, "chain prerouting {")];
            let shortcuts: Vec<_> = out
                .lines()
                .filter(|r| {
                    r.contains("dport 53 jump")
                        || (r.contains(if v6 { "fc00::/18" } else { "198.18.0.0/15" })
                            && r.contains("meta mark set"))
                })
                .collect();
            assert_eq!(shortcuts.len(), 3);
            assert!(shortcuts.iter().all(|r| r.contains("meta skuid 10124 ")));
            assert!(!out.contains("dport 853"));
        }
        plan.special_uid_ranges = Some(vec![]);
        let rules = build_nft_ruleset("scope_test", false, &plan);
        let out = &rules[idx(&rules, "chain output {")..idx(&rules, "chain prerouting {")];
        assert!(!out.contains("dport 53 jump") && !out.contains("198.18.0.0/15 meta mark set"));
    }

    #[test]
    fn scoped_shortcut_misses_cannot_reach_exclude_default_mark() {
        let mut plan = sample_plan();
        plan.uid_filter = UidFilter::Exclude(vec![(10123, 10123)]);
        plan.lan_ifaces = vec!["br0".into()];
        for v6 in [false, true] {
            let fake = if v6 {
                "ip6 daddr fc00::/18"
            } else {
                "ip daddr 198.18.0.0/15"
            };
            for scope in [vec![(10124, 10124)], vec![]] {
                plan.special_uid_ranges = Some(scope.clone());
                let rules = build_nft_ruleset("scope_test", v6, &plan);
                let out =
                    &rules[idx(&rules, "chain output {")..idx(&rules, "chain prerouting_lan {")];
                let cleanup = idx(out, "oifname \"lo\" accept");
                let block = idx(out, "tcp dport 853 drop");
                let excluded = idx(out, "meta skuid 10123 accept");
                let default = idx(
                    &out[excluded..],
                    "meta mark set meta mark & 0xdfffffff | 0x20000000 accept",
                );
                assert!(default > 0);
                for condition in [fake, "tcp dport 53", "udp dport 53"] {
                    let bypass = idx(out, &format!("{condition} accept"));
                    assert!(cleanup < block && block < bypass && bypass < excluded);
                    let scoped = format!("meta skuid 10124 {condition} ");
                    assert_eq!(out[..cleanup].contains(&scoped), !scope.is_empty());
                }
                assert!(rules.contains("udp dport 53 jump dns_lan"));
            }
        }
        plan.dns_hijack = false;
        plan.fake_ip_v4 = None;
        let scoped = build_nft_ruleset("scope_test", false, &plan);
        plan.special_uid_ranges = None;
        assert_eq!(scoped, build_nft_ruleset("scope_test", false, &plan));
    }

    #[test]
    fn v4_output_follows_ten_step_order() {
        let mut plan = sample_plan();
        plan.uid_filter = UidFilter::Exclude(vec![(1000, 1002), (1003, 1005)]);
        let rs = build_nft_ruleset("meowz_tproxy4_1_0", false, &plan);

        assert!(rs.starts_with("create table ip meowz_tproxy4_1_0\n"));
        assert!(!rs.contains("add table"));
        assert!(!rs.contains("delete table"));
        assert!(rs.contains("table ip meowz_tproxy4_1_0 {"));
        assert!(rs.contains("type route hook output priority mangle; policy accept;"));
        assert!(rs.contains("type filter hook prerouting priority mangle; policy accept;"));

        let out_section = &rs[idx(&rs, "chain output {")..idx(&rs, "chain prerouting {")];
        let p_mark = idx(out_section, "meta mark & 0x10000000 == 0x10000000 accept");
        let p_l4 = idx(
            out_section,
            "meta l4proto != tcp meta l4proto != udp accept",
        );
        let p_iface = idx(out_section, "oifname \"tun*\" accept");
        let p_fake = idx(
            out_section,
            "ip daddr 198.18.0.0/15 meta mark set meta mark & 0xdfffffff | 0x20000000 accept",
        );
        let p_dns = idx(out_section, "tcp dport 53 jump dns_out");
        let p_lo_clear = idx(
            out_section,
            "oifname \"lo\" meta mark & 0x20000000 == 0x20000000 meta mark set meta mark & 0xdfffffff accept",
        );
        let p_lo = idx(out_section, "oifname \"lo\" accept");
        let p_lo_cidr = idx(out_section, "ip daddr 127.0.0.0/8 accept");
        let p_bypass_cidr = idx(out_section, "ip daddr 10.0.0.0/8 accept");
        let p_block = idx(out_section, "tcp dport 853 drop");
        let p_root = idx(out_section, "meta skuid 0 accept");
        let p_excl = idx(out_section, "meta skuid 1000-1005 accept");
        let p_default = out_section
            .rfind("meta mark set meta mark & 0xdfffffff | 0x20000000 accept")
            .unwrap();

        assert!(p_mark < p_l4);
        assert!(p_l4 < p_iface);
        assert!(p_iface < p_fake);
        assert!(p_fake < p_dns);
        assert!(p_dns < p_lo_clear);
        assert!(p_lo_clear < p_lo);
        assert!(p_lo < p_lo_cidr);
        assert!(p_lo_cidr < p_bypass_cidr);
        assert!(p_bypass_cidr < p_block);
        assert!(p_block < p_root);
        assert!(p_root < p_excl);
        assert!(p_excl < p_default);
        // Exact "lo" must be skipped in step 3 (handled at step 6).
        assert!(!out_section[..p_dns].contains("oifname \"lo\""));

        let dns_section = &rs[idx(&rs, "chain dns_out {")..idx(&rs, "chain output {")];
        assert!(dns_section.contains("ip daddr 224.0.0.0/4 accept"));
        assert!(dns_section.contains("ip daddr 255.255.255.255/32 accept"));
    }

    #[test]
    fn v6_excludes_fe80_and_ff00_on_dns_and_uses_ip6_table() {
        let plan = sample_plan();
        let rs = build_nft_ruleset("meowz_tproxy6_1_0", true, &plan);
        assert!(rs.contains("table ip6 meowz_tproxy6_1_0 {"));
        assert!(rs.contains("ip6 daddr ff00::/8 accept"));
        assert!(rs.contains("ip6 daddr fe80::/10 accept"));
        assert!(rs.contains("ip6 daddr fc00::/18 meta mark set"));
        assert!(rs.contains(
            "oifname \"lo\" meta mark & 0x20000000 == 0x20000000 meta mark set meta mark & 0xdfffffff accept"
        ));
        assert!(rs.contains("ip6 daddr ::1/128 accept"));
        assert!(rs.contains("ip6 daddr fd00::/8 accept"));
        assert!(rs.contains("tproxy to [::1]:7893 accept"));
        assert!(!rs.contains("ip daddr "));
    }

    #[test]
    fn allow_empty_with_no_root_still_marks_fake_ip_and_dns() {
        let mut plan = sample_plan();
        plan.uid_filter = UidFilter::Allow(Vec::new());
        plan.include_root = false;
        let rs = build_nft_ruleset("meowz_tproxy4_1_0", false, &plan);
        let out = &rs[idx(&rs, "chain output {")..idx(&rs, "chain prerouting {")];
        assert!(out.contains("ip daddr 198.18.0.0/15 meta mark set"));
        assert!(out.contains("tcp dport 53 jump dns_out"));
        assert!(out.contains("meta skuid 0 accept"));
        assert!(out
            .trim_end()
            .ends_with("accept comment \"meowz_tproxy4_1_0\"\n  }"));
    }

    #[test]
    fn allow_with_include_root_marks_uid_zero() {
        let mut plan = sample_plan();
        plan.uid_filter = UidFilter::Allow(vec![(10100, 10100), (10200, 10205)]);
        plan.include_root = true;
        let rs = build_nft_ruleset("meowz_tproxy4_1_0", false, &plan);
        let out = &rs[idx(&rs, "chain output {")..idx(&rs, "chain prerouting {")];
        assert!(!out.contains("meta skuid 0 accept"));
        assert!(out.contains("meta skuid 0 meta mark set"));
        assert!(out.contains("meta skuid 10100 meta mark set"));
        assert!(out.contains("meta skuid 10200-10205 meta mark set"));
    }

    #[test]
    fn lan_ifaces_emit_non_uid_prerouting_lan_and_dns_lan() {
        let mut plan = sample_plan();
        plan.lan_ifaces = vec!["wlan+".into()];
        let rs = build_nft_ruleset("meowz_tproxy4_1_0", false, &plan);
        assert!(rs.contains("chain dns_lan {"));
        assert!(rs.contains("chain prerouting_lan {"));
        let lan = &rs[idx(&rs, "chain prerouting_lan {")..idx(&rs, "chain prerouting {")];
        assert!(!lan.contains("skuid"));
        assert!(lan.contains("meta mark & 0x10000000 == 0x10000000 accept"));
        assert!(lan.contains("meta l4proto tcp ip daddr 198.18.0.0/15 meta mark set"));
        assert!(lan.contains("tcp dport 53 jump dns_lan"));
        assert!(lan.contains("ip daddr 10.0.0.0/8 accept"));
        assert!(lan.contains("tcp dport 853 drop"));
        assert!(lan.contains("tproxy to 127.0.0.1:7893 accept"));
        assert!(rs.contains("iifname \"wlan*\" jump prerouting_lan"));
    }

    #[test]
    fn probe_ruleset_and_flag_detection() {
        let dry = build_nft_probe_ruleset("meowz_tproxy4_probe_1_0", false, false);
        assert!(dry.starts_with("create table ip meowz_tproxy4_probe_1_0\n"));
        assert!(!dry.contains("delete table"));
        assert!(dry.contains("meta mark & 0x10000000 == 0x10000000 accept"));
        assert!(dry.contains("meta skuid 0-0 accept"));
        assert!(dry.contains("meta mark set meta mark & 0xdfffffff | 0x20000000 accept"));
        assert!(dry.contains("meta l4proto tcp tproxy to 127.0.0.1:1 accept"));

        let live = build_nft_probe_ruleset("meowz_tproxy6_probe_1_0", true, true);
        assert!(live.starts_with("create table ip6 meowz_tproxy6_probe_1_0\n"));
        assert!(live.ends_with("delete table ip6 meowz_tproxy6_probe_1_0\n"));
        assert_eq!(live.matches("delete table").count(), 1);
        assert!(live.contains("return"));
        assert!(live.contains("meta l4proto udp tproxy to [::1]:1 accept"));

        assert!(stderr_rejects_check_flag("nft: invalid option -- 'c'"));
        assert!(stderr_rejects_check_flag("Error: unknown option -c"));
        assert!(!stderr_rejects_check_flag(
            "Error: Could not process rule: Operation not permitted"
        ));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod ownership {
        use super::*;
        use std::os::unix::process::ExitStatusExt;
        use std::process::ExitStatus;

        fn output(stdout: &str, stderr: &str) -> Output {
            Output {
                status: ExitStatus::from_raw(if stderr.is_empty() { 0 } else { 1 << 8 }),
                stdout: stdout.as_bytes().to_vec(),
                stderr: stderr.as_bytes().to_vec(),
            }
        }

        fn listing(guard: &NftFamilyGuard) -> String {
            let mut plan = sample_plan();
            plan.lan_ifaces = vec!["wlan+".into()];
            let script = build_nft_ruleset(&guard.table, guard.v6, &plan);
            script.split_once('\n').unwrap().1.to_owned()
        }

        #[test]
        fn receipts_recover_only_exact_markers_and_labelled_rules() {
            for v6 in [false, true] {
                let guard = NftFamilyGuard::from_identity(v6, 123, 456);
                let table = &guard.table;
                let fam = nft_family(v6);
                assert_eq!(guard.identity(), (123, 456));
                let owned = listing(&guard);
                assert!(owned_listing(fam, table, &owned));
                assert!(owned_listing(
                    fam,
                    table,
                    &owned.replace("priority mangle", "priority -150")
                ));
                assert!(!owned_listing(nft_family(!v6), table, &owned));
                for (original, foreign) in [
                    ("owner_", "other_"),
                    ("comment", "counter"),
                    ("chain output", "set ips {\n}\nchain output"),
                    ("policy accept;", "policy accept;\n drop"),
                    ("chain output", "chain external {\n}\nchain output"),
                    ("chain output", "chain output {\n}\nchain output"),
                ] {
                    let changed = owned.replacen(original, foreign, 1);
                    assert!(!owned_listing(fam, table, &changed), "{changed}");
                }
                assert!(!owned_listing(
                    fam,
                    table,
                    owned.trim_end_matches(['\n', '}'])
                ));
            }
        }

        #[test]
        fn update_and_cleanup_leave_external_replacements_untouched() {
            let mut guard = NftFamilyGuard::from_identity(false, 123, 456);
            let replaced = listing(&guard).replacen("comment", "counter", 1);
            for next in [Some(&sample_plan()), None] {
                for foreign in ["table ip meowz_tproxy4_123_456 {\n}", &replaced] {
                    let err = guard
                        .change(next, |args, script| {
                            assert_eq!(args, ["list", "table", "ip", "meowz_tproxy4_123_456"]);
                            assert!(script.is_none());
                            Ok(output(foreign, ""))
                        })
                        .unwrap_err();
                    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
                    assert!(!guard.is_torn_down());
                }
            }
        }

        #[test]
        fn checked_mutations_are_atomic_and_failed_cleanup_can_retry() {
            let mut guard = NftFamilyGuard::from_identity(true, 123, 456);
            let owned = listing(&guard);
            let table = "meowz_tproxy6_123_456";
            let delete =
                format!("delete chain ip6 {table} owner_{table}\ndelete table ip6 {table}\n");
            let plan = sample_plan();
            let update = format!("{delete}{}", build_nft_ruleset(table, true, &plan));
            for (next, expected, failure) in [
                (Some(&plan), &update, ""),
                (None, &delete, "Error: No such file or directory"),
                (None, &delete, ""),
            ] {
                let mut calls = 0;
                let result = guard.change(next, |args, script| {
                    calls += 1;
                    if calls == 1 {
                        assert_eq!(args, ["list", "table", "ip6", table]);
                        assert!(script.is_none());
                        return Ok(output(&owned, ""));
                    }
                    assert_eq!(args, ["-f", "-"]);
                    assert_eq!(script, Some(expected.as_str()));
                    Ok(output("", failure))
                });
                assert_eq!(calls, 2);
                assert_eq!(result.is_ok(), failure.is_empty());
                assert_eq!(guard.is_torn_down(), next.is_none() && failure.is_empty());
            }
            guard
                .change(None, |_, _| panic!("already torn down"))
                .unwrap();
        }

        #[test]
        fn failed_read_is_not_absence_and_missing_table_is_never_recreated() {
            let mut guard = NftFamilyGuard::from_identity(false, 123, 456);
            assert!(guard
                .change(None, |_, _| Ok(output(
                    "",
                    "Error: Operation not permitted"
                )))
                .is_err());
            assert!(!guard.is_torn_down());
            for next in [Some(&sample_plan()), None] {
                let result = guard.change(next, |args, script| {
                    assert_eq!(args[0], "list");
                    assert!(script.is_none());
                    Ok(output("", "Error: No such file or directory"))
                });
                assert_eq!(result.is_ok(), next.is_none());
                assert_eq!(guard.is_torn_down(), next.is_none());
            }
        }

        #[test]
        fn live_probe_collision_never_issues_a_separate_delete() {
            let mut calls = 0;
            let result = probe_with("meowz_tproxy4_probe_123_0", false, |args, script| {
                calls += 1;
                assert!(script
                    .unwrap()
                    .starts_with("create table ip meowz_tproxy4_probe_123_0\n"));
                if calls == 1 {
                    assert_eq!(args, ["-c", "-f", "-"]);
                    return Ok(output("", "nft: invalid option -- 'c'"));
                }
                assert_eq!(args, ["-f", "-"]);
                assert!(script
                    .unwrap()
                    .ends_with("delete table ip meowz_tproxy4_probe_123_0\n"));
                Ok(output("", "Error: File exists"))
            });
            assert!(result.is_err());
            assert_eq!(calls, 2);
        }
    }
}
