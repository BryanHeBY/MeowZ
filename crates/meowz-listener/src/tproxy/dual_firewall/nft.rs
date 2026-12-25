//! Per-family (`table ip` / `table ip6`) nftables backend for dual-stack TPROXY.
//!
//! Separate `ip` and `ip6` tables are used instead of `inet` because `type route`
//! hooks in `inet` require Linux 5.10+.

#[cfg(any(target_os = "linux", target_os = "android", test))]
use std::fmt::Write as _;
use std::io;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::io::Write as _;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::process::{Command, Stdio};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::Ordering;
#[cfg(any(target_os = "linux", target_os = "android"))]
use tracing::{info, warn};

use super::plan::TproxyFirewallPlan;
#[cfg(any(target_os = "linux", target_os = "android", test))]
use super::plan::{
    coalesce_uid_ranges, dns_exempt_cidrs, loopback_cidr, nft_iface_pattern, non_loopback_ifaces,
    proto_name, UidFilter,
};
#[cfg(any(target_os = "linux", target_os = "android", all(test, unix)))]
use super::{managed_suffix, pid_alive, pid_is_meowz};
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::{run_cmd_with_android_fallback, INSTANCE_SEQ, SETUP_LOCK};

#[cfg(any(target_os = "linux", target_os = "android", all(test, unix)))]
const NFT_TABLE_V4_PREFIX: &str = "meowz_tproxy4";
#[cfg(any(target_os = "linux", target_os = "android", all(test, unix)))]
const NFT_TABLE_V6_PREFIX: &str = "meowz_tproxy6";
#[cfg(any(target_os = "linux", target_os = "android", all(test, unix)))]
const NFT_PROBE_V4_PREFIX: &str = "meowz_tproxy4_probe";
#[cfg(any(target_os = "linux", target_os = "android", all(test, unix)))]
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
fn write_tproxy_pair(out: &mut String, indent: &str, listen: &str, set_mark: Option<&str>) {
    for proto in ["tcp", "udp"] {
        if let Some(mark_expr) = set_mark {
            let _ = writeln!(
                out,
                "{indent}meta l4proto {proto} {mark_expr} tproxy to {listen} accept"
            );
        } else {
            let _ = writeln!(
                out,
                "{indent}meta l4proto {proto} tproxy to {listen} accept"
            );
        }
    }
}

/// Build the atomic `nft -f -` script replacing `table ip/ip6 <table>`.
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
    let _ = writeln!(s, "add table {fam} {table}");
    let _ = writeln!(s, "delete table {fam} {table}");
    let _ = writeln!(s, "table {fam} {table} {{");

    // Helper chain for OUTPUT `:53`: excludes multicast/broadcast (and fe80::/10 on v6)
    // via `accept` so those packets never fall through to step 10 even if omitted from bypass_cidrs.
    if plan.dns_hijack {
        let _ = writeln!(s, "  chain dns_out {{");
        for cidr in dns_exempt_cidrs(v6) {
            let _ = writeln!(s, "    {daddr} {cidr} accept");
        }
        let _ = writeln!(s, "    {in_set} accept");
        let _ = writeln!(s, "  }}");
    }

    if has_lan && plan.dns_hijack {
        let _ = writeln!(s, "  chain dns_lan {{");
        for cidr in dns_exempt_cidrs(v6) {
            let _ = writeln!(s, "    {daddr} {cidr} accept");
        }
        write_tproxy_pair(&mut s, "    ", &listen, Some(&in_set));
        let _ = writeln!(s, "  }}");
    }

    // 10-step OUTPUT chain (first match wins).
    let _ = writeln!(s, "  chain output {{");
    let _ = writeln!(
        s,
        "    type route hook output priority mangle; policy accept;"
    );
    // 1. bypass_mark
    let _ = writeln!(s, "    {bp_match} accept");
    // 2. non-TCP/UDP
    let _ = writeln!(s, "    meta l4proto != tcp meta l4proto != udp accept");
    // 3. non-lo bypass_ifaces
    for iface in non_loopback_ifaces(&plan.bypass_ifaces) {
        let pat = nft_iface_pattern(iface);
        let _ = writeln!(s, "    oifname \"{pat}\" accept");
    }
    // 4. fake_ip_v4 / fake_ip_v6
    if let Some(ref net) = fake_ip {
        let _ = writeln!(s, "    {daddr} {net} {in_set} accept");
    }
    // 5. dns_hijack (:53 excluding multicast/broadcast/fe80::/10)
    if plan.dns_hijack {
        let _ = writeln!(s, "    tcp dport 53 jump dns_out");
        let _ = writeln!(s, "    udp dport 53 jump dns_out");
    }
    // 6. loopback: clear intercept_mask on `oif lo` before accepting so
    // kernel-reflected replies (Android `fwmark_reflect=1` / `tcp_fwmark_accept=1`
    // RST, TIME_WAIT ACK, or unmarked SYN-ACK) do not re-enter PREROUTING with
    // `intercept_mark` and get NF_DROP'd by TPROXY. Steps 4 (fake-IP) and 5
    // (`:53` hijack) have already exited; clearing only `in_mask` preserves
    // Android `netd`'s low-20-bit fwmark.
    let inv_in_mask = !in_mask;
    let _ = writeln!(
        s,
        "    oifname \"lo\" {in_match} meta mark set meta mark & 0x{inv_in_mask:x} accept"
    );
    let _ = writeln!(s, "    oifname \"lo\" accept");
    let _ = writeln!(s, "    {daddr} {} accept", loopback_cidr(v6));
    // 7. bypass_cidrs
    if v6 {
        for cidr in &plan.bypass_cidrs_v6 {
            let _ = writeln!(s, "    {daddr} {cidr} accept");
        }
    } else {
        for cidr in &plan.bypass_cidrs_v4 {
            let _ = writeln!(s, "    {daddr} {cidr} accept");
        }
    }
    // 8. block_ports before `!include_root` / `uid_filter` so root-owned DNS
    // clients (e.g. Android `netd` UID 0 Private DNS over TCP/853) cannot
    // bypass the block; our own upstreams already exited at step 1 via bypass_mark.
    for &(proto, port) in &plan.block_ports {
        let _ = writeln!(s, "    {} dport {port} drop", proto_name(proto));
    }
    // 9. uid_filter + include_root
    if !plan.include_root {
        let _ = writeln!(s, "    meta skuid 0 accept");
    }
    match &plan.uid_filter {
        UidFilter::All => {
            // 10. default mark
            let _ = writeln!(s, "    {in_set} accept");
        }
        UidFilter::Exclude(ranges) => {
            for (start, end) in coalesce_uid_ranges(ranges) {
                if start == end {
                    let _ = writeln!(s, "    meta skuid {start} accept");
                } else {
                    let _ = writeln!(s, "    meta skuid {start}-{end} accept");
                }
            }
            // 10. default mark
            let _ = writeln!(s, "    {in_set} accept");
        }
        UidFilter::Allow(ranges) => {
            let coalesced = coalesce_uid_ranges(ranges);
            if plan.include_root && coalesced.first().is_none_or(|(start, _)| *start != 0) {
                let _ = writeln!(s, "    meta skuid 0 {in_set} accept");
            }
            for (start, end) in coalesced {
                if start == end {
                    let _ = writeln!(s, "    meta skuid {start} {in_set} accept");
                } else {
                    let _ = writeln!(s, "    meta skuid {start}-{end} {in_set} accept");
                }
            }
            // 10. default accept
            let _ = writeln!(s, "    accept");
        }
    }
    let _ = writeln!(s, "  }}");

    // Non-UID PREROUTING chain for forwarded/LAN interfaces.
    if has_lan {
        let _ = writeln!(s, "  chain prerouting_lan {{");
        // 1. bypass_mark
        let _ = writeln!(s, "    {bp_match} accept");
        // 2. non-TCP/UDP
        let _ = writeln!(s, "    meta l4proto != tcp meta l4proto != udp accept");
        // 3. fake_ip
        if let Some(ref net) = fake_ip {
            for proto in ["tcp", "udp"] {
                let _ = writeln!(
                    s,
                    "    meta l4proto {proto} {daddr} {net} {in_set} tproxy to {listen} accept"
                );
            }
        }
        // 4. dns_hijack
        if plan.dns_hijack {
            let _ = writeln!(s, "    tcp dport 53 jump dns_lan");
            let _ = writeln!(s, "    udp dport 53 jump dns_lan");
        }
        // 5. bypass_cidrs
        if v6 {
            for cidr in &plan.bypass_cidrs_v6 {
                let _ = writeln!(s, "    {daddr} {cidr} accept");
            }
        } else {
            for cidr in &plan.bypass_cidrs_v4 {
                let _ = writeln!(s, "    {daddr} {cidr} accept");
            }
        }
        // 6. block_ports
        for &(proto, port) in &plan.block_ports {
            let _ = writeln!(s, "    {} dport {port} drop", proto_name(proto));
        }
        // 7. default TPROXY (sets intercept_mark so routing delivers locally)
        write_tproxy_pair(&mut s, "    ", &listen, Some(&in_set));
        let _ = writeln!(s, "  }}");
    }

    // PREROUTING base chain.
    let _ = writeln!(s, "  chain prerouting {{");
    let _ = writeln!(
        s,
        "    type filter hook prerouting priority mangle; policy accept;"
    );
    for proto in ["tcp", "udp"] {
        let _ = writeln!(
            s,
            "    iifname \"lo\" meta l4proto {proto} {in_match} tproxy to {listen} accept"
        );
    }
    for iface in &plan.lan_ifaces {
        let pat = nft_iface_pattern(iface);
        let _ = writeln!(s, "    iifname \"{pat}\" jump prerouting_lan");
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
    if live_fallback {
        let _ = writeln!(s, "add table {fam} {table}");
        let _ = writeln!(s, "delete table {fam} {table}");
    }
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
    let _ = writeln!(s, "    meta skuid 0-0 accept");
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

/// Whether `name` in `table ip` / `table ip6` is a stale table left by a dead or
/// recycled-pid meowz instance (or a crashed probe).
#[cfg(any(target_os = "linux", target_os = "android", all(test, unix)))]
fn stale_nft_table(name: &str, v6: bool, own_pid: u32, reserved_seq: u32) -> bool {
    let (main_prefix, probe_prefix) = if v6 {
        (NFT_TABLE_V6_PREFIX, NFT_PROBE_V6_PREFIX)
    } else {
        (NFT_TABLE_V4_PREFIX, NFT_PROBE_V4_PREFIX)
    };
    let rest = name
        .strip_prefix(probe_prefix)
        .and_then(|s| s.strip_prefix('_'))
        .or_else(|| {
            name.strip_prefix(main_prefix)
                .and_then(|s| s.strip_prefix('_'))
        });
    let Some(rest) = rest else {
        return false;
    };
    match managed_suffix(rest, '_') {
        Some((pid, seq)) if pid == own_pid => seq >= reserved_seq,
        Some((pid, _)) => !pid_alive(pid) || !pid_is_meowz(pid),
        None => false,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn run_nft_output(args: &[&str]) -> io::Result<std::process::Output> {
    run_cmd_with_android_fallback("nft", |bin| Command::new(bin).args(args).output())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn run_nft_stdin(args: &[&str], script: &str) -> io::Result<std::process::Output> {
    let mut child = run_cmd_with_android_fallback("nft", |bin| {
        Command::new(bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    })?;
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(script.as_bytes()) {
            if e.kind() != io::ErrorKind::BrokenPipe {
                return Err(e);
            }
        }
    }
    child.wait_with_output()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn sweep_stale_tables(v6: bool, reserved_seq: u32) {
    let fam = nft_family(v6);
    let list_prefix = if v6 { "table ip6 " } else { "table ip " };
    let own_pid = std::process::id();
    let Ok(out) = run_nft_output(&["list", "tables"]) else {
        return;
    };
    if !out.status.success() {
        return;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some(name) = line.strip_prefix(list_prefix).map(str::trim) else {
            continue;
        };
        if !stale_nft_table(name, v6, own_pid, reserved_seq) {
            continue;
        }
        match run_nft_output(&["delete", "table", fam, name]) {
            Ok(o) if o.status.success() => {
                info!("swept stale nftables table '{fam} {name}'");
            }
            Ok(o) => warn!(
                "failed to sweep stale nftables table '{fam} {name}': {}",
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => warn!("failed to sweep stale nftables table '{fam} {name}': {e}"),
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) struct NftFamilyGuard {
    table: String,
    v6: bool,
    torn_down: bool,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl NftFamilyGuard {
    pub(super) fn setup(v6: bool, plan: &TproxyFirewallPlan) -> io::Result<Self> {
        let _setup = SETUP_LOCK.lock();
        let seq = INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
        let prefix = if v6 {
            NFT_TABLE_V6_PREFIX
        } else {
            NFT_TABLE_V4_PREFIX
        };
        let table = format!("{prefix}_{}_{}", std::process::id(), seq);
        sweep_stale_tables(v6, seq);
        let script = build_nft_ruleset(&table, v6, plan);
        let output = run_nft_stdin(&["-f", "-"], &script)?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(io::Error::other(format!(
                "nft apply failed for {} {table}: {stderr}",
                nft_family(v6)
            )));
        }
        info!("nftables table '{} {table}' applied", nft_family(v6));
        Ok(Self {
            table,
            v6,
            torn_down: false,
        })
    }

    pub(super) fn update(&mut self, plan: &TproxyFirewallPlan) -> io::Result<()> {
        let script = build_nft_ruleset(&self.table, self.v6, plan);
        let output = run_nft_stdin(&["-f", "-"], &script)?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(io::Error::other(format!(
                "nft update failed for {} {}: {stderr}",
                nft_family(self.v6),
                self.table
            )));
        }
        Ok(())
    }

    pub(super) fn teardown(&mut self) -> io::Result<()> {
        if self.torn_down {
            return Ok(());
        }
        let fam = nft_family(self.v6);
        let output = run_nft_output(&["delete", "table", fam, &self.table])?;
        if output.status.success() {
            self.torn_down = true;
            info!("nftables table '{fam} {}' deleted", self.table);
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(io::Error::other(format!(
                "nft delete table {fam} {} failed: {stderr}",
                self.table
            )))
        }
    }

    pub(super) fn is_torn_down(&self) -> bool {
        self.torn_down
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn probe(v6: bool) -> io::Result<()> {
    let seq = INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let fam = nft_family(v6);
    let prefix = if v6 {
        NFT_PROBE_V6_PREFIX
    } else {
        NFT_PROBE_V4_PREFIX
    };
    let table = format!("{prefix}_{}_{}", std::process::id(), seq);

    let dry_script = build_nft_probe_ruleset(&table, v6, false);
    let dry_out = run_nft_stdin(&["-c", "-f", "-"], &dry_script)?;
    if dry_out.status.success() {
        return Ok(());
    }
    let dry_stderr = String::from_utf8_lossy(&dry_out.stderr);
    if !stderr_rejects_check_flag(&dry_stderr) {
        return Err(io::Error::other(format!(
            "nft {fam} capability probe failed: {dry_stderr}"
        )));
    }

    // Older nft binary lacks `-c`; install a non-intercepting probe table and delete it immediately.
    let live_script = build_nft_probe_ruleset(&table, v6, true);
    let apply_res = run_nft_stdin(&["-f", "-"], &live_script);
    let del_res = run_nft_output(&["delete", "table", fam, &table]);
    if let Ok(ref out) = del_res {
        if !out.status.success() && apply_res.as_ref().is_ok_and(|o| o.status.success()) {
            warn!(
                "failed to delete nft probe table '{fam} {table}': {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    let apply_out = apply_res?;
    if apply_out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&apply_out.stderr);
        Err(io::Error::other(format!(
            "nft {fam} live fallback probe failed: {stderr}"
        )))
    }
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
    fn v4_output_follows_ten_step_order() {
        let mut plan = sample_plan();
        plan.uid_filter = UidFilter::Exclude(vec![(1000, 1002), (1003, 1005)]);
        let rs = build_nft_ruleset("meowz_tproxy4_1_0", false, &plan);

        assert!(rs.contains("add table ip meowz_tproxy4_1_0"));
        assert!(rs.contains("delete table ip meowz_tproxy4_1_0"));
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
        assert!(out.trim_end().ends_with("accept\n  }"));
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
        assert!(!dry.contains("delete table"));
        assert!(dry.contains("meta mark & 0x10000000 == 0x10000000 accept"));
        assert!(dry.contains("meta skuid 0-0 accept"));
        assert!(dry.contains("meta mark set meta mark & 0xdfffffff | 0x20000000 accept"));
        assert!(dry.contains("meta l4proto tcp tproxy to 127.0.0.1:1 accept"));

        let live = build_nft_probe_ruleset("meowz_tproxy6_probe_1_0", true, true);
        assert!(live.contains("delete table ip6 meowz_tproxy6_probe_1_0"));
        assert!(live.contains("return"));
        assert!(live.contains("meta l4proto udp tproxy to [::1]:1 accept"));

        assert!(stderr_rejects_check_flag("nft: invalid option -- 'c'"));
        assert!(stderr_rejects_check_flag("Error: unknown option -c"));
        assert!(!stderr_rejects_check_flag(
            "Error: Could not process rule: Operation not permitted"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn stale_nft_table_matches_family_and_seq() {
        let own = std::process::id();
        assert!(stale_nft_table(
            &format!("meowz_tproxy4_{own}_5"),
            false,
            own,
            5
        ));
        assert!(!stale_nft_table(
            &format!("meowz_tproxy4_{own}_4"),
            false,
            own,
            5
        ));
        assert!(!stale_nft_table(
            &format!("meowz_tproxy4_{own}_5"),
            true,
            own,
            5
        ));
        assert!(stale_nft_table(
            &format!("meowz_tproxy6_{own}_5"),
            true,
            own,
            5
        ));
        assert!(stale_nft_table(
            &format!("meowz_tproxy4_probe_{own}_5"),
            false,
            own,
            5
        ));
        assert!(!stale_nft_table(
            &format!("meowz_tproxy_{own}_5"),
            false,
            own,
            5
        ));
        assert!(!stale_nft_table("other_table", false, own, 0));
    }
}
