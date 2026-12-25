//! Per-family (`iptables` / `ip6tables`) mangle backend for dual-stack TPROXY.
//!
//! Uses `iptables-restore --noflush` (never flushes system `OUTPUT` / `PREROUTING`)
//! and links one jump each from `OUTPUT` and `PREROUTING` into owned chains.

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
    coalesce_uid_ranges, dns_exempt_cidrs, iptables_iface_pattern, loopback_cidr,
    non_loopback_ifaces, proto_name, UidFilter,
};
#[cfg(any(target_os = "linux", target_os = "android", all(test, unix)))]
use super::{managed_suffix, pid_alive, pid_is_meowz};
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::{run_cmd_with_android_fallback, INSTANCE_SEQ, SETUP_LOCK};

#[cfg(any(target_os = "linux", target_os = "android", all(test, unix)))]
const MANAGED_PREFIXES: &[&str] = &[
    "MZ_TPO_",
    "MZ_TPP_",
    "MZ_TPD_",
    "MZ_TPM_",
    "MZ_TPL_",
    "MZ_TPE_",
    "MZ_PRB_O_",
    "MZ_PRB_P_",
];

#[cfg(any(target_os = "linux", target_os = "android", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChainNames {
    pub(crate) out: String,
    pub(crate) pre: String,
    pub(crate) mark: String,
    pub(crate) dns_out: String,
    pub(crate) lan: String,
    pub(crate) dns_lan: String,
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
impl ChainNames {
    pub(crate) fn new(pid: u32, seq: u32) -> Self {
        let out = format!("MZ_TPO_{pid}_{seq}");
        let pre = format!("MZ_TPP_{pid}_{seq}");
        let mark = format!("MZ_TPM_{pid}_{seq}");
        let dns_out = format!("MZ_TPD_{pid}_{seq}");
        let lan = format!("MZ_TPL_{pid}_{seq}");
        let dns_lan = format!("MZ_TPE_{pid}_{seq}");
        debug_assert!(out.len() <= 28);
        debug_assert!(pre.len() <= 28);
        debug_assert!(mark.len() <= 28);
        debug_assert!(dns_out.len() <= 28);
        debug_assert!(lan.len() <= 28);
        debug_assert!(dns_lan.len() <= 28);
        Self {
            out,
            pre,
            mark,
            dns_out,
            lan,
            dns_lan,
        }
    }

    /// Chains required by `plan`, ordered base/helpers before cleanup order.
    pub(crate) fn active_for(&self, plan: &TproxyFirewallPlan) -> Vec<String> {
        let mut chains = vec![self.out.clone(), self.pre.clone(), self.mark.clone()];
        if plan.dns_hijack {
            chains.push(self.dns_out.clone());
        }
        if !plan.lan_ifaces.is_empty() {
            chains.push(self.lan.clone());
            if plan.dns_hijack {
                chains.push(self.dns_lan.clone());
            }
        }
        chains
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn uid_owner_arg(start: u32, end: u32) -> String {
    if start == end {
        start.to_string()
    } else {
        format!("{start}-{end}")
    }
}

/// Build an `iptables-restore --noflush` / `ip6tables-restore --noflush` batch for `*mangle`.
///
/// Never flushes `OUTPUT` or `PREROUTING`. Any chain in `flush_extra` (e.g. helper chains
/// no longer needed after a hot-update) is flushed atomically before the caller deletes it.
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn build_iptables_restore(
    chains: &ChainNames,
    v6: bool,
    plan: &TproxyFirewallPlan,
    flush_extra: &[String],
) -> String {
    let (bp_val, bp_mask) = plan.bypass_mark;
    let (in_val, in_mask) = plan.intercept_mark;
    let (listen_ip, listen_port) = if v6 {
        match plan.v6_listen {
            Some(a) => (a.ip().to_string(), a.port()),
            None => (String::new(), 0),
        }
    } else {
        match plan.v4_listen {
            Some(a) => (a.ip().to_string(), a.port()),
            None => (String::new(), 0),
        }
    };
    let fake_ip = if v6 {
        plan.fake_ip_v6.map(|n| n.to_string())
    } else {
        plan.fake_ip_v4.map(|n| n.to_string())
    };
    let has_lan = !plan.lan_ifaces.is_empty();
    let active = chains.active_for(plan);

    let mut s = String::from("*mangle\n");
    for ch in &active {
        let _ = writeln!(s, ":{ch} - [0:0]");
    }
    for ch in &active {
        let _ = writeln!(s, "-F {ch}");
    }
    for ch in flush_extra {
        if !active.iter().any(|a| a == ch) {
            let _ = writeln!(s, "-F {ch}");
        }
    }

    // Atomic mark-and-accept helper (`-j MARK` is non-terminating in iptables).
    let _ = writeln!(
        s,
        "-A {} -j MARK --set-xmark 0x{in_val:x}/0x{in_mask:x}",
        chains.mark
    );
    let _ = writeln!(s, "-A {} -j ACCEPT", chains.mark);

    // OUTPUT `:53` helper: multicast/broadcast/fe80::/10 ACCEPT immediately out of mangle OUTPUT.
    if plan.dns_hijack {
        for cidr in dns_exempt_cidrs(v6) {
            let _ = writeln!(s, "-A {} -d {cidr} -j ACCEPT", chains.dns_out);
        }
        let _ = writeln!(s, "-A {} -j {}", chains.dns_out, chains.mark);
    }

    // PREROUTING LAN `:53` helper.
    if has_lan && plan.dns_hijack {
        for cidr in dns_exempt_cidrs(v6) {
            let _ = writeln!(s, "-A {} -d {cidr} -j ACCEPT", chains.dns_lan);
        }
        for proto in ["tcp", "udp"] {
            let _ = writeln!(
                s,
                "-A {} -p {proto} -j TPROXY --on-ip {listen_ip} --on-port {listen_port} --tproxy-mark 0x{in_val:x}/0x{in_mask:x}",
                chains.dns_lan
            );
        }
    }

    // 10-step OUTPUT chain (non-TCP/UDP never matches steps 4, 5, 8, 9-Allow, or 10).
    // 1. bypass_mark
    let _ = writeln!(
        s,
        "-A {} -m mark --mark 0x{bp_val:x}/0x{bp_mask:x} -j RETURN",
        chains.out
    );
    // 2. non-TCP/UDP passes implicitly untouched.
    // 3. non-lo bypass_ifaces
    for iface in non_loopback_ifaces(&plan.bypass_ifaces) {
        let pat = iptables_iface_pattern(iface);
        let _ = writeln!(s, "-A {} -o {pat} -j RETURN", chains.out);
    }
    // 4. fake_ip_v4 / fake_ip_v6
    if let Some(ref net) = fake_ip {
        for proto in ["tcp", "udp"] {
            let _ = writeln!(
                s,
                "-A {} -p {proto} -d {net} -j {}",
                chains.out, chains.mark
            );
        }
    }
    // 5. dns_hijack
    if plan.dns_hijack {
        for proto in ["tcp", "udp"] {
            let _ = writeln!(
                s,
                "-A {} -p {proto} -m {proto} --dport 53 -j {}",
                chains.out, chains.dns_out
            );
        }
    }
    // 6. loopback: clear intercept_mask on `oif lo` before returning so
    // kernel-reflected replies (Android `fwmark_reflect=1` / `tcp_fwmark_accept=1`
    // RST, TIME_WAIT ACK, or unmarked SYN-ACK) do not re-enter PREROUTING with
    // `intercept_mark` and get NF_DROP'd by xt_TPROXY. Steps 4 (fake-IP) and 5
    // (`:53` hijack) have already exited; clearing only `in_mask` preserves
    // Android `netd`'s low-20-bit fwmark.
    let _ = writeln!(
        s,
        "-A {} -o lo -m mark --mark 0x{in_val:x}/0x{in_mask:x} -j MARK --set-xmark 0x0/0x{in_mask:x}",
        chains.out
    );
    let _ = writeln!(s, "-A {} -o lo -j RETURN", chains.out);
    let _ = writeln!(s, "-A {} -d {} -j RETURN", chains.out, loopback_cidr(v6));
    // 7. bypass_cidrs
    if v6 {
        for cidr in &plan.bypass_cidrs_v6 {
            let _ = writeln!(s, "-A {} -d {cidr} -j RETURN", chains.out);
        }
    } else {
        for cidr in &plan.bypass_cidrs_v4 {
            let _ = writeln!(s, "-A {} -d {cidr} -j RETURN", chains.out);
        }
    }
    // 8. block_ports before `!include_root` / `uid_filter` so root-owned DNS
    // clients (e.g. Android `netd` UID 0 Private DNS over TCP/853) cannot
    // bypass the block; our own upstreams already exited at step 1 via bypass_mark.
    for &(proto, port) in &plan.block_ports {
        let p = proto_name(proto);
        let _ = writeln!(s, "-A {} -p {p} -m {p} --dport {port} -j DROP", chains.out);
    }
    // 9. uid_filter + include_root
    if !plan.include_root {
        let _ = writeln!(s, "-A {} -m owner --uid-owner 0 -j RETURN", chains.out);
    }
    match &plan.uid_filter {
        UidFilter::All => {
            // 10. default mark
            for proto in ["tcp", "udp"] {
                let _ = writeln!(s, "-A {} -p {proto} -j {}", chains.out, chains.mark);
            }
        }
        UidFilter::Exclude(ranges) => {
            for (start, end) in coalesce_uid_ranges(ranges) {
                let owner = uid_owner_arg(start, end);
                let _ = writeln!(
                    s,
                    "-A {} -m owner --uid-owner {owner} -j RETURN",
                    chains.out
                );
            }
            // 10. default mark
            for proto in ["tcp", "udp"] {
                let _ = writeln!(s, "-A {} -p {proto} -j {}", chains.out, chains.mark);
            }
        }
        UidFilter::Allow(ranges) => {
            let coalesced = coalesce_uid_ranges(ranges);
            if plan.include_root && coalesced.first().is_none_or(|(start, _)| *start != 0) {
                for proto in ["tcp", "udp"] {
                    let _ = writeln!(
                        s,
                        "-A {} -p {proto} -m owner --uid-owner 0 -j {}",
                        chains.out, chains.mark
                    );
                }
            }
            for (start, end) in coalesced {
                let owner = uid_owner_arg(start, end);
                for proto in ["tcp", "udp"] {
                    let _ = writeln!(
                        s,
                        "-A {} -p {proto} -m owner --uid-owner {owner} -j {}",
                        chains.out, chains.mark
                    );
                }
            }
            // 10. default return
            let _ = writeln!(s, "-A {} -j RETURN", chains.out);
        }
    }

    // Non-UID PREROUTING chain for LAN/forwarded interfaces.
    if has_lan {
        // 1. bypass_mark
        let _ = writeln!(
            s,
            "-A {} -m mark --mark 0x{bp_val:x}/0x{bp_mask:x} -j ACCEPT",
            chains.lan
        );
        // 2. non-TCP/UDP passes implicitly untouched.
        // 3. fake_ip
        if let Some(ref net) = fake_ip {
            for proto in ["tcp", "udp"] {
                let _ = writeln!(
                    s,
                    "-A {} -p {proto} -d {net} -j TPROXY --on-ip {listen_ip} --on-port {listen_port} --tproxy-mark 0x{in_val:x}/0x{in_mask:x}",
                    chains.lan
                );
            }
        }
        // 4. dns_hijack
        if plan.dns_hijack {
            for proto in ["tcp", "udp"] {
                let _ = writeln!(
                    s,
                    "-A {} -p {proto} -m {proto} --dport 53 -j {}",
                    chains.lan, chains.dns_lan
                );
            }
        }
        // 5. bypass_cidrs
        if v6 {
            for cidr in &plan.bypass_cidrs_v6 {
                let _ = writeln!(s, "-A {} -d {cidr} -j ACCEPT", chains.lan);
            }
        } else {
            for cidr in &plan.bypass_cidrs_v4 {
                let _ = writeln!(s, "-A {} -d {cidr} -j ACCEPT", chains.lan);
            }
        }
        // 6. block_ports
        for &(proto, port) in &plan.block_ports {
            let p = proto_name(proto);
            let _ = writeln!(s, "-A {} -p {p} -m {p} --dport {port} -j DROP", chains.lan);
        }
        // 7. default TPROXY
        for proto in ["tcp", "udp"] {
            let _ = writeln!(
                s,
                "-A {} -p {proto} -j TPROXY --on-ip {listen_ip} --on-port {listen_port} --tproxy-mark 0x{in_val:x}/0x{in_mask:x}",
                chains.lan
            );
        }
    }

    // PREROUTING chain.
    for proto in ["tcp", "udp"] {
        let _ = writeln!(
            s,
            "-A {} -i lo -p {proto} -m mark --mark 0x{in_val:x}/0x{in_mask:x} -j TPROXY --on-ip {listen_ip} --on-port {listen_port} --tproxy-mark 0x{in_val:x}/0x{in_mask:x}",
            chains.pre
        );
    }
    for iface in &plan.lan_ifaces {
        let pat = iptables_iface_pattern(iface);
        let _ = writeln!(s, "-A {} -i {pat} -j {}", chains.pre, chains.lan);
    }

    s.push_str("COMMIT\n");
    s
}

/// Build an unlinked `*mangle` capability probe batch for `iptables-restore` / `ip6tables-restore`.
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn build_iptables_probe_restore(out_chain: &str, pre_chain: &str, v6: bool) -> String {
    let loopback = if v6 {
        TproxyFirewallPlan::probe_loopback_v6().to_string()
    } else {
        TproxyFirewallPlan::probe_loopback_v4().to_string()
    };
    let mut s = String::from("*mangle\n");
    let _ = writeln!(s, ":{out_chain} - [0:0]");
    let _ = writeln!(s, ":{pre_chain} - [0:0]");
    let _ = writeln!(s, "-F {out_chain}");
    let _ = writeln!(s, "-F {pre_chain}");
    let _ = writeln!(
        s,
        "-A {out_chain} -m mark --mark 0x10000000/0x10000000 -j RETURN"
    );
    let _ = writeln!(s, "-A {out_chain} -m owner --uid-owner 0-0 -j RETURN");
    let _ = writeln!(
        s,
        "-A {out_chain} -j MARK --set-xmark 0x20000000/0x20000000"
    );
    let _ = writeln!(
        s,
        "-A {pre_chain} -p tcp -j TPROXY --on-ip {loopback} --on-port 1 --tproxy-mark 0x20000000/0x20000000"
    );
    let _ = writeln!(
        s,
        "-A {pre_chain} -p udp -j TPROXY --on-ip {loopback} --on-port 1 --tproxy-mark 0x20000000/0x20000000"
    );
    s.push_str("COMMIT\n");
    s
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn stderr_rejects_wait_flag(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    (lower.contains("-w") || lower.contains("'w'") || lower.contains("--wait"))
        && (lower.contains("unknown option")
            || lower.contains("invalid option")
            || lower.contains("unrecognized option"))
}

#[cfg(any(target_os = "linux", target_os = "android", all(test, unix)))]
fn stale_iptables_chain(name: &str, own_pid: u32, reserved_seq: u32) -> bool {
    let rest = MANAGED_PREFIXES
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix));
    let Some(rest) = rest else {
        return false;
    };
    match managed_suffix(rest, '_') {
        Some((pid, seq)) if pid == own_pid => seq >= reserved_seq,
        Some((pid, _)) => !pid_alive(pid) || !pid_is_meowz(pid),
        None => false,
    }
}

/// Extract stale jumps `(hook, chain)` and stale chain names from `iptables-save -t mangle` / `-S`.
#[cfg(any(target_os = "linux", target_os = "android", all(test, unix)))]
fn parse_iptables_save_stale(
    dump: &str,
    own_pid: u32,
    reserved_seq: u32,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut stale_jumps: Vec<(String, String)> = Vec::new();
    let mut stale_chains: Vec<String> = Vec::new();
    for line in dump.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(':') {
            if let Some(name) = rest.split_whitespace().next() {
                if stale_iptables_chain(name, own_pid, reserved_seq)
                    && !stale_chains.iter().any(|c| c == name)
                {
                    stale_chains.push(name.to_owned());
                }
            }
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        if tokens.next() != Some("-A") {
            continue;
        }
        let Some(hook) = tokens.next() else {
            continue;
        };
        if !matches!(hook, "OUTPUT" | "PREROUTING") {
            continue;
        }
        while let Some(tok) = tokens.next() {
            if tok == "-j" {
                if let Some(target) = tokens.next() {
                    if stale_iptables_chain(target, own_pid, reserved_seq) {
                        if !stale_jumps.iter().any(|(h, t)| h == hook && t == target) {
                            stale_jumps.push((hook.to_owned(), target.to_owned()));
                        }
                        if !stale_chains.iter().any(|c| c == target) {
                            stale_chains.push(target.to_owned());
                        }
                    }
                }
                break;
            }
        }
    }
    (stale_jumps, stale_chains)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const fn ipt_cmd(v6: bool) -> &'static str {
    if v6 {
        "ip6tables"
    } else {
        "iptables"
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const fn ipt_restore_cmd(v6: bool) -> &'static str {
    if v6 {
        "ip6tables-restore"
    } else {
        "iptables-restore"
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const fn ipt_save_cmd(v6: bool) -> &'static str {
    if v6 {
        "ip6tables-save"
    } else {
        "iptables-save"
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn run_ipt_cli(v6: bool, args: &[&str]) -> io::Result<std::process::Output> {
    let cmd = ipt_cmd(v6);
    let out =
        run_cmd_with_android_fallback(cmd, |bin| Command::new(bin).arg("-w").args(args).output())?;
    if !out.status.success() && stderr_rejects_wait_flag(&String::from_utf8_lossy(&out.stderr)) {
        return run_cmd_with_android_fallback(cmd, |bin| Command::new(bin).args(args).output());
    }
    Ok(out)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn run_ipt_restore_once(
    cmd: &str,
    args: &[&str],
    script: &str,
) -> io::Result<std::process::Output> {
    let mut child = run_cmd_with_android_fallback(cmd, |bin| {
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
fn run_ipt_restore(v6: bool, script: &str) -> io::Result<std::process::Output> {
    let cmd = ipt_restore_cmd(v6);
    let out = run_ipt_restore_once(cmd, &["--noflush", "-w"], script)?;
    if !out.status.success() && stderr_rejects_wait_flag(&String::from_utf8_lossy(&out.stderr)) {
        return run_ipt_restore_once(cmd, &["--noflush"], script);
    }
    Ok(out)
}

/// Build the `-A` jump arguments for linking a managed subchain into `mangle`.
///
/// Appending (`-A`) instead of inserting at position 1 (`-I <hook> 1`) is
/// required because `MZ_TPM_*` / `MZ_TPD_*` terminate with `-j ACCEPT`, which
/// exits the entire built-in `mangle/OUTPUT` (or `mangle/PREROUTING`) chain.
/// Appending guarantees Android `netd` chains (`routectrl_mangle_OUTPUT`,
/// `oem_out`, `bw_mangle_OUTPUT`, etc.) execute first and stamp low-20-bit
/// fwmarks before MeowZ overlays its high bit.
#[cfg(any(target_os = "linux", target_os = "android", test))]
const fn jump_append_args<'a>(hook: &'a str, chain: &'a str) -> [&'a str; 6] {
    ["-t", "mangle", "-A", hook, "-j", chain]
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn ensure_jump(v6: bool, hook: &str, chain: &str) -> io::Result<()> {
    let check = run_ipt_cli(v6, &["-t", "mangle", "-C", hook, "-j", chain])?;
    if check.status.success() {
        return Ok(());
    }
    let append_args = jump_append_args(hook, chain);
    let ins = run_ipt_cli(v6, &append_args)?;
    if ins.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&ins.stderr);
        Err(io::Error::other(format!(
            "{} -t mangle -A {hook} -j {chain} failed: {stderr}",
            ipt_cmd(v6)
        )))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn delete_jumps(v6: bool, hook: &str, chain: &str) -> io::Result<()> {
    for _ in 0..16 {
        let out = run_ipt_cli(v6, &["-t", "mangle", "-D", hook, "-j", chain])?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let lower = stderr.to_ascii_lowercase();
            if lower.contains("bad rule")
                || lower.contains("does not exist")
                || lower.contains("no chain")
            {
                return Ok(());
            }
            return Err(io::Error::other(format!(
                "{} -t mangle -D {hook} -j {chain} failed: {stderr}",
                ipt_cmd(v6)
            )));
        }
    }
    Err(io::Error::other(format!(
        "exceeded retry bound removing {hook} -> {chain} jump"
    )))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn flush_and_delete_chains(v6: bool, chains: &[String]) -> Vec<String> {
    for ch in chains {
        let _ = run_ipt_cli(v6, &["-t", "mangle", "-F", ch]);
    }
    let mut remaining = Vec::new();
    for ch in chains.iter().rev() {
        match run_ipt_cli(v6, &["-t", "mangle", "-X", ch]) {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let lower = stderr.to_ascii_lowercase();
                if lower.contains("no chain/target/match") || lower.contains("does not exist") {
                    continue;
                }
                warn!("{} -t mangle -X {ch} failed: {stderr}", ipt_cmd(v6));
                remaining.push(ch.clone());
            }
            Err(e) => {
                warn!("{} -t mangle -X {ch} spawn failed: {e}", ipt_cmd(v6));
                remaining.push(ch.clone());
            }
        }
    }
    remaining
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn sweep_stale_chains(v6: bool, reserved_seq: u32) {
    let dump_out = run_cmd_with_android_fallback(ipt_save_cmd(v6), |bin| {
        Command::new(bin).args(["-t", "mangle"]).output()
    })
    .or_else(|_| run_ipt_cli(v6, &["-t", "mangle", "-S"]));
    let Ok(out) = dump_out else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let dump = String::from_utf8_lossy(&out.stdout);
    let (stale_jumps, stale_chains) =
        parse_iptables_save_stale(&dump, std::process::id(), reserved_seq);
    for (hook, target) in &stale_jumps {
        let _ = delete_jumps(v6, hook, target);
    }
    if !stale_chains.is_empty() {
        let _ = flush_and_delete_chains(v6, &stale_chains);
        info!(
            "swept {} stale {} mangle chain(s)",
            stale_chains.len(),
            ipt_cmd(v6)
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) struct IptablesFamilyGuard {
    chains: ChainNames,
    active_chains: Vec<String>,
    v6: bool,
    torn_down: bool,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl IptablesFamilyGuard {
    pub(super) fn setup(v6: bool, plan: &TproxyFirewallPlan) -> io::Result<Self> {
        let _setup = SETUP_LOCK.lock();
        let seq = INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
        let chains = ChainNames::new(std::process::id(), seq);
        sweep_stale_chains(v6, seq);

        let active_chains = chains.active_for(plan);
        let script = build_iptables_restore(&chains, v6, plan, &[]);
        let restore_out = run_ipt_restore(v6, &script)?;
        if !restore_out.status.success() {
            let stderr = String::from_utf8_lossy(&restore_out.stderr);
            let _ = flush_and_delete_chains(v6, &active_chains);
            return Err(io::Error::other(format!(
                "{} apply failed: {stderr}",
                ipt_restore_cmd(v6)
            )));
        }

        if let Err(e) = ensure_jump(v6, "OUTPUT", &chains.out)
            .and_then(|()| ensure_jump(v6, "PREROUTING", &chains.pre))
        {
            let _ = delete_jumps(v6, "OUTPUT", &chains.out);
            let _ = delete_jumps(v6, "PREROUTING", &chains.pre);
            let _ = flush_and_delete_chains(v6, &active_chains);
            return Err(e);
        }

        info!(
            "{} mangle chains '{}' / '{}' applied",
            ipt_cmd(v6),
            chains.out,
            chains.pre
        );
        Ok(Self {
            chains,
            active_chains,
            v6,
            torn_down: false,
        })
    }

    pub(super) fn update(&mut self, plan: &TproxyFirewallPlan) -> io::Result<()> {
        let new_active = self.chains.active_for(plan);
        let obsolete: Vec<String> = self
            .active_chains
            .iter()
            .filter(|ch| !new_active.iter().any(|n| n == *ch))
            .cloned()
            .collect();
        let script = build_iptables_restore(&self.chains, self.v6, plan, &obsolete);
        let out = run_ipt_restore(self.v6, &script)?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(io::Error::other(format!(
                "{} update failed: {stderr}",
                ipt_restore_cmd(self.v6)
            )));
        }
        ensure_jump(self.v6, "OUTPUT", &self.chains.out)?;
        ensure_jump(self.v6, "PREROUTING", &self.chains.pre)?;
        if !obsolete.is_empty() {
            let _ = flush_and_delete_chains(self.v6, &obsolete);
        }
        self.active_chains = new_active;
        Ok(())
    }

    pub(super) fn teardown(&mut self) -> io::Result<()> {
        if self.torn_down {
            return Ok(());
        }
        let mut first_err: Option<io::Error> = None;
        if let Err(e) = delete_jumps(self.v6, "OUTPUT", &self.chains.out) {
            first_err.get_or_insert(e);
        }
        if let Err(e) = delete_jumps(self.v6, "PREROUTING", &self.chains.pre) {
            first_err.get_or_insert(e);
        }
        let remaining = flush_and_delete_chains(self.v6, &self.active_chains);
        self.active_chains = remaining;
        if self.active_chains.is_empty() && first_err.is_none() {
            self.torn_down = true;
            info!(
                "{} mangle chains '{}' / '{}' deleted",
                ipt_cmd(self.v6),
                self.chains.out,
                self.chains.pre
            );
            Ok(())
        } else {
            Err(first_err.unwrap_or_else(|| {
                io::Error::other(format!(
                    "{} failed to delete chains: {:?}",
                    ipt_cmd(self.v6),
                    self.active_chains
                ))
            }))
        }
    }

    pub(super) fn is_torn_down(&self) -> bool {
        self.torn_down
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn probe(v6: bool) -> io::Result<()> {
    let seq = INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let out_chain = format!("MZ_PRB_O_{pid}_{seq}");
    let pre_chain = format!("MZ_PRB_P_{pid}_{seq}");
    debug_assert!(out_chain.len() <= 28 && pre_chain.len() <= 28);
    let script = build_iptables_probe_restore(&out_chain, &pre_chain, v6);
    let probe_chains = vec![out_chain, pre_chain];
    let apply_res = run_ipt_restore(v6, &script);
    // Always clean up even on partial failure (never linked into OUTPUT / PREROUTING).
    let _ = flush_and_delete_chains(v6, &probe_chains);

    let out = apply_res?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        Err(io::Error::other(format!(
            "{} capability probe failed: {stderr}",
            ipt_cmd(v6)
        )))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) struct IptablesFamilyGuard;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl IptablesFamilyGuard {
    pub(super) fn setup(_v6: bool, _plan: &TproxyFirewallPlan) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "iptables TPROXY firewall is only supported on Linux/Android",
        ))
    }

    pub(super) fn update(&mut self, _plan: &TproxyFirewallPlan) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "iptables TPROXY firewall is only supported on Linux/Android",
        ))
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "matches Linux/Android IptablesFamilyGuard API"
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
        "iptables TPROXY firewall is only supported on Linux/Android",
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
    fn chain_names_fit_within_28_bytes() {
        let ch = ChainNames::new(4_194_304, 999_999_999);
        for name in [ch.out, ch.pre, ch.mark, ch.dns_out, ch.lan, ch.dns_lan] {
            assert!(name.len() <= 28, "chain too long ({}): {name}", name.len());
        }
    }

    #[test]
    fn v4_restore_follows_ten_step_order_and_uses_atomic_mark_chain() {
        let mut plan = sample_plan();
        plan.uid_filter = UidFilter::Exclude(vec![(1000, 1002), (1003, 1005)]);
        let ch = ChainNames::new(42, 0);
        let rs = build_iptables_restore(&ch, false, &plan, &["MZ_TPL_42_0".into()]);

        assert!(rs.starts_with("*mangle\n"));
        assert!(rs.ends_with("COMMIT\n"));
        assert!(!rs.contains("-F OUTPUT"));
        assert!(!rs.contains("-F PREROUTING"));
        assert!(rs.contains("-F MZ_TPL_42_0"));

        // Atomic MARK then ACCEPT in MZ_TPM_
        assert!(rs.contains("-A MZ_TPM_42_0 -j MARK --set-xmark 0x20000000/0x20000000"));
        assert!(rs.contains("-A MZ_TPM_42_0 -j ACCEPT"));

        // DNS exclude uses ACCEPT (never RETURN into default mark)
        assert!(rs.contains("-A MZ_TPD_42_0 -d 224.0.0.0/4 -j ACCEPT"));
        assert!(rs.contains("-A MZ_TPD_42_0 -d 255.255.255.255/32 -j ACCEPT"));
        assert!(rs.contains("-A MZ_TPD_42_0 -j MZ_TPM_42_0"));

        let p_mark = idx(
            &rs,
            "-A MZ_TPO_42_0 -m mark --mark 0x10000000/0x10000000 -j RETURN",
        );
        let p_iface = idx(&rs, "-A MZ_TPO_42_0 -o tun+ -j RETURN");
        let p_fake = idx(&rs, "-A MZ_TPO_42_0 -p tcp -d 198.18.0.0/15 -j MZ_TPM_42_0");
        let p_dns = idx(
            &rs,
            "-A MZ_TPO_42_0 -p tcp -m tcp --dport 53 -j MZ_TPD_42_0",
        );
        let p_lo_clear = idx(
            &rs,
            "-A MZ_TPO_42_0 -o lo -m mark --mark 0x20000000/0x20000000 -j MARK --set-xmark 0x0/0x20000000",
        );
        let p_lo = idx(&rs, "-A MZ_TPO_42_0 -o lo -j RETURN");
        let p_lo_cidr = idx(&rs, "-A MZ_TPO_42_0 -d 127.0.0.0/8 -j RETURN");
        let p_bypass_cidr = idx(&rs, "-A MZ_TPO_42_0 -d 10.0.0.0/8 -j RETURN");
        let p_block = idx(&rs, "-A MZ_TPO_42_0 -p tcp -m tcp --dport 853 -j DROP");
        let p_root = idx(&rs, "-A MZ_TPO_42_0 -m owner --uid-owner 0 -j RETURN");
        let p_excl = idx(
            &rs,
            "-A MZ_TPO_42_0 -m owner --uid-owner 1000-1005 -j RETURN",
        );
        let p_default = idx(&rs, "-A MZ_TPO_42_0 -p tcp -j MZ_TPM_42_0");

        assert!(p_mark < p_iface);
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
        assert!(!rs[..p_dns].contains("-A MZ_TPO_42_0 -o lo"));
        assert_eq!(
            jump_append_args("OUTPUT", "MZ_TPO_42_0"),
            ["-t", "mangle", "-A", "OUTPUT", "-j", "MZ_TPO_42_0"]
        );
        assert_eq!(
            jump_append_args("PREROUTING", "MZ_TPP_42_0"),
            ["-t", "mangle", "-A", "PREROUTING", "-j", "MZ_TPP_42_0"]
        );
    }

    #[test]
    fn v6_restore_uses_unbracketed_ip_and_excludes_fe80_dns() {
        let plan = sample_plan();
        let ch = ChainNames::new(42, 1);
        let rs = build_iptables_restore(&ch, true, &plan, &[]);
        assert!(rs.contains("-A MZ_TPD_42_1 -d ff00::/8 -j ACCEPT"));
        assert!(rs.contains("-A MZ_TPD_42_1 -d fe80::/10 -j ACCEPT"));
        assert!(rs.contains("-d fc00::/18 -j MZ_TPM_42_1"));
        assert!(rs.contains(
            "-A MZ_TPO_42_1 -o lo -m mark --mark 0x20000000/0x20000000 -j MARK --set-xmark 0x0/0x20000000"
        ));
        assert!(rs.contains("-d ::1/128 -j RETURN"));
        assert!(rs.contains("--on-ip ::1 --on-port 7893 --tproxy-mark 0x20000000/0x20000000"));
        assert!(!rs.contains("[::1]"));
    }

    #[test]
    fn allow_and_lan_ifaces_render_properly() {
        let mut plan = sample_plan();
        plan.uid_filter = UidFilter::Allow(vec![(10050, 10050)]);
        plan.include_root = true;
        plan.lan_ifaces = vec!["wlan*".into()];
        let ch = ChainNames::new(7, 2);
        let rs = build_iptables_restore(&ch, false, &plan, &[]);
        assert!(rs.contains("-A MZ_TPO_7_2 -p tcp -m owner --uid-owner 0 -j MZ_TPM_7_2"));
        assert!(rs.contains("-A MZ_TPO_7_2 -p udp -m owner --uid-owner 10050 -j MZ_TPM_7_2"));
        assert!(rs.contains("-A MZ_TPO_7_2 -j RETURN"));
        assert!(rs.contains("-A MZ_TPL_7_2 -m mark --mark 0x10000000/0x10000000 -j ACCEPT"));
        assert!(rs.contains("-A MZ_TPL_7_2 -p tcp -d 198.18.0.0/15 -j TPROXY"));
        assert!(rs.contains("-A MZ_TPL_7_2 -p tcp -m tcp --dport 53 -j MZ_TPE_7_2"));
        assert!(rs.contains("-A MZ_TPE_7_2 -d 224.0.0.0/4 -j ACCEPT"));
        assert!(rs.contains("-A MZ_TPE_7_2 -p udp -j TPROXY --on-ip 127.0.0.1 --on-port 7893"));
        assert!(rs.contains("-A MZ_TPP_7_2 -i wlan+ -j MZ_TPL_7_2"));
    }

    #[test]
    fn probe_restore_and_wait_flag_detection() {
        let v4 = build_iptables_probe_restore("MZ_PRB_O_1_0", "MZ_PRB_P_1_0", false);
        assert!(v4.contains("-m mark --mark 0x10000000/0x10000000 -j RETURN"));
        assert!(v4.contains("-m owner --uid-owner 0-0 -j RETURN"));
        assert!(v4.contains("-j MARK --set-xmark 0x20000000/0x20000000"));
        assert!(v4.contains("--on-ip 127.0.0.1 --on-port 1 --tproxy-mark 0x20000000/0x20000000"));
        assert!(!v4.contains("OUTPUT"));
        assert!(!v4.contains("PREROUTING"));

        let v6 = build_iptables_probe_restore("MZ_PRB_O_1_1", "MZ_PRB_P_1_1", true);
        assert!(v6.contains("--on-ip ::1 --on-port 1 --tproxy-mark 0x20000000/0x20000000"));

        assert!(stderr_rejects_wait_flag(
            "iptables-restore: invalid option -- 'w'"
        ));
        assert!(!stderr_rejects_wait_flag(
            "Another app is currently holding the xtables lock"
        ));
    }

    #[cfg(unix)]
    #[test]
    fn parse_iptables_save_finds_stale_jumps_and_chains() {
        let own = std::process::id();
        let dump = format!(
            "*mangle\n\
             :OUTPUT ACCEPT [0:0]\n\
             :MZ_TPO_{own}_5 - [0:0]\n\
             :MZ_TPO_{own}_2 - [0:0]\n\
             :MZ_PRB_O_{own}_9 - [0:0]\n\
             :FOREIGN_CHAIN - [0:0]\n\
             -A OUTPUT -j MZ_TPO_{own}_5\n\
             -A OUTPUT -j MZ_TPO_{own}_2\n\
             -A PREROUTING -j MZ_TPP_{own}_6\n\
             -A OUTPUT -j FOREIGN_CHAIN\n\
             COMMIT\n"
        );
        let (jumps, chains) = parse_iptables_save_stale(&dump, own, 5);
        assert_eq!(
            jumps,
            vec![
                ("OUTPUT".into(), format!("MZ_TPO_{own}_5")),
                ("PREROUTING".into(), format!("MZ_TPP_{own}_6")),
            ]
        );
        assert!(chains.contains(&format!("MZ_TPO_{own}_5")));
        assert!(chains.contains(&format!("MZ_TPP_{own}_6")));
        assert!(chains.contains(&format!("MZ_PRB_O_{own}_9")));
        assert!(!chains.contains(&format!("MZ_TPO_{own}_2")));
        assert!(!chains.contains(&"FOREIGN_CHAIN".into()));
    }
}
