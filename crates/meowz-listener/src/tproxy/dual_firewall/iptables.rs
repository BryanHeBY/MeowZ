//! Per-family (`iptables` / `ip6tables`) mangle backend for dual-stack TPROXY.
//!
//! Uses `iptables-restore --noflush` (never flushes system `OUTPUT` / `PREROUTING`)
//! and links one jump each from `OUTPUT` and `PREROUTING` into owned chains.

#[cfg(any(target_os = "linux", target_os = "android", test))]
use std::fmt::Write as _;
use std::io;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::process::{Command, Stdio};
#[cfg(any(target_os = "linux", target_os = "android"))]
use tracing::info;

use super::plan::TproxyFirewallPlan;
#[cfg(any(target_os = "linux", target_os = "android", test))]
use super::plan::{
    coalesce_uid_ranges, dns_exempt_cidrs, iptables_iface_pattern, loopback_cidr,
    non_loopback_ifaces, proto_name, UidFilter,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::{random_id, run_cmd_with_android_fallback, SETUP_LOCK};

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

/// Render the packet matching logic separately from ownership and lifecycle commands.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn render_rules(chains: &ChainNames, v6: bool, plan: &TproxyFirewallPlan) -> String {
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
    let mut s = String::new();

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
    // 4/5. DNS and fake-IP shortcuts precede destination exemptions but can
    // be restricted to positive, socket-owned UIDs. Unknown owners never match.
    let scopes: Vec<String> = match &plan.special_uid_ranges {
        None => vec![String::new()],
        Some(ranges) => coalesce_uid_ranges(ranges)
            .into_iter()
            .map(|(start, end)| format!(" -m owner --uid-owner {}", uid_owner_arg(start, end)))
            .collect(),
    };
    for scope in &scopes {
        if let Some(ref net) = fake_ip {
            for proto in ["tcp", "udp"] {
                let _ = writeln!(
                    s,
                    "-A {} -p {proto} -d {net}{scope} -j {}",
                    chains.out, chains.mark
                );
            }
        }
        if plan.dns_hijack {
            for proto in ["tcp", "udp"] {
                let _ = writeln!(
                    s,
                    "-A {} -p {proto} -m {proto} --dport 53{scope} -j {}",
                    chains.out, chains.dns_out
                );
            }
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
    // A scoped shortcut already terminated every positive match. Keep misses
    // (including unknown owners) out of the ordinary default mark. This comes
    // after loopback mark cleanup and explicit drops, and only affects OUTPUT.
    if plan.special_uid_ranges.is_some() {
        for proto in ["tcp", "udp"] {
            if let Some(ref net) = fake_ip {
                let _ = writeln!(s, "-A {} -p {proto} -d {net} -j RETURN", chains.out);
            }
            if plan.dns_hijack {
                let _ = writeln!(
                    s,
                    "-A {} -p {proto} -m {proto} --dport 53 -j RETURN",
                    chains.out
                );
            }
        }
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
    let _ = writeln!(s, "-N {out_chain}");
    let _ = writeln!(s, "-N {pre_chain}");
    let _ = writeln!(
        s,
        "-A {out_chain} -m comment --comment meowz-probe -j RETURN"
    );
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

/// One family's portion of mangle. Each rule includes a comment bound to its
/// chain (the target for a hook). Never use names or process liveness alone
/// to infer ownership. Stored rule specs omit the leading -A / -D operation.
#[cfg(any(target_os = "linux", target_os = "android", test))]
#[derive(Default, Debug)]
struct Rules {
    chains: Vec<String>,
    specs: Vec<String>,
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
impl Rules {
    fn for_plan(names: &ChainNames, v6: bool, plan: &TproxyFirewallPlan) -> Self {
        let mut specs = Vec::new();
        for line in render_rules(names, v6, plan).lines() {
            let rule = line.strip_prefix("-A ").expect("generated append rule");
            let (chain, _) = rule.split_once(' ').expect("generated chain");
            let (matches, target) = rule.split_once(" -j ").expect("generated jump");
            specs.push(format!(
                "{matches} -m comment --comment meowz-{chain} -j {target}"
            ));
        }
        // Append after Android netd: its low-20-bit fwmark must be in place
        // before our MARK + ACCEPT exits the built-in chain.
        for (hook, target) in [("OUTPUT", &names.out), ("PREROUTING", &names.pre)] {
            specs.push(format!(
                "{hook} -m comment --comment meowz-{target} -j {target}"
            ));
        }
        Self {
            chains: names.active_for(plan),
            specs,
        }
    }

    /// Inspect only the six exact names in the trusted receipt. Refuse
    /// foreign rules, empty unmarked chains and additional incoming links.
    /// Missing chains / hooks are fine for retrying teardown, not updates.
    fn inspect(names: &ChainNames, dump: &str) -> io::Result<Self> {
        let candidates = [
            &names.out,
            &names.pre,
            &names.mark,
            &names.dns_out,
            &names.lan,
            &names.dns_lan,
        ];
        let ours = |s: &str| candidates.iter().any(|name| *name == s);
        let conflict = |name: &str| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("cannot establish exclusive ownership of mangle chain {name}"),
            )
        };
        let mut found = Self::default();
        let mut policies = [false; 2];
        let mut hooks = [false; 2];
        for line in dump.lines().map(str::trim) {
            if let Some(policy) = line.strip_prefix("-P ") {
                match policy.split_whitespace().next() {
                    Some("OUTPUT") => policies[0] = true,
                    Some("PREROUTING") => policies[1] = true,
                    _ => {}
                }
            } else if let Some(name) = line.strip_prefix("-N ") {
                if ours(name) {
                    found.chains.push(name.to_owned());
                }
            } else if let Some(spec) = line.strip_prefix("-A ") {
                let (source, args) = spec.split_once(' ').unwrap_or((spec, ""));
                if ours(source) {
                    // -S may quote the xt_comment string. Match the argument
                    // exactly, never an arbitrary substring of another comment.
                    let Some((matches, _)) = args.split_once(" -j ") else {
                        return Err(conflict(source));
                    };
                    let Some((prefix, tag)) = matches.split_once("-m comment --comment ") else {
                        return Err(conflict(source));
                    };
                    if (!prefix.is_empty() && !prefix.ends_with(' '))
                        || prefix.contains('"')
                        || unquote(tag) != format!("meowz-{source}")
                        || !found.chains.iter().any(|ch| ch == source)
                    {
                        return Err(conflict(source));
                    }
                } else {
                    let mut tokens = args.split_whitespace();
                    let mut incoming = None;
                    let mut quoted = false;
                    while let Some(token) = tokens.next() {
                        // A quoted xt_comment may contain text such as "-j CHAIN".
                        if token.contains('"') || quoted {
                            let mut escaped = false;
                            for b in token.bytes() {
                                if !escaped && b == b'"' {
                                    quoted = !quoted;
                                }
                                escaped = !escaped && b == b'\\';
                            }
                            continue;
                        }
                        if matches!(token, "-j" | "-g" | "--jump" | "--goto") {
                            if let Some(target) = tokens.next().filter(|t| ours(t)) {
                                incoming = Some(target);
                                break;
                            }
                        }
                    }
                    if quoted {
                        return Err(conflict(source));
                    }
                    let Some(target) = incoming else { continue };
                    let idx = if source == "OUTPUT" && target == names.out {
                        0
                    } else if source == "PREROUTING" && target == names.pre {
                        1
                    } else {
                        return Err(conflict(target));
                    };
                    let expected = format!("-m comment --comment meowz-{target} -j {target}");
                    let quoted = format!("-m comment --comment \"meowz-{target}\" -j {target}");
                    if hooks[idx] || (args != expected && args != quoted) {
                        return Err(conflict(target));
                    }
                    hooks[idx] = true;
                }
                found.specs.push(spec.to_owned());
            } else if !line.is_empty() && !line.starts_with('#') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unrecognized mangle -S output",
                ));
            }
        }
        if policies != [true; 2] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete mangle -S output",
            ));
        }
        for chain in &found.chains {
            if found.count(chain) == 0 {
                return Err(conflict(chain));
            }
        }
        Ok(found)
    }

    fn count(&self, source: &str) -> usize {
        self.specs
            .iter()
            .filter(|spec| spec.split_whitespace().next() == Some(source))
            .count()
    }

    fn is_empty(&self) -> bool {
        self.chains.is_empty() && self.specs.is_empty()
    }

    fn verify(&self, expected: &Self) -> io::Result<()> {
        if expected.is_empty()
            || self.chains.len() != expected.chains.len()
            || self.count("OUTPUT") != 1
            || self.count("PREROUTING") != 1
            || expected
                .chains
                .iter()
                .any(|ch| self.count(ch) != expected.count(ch))
        {
            return Err(io::Error::other("owned mangle chains or jumps changed"));
        }
        Ok(())
    }

    /// Deletions are exact matches in the same transaction as creation.
    /// A replaced rule causes -D to fail before COMMIT. -N fails on a race
    /// with another creator, unlike :CHAIN which flushes even with --noflush.
    fn transition_to(&self, next: &Self) -> String {
        let mut batch = String::from("*mangle\n");
        // Leave existing hooks in place on update: removing/re-appending
        // would move them past rules installed later by another manager.
        let unchanged_hook = |spec: &String| {
            (spec.starts_with("OUTPUT ") || spec.starts_with("PREROUTING "))
                && self.specs.contains(spec)
                && next.specs.contains(spec)
        };
        for spec in &self.specs {
            if unchanged_hook(spec) {
                continue;
            }
            let _ = writeln!(batch, "-D {spec}");
        }
        for chain in &self.chains {
            if !next.chains.contains(chain) {
                let _ = writeln!(batch, "-X {chain}");
            }
        }
        for chain in &next.chains {
            if !self.chains.contains(chain) {
                let _ = writeln!(batch, "-N {chain}");
            }
        }
        for spec in &next.specs {
            if unchanged_hook(spec) {
                continue;
            }
            let _ = writeln!(batch, "-A {spec}");
        }
        batch.push_str("COMMIT\n");
        batch
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn unquote(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(s)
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
    let child = run_cmd_with_android_fallback(cmd, |bin| {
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
fn run_ipt_restore(v6: bool, script: &str, test_only: bool) -> io::Result<()> {
    let cmd = ipt_restore_cmd(v6);
    restore_with(test_only, |args| run_ipt_restore_once(cmd, args, script)).map_err(|e| {
        if super::is_unconfirmed(&e) {
            e
        } else {
            io::Error::new(e.kind(), format!("{cmd} failed: {e}"))
        }
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn restore_with(
    test_only: bool,
    mut run: impl FnMut(&[&str]) -> io::Result<std::process::Output>,
) -> io::Result<()> {
    let args: &[&str] = if test_only {
        &["--noflush", "--test", "-w"]
    } else {
        &["--noflush", "-w"]
    };
    let mut out = run(args)?;
    if !out.status.success() && stderr_rejects_wait_flag(&String::from_utf8_lossy(&out.stderr)) {
        // Retain --test on old Android builds without -w support.
        out = run(&args[..args.len() - 1])?;
    }
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) struct IptablesFamilyGuard {
    pid: u32,
    seq: u32,
    v6: bool,
    installed: Rules,
    torn_down: bool,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl IptablesFamilyGuard {
    pub(super) fn identity(&self) -> (u32, u32) {
        (self.pid, self.seq)
    }

    /// Reconstruct a cleanup handle from a trusted receipt. The active set
    /// depends on the last plan, so re-read it before each removal attempt.
    pub(super) fn from_identity(v6: bool, pid: u32, seq: u32) -> Self {
        Self {
            pid,
            seq,
            v6,
            installed: Rules::default(),
            torn_down: false,
        }
    }

    fn read(&self) -> io::Result<Rules> {
        let out = run_ipt_cli(self.v6, &["-t", "mangle", "-S"])?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "{} -t mangle -S failed: {}",
                ipt_cmd(self.v6),
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        let dump = std::str::from_utf8(&out.stdout)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Rules::inspect(&ChainNames::new(self.pid, self.seq), dump)
    }

    pub(super) fn setup(v6: bool, plan: &TproxyFirewallPlan) -> io::Result<Self> {
        let _setup = SETUP_LOCK.lock();
        let mut guard = Self::from_identity(v6, std::process::id(), random_id()?);
        let names = ChainNames::new(guard.pid, guard.seq);
        let existing = guard.read()?;
        if !existing.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "iptables instance already exists",
            ));
        }
        let next = Rules::for_plan(&names, v6, plan);
        run_ipt_restore(v6, &existing.transition_to(&next), false)?;
        guard.installed = next;
        info!(
            "{} mangle chains '{}' / '{}' applied",
            ipt_cmd(v6),
            names.out,
            names.pre
        );
        Ok(guard)
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        self.read()?.verify(&self.installed)
    }

    pub(super) fn update(&mut self, plan: &TproxyFirewallPlan) -> io::Result<()> {
        self.verify()?;
        let next = Rules::for_plan(&ChainNames::new(self.pid, self.seq), self.v6, plan);
        run_ipt_restore(self.v6, &self.installed.transition_to(&next), false)?;
        self.installed = next;
        Ok(())
    }

    pub(super) fn teardown(&mut self) -> io::Result<()> {
        self.teardown_with(Self::read, |v6, script| run_ipt_restore(v6, script, false))
    }

    fn teardown_with(
        &mut self,
        read: impl FnOnce(&Self) -> io::Result<Rules>,
        restore: impl FnOnce(bool, &str) -> io::Result<()>,
    ) -> io::Result<()> {
        if !self.torn_down {
            let remaining = read(self)?;
            if !remaining.is_empty() {
                // Prefer the original specs for an intact live instance: a
                // changed match or target with a copied tag then fails -D.
                // Recovery and partial cleanup only have the tagged subset.
                let remove = if remaining.verify(&self.installed).is_ok() {
                    &self.installed
                } else {
                    &remaining
                };
                restore(self.v6, &remove.transition_to(&Rules::default()))?;
            }
            self.torn_down = true;
        }
        Ok(())
    }

    pub(super) fn is_torn_down(&self) -> bool {
        self.torn_down
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn probe(v6: bool) -> io::Result<()> {
    let seq = random_id()?;
    let pid = std::process::id();
    let out_chain = format!("MZ_PRB_O_{pid}_{seq}");
    let pre_chain = format!("MZ_PRB_P_{pid}_{seq}");
    debug_assert!(out_chain.len() <= 28 && pre_chain.len() <= 28);
    let script = build_iptables_probe_restore(&out_chain, &pre_chain, v6);
    // A backend without --test is unavailable. Never fall back to applying
    // the probe, even if it is unlinked or only fails partway through.
    run_ipt_restore(v6, &script, true)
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
    fn scoped_shortcuts_require_positive_socket_uid_in_both_families() {
        let ch = ChainNames::new(42, 0);
        let mut plan = sample_plan();
        plan.uid_filter = UidFilter::Allow(vec![(10124, 10124)]);
        plan.special_uid_ranges = Some(vec![(10124, 10124)]);
        plan.block_ports.clear();
        for v6 in [false, true] {
            let rules = render_rules(&ch, v6, &plan);
            let out: Vec<_> = rules
                .lines()
                .filter(|r| {
                    r.starts_with("-A MZ_TPO_42_0 ")
                        && !r.ends_with("-j RETURN")
                        && (r.contains("--dport 53")
                            || r.contains(if v6 { "fc00::/18" } else { "198.18.0.0/15" }))
                })
                .collect();
            assert_eq!(out.len(), 4);
            assert!(out.iter().all(|r| r.contains("--uid-owner 10124")));
            assert!(!rules.contains("--dport 853"));
        }
        plan.special_uid_ranges = Some(vec![]);
        let rules = render_rules(&ch, false, &plan);
        assert!(!rules.lines().any(|r| r.starts_with("-A MZ_TPO_42_0 ")
            && !r.ends_with("-j RETURN")
            && (r.contains("--dport 53") || r.contains("198.18.0.0/15"))));
    }

    #[test]
    fn scoped_shortcut_misses_cannot_reach_exclude_default_mark() {
        let ch = ChainNames::new(42, 0);
        let mut plan = sample_plan();
        plan.uid_filter = UidFilter::Exclude(vec![(10123, 10123)]);
        plan.lan_ifaces = vec!["br0".into()];
        for v6 in [false, true] {
            let net = if v6 { "fc00::/18" } else { "198.18.0.0/15" };
            for scope in [vec![(10124, 10124)], vec![]] {
                plan.special_uid_ranges = Some(scope.clone());
                let rules = render_rules(&ch, v6, &plan);
                let cleanup = idx(&rules, "-A MZ_TPO_42_0 -o lo -j RETURN");
                let block = idx(&rules, "--dport 853 -j DROP");
                for proto in ["tcp", "udp"] {
                    let prefix = format!("-A MZ_TPO_42_0 -p {proto}");
                    let default = idx(&rules, &format!("{prefix} -j MZ_TPM_42_0"));
                    for condition in [format!("-d {net}"), format!("-m {proto} --dport 53")] {
                        let rule = format!("{prefix} {condition}");
                        let bypass = idx(&rules, &format!("{rule} -j RETURN"));
                        assert!(cleanup < block && block < bypass && bypass < default);
                        let scoped = format!("{rule} -m owner --uid-owner 10124 -j ");
                        assert_eq!(rules[..cleanup].contains(&scoped), !scope.is_empty());
                    }
                }
                assert!(rules.contains("-A MZ_TPL_42_0 -p udp -m udp --dport 53 -j MZ_TPE_42_0"));
            }
        }
        plan.dns_hijack = false;
        plan.fake_ip_v4 = None;
        let scoped = render_rules(&ch, false, &plan);
        plan.special_uid_ranges = None;
        assert_eq!(scoped, render_rules(&ch, false, &plan));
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
        let rs = render_rules(&ch, false, &plan);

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
    }

    #[test]
    fn v6_restore_uses_unbracketed_ip_and_excludes_fe80_dns() {
        let plan = sample_plan();
        let ch = ChainNames::new(42, 1);
        let rs = render_rules(&ch, true, &plan);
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
        let rs = render_rules(&ch, false, &plan);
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
        assert!(v4.starts_with("*mangle\n-N MZ_PRB_O_1_0\n-N MZ_PRB_P_1_0\n"));
        assert!(v4.contains("-m comment --comment meowz-probe"));
        assert!(!v4.contains("-F "));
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

    const BASE: &str = "-P PREROUTING ACCEPT\n-P OUTPUT ACCEPT\n";

    fn dump(rules: &Rules) -> String {
        let mut dump = String::from(BASE);
        for chain in &rules.chains {
            let _ = writeln!(dump, "-N {chain}");
        }
        for spec in &rules.specs {
            let _ = writeln!(dump, "-A {spec}");
        }
        dump
    }

    #[test]
    fn setup_is_exclusive_and_jumps_are_appended_in_one_batch() {
        let names = ChainNames::new(42, 0);
        let rules = Rules::for_plan(&names, false, &sample_plan());
        let batch = Rules::default().transition_to(&rules);
        assert!(batch.starts_with("*mangle\n-N MZ_TPO_42_0\n"));
        assert!(batch.ends_with(
            "-A OUTPUT -m comment --comment meowz-MZ_TPO_42_0 -j MZ_TPO_42_0\n\
             -A PREROUTING -m comment --comment meowz-MZ_TPP_42_0 -j MZ_TPP_42_0\nCOMMIT\n"
        ));
        assert_eq!(batch.matches("COMMIT").count(), 1);
        assert!(!batch.contains("\n:"));
        assert!(!batch.contains("-F "));
        assert!(!batch.contains("-D "));
        assert!(!batch.contains("-X "));
        assert!(Rules::inspect(&names, "").is_err());
        for collision in [
            "-N MZ_TPO_42_0",
            "-N MZ_TPO_42_0\n-A MZ_TPO_42_0 -j RETURN",
            "-A OUTPUT -j MZ_TPO_42_0",
            "-A OUTPUT -p tcp -j MZ_TPO_42_0",
            "-A third_party -g MZ_TPD_42_0",
        ] {
            let err = Rules::inspect(&names, &format!("{BASE}{collision}")).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        }
    }

    #[test]
    fn quoted_jump_text_does_not_own_or_interfere_with_other_rules() {
        let names = ChainNames::new(42, 0);
        let unrelated =
            format!(r#"{BASE}-A INPUT -m comment --comment "debug -j MZ_TPO_42_0 here" -j ACCEPT"#);
        assert!(Rules::inspect(&names, &unrelated).unwrap().is_empty());
    }

    #[test]
    fn changed_chains_or_jumps_are_not_claimed_for_update_or_removal() {
        let names = ChainNames::new(42, 0);
        let rules = Rules::for_plan(&names, false, &sample_plan());
        let original = dump(&rules);
        let quoted = original.replace("meowz-MZ_TPO_42_0", "\"meowz-MZ_TPO_42_0\"");
        Rules::inspect(&names, &quoted)
            .unwrap()
            .verify(&rules)
            .unwrap();
        for changed in [
            original.replacen("meowz-MZ_TPO_42_0", "somebody-else", 1),
            original.replace("OUTPUT -m comment --comment meowz-MZ_TPO_42_0", "OUTPUT"),
            format!("{original}-A MZ_TPM_42_0 -j RETURN"),
            format!("{original}-A OUTPUT -m comment --comment meowz-MZ_TPO_42_0 -j MZ_TPO_42_0"),
            format!("{original}-A PREROUTING -j MZ_TPP_42_0"),
            format!("{original}-A other -p udp -j MZ_TPM_42_0"),
        ] {
            assert!(Rules::inspect(&names, &changed).is_err());
        }
    }

    #[test]
    fn update_adds_exclusive_helpers_and_removes_obsolete_ones_atomically() {
        let names = ChainNames::new(42, 0);
        let mut plan = sample_plan();
        let before = Rules::for_plan(&names, true, &plan);
        plan.dns_hijack = false;
        plan.lan_ifaces.push("wlan+".to_owned());
        let after = Rules::for_plan(&names, true, &plan);
        let batch = before.transition_to(&after);
        assert!(!batch.contains(" OUTPUT "));
        assert!(!batch.contains(" PREROUTING "));
        assert!(idx(&batch, "-D MZ_TPD_42_0 ") < idx(&batch, "-X MZ_TPD_42_0"));
        assert!(idx(&batch, "-N MZ_TPL_42_0") < idx(&batch, "-A MZ_TPL_42_0 "));
        assert!(!batch.contains("-F "));
        assert!(!batch.contains("-N MZ_TPO_42_0"));
        assert_eq!(batch.matches("COMMIT").count(), 1);
        let current = Rules::inspect(&names, &dump(&after)).unwrap();
        current.verify(&after).unwrap();
        assert!(current.verify(&before).is_err());
    }

    #[test]
    fn partial_cleanup_is_retryable_and_scoped_to_receipt() {
        let names = ChainNames::new(42, 0);
        let expected = Rules::for_plan(&names, false, &sample_plan());
        let unrelated = format!(
            "{BASE}-N MZ_TPO_42_1\n-A OUTPUT -j MZ_TPO_42_1\n-N MZ_PRB_P_42_10\n-N MZ_TPO_9_0\n"
        );
        let partial = format!(
            "{unrelated}-N MZ_TPO_42_0\n-A MZ_TPO_42_0 -o lo -m comment --comment meowz-MZ_TPO_42_0 -j RETURN\n"
        );
        let remaining = Rules::inspect(&names, &partial).unwrap();
        assert!(remaining.verify(&expected).is_err());
        let batch = remaining.transition_to(&Rules::default());
        assert_eq!(
            batch,
            "*mangle\n-D MZ_TPO_42_0 -o lo -m comment --comment meowz-MZ_TPO_42_0 -j RETURN\n-X MZ_TPO_42_0\nCOMMIT\n"
        );
        let absent = Rules::inspect(&names, &unrelated).unwrap();
        assert!(absent.is_empty());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn failed_cleanup_preserves_receipt_and_rereads_before_retry() {
        let names = ChainNames::new(42, 7);
        let mut guard = IptablesFamilyGuard::from_identity(true, 42, 7);
        let listing = dump(&Rules::for_plan(&names, true, &sample_plan()));
        let failed = guard.teardown_with(
            |_| Rules::inspect(&names, &listing),
            |v6, script| {
                assert!(v6);
                assert!(script.contains("-X MZ_TPP_42_7"));
                Err(io::Error::other("commit failed"))
            },
        );
        assert!(failed.is_err());
        assert_eq!(guard.identity(), (42, 7));
        assert!(!guard.is_torn_down());
        let foreign = format!("{BASE}-N MZ_TPP_42_7\n-A MZ_TPP_42_7 -j DROP\n");
        assert!(guard
            .teardown_with(
                |_| Rules::inspect(&names, &foreign),
                |_, _| panic!("foreign replacement must not be modified"),
            )
            .is_err());
        assert!(!guard.is_torn_down());
        guard
            .teardown_with(
                |_| Rules::inspect(&names, BASE),
                |_, _| panic!("no remaining rules to delete"),
            )
            .unwrap();
        assert!(guard.is_torn_down());
        guard
            .teardown_with(|_| panic!("already clean"), |_, _| panic!("already clean"))
            .unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn probe_never_drops_test_flag_on_old_android() {
        use std::os::unix::process::ExitStatusExt;
        let mut calls = 0;
        let result = restore_with(true, |args| {
            calls += 1;
            assert!(args.contains(&"--noflush"));
            assert!(args.contains(&"--test"));
            let stderr = if args.contains(&"-w") {
                "invalid option -- 'w'"
            } else {
                "unrecognized option '--test'"
            };
            Ok(std::process::Output {
                status: std::process::ExitStatus::from_raw(1 << 8),
                stdout: Vec::new(),
                stderr: stderr.as_bytes().to_vec(),
            })
        });
        assert!(result.is_err());
        assert_eq!(calls, 2);
    }
}
