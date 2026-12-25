//! Dual-backend (per-family nftables / iptables) TPROXY firewall and policy-routing manager.

mod iptables;
mod nft;
mod plan;
mod route_policy;

use std::io;
use tracing::warn;

use iptables::IptablesFamilyGuard;
use nft::NftFamilyGuard;
use route_policy::RoutePolicyGuard;

pub use plan::{
    FirewallBackend, FirewallBackendPreference, L4Proto, TproxyCapabilities, TproxyFirewallPlan,
    UidFilter,
};

#[cfg(any(target_os = "linux", target_os = "android", test))]
use super::firewall::managed_suffix;
#[cfg(any(target_os = "linux", target_os = "android", all(test, unix)))]
use super::firewall::{pid_alive, pid_is_meowz};
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::firewall::{INSTANCE_SEQ, SETUP_LOCK};

/// Shared implementation behind [`run_cmd_with_android_fallback`] so fallback
/// behavior can be unit-tested on non-Android hosts.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn run_cmd_with_fallback<T>(
    cmd: &str,
    allow_system_bin_fallback: bool,
    mut run: impl FnMut(&str) -> io::Result<T>,
) -> io::Result<T> {
    match run(cmd) {
        Err(e)
            if allow_system_bin_fallback
                && e.kind() == io::ErrorKind::NotFound
                && !cmd.contains('/') =>
        {
            let fallback = format!("/system/bin/{cmd}");
            run(&fallback)
        }
        other => other,
    }
}

/// Run a firewall CLI (`iptables*` / `nft`), falling back to `/system/bin/<cmd>`
/// on Android when `PATH` lookup fails with `NotFound` (e.g. minimal KernelSU
/// daemon environments).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn run_cmd_with_android_fallback<T>(
    cmd: &str,
    run: impl FnMut(&str) -> io::Result<T>,
) -> io::Result<T> {
    run_cmd_with_fallback(cmd, cfg!(target_os = "android"), run)
}

enum FamilyGuard {
    Nft(NftFamilyGuard),
    Iptables(IptablesFamilyGuard),
}

impl FamilyGuard {
    fn backend(&self) -> FirewallBackend {
        match self {
            Self::Nft(_) => FirewallBackend::Nftables,
            Self::Iptables(_) => FirewallBackend::Iptables,
        }
    }

    fn setup(backend: FirewallBackend, v6: bool, plan: &TproxyFirewallPlan) -> io::Result<Self> {
        match backend {
            FirewallBackend::Nftables => NftFamilyGuard::setup(v6, plan).map(Self::Nft),
            FirewallBackend::Iptables => IptablesFamilyGuard::setup(v6, plan).map(Self::Iptables),
        }
    }

    fn update(&mut self, plan: &TproxyFirewallPlan) -> io::Result<()> {
        match self {
            Self::Nft(g) => g.update(plan),
            Self::Iptables(g) => g.update(plan),
        }
    }

    fn teardown(&mut self) -> io::Result<()> {
        match self {
            Self::Nft(g) => g.teardown(),
            Self::Iptables(g) => g.teardown(),
        }
    }

    fn is_torn_down(&self) -> bool {
        match self {
            Self::Nft(g) => g.is_torn_down(),
            Self::Iptables(g) => g.is_torn_down(),
        }
    }
}

fn backend_order(pref: FirewallBackendPreference) -> &'static [FirewallBackend] {
    match pref {
        FirewallBackendPreference::AutoNftFirst => {
            &[FirewallBackend::Nftables, FirewallBackend::Iptables]
        }
        FirewallBackendPreference::AutoIptablesFirst => {
            &[FirewallBackend::Iptables, FirewallBackend::Nftables]
        }
        FirewallBackendPreference::IptablesOnly => &[FirewallBackend::Iptables],
        FirewallBackendPreference::NftablesOnly => &[FirewallBackend::Nftables],
    }
}

fn select_family_backend(
    pref: FirewallBackendPreference,
    v6: bool,
    diagnostics: &mut Vec<String>,
) -> Option<FirewallBackend> {
    let fam = if v6 { "ipv6" } else { "ipv4" };
    if let Err(e) = route_policy::probe_family_policy_routing(v6, 0, 0) {
        diagnostics.push(format!("{fam} policy routing unavailable: {e}"));
        return None;
    }
    for &candidate in backend_order(pref) {
        let res = match candidate {
            FirewallBackend::Nftables => nft::probe(v6),
            FirewallBackend::Iptables => iptables::probe(v6),
        };
        match res {
            Ok(()) => return Some(candidate),
            Err(e) => diagnostics.push(format!("{fam} {candidate:?} unavailable: {e}")),
        }
    }
    None
}

fn probe_families(
    pref: FirewallBackendPreference,
    want_v4: bool,
    want_v6: bool,
) -> TproxyCapabilities {
    let mut caps = TproxyCapabilities::default();
    if want_v4 {
        caps.v4 = select_family_backend(pref, false, &mut caps.diagnostics);
    }
    if want_v6 {
        caps.v6 = select_family_backend(pref, true, &mut caps.diagnostics);
    }
    caps
}

/// RAII owner of per-family TPROXY firewall rules and rtnetlink policy routing.
pub struct TproxyFirewall {
    plan: TproxyFirewallPlan,
    route_policy: Option<RoutePolicyGuard>,
    v4: Option<FamilyGuard>,
    v6: Option<FamilyGuard>,
    torn_down: bool,
}

impl TproxyFirewall {
    /// Probe policy routing and firewall backend availability independently for IPv4 and IPv6.
    pub fn probe(pref: FirewallBackendPreference) -> TproxyCapabilities {
        probe_families(pref, true, true)
    }

    /// Remove stale managed TPROXY firewall chains/tables across both backends
    /// and families, then remove matching policy-routing rules and `local`
    /// default routes for `(route_table, route_rule_priority, intercept_mark)`.
    ///
    /// Intended for crash recovery, uninstall scripts, or switching to `idle` /
    /// System Proxy mode without calling [`Self::apply`].
    pub fn cleanup_stale(
        route_table: u32,
        route_rule_priority: u32,
        intercept_mark: (u32, u32),
    ) -> io::Result<()> {
        if route_table == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "route_table must be non-zero",
            ));
        }
        if route_rule_priority == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "route_rule_priority must be non-zero",
            ));
        }
        plan::validate_mark("intercept_mark", intercept_mark)?;

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let _setup = SETUP_LOCK.lock();
            let seq = INSTANCE_SEQ.load(std::sync::atomic::Ordering::Relaxed);
            // Sweep firewall jumps/chains/tables first so packets stop receiving
            // intercept_mark before removing the local delivery routes.
            iptables::sweep_stale_chains(false, seq);
            iptables::sweep_stale_chains(true, seq);
            nft::sweep_stale_tables(false, seq);
            nft::sweep_stale_tables(true, seq);
            RoutePolicyGuard::cleanup_stale(intercept_mark, route_table, route_rule_priority)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            RoutePolicyGuard::cleanup_stale(intercept_mark, route_table, route_rule_priority)
        }
    }

    /// Validate `plan`, select available backends per active family, install policy routing,
    /// and apply firewall rules atomically with rollback on partial failure.
    pub fn apply(plan: TproxyFirewallPlan, pref: FirewallBackendPreference) -> io::Result<Self> {
        plan.validate()?;
        let want_v4 = plan.v4_listen.is_some();
        let want_v6 = plan.v6_listen.is_some();
        let caps = probe_families(pref, want_v4, want_v6);

        if want_v4 && caps.v4.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "no usable IPv4 TPROXY backend for {pref:?}: {}",
                    caps.diagnostics.join("; ")
                ),
            ));
        }
        if want_v6 && caps.v6.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "no usable IPv6 TPROXY backend for {pref:?}: {}",
                    caps.diagnostics.join("; ")
                ),
            ));
        }

        // Install policy routing before marking packets so marked traffic always routes locally.
        let mut route_policy = RoutePolicyGuard::install(
            want_v4,
            want_v6,
            plan.intercept_mark,
            plan.route_table,
            plan.route_rule_priority,
        )?;

        let mut v4_guard = None;
        if let Some(backend) = caps.v4 {
            match FamilyGuard::setup(backend, false, &plan) {
                Ok(g) => v4_guard = Some(g),
                Err(e) => {
                    let _ = route_policy.release();
                    return Err(e);
                }
            }
        }

        let mut v6_guard = None;
        if let Some(backend) = caps.v6 {
            match FamilyGuard::setup(backend, true, &plan) {
                Ok(g) => v6_guard = Some(g),
                Err(e) => {
                    if let Some(ref mut g4) = v4_guard {
                        let _ = g4.teardown();
                    }
                    let _ = route_policy.release();
                    return Err(e);
                }
            }
        }

        Ok(Self {
            plan,
            route_policy: Some(route_policy),
            v4: v4_guard,
            v6: v6_guard,
            torn_down: false,
        })
    }

    /// Hot-update dynamic rule fields (`uid_filter`, `include_root`, `dns_hijack`,
    /// `block_ports`, `fake_ip_*`, `bypass_ifaces`, `bypass_cidrs_*`, `lan_ifaces`).
    ///
    /// Changing active families, listen endpoints, marks, `route_table`, or
    /// `route_rule_priority` is rejected and requires `teardown()` + `apply()`.
    pub fn update(&mut self, plan: TproxyFirewallPlan) -> io::Result<()> {
        if self.torn_down {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "tproxy firewall has already been torn down",
            ));
        }
        plan.validate()?;
        self.plan.check_updatable_to(&plan)?;

        if let Some(ref mut g4) = self.v4 {
            g4.update(&plan)?;
        }
        if let Some(ref mut g6) = self.v6 {
            if let Err(e) = g6.update(&plan) {
                // Best-effort rollback of v4 so both families stay aligned.
                if let Some(ref mut g4) = self.v4 {
                    if let Err(rb) = g4.update(&self.plan) {
                        warn!("tproxy firewall v4 rollback failed after v6 update error: {rb}");
                    }
                }
                return Err(e);
            }
        }

        self.plan = plan;
        Ok(())
    }

    /// Currently active `(v4, v6)` firewall backends.
    pub fn active_backends(&self) -> (Option<FirewallBackend>, Option<FirewallBackend>) {
        if self.torn_down {
            return (None, None);
        }
        (
            self.v4.as_ref().map(FamilyGuard::backend),
            self.v6.as_ref().map(FamilyGuard::backend),
        )
    }

    /// Tear down firewall rules first, then remove policy routing rules and routes.
    pub fn teardown(&mut self) -> io::Result<()> {
        if self.torn_down {
            return Ok(());
        }
        let mut first_err: Option<io::Error> = None;

        if let Some(ref mut g4) = self.v4 {
            if let Err(e) = g4.teardown() {
                first_err.get_or_insert(e);
            }
        }
        if let Some(ref mut g6) = self.v6 {
            if let Err(e) = g6.teardown() {
                first_err.get_or_insert(e);
            }
        }
        if let Some(ref mut rp) = self.route_policy {
            if let Err(e) = rp.release() {
                first_err.get_or_insert(e);
            }
        }

        let v4_done = self.v4.as_ref().is_none_or(FamilyGuard::is_torn_down);
        let v6_done = self.v6.as_ref().is_none_or(FamilyGuard::is_torn_down);
        let rp_done = self
            .route_policy
            .as_ref()
            .is_none_or(RoutePolicyGuard::is_torn_down);

        if v4_done && v6_done && rp_done && first_err.is_none() {
            self.torn_down = true;
            Ok(())
        } else {
            Err(first_err
                .unwrap_or_else(|| io::Error::other("incomplete tproxy firewall teardown")))
        }
    }
}

impl Drop for TproxyFirewall {
    fn drop(&mut self) {
        if let Err(e) = self.teardown() {
            warn!("failed to tear down dual tproxy firewall on drop: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_order_matches_preference() {
        assert_eq!(
            backend_order(FirewallBackendPreference::AutoNftFirst),
            &[FirewallBackend::Nftables, FirewallBackend::Iptables]
        );
        assert_eq!(
            backend_order(FirewallBackendPreference::AutoIptablesFirst),
            &[FirewallBackend::Iptables, FirewallBackend::Nftables]
        );
        assert_eq!(
            backend_order(FirewallBackendPreference::IptablesOnly),
            &[FirewallBackend::Iptables]
        );
        assert_eq!(
            backend_order(FirewallBackendPreference::NftablesOnly),
            &[FirewallBackend::Nftables]
        );
    }

    #[test]
    fn android_system_bin_fallback_retries_only_bare_not_found() {
        let mut tried = Vec::new();
        let res = run_cmd_with_fallback("iptables", true, |bin| {
            tried.push(bin.to_owned());
            if bin == "iptables" {
                Err(io::Error::new(io::ErrorKind::NotFound, "missing"))
            } else {
                Ok(bin.to_owned())
            }
        })
        .unwrap();
        assert_eq!(res, "/system/bin/iptables");
        assert_eq!(tried, vec!["iptables", "/system/bin/iptables"]);

        // Disabled (non-Android): no retry.
        let mut tried = Vec::new();
        let err = run_cmd_with_fallback("iptables", false, |bin| {
            tried.push(bin.to_owned());
            Err::<(), _>(io::Error::new(io::ErrorKind::NotFound, "missing"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(tried, vec!["iptables"]);

        // Non-NotFound error or path with '/': no retry.
        let mut tried = Vec::new();
        let err = run_cmd_with_fallback("nft", true, |bin| {
            tried.push(bin.to_owned());
            Err::<(), _>(io::Error::new(io::ErrorKind::PermissionDenied, "denied"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(tried, vec!["nft"]);

        let mut tried = Vec::new();
        let err = run_cmd_with_fallback("/custom/nft", true, |bin| {
            tried.push(bin.to_owned());
            Err::<(), _>(io::Error::new(io::ErrorKind::NotFound, "missing"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(tried, vec!["/custom/nft"]);
    }

    #[test]
    fn cleanup_stale_validates_inputs() {
        assert_eq!(
            TproxyFirewall::cleanup_stale(0, 1000, (0x2000_0000, 0x2000_0000))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            TproxyFirewall::cleanup_stale(100, 0, (0x2000_0000, 0x2000_0000))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            TproxyFirewall::cleanup_stale(100, 1000, (0, 0x2000_0000))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            TproxyFirewall::cleanup_stale(100, 1000, (0x2000_0000, 0))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            TproxyFirewall::cleanup_stale(100, 1000, (0x3000_0000, 0x2000_0000))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
