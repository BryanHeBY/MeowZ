//! Dual-backend (per-family nftables / iptables) TPROXY firewall and policy-routing manager.

mod iptables;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod journal;
mod nft;
mod plan;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod route_policy;

use std::io;
use tracing::warn;

use iptables::IptablesFamilyGuard;
use nft::NftFamilyGuard;
#[cfg(any(target_os = "linux", target_os = "android"))]
use route_policy::RoutePolicyGuard;

pub use plan::{
    FirewallBackend, FirewallBackendPreference, L4Proto, TproxyCapabilities, TproxyFirewallPlan,
    UidFilter,
};

#[cfg(any(target_os = "linux", target_os = "android"))]
use super::firewall::{INSTANCE_SEQ, SETUP_LOCK};

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn random_id() -> io::Result<u32> {
    use std::io::Read;
    let mut bytes = [0; 4];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(u32::from_ne_bytes(bytes).max(1))
}

/// An error after dispatch with no reliable kernel or process verdict.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Debug)]
struct Unconfirmed(io::Error);
#[cfg(any(target_os = "linux", target_os = "android"))]
impl std::fmt::Display for Unconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "unconfirmed TPROXY mutation, check ownership before retry: {}",
            self.0
        )
    }
}
#[cfg(any(target_os = "linux", target_os = "android"))]
impl std::error::Error for Unconfirmed {}
#[cfg(any(target_os = "linux", target_os = "android"))]
fn unconfirmed(e: io::Error) -> io::Error {
    io::Error::other(Unconfirmed(e))
}
#[cfg(any(target_os = "linux", target_os = "android"))]
fn is_unconfirmed(e: &io::Error) -> bool {
    let Some(inner) = e.get_ref() else {
        return false;
    };
    inner.is::<Unconfirmed>()
}

/// A child that disappeared after reading its batch might have committed.
/// Always reap it and do not let a missing verdict clear a pending journal.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn finish_batch(mut child: std::process::Child, script: &str) -> io::Result<std::process::Output> {
    use std::io::Write;
    let write = child
        .stdin
        .take()
        .expect("piped firewall input")
        .write_all(script.as_bytes());
    let out = child.wait_with_output().map_err(unconfirmed)?;
    if out.status.code().is_none() {
        return Err(unconfirmed(io::Error::other(format!(
            "firewall command terminated: {}",
            out.status
        ))));
    }
    if out.status.success() {
        write.map_err(unconfirmed)?;
    }
    Ok(out)
}

/// Shared implementation behind `run_cmd_with_android_fallback` so fallback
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
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(e) = route_policy::probe_family_policy_routing(v6) {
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

/// Owns the concrete resources, also used for rollback and journal recovery.
/// Stopping the marking rules is a prerequisite for dropping policy routing.
struct Resources {
    v4: Option<FamilyGuard>,
    v6: Option<FamilyGuard>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    policy: RoutePolicyGuard,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    journal: Option<journal::Journal>,
}

impl Resources {
    fn install(&mut self, plan: &TproxyFirewallPlan, caps: &TproxyCapabilities) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        self.policy
            .install([caps.v4.is_some(), caps.v6.is_some()], |policy| {
                if let Some(journal) = &mut self.journal {
                    match policy {
                        None => journal.begin()?,
                        Some(ack) => journal.record(ack, None, None)?,
                    }
                }
                Ok(())
            })?;
        if let Some(backend) = caps.v4 {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if let Some(journal) = &mut self.journal {
                journal.begin()?;
            }
            self.v4 = Some(FamilyGuard::setup(backend, false, plan)?);
            #[cfg(any(target_os = "linux", target_os = "android"))]
            self.checkpoint()?;
        }
        if let Some(backend) = caps.v6 {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if let Some(journal) = &mut self.journal {
                journal.begin()?;
            }
            self.v6 = Some(FamilyGuard::setup(backend, true, plan)?);
            #[cfg(any(target_os = "linux", target_os = "android"))]
            self.checkpoint()?;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        self.verify()?;
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn checkpoint(&mut self) -> io::Result<()> {
        if let Some(journal) = &mut self.journal {
            journal.record(&self.policy, self.v4.as_ref(), self.v6.as_ref())?;
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn verify(&self) -> io::Result<()> {
        if let Some(j) = &self.journal {
            j.check()?;
        }
        self.policy.verify()?;
        for g in [&self.v4, &self.v6].into_iter().flatten() {
            match g {
                FamilyGuard::Nft(g) => g.verify()?,
                FamilyGuard::Iptables(g) => g.verify()?,
            }
        }
        Ok(())
    }

    fn release(&mut self) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(j) = &self.journal {
            j.check()?;
        }
        let mut failure = None;
        for slot in [&mut self.v6, &mut self.v4] {
            if let Some(g) = slot {
                match g.teardown() {
                    Ok(()) if g.is_torn_down() => *slot = None,
                    result => {
                        failure.get_or_insert_with(|| {
                            result
                                .err()
                                .unwrap_or_else(|| io::Error::other("incomplete firewall teardown"))
                        });
                    }
                }
            }
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if failure.is_none() {
            if let Err(e) = self.policy.release() {
                failure = Some(e);
            }
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        self.checkpoint()?;
        if let Some(e) = failure {
            return Err(e);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            self.journal = None;
        }
        Ok(())
    }
}

/// A failed apply whose rollback also failed. Retrieve it with
/// `io::Error::get_mut` and `downcast_mut` to retry with the original receipts.
pub struct TproxyRollbackError {
    cause: io::Error,
    cleanup: io::Error,
    pending: Box<Resources>,
}

impl std::fmt::Display for TproxyRollbackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}; TPROXY rollback incomplete: {}",
            self.cause, self.cleanup
        )
    }
}
impl std::fmt::Debug for TproxyRollbackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}
impl std::error::Error for TproxyRollbackError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
impl TproxyRollbackError {
    /// Retry just the outstanding cleanup, without installing anything.
    pub fn retry_cleanup(&mut self) -> io::Result<()> {
        self.pending.release()
    }
}

/// RAII owner of per-family TPROXY firewall rules and rtnetlink policy routing.
pub struct TproxyFirewall {
    plan: TproxyFirewallPlan,
    resources: Resources,
    closing: bool,
}

impl TproxyFirewall {
    /// Probe policy routing and firewall backend availability independently for IPv4 and IPv6.
    pub fn probe(pref: FirewallBackendPreference) -> TproxyCapabilities {
        probe_families(pref, true, true)
    }

    /// Kept for source compatibility. A tuple cannot establish ownership.
    /// Valid inputs now return Unsupported without changing kernel state.
    /// On Linux/Android use `cleanup_stale_with_journal` instead.
    pub fn cleanup_stale(
        route_table: u32,
        route_rule_priority: u32,
        intercept_mark: (u32, u32),
    ) -> io::Result<()> {
        validate_selector(route_table, route_rule_priority, intercept_mark)?;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TPROXY cleanup requires the original guard or a trusted ownership journal",
        ))
    }

    /// Apply with in-memory receipts only. Conflicting tables or rules are never adopted.
    pub fn apply(plan: TproxyFirewallPlan, pref: FirewallBackendPreference) -> io::Result<Self> {
        Self::apply_inner(
            plan,
            pref,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            None,
        )
    }

    /// Apply using a stable file in a trusted private directory for crash recovery.
    /// Use the same path for all instances managing this plan. Never copy, replace
    /// or unlink the file while a lease or its resources may exist.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn apply_with_journal(
        plan: TproxyFirewallPlan,
        pref: FirewallBackendPreference,
        path: impl AsRef<std::path::Path>,
    ) -> io::Result<Self> {
        plan.validate()?;
        Self::apply_inner(plan, pref, Some(journal::Journal::acquire(path.as_ref())?))
    }

    /// Recover only acknowledged resources of an inactive lease in this boot and
    /// network namespace. A missing file is an error; an empty journal is clean.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn cleanup_stale_with_journal(path: impl AsRef<std::path::Path>) -> io::Result<()> {
        if let Some(mut pending) = journal::Journal::recover(path.as_ref())? {
            pending.release()?;
        }
        Ok(())
    }

    fn apply_inner(
        plan: TproxyFirewallPlan,
        pref: FirewallBackendPreference,
        #[cfg(any(target_os = "linux", target_os = "android"))] journal: Option<journal::Journal>,
    ) -> io::Result<Self> {
        plan.validate()?;
        let want_v4 = plan.v4_listen.is_some();
        let want_v6 = plan.v6_listen.is_some();
        let caps = probe_families(pref, want_v4, want_v6);
        for (family, missing) in [
            ("IPv4", want_v4 && caps.v4.is_none()),
            ("IPv6", want_v6 && caps.v6.is_none()),
        ] {
            if missing {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "no usable {family} TPROXY backend for {pref:?}: {}",
                        caps.diagnostics.join("; ")
                    ),
                ));
            }
        }
        let mut resources = Resources {
            v4: None,
            v6: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            policy: RoutePolicyGuard::new(&plan)?,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            journal,
        };
        if let Err(cause) = resources.install(&plan, &caps) {
            // An indeterminate firewall submission may already be marking.
            // There is no creation receipt for that backend. Keep the pending
            // record and dependent routes for explicit reconciliation.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if is_unconfirmed(&cause) && !resources.policy.awaiting_ack() {
                return Err(cause);
            }
            return match resources.release() {
                Ok(()) => Err(cause),
                Err(cleanup) => Err(io::Error::new(
                    cause.kind(),
                    TproxyRollbackError {
                        cause,
                        cleanup,
                        pending: Box::new(resources),
                    },
                )),
            };
        }
        Ok(Self {
            plan,
            resources,
            closing: false,
        })
    }

    /// Hot-update dynamic fields only. Endpoints, marks and routing selectors
    /// are immutable. Never update a partially stopped or unverified instance.
    pub fn update(&mut self, plan: TproxyFirewallPlan) -> io::Result<()> {
        if self.closing {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "TPROXY firewall is stopping",
            ));
        }
        plan.validate()?;
        self.plan.check_updatable_to(&plan)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        self.resources.verify()?;
        if let Some(g) = &mut self.resources.v4 {
            g.update(&plan)?;
        }
        if let Some(g) = &mut self.resources.v6 {
            if let Err(e) = g.update(&plan) {
                if let Some(g) = &mut self.resources.v4 {
                    if let Err(rb) = g.update(&self.plan) {
                        self.closing = true;
                        return Err(io::Error::other(format!(
                            "IPv6 update failed: {e}; IPv4 rollback failed: {rb}"
                        )));
                    }
                }
                return Err(e);
            }
        }
        self.plan = plan;
        Ok(())
    }

    /// Backends still held by this guard, including any pending cleanup.
    pub fn active_backends(&self) -> (Option<FirewallBackend>, Option<FirewallBackend>) {
        (
            self.resources.v4.as_ref().map(FamilyGuard::backend),
            self.resources.v6.as_ref().map(FamilyGuard::backend),
        )
    }

    /// Errors leave pending cleanup in this handle for a subsequent call.
    pub fn teardown(&mut self) -> io::Result<()> {
        self.closing = true;
        self.resources.release()
    }
}

fn validate_selector(table: u32, priority: u32, mark: (u32, u32)) -> io::Result<()> {
    if table == 0 || priority == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "route_table and route_rule_priority must be non-zero",
        ));
    }
    plan::validate_mark("intercept_mark", mark)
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
