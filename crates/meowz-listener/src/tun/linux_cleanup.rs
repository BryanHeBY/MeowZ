//! Explicit aggregate host cleanup evidence. No absent guard implies success.

use std::io;

#[allow(
    dead_code,
    reason = "installed-generation integration is a separate gate"
)]
pub(super) enum OwnedRelease {
    /// The caller knows this operation never acquired a host resource.
    NotAcquired,
    /// The installed owner explicitly attempted release.
    Attempted(io::Result<()>),
    /// Setup or teardown may have mutated host state without yielding a guard.
    Unknown,
}

impl OwnedRelease {
    #[allow(
        dead_code,
        reason = "installed-generation integration is a separate gate"
    )]
    fn confirmed(&self) -> bool {
        matches!(self, Self::NotAcquired | Self::Attempted(Ok(())))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "installed-generation integration is a separate gate"
)]
pub(super) enum LinuxHostCleanup {
    Released,
    Unconfirmed,
}

#[allow(
    dead_code,
    reason = "installed-generation integration is a separate gate"
)]
pub(super) fn host_cleanup(
    dns: &OwnedRelease,
    policy: &OwnedRelease,
    routes: &OwnedRelease,
) -> LinuxHostCleanup {
    if dns.confirmed() && policy.confirmed() && routes.confirmed() {
        LinuxHostCleanup::Released
    } else {
        LinuxHostCleanup::Unconfirmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_setup_or_failed_owned_release_prevents_cleanup_receipt() {
        let skip = OwnedRelease::NotAcquired;
        let clear = OwnedRelease::Attempted(Ok(()));
        let failed = OwnedRelease::Attempted(Err(io::ErrorKind::TimedOut.into()));
        let unknown = OwnedRelease::Unknown;
        assert_eq!(
            host_cleanup(&clear, &skip, &clear),
            LinuxHostCleanup::Released
        );
        for missing in [&failed, &unknown] {
            assert_eq!(
                host_cleanup(missing, &clear, &skip),
                LinuxHostCleanup::Unconfirmed
            );
            assert_eq!(
                host_cleanup(&clear, missing, &skip),
                LinuxHostCleanup::Unconfirmed
            );
            assert_eq!(
                host_cleanup(&clear, &skip, missing),
                LinuxHostCleanup::Unconfirmed
            );
        }
    }
}
