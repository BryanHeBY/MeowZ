//! Stop and restoration confirmation that belong to one installed TUN generation.

use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupProof {
    NoResource,
    Pending,
    Restored,
    Unconfirmed,
}

impl CleanupProof {
    pub fn allows_replacement(self) -> bool {
        matches!(self, Self::NoResource | Self::Restored)
    }
}

pub struct InstalledTunRetirement {
    stop: watch::Sender<()>,
    proof: watch::Receiver<CleanupProof>,
}

pub struct TunCleanupWorker {
    stop: watch::Receiver<()>,
    report: watch::Sender<CleanupProof>,
}

/// Each value is produced by its owning cleanup boundary, not inferred from
/// an abort request, closed channel, or an absent optional guard.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Release {
    NotAcquired,
    Acknowledged,
    Unconfirmed,
}

impl InstalledTunRetirement {
    pub fn pair() -> (Arc<Self>, TunCleanupWorker) {
        let (stop, stop_rx) = watch::channel(());
        let (report, proof) = watch::channel(CleanupProof::Pending);
        (
            Arc::new(Self { stop, proof }),
            TunCleanupWorker {
                stop: stop_rx,
                report,
            },
        )
    }

    pub async fn quiesce(&self, budget: Duration) -> CleanupProof {
        self.stop.send_replace(());
        let mut proof = self.proof.clone();
        let result =
            tokio::time::timeout(budget, proof.wait_for(|p| *p != CleanupProof::Pending)).await;
        match result {
            Ok(Ok(value)) => *value,
            Ok(Err(_)) => CleanupProof::Unconfirmed,
            Err(_) => CleanupProof::Pending,
        }
    }

    pub fn same_generation(left: &Arc<Self>, right: &Arc<Self>) -> bool {
        Arc::ptr_eq(left, right)
    }
}

pub async fn wait_for_stop(worker: Option<&mut TunCleanupWorker>) {
    if let Some(worker) = worker {
        if worker.stop.changed().await.is_ok() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

impl TunCleanupWorker {
    pub fn complete(self, children: Release, core: Release, host: Release, device: Release) {
        let result = if [children, core, host, device].contains(&Release::Unconfirmed) {
            CleanupProof::Unconfirmed
        } else {
            CleanupProof::Restored
        };
        self.report.send_replace(result);
    }
}

/// A process-wide startup reserve must precede any detached host mutation.
/// If cancellation can leave host work alive, dropping the guard poisons
/// the reserve instead of silently admitting a second generation.
#[derive(Debug, Default)]
pub struct LinuxTunAdmission(std::sync::atomic::AtomicU8);

pub struct LinuxTunPermit<'a> {
    admission: &'a LinuxTunAdmission,
    stage: AdmissionStage,
}

enum AdmissionStage {
    BeforeHostWork,
    HostMayBeOwned,
    Released,
}

impl LinuxTunAdmission {
    pub const fn new() -> Self {
        Self(std::sync::atomic::AtomicU8::new(0))
    }

    pub fn available(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire) == 0
    }

    pub fn acquire(&self) -> Option<LinuxTunPermit<'_>> {
        use std::sync::atomic::Ordering;
        self.0
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| LinuxTunPermit {
                admission: self,
                stage: AdmissionStage::BeforeHostWork,
            })
    }
}

impl LinuxTunPermit<'_> {
    pub fn before_host_mutation(&mut self) {
        self.stage = AdmissionStage::HostMayBeOwned;
    }

    pub fn confirm_released(&mut self) {
        self.stage = AdmissionStage::Released;
        self.admission
            .0
            .store(0, std::sync::atomic::Ordering::Release);
    }
}

impl Drop for LinuxTunPermit<'_> {
    fn drop(&mut self) {
        let next = match self.stage {
            AdmissionStage::BeforeHostWork => 0,
            AdmissionStage::HostMayBeOwned => 2,
            AdmissionStage::Released => return,
        };
        self.admission
            .0
            .store(next, std::sync::atomic::Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ZERO: Duration = Duration::ZERO;
    use Release::{Acknowledged, NotAcquired, Unconfirmed};

    #[tokio::test]
    async fn timeout_retains_owner_and_late_reply_cannot_release_successor() {
        let (old, mut worker) = InstalledTunRetirement::pair();
        assert_eq!(old.quiesce(ZERO).await, CleanupProof::Pending);
        wait_for_stop(Some(&mut worker)).await;
        let (successor, successor_worker) = InstalledTunRetirement::pair();
        assert!(!InstalledTunRetirement::same_generation(&old, &successor));
        worker.complete(Acknowledged, Acknowledged, NotAcquired, Acknowledged);
        assert_eq!(old.quiesce(ZERO).await, CleanupProof::Restored);
        assert_eq!(successor.quiesce(ZERO).await, CleanupProof::Pending);
        drop(successor_worker);
        assert_eq!(successor.quiesce(ZERO).await, CleanupProof::Unconfirmed);
    }

    #[tokio::test]
    async fn unknown_release_is_never_equivalent_to_empty_slot() {
        assert!(CleanupProof::NoResource.allows_replacement());
        assert!(!CleanupProof::Pending.allows_replacement());
        let (installed, worker) = InstalledTunRetirement::pair();
        worker.complete(Acknowledged, Acknowledged, Unconfirmed, Acknowledged);
        assert_eq!(installed.quiesce(ZERO).await, CleanupProof::Unconfirmed);
        assert!(!CleanupProof::Unconfirmed.allows_replacement());
    }
    #[test]
    fn unpublished_or_aborted_host_worker_never_admits_a_second_startup() {
        let admission = LinuxTunAdmission::new();
        let setup = admission.acquire().unwrap();
        assert!(admission.acquire().is_none());
        drop(setup); // explicit pre-host phase
        let mut worker = admission.acquire().unwrap();
        worker.before_host_mutation();
        worker.confirm_released();
        let mut successor = admission.acquire().unwrap();
        drop(worker); // old release/drop must not clear the successor
        assert!(admission.acquire().is_none());
        successor.before_host_mutation();
        drop(successor);
        assert!(admission.acquire().is_none());
    }
}
