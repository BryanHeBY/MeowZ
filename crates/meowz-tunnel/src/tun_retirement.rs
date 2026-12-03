//! Stop and restoration confirmation that belong to one installed TUN generation.

use std::sync::{
    atomic::{AtomicU8, Ordering},
    Arc,
};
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

const PREPARING: u8 = 0;
const READY: u8 = 1;
const STOP_REQUESTED: u8 = 2;

pub struct InstalledTunRetirement {
    startup: AtomicU8,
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
            Arc::new(Self {
                startup: AtomicU8::new(PREPARING),
                stop,
                proof,
            }),
            TunCleanupWorker {
                stop: stop_rx,
                report,
            },
        )
    }

    /// Whether cancellation won before startup could publish Ready.
    pub fn stopped_before_ready(&self) -> bool {
        self.startup.load(Ordering::Acquire) == STOP_REQUESTED
    }

    /// Publish readiness exactly once if a startup stop did not win.
    pub fn try_ready(&self) -> bool {
        self.startup
            .compare_exchange(PREPARING, READY, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub fn request_stop(&self) {
        let _ = self.startup.compare_exchange(
            PREPARING,
            STOP_REQUESTED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.stop.send_replace(());
    }

    pub async fn quiesce(&self, budget: Duration) -> CleanupProof {
        self.request_stop();
        let mut proof = self.proof.clone();
        let result =
            tokio::time::timeout(budget, proof.wait_for(|p| *p != CleanupProof::Pending)).await;
        match result {
            Ok(Ok(value)) => *value,
            Ok(Err(_)) => CleanupProof::Unconfirmed,
            Err(_) => CleanupProof::Pending,
        }
    }

    /// Await terminal ownership evidence after a caller has requested stop.
    /// A missing producer remains unconfirmed, never restored.
    pub async fn wait_for_terminal(&self) -> CleanupProof {
        let mut proof = self.proof.clone();
        let result = proof.wait_for(|p| *p != CleanupProof::Pending).await;
        match result {
            Ok(value) => *value,
            Err(_) => CleanupProof::Unconfirmed,
        }
    }

    pub fn same_generation(left: &Arc<Self>, right: &Arc<Self>) -> bool {
        Arc::ptr_eq(left, right)
    }
}

/// Linux startup timeout requests owned teardown, never aborts work that
/// might already be inside a blocking host operation. The listener holds
/// the admission reserve until proof; dropping its JoinHandle only detaches
/// it. The legacy no-owner paths retain their original platform behavior.
pub async fn settle_startup_failure(
    task: tokio::task::JoinHandle<()>,
    owner: Option<&InstalledTunRetirement>,
) {
    if let Some(owner) = owner {
        let proof = owner.quiesce(Duration::from_secs(10)).await;
        if !proof.allows_replacement() {
            tracing::warn!(?proof, "TUN startup cleanup remains unconfirmed");
        }
    } else {
        task.abort();
        let _ = task.await;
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
    /// Caller has positively identified that no host setup was attempted.
    pub fn complete_no_resource(self) {
        self.report.send_replace(CleanupProof::NoResource);
    }

    pub fn complete(self, children: Release, core: Release, host: Release, device: Release) {
        let result = if [children, core, host, device].contains(&Release::Unconfirmed) {
            CleanupProof::Unconfirmed
        } else {
            CleanupProof::Restored
        };
        self.report.send_replace(result);
    }
}

/// Separate from the listener's process-wide host permit. This fence orders
/// unpublished caller-owned generations against synchronous config/slot commit.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub(crate) struct LinuxTunStartupRegistry(parking_lot::Mutex<LinuxTunStartupState>);

#[cfg(target_os = "linux")]
#[derive(Default)]
struct LinuxTunStartupState {
    closing: bool,
    app_boot_held: bool,
    owners: Vec<Arc<InstalledTunRetirement>>,
}

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub struct LinuxTunStartupCommit<'a> {
    state: parking_lot::MutexGuard<'a, LinuxTunStartupState>,
    owner: Option<Arc<InstalledTunRetirement>>,
}

#[cfg(target_os = "linux")]
impl LinuxTunStartupRegistry {
    pub(crate) fn hold_for_app_boot(&self) {
        self.0.lock().app_boot_held = true;
    }

    pub(crate) fn release_app_boot(&self) -> bool {
        let mut state = self.0.lock();
        if state.closing {
            return false;
        }
        state.app_boot_held = false;
        true
    }

    pub(crate) fn available(&self) -> bool {
        let state = self.0.lock();
        !state.closing && !state.app_boot_held
    }

    pub(crate) fn register(&self, owner: &Arc<InstalledTunRetirement>) -> bool {
        let mut state = self.0.lock();
        if state.closing || state.app_boot_held {
            return false;
        }
        state
            .owners
            .retain(|previous| !previous.proof.borrow().allows_replacement());
        state.owners.push(Arc::clone(owner));
        true
    }

    pub(crate) fn commit(
        &self,
        owner: Option<&Arc<InstalledTunRetirement>>,
    ) -> Option<LinuxTunStartupCommit<'_>> {
        let state = self.0.lock();
        if state.closing
            || owner.is_some_and(|owner| {
                !state
                    .owners
                    .iter()
                    .any(|registered| InstalledTunRetirement::same_generation(registered, owner))
            })
        {
            return None;
        }
        Some(LinuxTunStartupCommit {
            state,
            owner: owner.cloned(),
        })
    }

    pub(crate) fn close(&self) -> Vec<Arc<InstalledTunRetirement>> {
        let mut state = self.0.lock();
        state.closing = true;
        state
            .owners
            .retain(|owner| !owner.proof.borrow().allows_replacement());
        for owner in &state.owners {
            owner.request_stop();
        }
        state.owners.clone()
    }
}

#[cfg(target_os = "linux")]
impl LinuxTunStartupCommit<'_> {
    pub(crate) fn published(&mut self, current: Option<&Arc<InstalledTunRetirement>>) {
        let (Some(expected), Some(current)) = (self.owner.as_ref(), current) else {
            return;
        };
        if InstalledTunRetirement::same_generation(expected, current) {
            self.state
                .owners
                .retain(|owner| !InstalledTunRetirement::same_generation(owner, expected));
        }
    }
}

/// A process-wide startup reserve must precede any detached host mutation.
/// If cancellation can leave host work alive, dropping the guard poisons
/// the reserve instead of silently admitting a second generation.
#[derive(Debug, Default)]
pub struct LinuxTunAdmission(AtomicU8);

const FINAL_SHUTDOWN: u8 = 1 << 7;
const HELD: u8 = 1;
const POISONED: u8 = 2;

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

    /// Forever prevent new host acquisitions. True only if no generation
    /// owned (or might still own) host resources at the fence.
    pub fn begin_final_shutdown(&self) -> bool {
        self.0.fetch_or(FINAL_SHUTDOWN, Ordering::AcqRel) & !FINAL_SHUTDOWN == 0
    }

    pub fn acquire(&self) -> Option<LinuxTunPermit<'_>> {
        use std::sync::atomic::Ordering;
        self.0
            .compare_exchange(0, HELD, Ordering::AcqRel, Ordering::Acquire)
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
        // Never reopen process admission if shutdown raced the release.
        self.admission
            .0
            .fetch_and(FINAL_SHUTDOWN, Ordering::Release);
    }
}

impl Drop for LinuxTunPermit<'_> {
    fn drop(&mut self) {
        let changed_bits = match self.stage {
            AdmissionStage::BeforeHostWork => HELD,
            AdmissionStage::HostMayBeOwned => HELD | POISONED,
            AdmissionStage::Released => return,
        };
        // This permit still holds the slot. Only the shutdown bit can
        // change concurrently, and it is outside the transition mask.
        self.admission.0.fetch_xor(changed_bits, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ZERO: Duration = Duration::ZERO;
    use Release::{Acknowledged, NotAcquired, Unconfirmed};

    #[cfg(target_os = "linux")]
    #[test]
    fn provisional_boot_hold_is_opt_in_and_cannot_reopen_final_fence() {
        let embedded = LinuxTunStartupRegistry::default();
        let (embedded_owner, _embedded_worker) = InstalledTunRetirement::pair();
        assert!(embedded.available());
        assert!(embedded.register(&embedded_owner));

        let app = LinuxTunStartupRegistry::default();
        let (owner, _worker) = InstalledTunRetirement::pair();
        app.hold_for_app_boot();
        assert!(!app.available());
        assert!(!app.register(&owner));
        assert!(app.release_app_boot());
        assert!(app.available());
        assert!(app.register(&owner));
        assert_eq!(app.close().len(), 1);
        assert!(!app.release_app_boot());
        assert!(!app.available());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn provisional_fence_rejects_queued_ready_late_and_unknown_generations() {
        let registry = LinuxTunStartupRegistry::default();
        let (owner, mut worker) = InstalledTunRetirement::pair();
        let (late, _late_worker) = InstalledTunRetirement::pair();
        assert!(registry.register(&owner));
        assert!(owner.try_ready(), "worker notification already queued");

        let snapshot = registry.close();
        assert_eq!(snapshot.len(), 1);
        assert!(InstalledTunRetirement::same_generation(
            &snapshot[0],
            &owner
        ));
        assert!(registry.commit(Some(&owner)).is_none());
        assert!(!registry.register(&late));
        tokio::time::timeout(Duration::from_secs(1), wait_for_stop(Some(&mut worker)))
            .await
            .unwrap();
        worker.complete_no_resource();
        assert!(registry.close().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn provisional_install_retires_only_the_exact_published_generation() {
        let registry = LinuxTunStartupRegistry::default();
        let (installed, _installed_worker) = InstalledTunRetirement::pair();
        let (unpublished, _unpublished_worker) = InstalledTunRetirement::pair();
        assert!(registry.register(&installed));
        assert!(registry.register(&unpublished));
        {
            let mut commit = registry.commit(Some(&installed)).unwrap();
            commit.published(Some(&unpublished)); // wrong slot
            assert_eq!(commit.state.owners.len(), 2);
            commit.published(Some(&installed));
        }
        let snapshot = registry.close();
        assert_eq!(snapshot.len(), 1);
        assert!(InstalledTunRetirement::same_generation(
            &snapshot[0],
            &unpublished
        ));
    }

    #[test]
    fn final_shutdown_fences_new_acquisition_and_keeps_pending_or_poisoned_ownership() {
        let empty = LinuxTunAdmission::new();
        assert!(empty.begin_final_shutdown());
        assert!(!empty.available());
        assert!(empty.acquire().is_none());

        let pending = LinuxTunAdmission::new();
        let mut lease = pending.acquire().unwrap();
        lease.before_host_mutation();
        assert!(!pending.begin_final_shutdown());
        assert!(pending.acquire().is_none());
        lease.confirm_released();
        drop(lease);
        assert!(pending.begin_final_shutdown());
        assert!(pending.acquire().is_none());

        let poisoned = LinuxTunAdmission::new();
        let mut lease = poisoned.acquire().unwrap();
        lease.before_host_mutation();
        assert!(!poisoned.begin_final_shutdown());
        drop(lease);
        assert!(!poisoned.begin_final_shutdown());
        assert!(poisoned.acquire().is_none());

        let ownerless = LinuxTunAdmission::new();
        let lease = ownerless.acquire().unwrap();
        assert!(!ownerless.begin_final_shutdown());
        drop(lease);
        assert!(ownerless.begin_final_shutdown());
        assert!(ownerless.acquire().is_none());
    }

    #[tokio::test]
    async fn startup_stop_wins_before_ready_and_waits_for_owned_drain() {
        let (owner, mut worker) = InstalledTunRetirement::pair();
        let (owned_tx, owned_rx) = tokio::sync::oneshot::channel();
        let (stopping_tx, stopping_rx) = tokio::sync::oneshot::channel();
        let (drain_tx, drain_rx) = tokio::sync::oneshot::channel();
        let listener_owner = Arc::clone(&owner);
        let task = tokio::spawn(async move {
            owned_tx.send(()).unwrap();
            wait_for_stop(Some(&mut worker)).await;
            stopping_tx.send(()).unwrap();
            drain_rx.await.unwrap();
            assert!(!listener_owner.try_ready());
            worker.complete(
                Release::NotAcquired,
                Release::NotAcquired,
                Release::Acknowledged,
                Release::Acknowledged,
            );
        });
        owned_rx.await.unwrap();
        let caller_owner = Arc::clone(&owner);
        let caller = tokio::spawn(async move {
            super::settle_startup_failure(task, Some(&caller_owner)).await;
        });
        stopping_rx.await.unwrap();
        assert!(owner.stopped_before_ready());
        assert_eq!(owner.quiesce(Duration::ZERO).await, CleanupProof::Pending);
        assert!(!caller.is_finished());
        drain_tx.send(()).unwrap();
        caller.await.unwrap();
        assert_eq!(owner.quiesce(Duration::ZERO).await, CleanupProof::Restored);

        let (ready_first, _) = InstalledTunRetirement::pair();
        assert!(ready_first.try_ready());
        ready_first.request_stop();
        assert!(!ready_first.stopped_before_ready());
        assert!(!ready_first.try_ready());
    }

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
