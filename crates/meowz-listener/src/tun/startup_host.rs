//! Ownership ledger for cooperative Linux TUN startup. A stop request
//! never drops an acquisition future that could still be mutating the host.
#![allow(
    dead_code,
    reason = "Linux startup acquisitions are adopted through this seam in a separate change"
)]

use meowz_tunnel::tun_retirement::CleanupProof;
/// Evidence that an acquisition may have taken effect without an exact guard.
#[derive(Default)]
pub(super) struct AcquisitionEvidence(Option<std::io::Error>);

impl AcquisitionEvidence {
    pub(super) fn record_uncertain(&mut self, error: std::io::Error) {
        self.0.get_or_insert(error);
    }

    /// Even if all positively identified resources were released, a
    /// lost acquisition receipt prevents a confirmation. Never delete a
    /// guessed resource merely to make this return success.
    pub(super) fn finish(&self, release: std::io::Result<()>) -> std::io::Result<()> {
        if let Some(error) = self.0.as_ref() {
            return Err(std::io::Error::other(format!(
                "startup acquisition was unconfirmed: {error}"
            )));
        }
        release
    }
}

use std::future::Future;
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stage {
    Device,
    PolicyRoutes,
    MainRoutes,
    Resolver,
}

const STAGES: [Stage; 4] = [
    Stage::Device,
    Stage::PolicyRoutes,
    Stage::MainRoutes,
    Stage::Resolver,
];

pub(super) enum Acquire<R, E> {
    /// This stage is not applicable. Setup can continue.
    Skipped,
    /// Exact resource owned by this generation.
    Acquired(R),
    /// Setup failed before acquiring or changing anything at this stage.
    Rejected(E),
    /// Setup failed and may have changed something not guarded by a receipt.
    Unknown(E),
}

pub(super) trait StartupHostOps {
    type Resource;
    type Error;

    fn acquire(
        &mut self,
        stage: Stage,
    ) -> impl Future<Output = Acquire<Self::Resource, Self::Error>> + Send;

    /// Success must correspond to the exact resource going away, not
    /// merely to requesting release. A failure must not skip earlier owners.
    fn release(
        &mut self,
        stage: Stage,
        resource: Self::Resource,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

pub(super) enum Startup<R, E> {
    /// Caller adopts the exact successful setup resources on readiness.
    Acquired(Vec<(Stage, R)>),
    Stopped {
        proof: CleanupProof,
        error: Option<E>,
    },
}

/// The listener coordinator owns this future to completion; it must not
/// abort it on stop or deadline. A caller may time out waiting for the
/// receipt, but that is unconfirmed progress, not a completed teardown.
pub(super) async fn acquire_or_drain<O: StartupHostOps>(
    ops: &mut O,
    cancelled: &watch::Receiver<bool>,
) -> Startup<O::Resource, O::Error> {
    let mut owned = Vec::new();
    let mut error = None;
    let mut unconfirmed = false;
    for stage in STAGES {
        if stop_requested(cancelled) {
            break;
        }
        // Deliberately do not select on cancellation here: the operation
        // may already own an in-flight blocking mutation. Wait for the
        // receipt, then stop dispatching new stages.
        match ops.acquire(stage).await {
            Acquire::Skipped => {}
            Acquire::Acquired(resource) => owned.push((stage, resource)),
            Acquire::Rejected(cause) => {
                error = Some(cause);
                break;
            }
            Acquire::Unknown(cause) => {
                error = Some(cause);
                unconfirmed = true;
                break;
            }
        }
    }
    if error.is_none() && !stop_requested(cancelled) {
        return Startup::Acquired(owned);
    }
    let had_resources = !owned.is_empty();
    while let Some((stage, resource)) = owned.pop() {
        if let Err(cause) = ops.release(stage, resource).await {
            unconfirmed = true;
            error.get_or_insert(cause);
        }
    }
    let proof = if unconfirmed {
        CleanupProof::Unconfirmed
    } else if had_resources {
        CleanupProof::Restored
    } else {
        CleanupProof::NoResource
    };
    Startup::Stopped { proof, error }
}

fn stop_requested(cancelled: &watch::Receiver<bool>) -> bool {
    *cancelled.borrow() || cancelled.has_changed().is_err()
}

#[cfg(test)]
mod tests {
    use super::{acquire_or_drain, Acquire, Stage, Startup, StartupHostOps};
    use meowz_tunnel::tun_retirement::CleanupProof;
    use std::sync::Arc;
    use tokio::sync::{watch, Notify};

    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Acquire(Stage),
        Release(Stage),
    }

    #[derive(Default)]
    struct Host {
        events: Vec<Event>,
        policy_barrier: Option<(Arc<Notify>, Arc<Notify>)>,
        acquisition_error: Option<(Stage, bool)>,
        release_error: Option<Stage>,
    }

    impl StartupHostOps for Host {
        type Resource = Stage;
        type Error = &'static str;

        async fn acquire(&mut self, stage: Stage) -> Acquire<Stage, Self::Error> {
            self.events.push(Event::Acquire(stage));
            if stage == Stage::PolicyRoutes {
                if let Some((entered, resume)) = self.policy_barrier.as_ref() {
                    entered.notify_one();
                    resume.notified().await;
                }
            }
            match self.acquisition_error {
                Some((failed, true)) if failed == stage => Acquire::Unknown("unknown acquire"),
                Some((failed, false)) if failed == stage => Acquire::Rejected("rejected acquire"),
                _ => Acquire::Acquired(stage),
            }
        }

        async fn release(&mut self, stage: Stage, resource: Stage) -> Result<(), Self::Error> {
            assert_eq!(stage, resource);
            self.events.push(Event::Release(stage));
            if self.release_error == Some(stage) {
                return Err("release failed");
            }
            Ok(())
        }
    }

    #[test]
    fn successful_known_release_cannot_erase_uncertain_acquisition() {
        let mut proof = super::AcquisitionEvidence::default();
        assert!(proof.finish(Ok(())).is_ok());
        proof.record_uncertain(std::io::ErrorKind::TimedOut.into());
        let error = proof.finish(Ok(())).unwrap_err();
        assert!(error
            .to_string()
            .contains("startup acquisition was unconfirmed"));
    }

    #[tokio::test]
    async fn cancellation_drains_inflight_then_releases_reverse_without_more_acquires() {
        let (stop, cancel) = watch::channel(false);
        let entered = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let mut host = Host {
            policy_barrier: Some((Arc::clone(&entered), Arc::clone(&resume))),
            ..Host::default()
        };
        let task = tokio::spawn(async move {
            let receipt = acquire_or_drain(&mut host, &cancel).await;
            (receipt, host.events)
        });
        entered.notified().await;
        stop.send_replace(true);
        tokio::task::yield_now().await;
        assert!(
            !task.is_finished(),
            "in-flight acquire cannot be acknowledged"
        );
        resume.notify_one();
        let (receipt, events) = task.await.unwrap();
        assert!(matches!(
            receipt,
            Startup::Stopped {
                proof: CleanupProof::Restored,
                error: None
            }
        ));
        assert_eq!(
            events,
            [
                Event::Acquire(Stage::Device),
                Event::Acquire(Stage::PolicyRoutes),
                Event::Release(Stage::PolicyRoutes),
                Event::Release(Stage::Device),
            ]
        );
    }

    #[tokio::test]
    async fn unknown_acquisition_or_failed_release_cannot_confirm_cleanup() {
        use Event::{Acquire, Release};
        let (_stop, cancel) = watch::channel(false);
        for unknown in [false, true] {
            let mut host = Host {
                acquisition_error: Some((Stage::Resolver, unknown)),
                release_error: (!unknown).then_some(Stage::MainRoutes),
                ..Host::default()
            };
            assert!(matches!(
                acquire_or_drain(&mut host, &cancel).await,
                Startup::Stopped {
                    proof: CleanupProof::Unconfirmed,
                    error: Some(_)
                }
            ));
            assert_eq!(
                host.events,
                [
                    Acquire(Stage::Device),
                    Acquire(Stage::PolicyRoutes),
                    Acquire(Stage::MainRoutes),
                    Acquire(Stage::Resolver),
                    Release(Stage::MainRoutes),
                    Release(Stage::PolicyRoutes),
                    Release(Stage::Device)
                ]
            );
        }
    }

    #[tokio::test]
    async fn stop_before_first_stage_has_no_resource_and_normal_start_hands_off_owners() {
        let (stop, cancel) = watch::channel(true);
        let mut host = Host::default();
        assert!(matches!(
            acquire_or_drain(&mut host, &cancel).await,
            Startup::Stopped {
                proof: CleanupProof::NoResource,
                error: None
            }
        ));
        assert!(host.events.is_empty());
        stop.send_replace(false);
        let Startup::Acquired(owners) = acquire_or_drain(&mut host, &cancel).await else {
            panic!("successful startup should hand off its owners");
        };
        assert_eq!(owners, super::STAGES.map(|stage| (stage, stage)));
        drop(stop);
        host.events.clear();
        assert!(matches!(
            acquire_or_drain(&mut host, &cancel).await,
            Startup::Stopped {
                proof: CleanupProof::NoResource,
                error: None
            }
        ));
        assert!(host.events.is_empty());
    }
}
