//! Publication fence for controller route diagnostics. The daemon's origin
//! resolver and outbound settings are process-wide, as is this fence.

use std::future::Future;
use std::sync::LazyLock;
use tokio::sync::watch;

#[derive(Clone, Copy, Default)]
pub struct Revision {
    number: u64,
    last_route_change: u64,
    publishers: usize,
}

impl Revision {
    /// A revision can be used only after every overlapping install finishes.
    pub fn current(self) -> Option<u64> {
        (self.publishers == 0).then_some(self.number)
    }
}

static REVISION: LazyLock<watch::Sender<Revision>> =
    LazyLock::new(|| watch::Sender::new(Revision::default()));

pub fn subscribe() -> watch::Receiver<Revision> {
    REVISION.subscribe()
}

pub fn current_revision() -> Option<u64> {
    REVISION.borrow().current()
}

/// Serialize a short, synchronous result publication with route writers.
/// The callback must not enter a route publication itself.
pub fn commit_if_current(expected: Option<u64>, commit: impl FnOnce()) -> bool {
    let current = REVISION.borrow();
    if expected.is_none() || current.current() != expected {
        return false;
    }
    commit();
    true
}

/// A delay probe checks its own group dependencies as well as this network
/// and route-publication fence. Selection changes alone do not retire it.
pub fn probe_is_current(start: Option<u64>) -> bool {
    probe_revision_matches(*REVISION.borrow(), start)
}

fn probe_revision_matches(current: Revision, start: Option<u64>) -> bool {
    current.publishers == 0
        && start
            .is_some_and(|number| (current.last_route_change..=current.number).contains(&number))
}

pub fn commit_probe_if_current<T>(
    start: Option<u64>,
    needs_global_selection: bool,
    commit: impl FnOnce() -> T,
) -> Option<T> {
    // Serialize a probe's dependency check and health write with other
    // completions, so a later result cannot land between those steps.
    let mut result = None;
    REVISION.send_if_modified(|revision| {
        if probe_revision_matches(*revision, start)
            && (!needs_global_selection || revision.current() == start)
        {
            result = Some(commit());
        }
        false
    });
    result
}

/// Publish a selection while holding the same gate as delay results. The
/// closure must acquire the group lock after entering this function.
pub fn change_selection(change: impl FnOnce() -> bool) {
    REVISION.send_if_modified(|revision| {
        if !change() {
            return false;
        }
        revision.number = revision
            .number
            .checked_add(1)
            .expect("route revision exhausted");
        true
    });
}

/// Keep alive from before the first live write until after the last one.
/// Installers may nest and must enter before acquiring their own locks.
#[derive(Debug)]
#[must_use]
pub struct Publication(());

pub fn publishing() -> Publication {
    REVISION.send_modify(|revision| {
        revision.number = revision
            .number
            .checked_add(1)
            .expect("route revision exhausted");
        revision.last_route_change = revision.number;
        revision.publishers += 1;
    });
    Publication(())
}

impl Drop for Publication {
    fn drop(&mut self) {
        REVISION.send_modify(|revision| revision.publishers -= 1);
    }
}

tokio::task_local! {
    static ROUTE_CHECK: ();
}

pub async fn scope<F: Future>(future: F) -> F::Output {
    ROUTE_CHECK.scope((), future).await
}

pub fn active() -> bool {
    ROUTE_CHECK.try_with(|()| ()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_revision_separates_selection_and_network_publication() {
        let mut revision = Revision {
            number: 5,
            last_route_change: 3,
            publishers: 0,
        };
        assert!(probe_revision_matches(revision, Some(4)));
        assert!(!probe_revision_matches(revision, Some(2)));
        assert!(!probe_revision_matches(revision, None));
        revision.publishers = 1;
        assert!(!probe_revision_matches(revision, Some(5)));
        revision.publishers = 0;
        revision.last_route_change = 5;
        assert!(!probe_revision_matches(revision, Some(4)));
        assert!(probe_revision_matches(revision, Some(5)));
    }
}
