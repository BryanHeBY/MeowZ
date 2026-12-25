//! Publication fence for controller route diagnostics. The daemon's origin
//! resolver and outbound settings are process-wide, as is this fence.

use std::future::Future;
use std::sync::{Condvar, LazyLock, Mutex};
use std::thread::ThreadId;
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

/// Coordinates process-global route revision writers with tests that assert on
/// deterministic revision transitions across virtual time (`start_paused`).
/// Tracking writer `ThreadId`s directly in `active_writers` (instead of a
/// thread-local counter) keeps `Publication` accurate even if dropped on a
/// different thread than the one that created it.
#[derive(Default)]
struct IsolationState {
    test_owner: Option<ThreadId>,
    test_owner_depth: usize,
    active_writers: Vec<ThreadId>,
}

static ISOLATION: LazyLock<(Mutex<IsolationState>, Condvar)> =
    LazyLock::new(|| (Mutex::new(IsolationState::default()), Condvar::new()));

struct RouteWriterGuard(ThreadId);

impl RouteWriterGuard {
    fn enter() -> Self {
        let me = std::thread::current().id();
        let (lock, cv) = &*ISOLATION;
        let mut state = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while state.test_owner.is_some_and(|owner| owner != me) {
            state = cv
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        state.active_writers.push(me);
        Self(me)
    }
}

impl Drop for RouteWriterGuard {
    fn drop(&mut self) {
        let (lock, cv) = &*ISOLATION;
        let mut state = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(pos) = state.active_writers.iter().position(|&id| id == self.0) {
            state.active_writers.swap_remove(pos);
        }
        if state.test_owner.is_none()
            || state
                .active_writers
                .iter()
                .all(|&id| state.test_owner == Some(id))
        {
            cv.notify_all();
        }
    }
}

/// Guard returned by [`test_isolate`]. While held, other threads block before
/// entering [`publishing`] or [`change_selection`], while the owning thread
/// may continue calling them reentrantly.
#[doc(hidden)]
#[derive(Debug)]
#[must_use]
pub struct TestIsolationGuard(());

/// Serialize tests sensitive to process-global route revision bumps against
/// concurrent route writers on other threads.
///
/// Intended for single-threaded async tests (`#[tokio::test]` /
/// `#[tokio::test(start_paused = true)]`); acquire after outer async test
/// lanes such as `CONFIG_MUTATION` / `PROCESS_GLOBALS_LANE` so lock order
/// stays acyclic.
#[doc(hidden)]
pub fn test_isolate() -> TestIsolationGuard {
    let me = std::thread::current().id();
    let (lock, cv) = &*ISOLATION;
    let mut state = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while state.test_owner.is_some_and(|owner| owner != me)
        || state.active_writers.iter().any(|&id| id != me)
    {
        state = cv
            .wait(state)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    state.test_owner = Some(me);
    state.test_owner_depth += 1;
    TestIsolationGuard(())
}

impl Drop for TestIsolationGuard {
    fn drop(&mut self) {
        let (lock, cv) = &*ISOLATION;
        let mut state = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.test_owner_depth -= 1;
        if state.test_owner_depth == 0 {
            state.test_owner = None;
            cv.notify_all();
        }
    }
}

/// Publish a selection while holding the same gate as delay results. The
/// closure must acquire the group lock after entering this function.
pub fn change_selection(change: impl FnOnce() -> bool) {
    let _writer = RouteWriterGuard::enter();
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
pub struct Publication(#[allow(dead_code)] RouteWriterGuard);

impl std::fmt::Debug for RouteWriterGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("RouteWriterGuard").field(&self.0).finish()
    }
}

pub fn publishing() -> Publication {
    let writer = RouteWriterGuard::enter();
    REVISION.send_modify(|revision| {
        revision.number = revision
            .number
            .checked_add(1)
            .expect("route revision exhausted");
        revision.last_route_change = revision.number;
        revision.publishers += 1;
    });
    Publication(writer)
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

    #[test]
    fn test_isolate_allows_same_thread_reentrancy_and_blocks_other_threads() {
        use std::sync::mpsc;
        use std::time::Duration;

        let guard = test_isolate();
        let nested_guard = test_isolate();

        // Same thread can nest publications and selection updates without blocking.
        let p = publishing();
        change_selection(|| true);
        drop(p);

        let (entered_tx, entered_rx) = mpsc::channel();
        let (started_tx, started_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            let _p = publishing();
            entered_tx.send(()).unwrap();
        });
        started_rx.recv().unwrap();
        assert!(
            entered_rx.recv_timeout(Duration::from_millis(80)).is_err(),
            "other thread's publishing() must block while test_isolate is held"
        );

        // Dropping only the nested guard must keep isolation active.
        drop(nested_guard);
        assert!(
            entered_rx.recv_timeout(Duration::from_millis(80)).is_err(),
            "isolation must remain active until outermost guard drops"
        );

        drop(guard);
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("other thread should unblock once test_isolate drops");
        worker.join().unwrap();
    }
}
