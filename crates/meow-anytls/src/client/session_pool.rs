//! Session pool for connection reuse with configurable cleanup

use crate::session::Session;
use meow_common::atomic::{AtomicU, Uint};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio::time::{Duration, Instant, interval};
use tracing::{field, info_span};

/// Configuration for session pool
#[derive(Debug, Clone)]
pub struct SessionPoolConfig {
    /// Interval for checking idle sessions (default: 30s)
    pub check_interval: Duration,

    /// Idle timeout for sessions (default: 60s)
    pub idle_timeout: Duration,

    /// Minimum number of idle sessions to keep (default: 1)
    pub min_idle_sessions: usize,
}

impl Default for SessionPoolConfig {
    fn default() -> Self {
        Self {
            check_interval: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(60),
            min_idle_sessions: 1,
        }
    }
}

/// Pooled session with metadata
struct PooledSession {
    seq: u64,
    session: Arc<Session>,
    idle_since: Instant,
    /// Pool generation the session was dialled under (see
    /// [`SessionPool::reset`]).
    generation: Uint,
}

/// SessionPool manages idle sessions for reuse with automatic cleanup
pub struct SessionPool {
    // Sessions stored by seq (BTreeMap for ordered access)
    idle_sessions: Arc<RwLock<BTreeMap<u64, PooledSession>>>,

    // Sequence counter (monotonically increasing)
    next_seq: Arc<AtomicU>,

    // Configuration
    config: SessionPoolConfig,

    // Cleanup task handle
    cleanup_task: Arc<Mutex<Option<JoinHandle<()>>>>,
    runtime: tokio::runtime::Handle,

    // Bound eviction to one finite detached batch per pool, including if a
    // cleanup caller or the automatic scheduler is cancelled mid-close.
    cleanup_flight: Arc<Mutex<()>>,
    reset_running: Arc<AtomicBool>,

    // Bumped by `reset`; sessions from an older generation are never handed
    // out again. Compared for equality only, so the MIPS32 wrap is harmless.
    generation: Arc<AtomicU>,
}

impl Default for SessionPool {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionPool {
    /// Create a new session pool with default configuration
    pub fn new() -> Self {
        Self::with_config(SessionPoolConfig::default())
    }

    /// Create a new session pool with custom configuration
    pub fn with_config(config: SessionPoolConfig) -> Self {
        let pool = Self {
            idle_sessions: Arc::new(RwLock::new(BTreeMap::new())),
            next_seq: Arc::new(AtomicU::new(1)),
            config,
            cleanup_task: Arc::new(Mutex::new(None)),
            runtime: tokio::runtime::Handle::current(),
            cleanup_flight: Arc::new(Mutex::new(())),
            reset_running: Arc::new(AtomicBool::new(false)),
            generation: Arc::new(AtomicU::new(0)),
        };

        // Start automatic cleanup task
        pool.start_cleanup_task();

        pool
    }

    /// Get the next sequence number
    pub fn next_seq(&self) -> u64 {
        // `AtomicU` is 32-bit on targets without 64-bit atomics (MIPS32); the
        // public sequence stays u64 and simply wraps sooner there.
        #[allow(
            clippy::useless_conversion,
            reason = "identity on 64-bit; widens u32 on targets without 64-bit atomics"
        )]
        self.next_seq.fetch_add(1, Ordering::Relaxed).into()
    }

    /// Current pool generation. Capture it before dialling a session and hand
    /// it to [`add_idle_session_from`](Self::add_idle_session_from) so a
    /// session whose dial straddles a [`reset`](Self::reset) is never pooled.
    pub fn generation(&self) -> Uint {
        self.generation.load(Ordering::SeqCst)
    }

    /// Close every pooled session — streams still on them fail with
    /// `SessionClosed` — so the next stream dials a fresh connection. Called
    /// when the host's outbound-interface binding changes (meow-rs issue
    /// #695): a session's socket dialled before the binding stays unbound.
    ///
    /// Non-blocking: stale sessions stop being handed out at once, and the
    /// close itself (async) runs on a spawned task. Pooled sessions keep
    /// themselves alive through their own tasks, so dropping them from the
    /// map without `close` would leak their sockets.
    pub fn reset(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::warn!("[SessionPool] reset without a tokio runtime; sessions stay pooled");
            return;
        };
        if self.reset_running.swap(true, Ordering::SeqCst) {
            return;
        }
        let idle_sessions = Arc::clone(&self.idle_sessions);
        let generation = Arc::clone(&self.generation);
        let running = Arc::clone(&self.reset_running);
        let cleanup_flight = Arc::clone(&self.cleanup_flight);
        runtime.spawn(async move {
            loop {
                let flight = Arc::clone(&cleanup_flight).lock_owned().await;
                let (retired, handled) = {
                    let mut sessions = idle_sessions.write().await;
                    let current = generation.load(Ordering::SeqCst);
                    let stale: Vec<u64> = sessions
                        .iter()
                        .filter(|(_, pooled)| pooled.generation != current)
                        .map(|(seq, _)| *seq)
                        .collect();
                    let retired = stale
                        .into_iter()
                        .filter_map(|seq| sessions.remove(&seq))
                        .collect();
                    (retired, current)
                };
                close_retired_sessions(retired, flight).await;

                // Recheck the generation after releasing the worker slot.
                // A reset before release is picked up here; a reset after
                // release can independently take the slot and start a worker.
                running.store(false, Ordering::SeqCst);
                if generation.load(Ordering::SeqCst) == handled
                    || running.swap(true, Ordering::SeqCst)
                {
                    break;
                }
            }
        });
    }

    /// Get an idle session for reuse (the most recent live one, largest seq).
    ///
    /// The session is **left in the pool** (peek-and-touch, not remove): AnyTLS
    /// multiplexes many streams over one session, so the same session stays
    /// available for concurrent and subsequent streams and is only retired by
    /// the cleanup task once it is genuinely idle. Removing-without-returning
    /// here was the FD-leak root cause (issue meow-rs#201): a reused session
    /// became orphaned — held alive forever by its own heartbeat task — and
    /// never freed its socket, exhausting file descriptors under churn.
    ///
    /// Closed sessions encountered along the way are pruned.
    pub async fn get_idle_session(&self) -> Option<Arc<Session>> {
        let mut sessions = self.idle_sessions.write().await;

        let mut closed = Vec::new();
        let mut chosen = None;
        let generation = self.generation();
        // Iterate newest-first; reuse the first live session.
        for (seq, pooled) in sessions.iter_mut().rev() {
            if pooled.session.is_closed() {
                closed.push(*seq);
                continue;
            }
            // Pre-reset: the reset's task closes and removes it.
            if pooled.generation != generation {
                continue;
            }
            pooled.idle_since = Instant::now();
            tracing::debug!("[SessionPool] Reusing idle session (seq={})", pooled.seq);
            chosen = Some(Arc::clone(&pooled.session));
            break;
        }

        for seq in closed {
            sessions.remove(&seq);
        }

        if chosen.is_none() {
            tracing::debug!("[SessionPool] No idle sessions available");
        }
        chosen
    }

    /// Add a session to the idle pool
    pub async fn add_idle_session(&self, session: Arc<Session>) {
        self.add_idle_session_from(session, self.generation()).await;
    }

    /// Add a session dialled under `generation` to the idle pool. Returns
    /// `false` (and does not pool it) if a [`reset`](Self::reset) has run
    /// since — the caller must close it.
    pub async fn add_idle_session_from(&self, session: Arc<Session>, generation: Uint) -> bool {
        if session.is_closed() {
            tracing::debug!("[SessionPool] Session already closed, skipping add to pool");
            return true;
        }
        let seq = session.seq();

        let pooled = PooledSession {
            seq,
            session,
            idle_since: Instant::now(),
            generation,
        };

        let mut sessions = self.idle_sessions.write().await;
        // Checked under the map lock the reset's drain takes, after the
        // bump: a stale session can never slip in behind the drain.
        if generation != self.generation() {
            return false;
        }
        sessions.insert(seq, pooled);

        tracing::debug!(
            "[SessionPool] ➕ Added session to pool (seq={}, total_idle={})",
            seq,
            sessions.len()
        );
        true
    }

    /// Get current number of idle sessions
    pub async fn idle_count(&self) -> usize {
        self.idle_sessions.read().await.len()
    }

    /// Clean up expired idle sessions
    pub async fn cleanup_expired(&self) {
        let flight = Arc::clone(&self.cleanup_flight).lock_owned().await;
        let now = Instant::now();
        let mut sessions = self.idle_sessions.write().await;

        if sessions.is_empty() {
            return;
        }

        let initial_count = sessions.len();
        let cleanup_span = info_span!(
            "anytls.session_pool.cleanup",
            idle_initial = initial_count as u64,
            removed = field::Empty,
            remaining = field::Empty
        );
        // Record-only span — an Entered guard held across the awaits below
        // would leak this span onto unrelated tasks on this worker thread.
        let mut to_remove = Vec::new();
        let mut active_count = 0;

        // Iterate from oldest to newest (ascending seq order)
        for (seq, pooled) in sessions.iter() {
            let idle_duration = now.duration_since(pooled.idle_since);

            if pooled.session.is_closed() {
                to_remove.push(*seq);
                continue;
            }

            // Never retire a session that is still carrying streams — pooled
            // sessions are reused in place (see `get_idle_session`), so an
            // active long-lived stream can outlive the idle timeout.
            if pooled.session.has_active_streams().await {
                active_count += 1;
                continue;
            }

            // Keep sessions that haven't expired
            if idle_duration < self.config.idle_timeout {
                active_count += 1;
                continue;
            }

            // Keep at least min_idle_sessions
            if active_count < self.config.min_idle_sessions {
                active_count += 1;
                tracing::trace!(
                    "[SessionPool] Keeping expired session (seq={}) to maintain min_idle={}",
                    seq,
                    self.config.min_idle_sessions
                );
                continue;
            }

            // Mark for removal
            tracing::debug!(
                "[SessionPool] 🗑️ Marking session for cleanup (seq={}, idle_for={:.1}s)",
                seq,
                idle_duration.as_secs_f64()
            );
            to_remove.push(*seq);
        }

        let retired: Vec<_> = to_remove
            .iter()
            .filter_map(|seq| sessions.remove(seq))
            .collect();
        let remaining = sessions.len();
        drop(sessions);

        let removed = retired.len();
        if removed > 0 {
            tracing::debug!(
                "[SessionPool] Cleaned up {} expired sessions ({} -> {} idle)",
                removed,
                initial_count,
                remaining
            );
        }
        cleanup_span.record("removed", removed as u64);
        cleanup_span.record("remaining", remaining as u64);
        close_retired_sessions(retired, flight).await;
    }

    /// Start automatic cleanup task
    fn start_cleanup_task(&self) {
        let idle_sessions = Arc::clone(&self.idle_sessions);
        let check_interval = self.config.check_interval;
        let idle_timeout = self.config.idle_timeout;
        let min_idle = self.config.min_idle_sessions;
        let cleanup_task_handle = Arc::clone(&self.cleanup_task);
        let cleanup_flight = Arc::clone(&self.cleanup_flight);

        let handle = tokio::spawn(async move {
            let mut interval_timer = interval(check_interval);

            tracing::debug!(
                "[SessionPool] Cleanup task started (interval={:?}, timeout={:?}, min_idle={})",
                check_interval,
                idle_timeout,
                min_idle
            );

            loop {
                interval_timer.tick().await;

                // Perform cleanup
                let flight = Arc::clone(&cleanup_flight).lock_owned().await;
                let now = Instant::now();
                let mut sessions = idle_sessions.write().await;

                if sessions.is_empty() {
                    continue;
                }

                let mut to_remove = Vec::new();
                let mut active_count = 0;

                for (seq, pooled) in sessions.iter() {
                    let idle_duration = now.duration_since(pooled.idle_since);

                    if pooled.session.is_closed() {
                        to_remove.push(*seq);
                        continue;
                    }

                    // Don't retire a session still carrying streams.
                    if pooled.session.has_active_streams().await {
                        active_count += 1;
                        continue;
                    }

                    if idle_duration < idle_timeout {
                        active_count += 1;
                        continue;
                    }

                    if active_count < min_idle {
                        active_count += 1;
                        continue;
                    }

                    to_remove.push(*seq);
                }

                let retired: Vec<_> = to_remove
                    .iter()
                    .filter_map(|seq| sessions.remove(seq))
                    .collect();
                drop(sessions);
                if !retired.is_empty() {
                    tracing::debug!(
                        "[SessionPool] Auto-cleanup: removed {} expired sessions",
                        retired.len()
                    );
                }
                close_retired_sessions(retired, flight).await;
            }
        });

        // Store the handle
        if let Ok(mut task) = cleanup_task_handle.try_lock() {
            *task = Some(handle);
        };
    }

    /// Stop cleanup task (called on drop)
    pub async fn stop_cleanup_task(&self) {
        let mut task_guard = self.cleanup_task.lock().await;
        if let Some(handle) = task_guard.take() {
            handle.abort();
            tracing::debug!("[SessionPool] Cleanup task stopped");
        }
    }
}

/// The first poll transfers the already-detached batch to an owned task before
/// awaiting anything. Cancelling its caller cannot skip later entries; holding
/// the flight token in the task prevents concurrent sweeps from spawning a
/// second batch for this pool. Reset keeps its existing generation path.
async fn close_retired_sessions(
    retired: Vec<PooledSession>,
    flight: tokio::sync::OwnedMutexGuard<()>,
) {
    if retired.is_empty() {
        return;
    }
    let task = tokio::spawn(async move {
        let _flight = flight;
        for pooled in retired {
            if let Err(error) = pooled.session.close().await {
                tracing::warn!(
                    "[SessionPool] Failed to close session {}: {error}",
                    pooled.seq
                );
            }
        }
    });
    if let Err(error) = task.await {
        tracing::warn!("[SessionPool] Session retirement task failed: {error}");
    }
}

impl Drop for SessionPool {
    fn drop(&mut self) {
        // Attempt to stop cleanup task
        // Note: This is best-effort since Drop is sync
        if let Ok(mut task) = self.cleanup_task.try_lock()
            && let Some(handle) = task.take()
        {
            handle.abort();
        }
        let sessions = Arc::clone(&self.idle_sessions);
        let flight = Arc::clone(&self.cleanup_flight);
        let generation = self.generation();
        // The runtime is captured at creation, so dropping a client from
        // another thread can still retire its independently running sessions.
        self.runtime.spawn(async move {
            let _flight = flight.lock().await;
            let sessions = std::mem::take(&mut *sessions.write().await);
            for pooled in sessions.into_values() {
                let result = if pooled.generation == generation {
                    pooled.session.retire_from_pool().await
                } else {
                    // A previously requested network reset remains forceful.
                    pooled.session.close().await
                };
                if let Err(error) = result {
                    tracing::warn!(
                        "[SessionPool] Failed to retire session {}: {error}",
                        pooled.seq
                    );
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::AsyncWrite;
    use tokio::sync::oneshot;

    #[test]
    fn test_default_config() {
        let config = SessionPoolConfig::default();
        assert_eq!(config.check_interval, Duration::from_secs(30));
        assert_eq!(config.idle_timeout, Duration::from_secs(60));
        assert_eq!(config.min_idle_sessions, 1);
    }

    #[test]
    fn test_custom_config() {
        let config = SessionPoolConfig {
            check_interval: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(30),
            min_idle_sessions: 5,
        };

        assert_eq!(config.check_interval, Duration::from_secs(10));
        assert_eq!(config.idle_timeout, Duration::from_secs(30));
        assert_eq!(config.min_idle_sessions, 5);
    }

    #[tokio::test]
    async fn test_session_pool_creation() {
        let pool = SessionPool::new();
        assert_eq!(pool.idle_count().await, 0);
    }

    #[tokio::test]
    async fn test_next_seq() {
        let pool = SessionPool::new();
        let seq1 = pool.next_seq();
        let seq2 = pool.next_seq();
        let seq3 = pool.next_seq();

        assert_eq!(seq1, 1);
        assert_eq!(seq2, 2);
        assert_eq!(seq3, 3);
    }

    #[tokio::test]
    async fn test_get_idle_session_empty() {
        let pool = SessionPool::new();
        let session = pool.get_idle_session().await;
        assert!(session.is_none());
    }

    fn test_session(seq: u64) -> Arc<Session> {
        let session = Arc::new(Session::new_client(
            tokio::io::empty(),
            tokio::io::sink(),
            crate::padding::PaddingFactory::default().into_shared(),
            None,
        ));
        session.set_seq(seq);
        session
    }

    struct ParkedShutdown {
        entered: Option<oneshot::Sender<()>>,
        release: oneshot::Receiver<()>,
        finished: Option<oneshot::Sender<()>>,
    }

    impl AsyncWrite for ParkedShutdown {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            if let Some(entered) = self.entered.take() {
                let _ = entered.send(());
            }
            match std::future::Future::poll(Pin::new(&mut self.release), cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(())) => {
                    if let Some(finished) = self.finished.take() {
                        let _ = finished.send(());
                    }
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(_)) => Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            }
        }
    }

    #[tokio::test]
    async fn dropping_pool_retires_idle_sessions_from_another_thread() {
        let pool = SessionPool::new();
        let session = test_session(1);
        pool.add_idle_session(Arc::clone(&session)).await;
        std::thread::spawn(move || drop(pool)).join().unwrap();
        wait_for_closed(&session).await;
    }

    async fn wait_for_closed(session: &Session) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while !session.is_closed() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn dropping_pool_keeps_active_stream_until_it_finishes() {
        let pool = SessionPool::new();
        let (transport, mut peer) = tokio::io::duplex(16 * 1024);
        let (read, write) = tokio::io::split(transport);
        let session = Arc::new(Session::new_client(
            read,
            write,
            crate::padding::PaddingFactory::default().into_shared(),
            None,
        ));
        session.set_seq(1);
        Arc::clone(&session).start_client().await.unwrap();
        pool.add_idle_session(Arc::clone(&session)).await;
        let (stream, _synack) = session.open_stream().await.unwrap();
        let sessions = Arc::clone(&pool.idle_sessions);
        let flight = Arc::clone(&pool.cleanup_flight);
        drop(pool);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !sessions.read().await.is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        let guard = flight.lock().await;
        assert!(!session.is_closed(), "a live stream must not be cut off");
        assert!(
            session.open_stream().await.is_err(),
            "retired sessions must refuse opens"
        );
        drop(guard);
        let payload = bytes::Bytes::from_static(b"active-stream-payload");
        stream.send_data(payload.clone()).await.unwrap();
        stream.close();
        wait_for_closed(&session).await;

        // The peer receives the active stream's last write and then EOF.
        use tokio::io::AsyncReadExt as _;
        let mut wire = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), peer.read_to_end(&mut wire))
            .await
            .unwrap()
            .unwrap();
        assert!(
            wire.windows(payload.len())
                .any(|window| window == payload.as_ref())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn reset_coalesces_while_retirement_is_in_flight() {
        let pool = SessionPool::new();
        pool.stop_cleanup_task().await;
        let (entered, writer_entered) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let first = Arc::new(Session::new_client(
            tokio::io::empty(),
            ParkedShutdown {
                entered: Some(entered),
                release: released,
                finished: None,
            },
            crate::padding::PaddingFactory::default().into_shared(),
            None,
        ));
        first.set_seq(1);
        pool.add_idle_session(Arc::clone(&first)).await;
        pool.reset();
        writer_entered.await.unwrap();

        let second = test_session(2);
        pool.add_idle_session(Arc::clone(&second)).await;
        pool.reset();
        pool.reset();
        let newest = test_session(3);
        pool.add_idle_session(Arc::clone(&newest)).await;
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        assert!(!second.is_closed(), "a second retirement ran in parallel");
        assert!(Arc::ptr_eq(
            &pool.get_idle_session().await.unwrap(),
            &newest
        ));
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while pool.reset_running.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert!(first.is_closed());
        assert!(
            second.is_closed(),
            "a generation bump during close was lost"
        );
        assert!(!newest.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_close_releases_pool_lock_and_survives_sweep_cancellation() {
        for automatic in [false, true] {
            tokio::time::timeout(Duration::from_secs(5), check_expiry_cancel(automatic))
                .await
                .expect("expiry cancellation fixture must finish under virtual time");
        }
    }

    async fn check_expiry_cancel(automatic: bool) {
        let pool = Arc::new(SessionPool::with_config(SessionPoolConfig {
            check_interval: Duration::from_secs(3600),
            idle_timeout: Duration::from_secs(1),
            min_idle_sessions: 1,
        }));
        pool.stop_cleanup_task().await;
        let (entered, writer_entered) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let (finished, writer_finished) = oneshot::channel();
        let parked = Arc::new(Session::new_client(
            tokio::io::empty(),
            ParkedShutdown {
                entered: Some(entered),
                release: released,
                finished: Some(finished),
            },
            crate::padding::PaddingFactory::default().into_shared(),
            None,
        ));
        parked.set_seq(2);
        let retained = test_session(1);
        let tail = test_session(3);
        pool.add_idle_session(Arc::clone(&retained)).await;
        pool.add_idle_session(Arc::clone(&parked)).await;
        pool.add_idle_session(Arc::clone(&tail)).await;
        {
            let mut map = pool.idle_sessions.write().await;
            for pooled in map.values_mut() {
                pooled.idle_since = Instant::now() - Duration::from_secs(2);
            }
        }

        let manual = if automatic {
            pool.start_cleanup_task();
            None
        } else {
            let working = Arc::clone(&pool);
            Some(tokio::spawn(async move { working.cleanup_expired().await }))
        };
        writer_entered
            .await
            .expect("retired close must reach the mock writer");
        {
            let rows = pool
                .idle_sessions
                .try_read()
                .expect("close held the pool lock");
            assert_eq!(rows.keys().copied().collect::<Vec<_>>(), vec![1]);
        }
        let fresh = test_session(4);
        pool.add_idle_session(Arc::clone(&fresh)).await;
        assert!(Arc::ptr_eq(&pool.get_idle_session().await.unwrap(), &fresh));
        if let Some(manual) = manual {
            manual.abort();
            assert!(manual.await.unwrap_err().is_cancelled());
        } else {
            pool.stop_cleanup_task().await;
        }
        assert!(pool.cleanup_flight.try_lock().is_err());
        release.send(()).unwrap();
        // The mock must finish before the real writer's one-second shutdown deadline.
        tokio::time::timeout(Duration::from_millis(500), writer_finished)
            .await
            .expect("released mock writer should finish without the production timeout")
            .expect("mock completion sender disappeared");
        let flight = pool.cleanup_flight.lock().await;
        assert!(
            tail.is_closed(),
            "cancellation skipped the next detached session"
        );
        assert!(!retained.is_closed());
        drop(flight);
    }

    /// meow-rs issue #695: a reset stops handing out pooled sessions at once,
    /// closes them (they keep themselves alive otherwise), refuses a session
    /// dialled across it, and pools post-reset sessions normally.
    #[tokio::test]
    async fn reset_closes_pooled_sessions_and_refuses_straddling_ones() {
        let pool = SessionPool::new();
        let pooled = test_session(1);
        pool.add_idle_session(Arc::clone(&pooled)).await;
        assert!(pool.get_idle_session().await.is_some());
        let dialled_at = pool.generation();

        pool.reset();
        assert!(
            pool.get_idle_session().await.is_none(),
            "a pre-reset session is never handed out again"
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while !pooled.is_closed() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the reset closes the pooled session");
        assert_eq!(pool.idle_count().await, 0);

        let straddling = test_session(2);
        assert!(
            !pool
                .add_idle_session_from(Arc::clone(&straddling), dialled_at)
                .await,
            "a session dialled before the reset is refused"
        );
        assert_eq!(pool.idle_count().await, 0);

        let fresh = test_session(3);
        pool.add_idle_session(Arc::clone(&fresh)).await;
        let reused = pool
            .get_idle_session()
            .await
            .expect("post-reset session pooled");
        assert!(Arc::ptr_eq(&reused, &fresh));
    }
}
