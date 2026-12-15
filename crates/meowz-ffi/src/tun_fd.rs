use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use meowz_common::packet_epoch::PacketEpoch;
use meowz_listener::tun::embedded::PacketDevice;
use tokio::io::unix::AsyncFd;

use crate::{attachment, engine::Engine};
use crate::{AttachmentConfig, AttachmentHandle, Status};

pub(crate) struct TunFd(AsyncFd<OwnedFd>, Option<PacketEpoch>);

impl TunFd {
    pub(crate) fn new(fd: OwnedFd) -> io::Result<Self> {
        let raw = fd.as_raw_fd();
        // SAFETY: the owned descriptor stays live for the two fcntl calls.
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: AsyncFd owns this stable descriptor until deregistration.
        unsafe { AsyncFd::register(fd) }
            .map(|fd| Self(fd, None))
            .map_err(io::Error::from)
    }

    pub(crate) fn bind_scope(&mut self, scope: &PacketEpoch) -> io::Result<()> {
        // A repeated attach may receive a duplicate of the same kernel FD.
        // Drop that FD's old unread data before offering Ready. Bound the
        // work and refuse readiness if the queue cannot be made empty.
        let mut discard = vec![0u8; 65535];
        let raw = self.0.get_ref().as_raw_fd();
        drain_pending(
            scope,
            || {
                // SAFETY: the descriptor stays live and discard is writable.
                result(unsafe { libc::read(raw, discard.as_mut_ptr().cast(), discard.len()) })
            },
            || {
                let mut fd = libc::pollfd {
                    fd: raw,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: fd points to one valid pollfd for this call.
                let pending = unsafe { libc::poll(&mut fd, 1, 0) };
                if pending < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(pending == 0)
            },
        )?;
        let _lease = scope.acquire().ok_or(io::ErrorKind::Interrupted)?;
        self.1 = Some(scope.clone());
        Ok(())
    }
    pub(crate) async fn send_guarded<G>(
        &self,
        packet: &[u8],
        acquire: impl Fn() -> Option<G>,
    ) -> io::Result<()> {
        self.0
            .async_io(tokio::io::Interest::WRITABLE, |fd| {
                let Some(_guard) = acquire() else {
                    return Ok(());
                };
                // SAFETY: the owned fd and immutable packet outlive write.
                let size = result(unsafe {
                    libc::write(fd.as_raw_fd(), packet.as_ptr().cast(), packet.len())
                })?;
                if size == packet.len() {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short TUN packet write",
                    ))
                }
            })
            .await
    }
}

const DRAIN_LIMIT: usize = 256;

fn drain_pending(
    scope: &PacketEpoch,
    mut read_packet: impl FnMut() -> io::Result<usize>,
    queue_empty: impl FnOnce() -> io::Result<bool>,
) -> io::Result<()> {
    for _ in 0..DRAIN_LIMIT {
        if !scope.is_current() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match read_packet() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => {}
            Err(error) => return Err(error),
        }
    }
    // Observe emptiness after the final allowed read without consuming a
    // packet from a queue that exceeded the drain budget.
    if queue_empty()? {
        return Ok(());
    }
    Err(io::Error::other(
        "scoped TUN input did not quiesce before attachment",
    ))
}

fn result(size: libc::ssize_t) -> io::Result<usize> {
    usize::try_from(size).map_err(|_| io::Error::last_os_error())
}

impl PacketDevice for TunFd {
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.0
            .async_io(tokio::io::Interest::READABLE, |fd| {
                let _scope_guard = match &self.1 {
                    Some(scope) => Some(scope.acquire().ok_or(io::ErrorKind::Interrupted)?),
                    None => None,
                };
                // SAFETY: the live fd and caller's exclusive buffer outlive read.
                result(unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) })
            })
            .await
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.send_guarded(packet, || Some(())).await
    }

    async fn send_dns(&self, packet: &[u8], epoch: PacketEpoch) -> io::Result<()> {
        tokio::select! {
            biased;
            () = epoch.retired() => Ok(()),
            result = self.send_guarded(packet, || epoch.acquire()) => result,
        }
    }
}

pub(crate) unsafe fn attach(
    engine: &Arc<Engine>,
    fd: i32,
    config: *const AttachmentConfig,
    out: &mut *mut AttachmentHandle,
) -> Status {
    let settings = match unsafe { attachment::settings(config) } {
        Ok(settings) => settings,
        Err(status) => return status,
    };
    let fd = match unsafe { duplicate(fd) } {
        Ok(fd) => fd,
        Err(status) => return status,
    };
    let policy = attachment::ForwardingPolicy::new(&settings, true);
    attachment::launch(
        engine,
        out,
        settings.exit,
        policy,
        None,
        move |worker, owner, tunnel| async move {
            let mut device = TunFd::new(fd)?;
            if let Some(scope) = &worker.scope {
                device.bind_scope(scope)?;
            }
            attachment::forward(
                &worker,
                &owner,
                tunnel,
                settings.tun,
                settings.stub,
                device,
                &worker.stop,
            )
            .await
        },
    )
}

pub(crate) unsafe fn duplicate(fd: i32) -> Result<OwnedFd, Status> {
    if fd < 0 {
        return Err(Status::Invalid);
    }
    // SAFETY: the host retains the descriptor for the duration of the call.
    unsafe { BorrowedFd::borrow_raw(fd) }
        .try_clone_to_owned()
        .map_err(|_| Status::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn draining_exactly_the_limit_can_confirm_empty_without_an_extra_read() {
        let scope = PacketEpoch::default();
        for packets in [DRAIN_LIMIT - 1, DRAIN_LIMIT, DRAIN_LIMIT + 1] {
            let remaining = Cell::new(packets);
            let drained = drain_pending(
                &scope,
                || {
                    let pending = remaining.get();
                    if pending == 0 {
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                    remaining.set(pending - 1);
                    Ok(1)
                },
                || Ok(remaining.get() == 0),
            );
            assert_eq!(drained.is_ok(), packets <= DRAIN_LIMIT);
            assert_eq!(remaining.get(), packets.saturating_sub(DRAIN_LIMIT));
        }
        scope.retire();
        assert_eq!(
            drain_pending(
                &scope,
                || panic!("retired scope read"),
                || panic!("retired scope poll")
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::Interrupted,
        );
    }
}
