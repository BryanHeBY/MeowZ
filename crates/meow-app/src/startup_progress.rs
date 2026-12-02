//! Private startup pipes for a Linux supervisor. The controller,
//! not this pipe, still owns readiness. No sender survives the bootstrap frame.

use std::{
    fs::File,
    io::{self, Write},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};

pub(super) struct StartupProgress(File);

/// Adopt the supervisor's inherited descriptor.
///
/// SAFETY: a successful call takes exclusive ownership of the supplied FD.
/// Only call it on inherited descriptors reserved by the argument contract.
pub(super) unsafe fn open(fd: RawFd) -> io::Result<StartupProgress> {
    Ok(StartupProgress(File::from(unsafe {
        open_pipe(fd, libc::O_WRONLY)
    }?)))
}

/// Adopt the supervisor's distinct inherited read end before starting the runtime.
/// The same ownership requirements as `open` apply.
pub(super) unsafe fn open_cancel(fd: RawFd) -> io::Result<OwnedFd> {
    unsafe { open_pipe(fd, libc::O_RDONLY) }
}

unsafe fn open_pipe(fd: RawFd, direction: libc::c_int) -> io::Result<OwnedFd> {
    use libc::{FD_CLOEXEC, F_GETFD, F_GETFL, F_SETFD, F_SETFL, O_ACCMODE, O_NONBLOCK};

    if fd < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "startup progress requires a non-stdio pipe descriptor",
        ));
    }

    // SAFETY: these calls query this process's descriptor table. Each
    // failure returns immediately; ownership is adopted only after checks.
    let original_flags = check(unsafe { libc::fcntl(fd, F_GETFD) })?;
    let mode = stat_fd(fd)?.st_mode;
    let status = check(unsafe { libc::fcntl(fd, F_GETFL) })?;
    if mode & libc::S_IFMT != libc::S_IFIFO || status & O_ACCMODE != direction {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "startup supervisor requires the correct end of a pipe",
        ));
    }

    // SAFETY: the CLI contract transfers this inherited pipe endpoint.
    // After adoption, all returns (including errors) close our end.
    let pipe = unsafe { OwnedFd::from_raw_fd(fd) };
    check(unsafe { libc::fcntl(fd, F_SETFD, original_flags | FD_CLOEXEC) })?;
    check(unsafe { libc::fcntl(fd, F_SETFL, status | O_NONBLOCK) })?;
    Ok(pipe)
}

fn stat_fd(fd: RawFd) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat initializes the complete Linux stat struct on success.
    check(unsafe { libc::fstat(fd, stat.as_mut_ptr()) })?;
    Ok(unsafe { stat.assume_init() })
}

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

impl StartupProgress {
    pub(super) fn require_distinct_cancel_pipe(&self, cancel: &OwnedFd) -> io::Result<()> {
        let progress = stat_fd(self.0.as_raw_fd())?;
        let cancel = stat_fd(cancel.as_raw_fd())?;
        if (progress.st_dev, progress.st_ino) == (cancel.st_dev, cancel.st_ino) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "startup progress and cancellation require distinct pipes",
            ));
        }
        Ok(())
    }

    pub(super) fn waiting(&mut self) -> io::Result<()> {
        self.0.write_all(b"waiting\n")
    }

    pub(super) fn waiting_tun(&mut self) -> io::Result<()> {
        self.0.write_all(b"waiting-tun\n")
    }

    pub(super) fn cancelled_tun(mut self) -> io::Result<()> {
        self.0.write_all(b"cancelled-tun\n")
    }

    pub(super) fn bootstrapping(mut self) -> io::Result<()> {
        self.0.write_all(b"bootstrapping\n")
    }
}

/// A private, one-shot command: malformed/partial text or EOF is not
/// cancellation. The supervisor closes its write end after its sole command.
pub(super) async fn wait_for_tun_cancellation(mut receiver: tokio::net::unix::pipe::Receiver) {
    use tokio::io::AsyncReadExt as _;

    const COMMAND: &[u8] = b"cancel-tun\n";
    let mut bytes = [0; COMMAND.len()];
    if receiver.read_exact(&mut bytes).await.is_ok()
        && bytes == COMMAND
        && matches!(receiver.read_u8().await, Err(error) if error.kind() == io::ErrorKind::UnexpectedEof)
    {
        return;
    }
    // Closing this lane cannot stop the independent route wait.
    drop(receiver);
    std::future::pending::<()>().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, os::fd::IntoRawFd};

    fn pipe() -> (File, OwnedFd) {
        let mut fds = [-1; 2];
        // SAFETY: pipe2 writes two descriptors to the two-element array.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), 0) }, 0);
        unsafe { (File::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    #[test]
    fn sends_ordered_progress_and_closes_before_controller_ready() {
        let (mut reader, writer) = pipe();
        let fd = writer.into_raw_fd();
        let mut progress = unsafe { open(fd) }.unwrap();
        let descriptor_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        let status_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert_ne!(descriptor_flags & libc::FD_CLOEXEC, 0);
        assert_ne!(status_flags & libc::O_NONBLOCK, 0);
        progress.waiting().unwrap();
        progress.bootstrapping().unwrap();
        let mut received = String::new();
        reader.read_to_string(&mut received).unwrap();
        assert_eq!(received, "waiting\nbootstrapping\n");
    }

    #[test]
    fn rejects_stdio_and_non_writing_descriptors() {
        assert!(unsafe { open(2) }.is_err());
        let (reader, _writer) = pipe();
        assert!(unsafe { open(reader.as_raw_fd()) }.is_err());
        let file = File::open("/dev/null").unwrap();
        assert!(unsafe { open(file.as_raw_fd()) }.is_err());
    }

    #[test]
    fn cancelled_start_closes_pipe_without_claiming_bootstrap() {
        let (mut reader, writer) = pipe();
        let mut progress = unsafe { open(writer.into_raw_fd()) }.unwrap();
        progress.waiting().unwrap();
        drop(progress);
        let mut received = String::new();
        reader.read_to_string(&mut received).unwrap();
        assert_eq!(received, "waiting\n");
    }
    #[tokio::test]
    async fn scoped_cancel_requires_exact_command_and_writer_eof() {
        use tokio::{
            io::AsyncWriteExt as _,
            net::unix::pipe,
            time::{timeout, Duration},
        };
        for (frame, expected) in [
            (b"cancel-tun\n".as_slice(), true),
            (b"cancel-tun", false),
            (b"cancel-tun\nextra", false),
            (b"", false),
        ] {
            let (mut writer, reader) = pipe::pipe().unwrap();
            writer.write_all(frame).await.unwrap();
            drop(writer);
            assert_eq!(
                timeout(Duration::from_millis(25), wait_for_tun_cancellation(reader))
                    .await
                    .is_ok(),
                expected,
            );
        }
    }

    #[tokio::test]
    async fn scoped_cancel_waits_for_the_last_writer() {
        use tokio::{
            net::unix::pipe::Receiver,
            time::{timeout, Duration},
        };

        let (reader, writer) = pipe();
        let duplicate = writer.try_clone().unwrap();
        let mut writer = File::from(writer);
        let reader = unsafe { open_cancel(reader.into_raw_fd()) }.unwrap();
        let receiver = Receiver::from_owned_fd(reader).unwrap();

        writer.write_all(b"cancel-tun\n").unwrap();
        drop(writer);
        receiver.readable().await.unwrap();
        let cancel = wait_for_tun_cancellation(receiver);
        tokio::pin!(cancel);
        assert!(timeout(Duration::from_millis(25), cancel.as_mut())
            .await
            .is_err());
        drop(duplicate);
        timeout(Duration::from_secs(2), cancel).await.unwrap();
    }

    #[test]
    fn startup_requires_independent_progress_and_cancel_pipes() {
        let (reader, writer) = pipe();
        let progress = unsafe { open(writer.into_raw_fd()) }.unwrap();
        let same = unsafe { open_cancel(reader.into_raw_fd()) }.unwrap();
        let error = progress.require_distinct_cancel_pipe(&same).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        let (reader, _writer) = pipe();
        let distinct = unsafe { open_cancel(reader.into_raw_fd()) }.unwrap();
        progress.require_distinct_cancel_pipe(&distinct).unwrap();
    }

    #[test]
    fn distinct_scoped_progress_frames_close_on_positive_receipt() {
        let (mut reader, writer) = pipe();
        let mut progress = unsafe { open(writer.into_raw_fd()) }.unwrap();
        progress.waiting().unwrap();
        progress.waiting_tun().unwrap();
        progress.cancelled_tun().unwrap();
        let mut received = String::new();
        reader.read_to_string(&mut received).unwrap();
        assert_eq!(received, "waiting\nwaiting-tun\ncancelled-tun\n");
    }
}
