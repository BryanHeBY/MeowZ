//! Private one-way startup progress for a Linux supervisor. The controller,
//! not this pipe, still owns readiness. No sender survives the bootstrap frame.

use std::{
    fs::File,
    io::{self, Write},
    os::fd::{FromRawFd, OwnedFd, RawFd},
};

pub(super) struct StartupProgress(File);

/// Adopt the supervisor's inherited descriptor.
///
/// SAFETY: a successful call takes exclusive ownership of the supplied FD.
/// Only call it on inherited descriptors reserved by the argument contract.
pub(super) unsafe fn open(fd: RawFd) -> io::Result<StartupProgress> {
    use libc::{FD_CLOEXEC, F_GETFD, F_GETFL, F_SETFD, F_SETFL, O_ACCMODE, O_NONBLOCK, O_WRONLY};

    if fd < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "startup progress requires a non-stdio pipe descriptor",
        ));
    }

    // SAFETY: these calls query this process's descriptor table. Each
    // failure returns immediately; ownership is adopted only after checks.
    let original_flags = check(unsafe { libc::fcntl(fd, F_GETFD) })?;
    // SAFETY: fstat initializes the complete Linux stat struct on success.
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    check(unsafe { libc::fstat(fd, stat.as_mut_ptr()) })?;
    let mode = unsafe { stat.assume_init() }.st_mode;
    let status = check(unsafe { libc::fcntl(fd, F_GETFL) })?;
    if mode & libc::S_IFMT != libc::S_IFIFO || status & O_ACCMODE != O_WRONLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "startup progress requires the writable end of a pipe",
        ));
    }

    // SAFETY: the CLI contract transfers the inherited write descriptor.
    // After adoption, all returns (including errors) close our end.
    let pipe = unsafe { OwnedFd::from_raw_fd(fd) };
    check(unsafe { libc::fcntl(fd, F_SETFD, original_flags | FD_CLOEXEC) })?;
    check(unsafe { libc::fcntl(fd, F_SETFL, status | O_NONBLOCK) })?;
    Ok(StartupProgress(File::from(pipe)))
}

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

impl StartupProgress {
    pub(super) fn waiting(&mut self) -> io::Result<()> {
        self.0.write_all(b"waiting\n")
    }

    pub(super) fn bootstrapping(mut self) -> io::Result<()> {
        self.0.write_all(b"bootstrapping\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Read,
        os::fd::{AsRawFd, IntoRawFd},
    };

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
}
