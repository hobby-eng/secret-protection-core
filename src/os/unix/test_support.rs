//! Helpers of the Unix module's tests: a pseudo-terminal, standard error pointed elsewhere, and
//! reads that do not wait.

/// A new pseudo-terminal for the tests: its controller, and the terminal end, which is no
/// controlling terminal of this process. ptsname's name lives in the C library's one buffer, so
/// tests that run at once take turns at it.
pub(crate) fn pseudo_terminal() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    static NAMING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = NAMING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: posix_openpt opens a new controller, checked, then owned once here; grantpt and
    // unlockpt take its descriptor; ptsname gives a NUL-terminated name that open reads at once,
    // in this turn.
    unsafe {
        let controller = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(controller >= 0);
        let controller = OwnedFd::from_raw_fd(controller);
        assert_eq!(libc::grantpt(controller.as_raw_fd()), 0);
        assert_eq!(libc::unlockpt(controller.as_raw_fd()), 0);
        let name = libc::ptsname(controller.as_raw_fd());
        assert!(!name.is_null());
        let terminal = libc::open(name, libc::O_RDWR | libc::O_NOCTTY);
        assert!(terminal >= 0);
        (controller, OwnedFd::from_raw_fd(terminal))
    }
}

/// Standard error pointed at `descriptor` for a test in a process of its own, the old one put back
/// when this drops.
pub(crate) struct ErrorTo(std::os::fd::OwnedFd);

impl ErrorTo {
    pub(crate) fn new(descriptor: i32) -> Self {
        use std::os::fd::FromRawFd;
        // SAFETY: dup and dup2 take integers; the copy is owned once, here.
        unsafe {
            let saved = libc::dup(libc::STDERR_FILENO);
            assert!(saved >= 0);
            assert_eq!(
                libc::dup2(descriptor, libc::STDERR_FILENO),
                libc::STDERR_FILENO
            );
            Self(std::os::fd::OwnedFd::from_raw_fd(saved))
        }
    }
}

impl Drop for ErrorTo {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: dup2 takes integers; the copy lives until this returns.
        unsafe { libc::dup2(self.0.as_raw_fd(), libc::STDERR_FILENO) };
    }
}

/// Makes reads of `file` not wait, for a test that takes what a terminal showed.
pub(crate) fn set_nonblocking_for_test(file: &impl std::os::fd::AsRawFd) {
    // SAFETY: fcntl takes a descriptor the caller holds, and integers.
    unsafe {
        let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
}

/// Stops the output of the terminal on `terminal`, as Ctrl+S does, or lets it go on again: on
/// Linux, where a stopped pseudo-terminal takes no more output.
#[cfg(target_os = "linux")]
pub(crate) fn stop_output_for_test(terminal: &impl std::os::fd::AsRawFd, stopped: bool) {
    let action = if stopped { libc::TCOOFF } else { libc::TCOON };
    // SAFETY: tcflow takes a descriptor the caller holds, and an integer.
    assert_eq!(unsafe { libc::tcflow(terminal.as_raw_fd(), action) }, 0);
}
