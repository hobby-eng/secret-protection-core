//! The private screen on Unix ([`crate::PrivateScreen`]): control sequences written straight to
//! standard error, with `write` alone, which a signal handler may call.
#![allow(
    unsafe_code,
    reason = "isatty, fstat, poll and write are foreign functions"
)]

use std::io;

/// Writes `bytes` whole to standard error, again for what a partial or cut-short write left; no
/// allocation.
pub(crate) fn write_screen(bytes: &[u8]) -> io::Result<()> {
    let mut rest = bytes;
    while !rest.is_empty() {
        // SAFETY: write reads at most `rest.len()` bytes of `rest`, which lives for the call.
        let written = unsafe { libc::write(libc::STDERR_FILENO, rest.as_ptr().cast(), rest.len()) };
        match usize::try_from(written) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => rest = rest.get(written..).unwrap_or_default(),
            Err(_) => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
    Ok(())
}

/// As [`write_screen`], where standard error's terminal takes output now; else WouldBlock, as when
/// its output is stopped (Ctrl+S), and nothing is written. For a signal handler, which must not
/// wait for the terminal.
pub(crate) fn write_screen_now(bytes: &[u8]) -> io::Result<()> {
    if !takes_output_now(libc::STDERR_FILENO) {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    write_screen(bytes)
}

/// Whether the terminal on `descriptor` takes output now, asked of poll without waiting.
fn takes_output_now(descriptor: libc::c_int) -> bool {
    let mut entry = libc::pollfd {
        fd: descriptor,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: poll reads and writes the one entry, which lives for the call, and does not wait.
    let ready = unsafe { libc::poll(&raw mut entry, 1, 0) };
    ready == 1 && entry.revents & libc::POLLOUT != 0
}

/// Writes `text` whole to standard error.
pub(crate) fn write_text(text: &str) -> io::Result<()> {
    write_screen(text.as_bytes())
}

/// Refuses unless standard error is a terminal; a Unix terminal carries out the sequences as
/// they come.
pub(crate) fn screen_possible() -> io::Result<()> {
    if terminal_node(libc::STDERR_FILENO).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "standard error is no terminal",
        ));
    }
    Ok(())
}

/// Nothing to put back on Unix.
pub(crate) const fn screen_left() {}

/// Whether standard output and standard error are one terminal: the same device node, by its file
/// system, its inode and the device it names, as two pseudo-terminals of separate `devpts` mounts
/// can have one device number.
pub(crate) fn output_on_screen() -> bool {
    same_terminal(libc::STDOUT_FILENO, libc::STDERR_FILENO)
}

/// Whether two descriptors are one terminal's node.
fn same_terminal(one: libc::c_int, other: libc::c_int) -> bool {
    terminal_node(one).is_some_and(|node| Some(node) == terminal_node(other))
}

/// The node of the terminal on `descriptor`, or `None` when it is no terminal.
fn terminal_node(descriptor: libc::c_int) -> Option<(libc::dev_t, libc::ino_t, libc::dev_t)> {
    // SAFETY: isatty takes an integer.
    if unsafe { libc::isatty(descriptor) } != 1 {
        return None;
    }
    // SAFETY: an all-zero `stat` is valid, and fstat writes it for the descriptor or fails.
    let mut status: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above; fstat touches nothing else.
    if unsafe { libc::fstat(descriptor, &mut status) } != 0 {
        return None;
    }
    (status.st_mode & libc::S_IFMT == libc::S_IFCHR).then_some((
        status.st_dev,
        status.st_ino,
        status.st_rdev,
    ))
}

/// Runs `work` and puts `errno` back as it was, as code in a signal handler must: the code it cut
/// short may be about to read `errno`.
pub(crate) fn keeping_errno(work: impl FnOnce()) {
    let place = errno_place();
    // SAFETY: the C library's place of this thread's `errno`, valid for the thread's life.
    let before = place.map(|place| unsafe { *place });
    work();
    if let (Some(place), Some(before)) = (place, before) {
        // SAFETY: as above.
        unsafe { *place = before };
    }
}

/// Where the C library keeps this thread's `errno`.
#[cfg(target_os = "linux")]
fn errno_place() -> Option<*mut libc::c_int> {
    // SAFETY: takes nothing and returns the calling thread's place.
    Some(unsafe { libc::__errno_location() })
}

#[cfg(target_os = "android")]
fn errno_place() -> Option<*mut libc::c_int> {
    // SAFETY: takes nothing and returns the calling thread's place.
    Some(unsafe { libc::__errno() })
}

#[cfg(target_vendor = "apple")]
fn errno_place() -> Option<*mut libc::c_int> {
    // SAFETY: takes nothing and returns the calling thread's place.
    Some(unsafe { libc::__error() })
}

/// Other Unix systems: their place is not known here, and `errno` stays as the work left it.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
const fn errno_place() -> Option<*mut libc::c_int> {
    None
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]
mod tests {
    use super::*;

    /// A new pseudo-terminal: its controller and its terminal end.
    fn pseudo_terminal() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        // SAFETY: posix_openpt opens a new controller, owned once here; grantpt and unlockpt take
        // its descriptor; ptsname gives a NUL-terminated name that open reads at once.
        unsafe {
            let controller =
                OwnedFd::from_raw_fd(libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY));
            assert_eq!(libc::grantpt(controller.as_raw_fd()), 0);
            assert_eq!(libc::unlockpt(controller.as_raw_fd()), 0);
            let terminal = libc::open(
                libc::ptsname(controller.as_raw_fd()),
                libc::O_RDWR | libc::O_NOCTTY,
            );
            assert!(terminal >= 0);
            (controller, OwnedFd::from_raw_fd(terminal))
        }
    }

    /// Two pseudo-terminals are two nodes, and a second descriptor of one is the same node.
    #[test]
    fn one_terminal_is_told_from_another() {
        use std::os::fd::AsRawFd;
        let (_first_controller, first) = pseudo_terminal();
        let (_second_controller, second) = pseudo_terminal();
        let again = first.try_clone().unwrap();
        assert!(same_terminal(first.as_raw_fd(), again.as_raw_fd()));
        assert!(!same_terminal(first.as_raw_fd(), second.as_raw_fd()));
    }

    /// A terminal whose output is stopped takes nothing now, and takes output once it resumes.
    #[test]
    fn a_stopped_terminal_takes_no_output_now() {
        use std::os::fd::AsRawFd;
        let (_controller, terminal) = pseudo_terminal();
        assert!(takes_output_now(terminal.as_raw_fd()));
        // SAFETY: tcflow takes a descriptor and a constant.
        let stopped = unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOOFF) };
        assert_eq!(stopped, 0);
        assert!(!takes_output_now(terminal.as_raw_fd()));
        // SAFETY: as above.
        let resumed = unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOON) };
        assert_eq!(resumed, 0);
        assert!(takes_output_now(terminal.as_raw_fd()));
    }

    /// The work's own failure leaves `errno` as the code before it set it.
    #[test]
    fn errno_comes_back_as_it_was() {
        // SAFETY: close of -1 touches nothing and fails with EBADF.
        unsafe { libc::close(-1) };
        keeping_errno(|| {
            // SAFETY: open reads the NUL-terminated literal and fails with ENOENT.
            unsafe { libc::open(c"/nonexistent/spc-errno".as_ptr(), libc::O_RDONLY) };
        });
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
    }
}
