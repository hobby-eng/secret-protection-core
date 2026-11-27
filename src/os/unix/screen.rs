//! The private screen on Unix ([`crate::PrivateScreen`]): control sequences written straight to
//! standard error, with `write` alone, which a signal handler may call.
#![allow(unsafe_code, reason = "isatty, fstat and write are foreign functions")]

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

/// Refuses unless standard error is a terminal; a Unix terminal carries out the sequences as
/// they come.
pub(crate) fn screen_possible() -> io::Result<()> {
    if terminal_device(libc::STDERR_FILENO).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "standard error is no terminal",
        ));
    }
    Ok(())
}

/// Nothing to put back on Unix.
pub(crate) const fn screen_left() {}

/// Whether standard output and standard error are one terminal: terminals with the same device
/// number. Two terminals of one system, such as two pseudo-terminals, have different numbers.
pub(crate) fn output_on_screen() -> bool {
    terminal_device(libc::STDOUT_FILENO)
        .is_some_and(|output| Some(output) == terminal_device(libc::STDERR_FILENO))
}

/// The device of the terminal on `descriptor`, or `None` when it is no terminal.
fn terminal_device(descriptor: libc::c_int) -> Option<libc::dev_t> {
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
    (status.st_mode & libc::S_IFMT == libc::S_IFCHR).then_some(status.st_rdev)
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
