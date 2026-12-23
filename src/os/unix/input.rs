//! Standard input read whole ([`crate::StandardInput`]), and the copy of it every reading takes.
#![allow(
    unsafe_code,
    reason = "fcntl and read are foreign functions, and a descriptor is owned by its number"
)]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use super::terminal::{Waited, wait_readable, within_reach};

/// How long a wait goes on before the next look at the stop signals: one that a handler records on
/// another thread, or just before the wait, cuts no wait short.
const LOOK: Duration = Duration::from_millis(50);

/// A copy of standard input's descriptor, numbered 3 or above, which nothing else holds.
pub(super) fn standard_input_copy() -> io::Result<OwnedFd> {
    // SAFETY: F_DUPFD_CLOEXEC takes a descriptor and a number and makes a new descriptor.
    let copy = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor just made, which nothing else holds.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

/// The copy that a reading of the whole input reads.
pub(crate) struct InputSource(OwnedFd);

impl InputSource {
    pub(crate) fn open() -> io::Result<Self> {
        let copy = standard_input_copy()?;
        within_reach(copy.as_raw_fd())?;
        Ok(Self(copy))
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "Windows may have no standard input"
    )]
    pub(crate) fn channel(&self) -> Option<i32> {
        Some(self.0.as_raw_fd())
    }

    /// Reads what has come into `buffer`, 0 bytes at the end; `None` once `stopped` says so, which
    /// is asked before each wait and after it: what came once the program was asked to stop stays
    /// for the next read.
    pub(crate) fn read(
        &mut self,
        buffer: &mut [u8],
        stopped: impl Fn() -> bool,
    ) -> io::Result<Option<usize>> {
        let input = self.0.as_raw_fd();
        loop {
            if stopped() {
                return Ok(None);
            }
            if waits(input)? {
                if !matches!(wait_readable(input, Some(LOOK), None)?, Waited::Key) {
                    continue;
                }
                if stopped() {
                    return Ok(None);
                }
            }
            // SAFETY: read writes at most `buffer.len()` bytes into `buffer`, which lives for the
            // call.
            let read = unsafe { libc::read(input, buffer.as_mut_ptr().cast(), buffer.len()) };
            if let Ok(count) = usize::try_from(read) {
                return Ok(Some(count));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

/// Whether a read of `input` waits for input, as one set not to (`O_NONBLOCK`) does not.
fn waits(input: libc::c_int) -> io::Result<bool> {
    // SAFETY: fcntl with F_GETFL takes integers and only asks.
    match unsafe { libc::fcntl(input, libc::F_GETFL) } {
        -1 => Err(io::Error::last_os_error()),
        flags => Ok(flags & libc::O_NONBLOCK == 0),
    }
}
