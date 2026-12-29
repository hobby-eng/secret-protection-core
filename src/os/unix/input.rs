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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::Instant;

    /// A stop that comes while a reading waits ends it, and what ended the wait just then, a byte
    /// or the end of the input, stays for the next read; one that came before ends it with no wait.
    /// The reading asks for a stop before each wait and after the one that input ended, so that its
    /// second question comes once it has waited, at an input that was empty, and its third once
    /// the input came.
    #[test]
    fn a_stop_during_a_wait_leaves_what_ended_it() {
        use std::cell::{Cell, RefCell};
        for (sent, left) in [(&b"x"[..], &b"x"[..]), (b"", b"")] {
            let (reader, writer) = std::io::pipe().unwrap();
            let mut input = InputSource(reader.into());
            let mut buffer = [0; 8];
            assert_eq!(input.read(&mut buffer, || true).unwrap(), None);
            let (asked, writer) = (Cell::new(0), RefCell::new(Some(writer)));
            let read = input.read(&mut buffer, || {
                asked.set(asked.get() + 1);
                if asked.get() == 2 {
                    // Written, or closed with nothing written, while the reading goes on to wait.
                    writer.take().unwrap().write_all(sent).unwrap();
                }
                asked.get() == 3
            });
            assert_eq!((read.unwrap(), asked.get()), (None, 3), "{sent:?}");
            let read = input.read(&mut buffer, || false).unwrap().unwrap();
            assert_eq!(&buffer[..read], left);
        }
    }

    /// A terminal set to give keys without waiting for a line gives them whatever it says of a read
    /// that finds none, and never an empty read, which would say that the input ended: neither no
    /// key at all nor its timer ends a wait, and a stop does.
    #[test]
    fn a_terminal_that_gives_keys_ends_no_wait_by_its_timer() {
        for (least, timer) in [(0, 0), (0, 1), (3, 0), (3, 1)] {
            let (controller, terminal) = crate::os::pseudo_terminal();
            // SAFETY: an all-zero termios is valid; tcgetattr writes it for a descriptor held here,
            // and tcsetattr reads it.
            unsafe {
                let mut keys: libc::termios = std::mem::zeroed();
                assert_eq!(libc::tcgetattr(terminal.as_raw_fd(), &raw mut keys), 0);
                keys.c_lflag &= !(libc::ICANON | libc::ECHO);
                keys.c_cc[libc::VMIN] = least;
                keys.c_cc[libc::VTIME] = timer;
                let set = libc::tcsetattr(terminal.as_raw_fd(), libc::TCSANOW, &raw const keys);
                assert_eq!(set, 0);
            }
            let mut input = InputSource(terminal);
            let mut keys = [0; 8];
            // Past the timer, a tenth of a second.
            let idle = Instant::now() + Duration::from_millis(300);
            let read = input.read(&mut keys, || Instant::now() >= idle).unwrap();
            assert_eq!(read, None, "{least} {timer}");
            assert!(Instant::now() >= idle, "{least} {timer}");
            let mut controller = std::fs::File::from(controller);
            controller.write_all(b"a").unwrap();
            let mut came = Vec::<u8>::new();
            if least > 1 {
                // Fewer keys than it asks for: a stop ends the wait, or the timer after the key.
                let idle = Instant::now() + Duration::from_millis(300);
                let read = input.read(&mut keys, || Instant::now() >= idle).unwrap();
                assert!(matches!(read, None | Some(1)), "{least} {timer}: {read:?}");
                came.extend(&keys[..read.unwrap_or(0)]);
            }
            controller.write_all(b"bcd").unwrap();
            let late = Instant::now() + crate::patience::COMING;
            while came.len() < 4 {
                let read = input.read(&mut keys, || Instant::now() >= late).unwrap();
                let read = read.expect("the keys came in time");
                assert_ne!(read, 0, "{least} {timer}: {came:?}");
                came.extend(&keys[..read]);
            }
            assert_eq!(came, b"abcd", "{least} {timer}");
        }
    }
}
