//! [`StandardInput`]: standard input for a reader of a whole secret, with no buffer in between.

use std::fmt;
use std::io;

/// Standard input with no buffer, for [`crate::Secret::read_from`] or a program's own bounded
/// reader: `std::io::stdin()` keeps a copy of what it reads that nothing wipes. It holds a copy of
/// the descriptor or handle, taken once, and reads straight into the caller's buffer.
///
/// A read waits for input and ends with an error of the kind `Other` once a stop signal is recorded
/// ([`crate::stop_signal`]) or Ctrl+Z asks the program to stop ([`crate::suspend_requested`]),
/// before the read or while it waits, also where something came or the input ended meanwhile:
/// `Interrupted`, which the readers of the standard library repeat, would go round for ever. Only a
/// read into an empty buffer looks at no signal: it gives zero at once, whatever happened. A signal
/// that comes as the read takes what is there ends the next read instead, and so does one during
/// the read of a device that is no terminal, as a serial line on Windows. The reader loses nothing
/// by it: after [`crate::forget_cancel`] or [`crate::suspend_now`] the next read goes on, but
/// [`crate::Secret::read_from`] has wiped what it had read by then and starts anew. It should be
/// the only reader of the input: where another takes what it saw, it waits for the next byte with
/// no look at the signals. On Unix a nonblocking read returns available bytes or zero at end of
/// input, and on some terminals zero without a key, as below. It gives `WouldBlock` only if it
/// would have to wait. On a Windows console, Ctrl+C or Ctrl+Break can interrupt the read. A stop
/// recorded without interrupting the read may go unnoticed until the line ends. In that case the
/// next read gets the line.
///
/// A terminal is read as it is set, by lines that it shows: [`crate::read_hidden_line`] hides one.
/// On Unix one set to give keys without waiting for a line (`ICANON` off) gives them so here too,
/// but a read of it waits until some are there, whatever its `VMIN` and `VTIME` say of a read that
/// finds none: an empty read means the end of the input, which a timer of the terminal is not. With
/// a `VMIN` of 0 an empty read can still be no end: where the terminal is set not to wait, on Linux
/// with a `VTIME` of 0, or where another program takes the key first. A `VMIN` of 1 has neither.
/// A Windows console gives UTF-16, which comes as UTF-8, a character at a time; the bytes of one
/// that the caller's buffer has no room for wait here and are wiped, as is the stack it passed
/// through, and a line that begins with Ctrl+Z ends the input. A pipe whose writer has closed it
/// has ended.
pub struct StandardInput {
    source: crate::os::InputSource,
}

impl StandardInput {
    /// Takes a copy of standard input as it is now. Where the program was started without one it
    /// reads as empty, on Unix as Rust's runtime opens the null device in its place: check that
    /// something came.
    pub fn open() -> io::Result<Self> {
        crate::os::InputSource::open().map(|source| Self { source })
    }

    /// The number under which [`crate::open_channels`] lists the copy, to name among the expected
    /// channels of [`crate::OpenChannels::only`], on Windows [`crate::OpenChannels::only_since`];
    /// `None` on Windows without a standard input.
    pub fn channel(&self) -> Option<i32> {
        self.source.channel()
    }
}

impl io::Read for StandardInput {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let stopped = || crate::stop_signal().is_some() || crate::suspend_requested();
        (self.source.read(buffer, stopped)?)
            .ok_or_else(|| io::Error::other("a stop signal ended the reading of standard input"))
    }
}

impl fmt::Debug for StandardInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StandardInput")
    }
}
