//! Standard input read whole ([`crate::StandardInput`]).
#![allow(
    unsafe_code,
    reason = "GetFileType and PeekNamedPipe are foreign functions"
)]

use std::fs::File;
use std::io::{self, Read};
use std::os::windows::io::AsRawHandle;
use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, FILE_TYPE_PIPE, GetFileType};
use windows_sys::Win32::System::Console::STD_INPUT_HANDLE;
use windows_sys::Win32::System::Pipes::PeekNamedPipe;
use zeroize::Zeroizing;

use super::console::{console_unit, mode, owned_copy, standard};

/// How long to wait between two looks at an empty pipe and at the stop signals.
const LOOK: Duration = Duration::from_millis(10);
/// How many looks a console's read that Ctrl+C or Ctrl+Break cut short waits for the handler to
/// record it, which runs on a thread of its own.
const LOOKS_AFTER_BREAK: usize = 50;

/// The copy that a reading of the whole input reads, and how.
pub(crate) enum InputSource {
    /// The program has no standard input: an empty one.
    Nothing,
    /// A file or a device, whose reads are waited for.
    File(File),
    /// A pipe, looked at before each read: nothing else ends a read of an empty one.
    Pipe(File),
    Console(Console),
}

/// Whether `file` is on a disk: a file or a volume, and no pipe, console or other device.
pub(crate) fn on_a_disk(file: &File) -> bool {
    // SAFETY: a live handle, which the call only asks about.
    unsafe { GetFileType(file.as_raw_handle()) == FILE_TYPE_DISK }
}

impl InputSource {
    pub(crate) fn open() -> io::Result<Self> {
        let input = standard(STD_INPUT_HANDLE);
        if input == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        if input.is_null() {
            return Ok(Self::Nothing);
        }
        let copy = owned_copy(input)?;
        if mode(copy.as_raw_handle()).is_some() {
            return Ok(Self::Console(Console {
                input: copy,
                line_begins: true,
                rest: Zeroizing::new([0; 4]),
                left: 0,
                ended: false,
            }));
        }
        // SAFETY: reads the type of a handle this process holds open.
        let pipe = unsafe { GetFileType(copy.as_raw_handle()) } == FILE_TYPE_PIPE;
        Ok(if pipe {
            Self::Pipe(copy)
        } else {
            Self::File(copy)
        })
    }

    pub(crate) fn channel(&self) -> Option<i32> {
        match self {
            Self::Nothing => None,
            Self::File(copy) | Self::Pipe(copy) => crate::os::number_of(copy),
            Self::Console(console) => crate::os::number_of(&console.input),
        }
    }

    /// Reads what has come into `buffer`, which has room, 0 bytes at the end; `None` once `stopped`
    /// says so, which is asked before each wait and after it: what came once the program was asked
    /// to stop stays for the next read. A device that is no console is asked before its read alone,
    /// which gives what it has straight to the caller.
    pub(crate) fn read(
        &mut self,
        buffer: &mut [u8],
        stopped: impl Fn() -> bool,
    ) -> io::Result<Option<usize>> {
        if stopped() {
            return Ok(None);
        }
        match self {
            Self::Nothing => Ok(Some(0)),
            Self::File(copy) => copy.read(buffer).map(Some),
            Self::Pipe(copy) => {
                loop {
                    let empty = pipe_is_empty(copy.as_raw_handle());
                    if stopped() {
                        return Ok(None);
                    }
                    if !empty {
                        break;
                    }
                    std::thread::sleep(LOOK);
                }
                // std reads a closed pipe as its end.
                copy.read(buffer).map(Some)
            }
            Self::Console(console) => console.read(buffer, stopped),
        }
    }
}

/// Whether a read of the pipe `input` would wait: one that has ended, or that does not tell, as a
/// socket, is read.
fn pipe_is_empty(input: HANDLE) -> bool {
    let mut waiting = 0;
    // SAFETY: reads nothing of the pipe, and writes the number of bytes waiting into `waiting`,
    // which lives for the call.
    let told = unsafe {
        PeekNamedPipe(
            input,
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &raw mut waiting,
            ptr::null_mut(),
        )
    } != 0;
    told && waiting == 0
}

/// A console's input, by the lines a person ends with Enter.
pub(crate) struct Console {
    input: File,
    /// Whether the next character begins a line, where Ctrl+Z ends the input.
    line_begins: bool,
    /// What is left of a character the caller's buffer had no room for: the last `left` bytes.
    rest: Zeroizing<[u8; 4]>,
    left: usize,
    /// The input ended in a read that a stop ended: the next one tells of it.
    ended: bool,
}

impl Console {
    fn read(&mut self, buffer: &mut [u8], stopped: impl Fn() -> bool) -> io::Result<Option<usize>> {
        let input = self.input.as_raw_handle();
        self.read_by(buffer, stopped, |unit| console_unit(input, unit))
    }

    /// [`Console::read`], with the console's read of one unit given.
    fn read_by(
        &mut self,
        buffer: &mut [u8],
        stopped: impl Fn() -> bool,
        mut read_unit: impl FnMut(&mut u16) -> io::Result<bool>,
    ) -> io::Result<Option<usize>> {
        if self.left == 0 && !self.ended {
            // The character passes through the stack on its way: wiped after.
            let taken = crate::stack::with_cleared(
                crate::Reading::LEAST_CLEARED_STACK_BYTES,
                crate::STACK_END_MARGIN_BYTES,
                || self.take_char(&stopped, &mut read_unit),
            );
            match taken {
                Ok(true) => {}
                Ok(false) => self.ended = true,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => return Ok(None),
                Err(error) => return Err(error),
            }
            // A stop recorded during the wait comes before what ended it.
            if stopped() {
                return Ok(None);
            }
        }
        if std::mem::take(&mut self.ended) {
            return Ok(Some(0));
        }
        let start = 4 - self.left;
        let count = self.left.min(buffer.len());
        let given = &mut self.rest[start..start + count];
        buffer[..count].copy_from_slice(given);
        zeroize::Zeroize::zeroize(given);
        self.left -= count;
        Ok(Some(count))
    }

    /// Takes the next character into `rest`; `false` where the input has ended, also by a line
    /// that begins with Ctrl+Z.
    fn take_char(
        &mut self,
        stopped: impl Fn() -> bool,
        read_unit: &mut impl FnMut(&mut u16) -> io::Result<bool>,
    ) -> io::Result<bool> {
        let Some(character) = next_char(stopped, read_unit)? else {
            return Ok(false);
        };
        if self.line_begins && character == '\u{1a}' {
            // The rest of the line goes with it, whose end is there already.
            while !matches!(next_char(|| false, read_unit)?, Some('\n') | None) {}
            return Ok(false);
        }
        self.line_begins = character == '\n';
        self.left = character.len_utf8();
        character.encode_utf8(&mut self.rest[4 - self.left..]);
        Ok(true)
    }
}

/// The next character, `None` where the console gives no more; `Interrupted` once `stopped` says
/// so before its first unit, as the other is there already. A Ctrl+C or Ctrl+Break ends the
/// console's read, and its handler records it a moment later; one that a handler of the program's
/// own took ends nothing.
fn next_char(
    stopped: impl Fn() -> bool,
    read_unit: &mut impl FnMut(&mut u16) -> io::Result<bool>,
) -> io::Result<Option<char>> {
    let mut first = true;
    crate::input::utf16_char(|unit| {
        loop {
            if first && stopped() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            match read_unit(unit) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    for _ in 0..LOOKS_AFTER_BREAK {
                        if first && stopped() {
                            return Err(error);
                        }
                        std::thread::sleep(LOOK);
                    }
                }
                read => {
                    first = false;
                    return read;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::io::Write;

    /// A stop that comes while a reading waits at an empty pipe ends it, and what came just then,
    /// a byte or the end of the input, stays for the next read; one that came before ends it with
    /// no wait. The reading asks for a stop at its start and after each look at the pipe, so that
    /// its second question comes once a look found the pipe empty, before a wait, and its third
    /// after that wait.
    #[test]
    fn a_stop_during_a_wait_leaves_what_came_to_the_pipe() {
        for (sent, left) in [(&b"x"[..], &b"x"[..]), (b"", b"")] {
            let (reader, writer) = std::io::pipe().unwrap();
            let reader = std::os::windows::io::OwnedHandle::from(reader);
            let mut input = InputSource::Pipe(File::from(reader));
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

    /// A stop recorded while the console's read waits for a line ends the reading, and what the
    /// line gave, a character or the end of the input, stays for the next one. The console's read
    /// is this test's own, which records the stop before it gives anything; one that came before
    /// the reading asks the console for nothing.
    #[test]
    fn a_stop_during_a_consoles_read_leaves_what_it_gave() {
        for (typed, left) in [("l\r\n", &b"l"[..]), ("\u{1a}\r\n", b""), ("", b"")] {
            let mut console = Console {
                input: File::open("NUL").unwrap(),
                line_begins: true,
                rest: Zeroizing::new([0; 4]),
                left: 0,
                ended: false,
            };
            let stop = Cell::new(true);
            let mut buffer = [0; 8];
            let read = console.read_by(&mut buffer, || stop.get(), |_| panic!("asked"));
            assert_eq!(read.unwrap(), None);
            stop.set(false);
            let mut units = typed.encode_utf16();
            let mut asked = 0;
            let read = console.read_by(
                &mut buffer,
                || stop.get(),
                |unit| {
                    asked += 1;
                    stop.set(true);
                    let next = units.next();
                    *unit = next.unwrap_or(0);
                    Ok(next.is_some())
                },
            );
            assert_eq!(read.unwrap(), None, "{typed:?}");
            assert_ne!(asked, 0);
            stop.set(false);
            let read = console.read_by(&mut buffer, || stop.get(), |_| panic!("asked again"));
            assert_eq!(&buffer[..read.unwrap().unwrap()], left, "{typed:?}");
        }
    }
}
