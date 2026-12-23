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
        if self.left == 0 && !self.ended {
            // The character passes through the stack on its way: wiped after.
            let taken = crate::stack::with_cleared(
                crate::Reading::LEAST_CLEARED_STACK_BYTES,
                crate::STACK_END_MARGIN_BYTES,
                || self.take_char(&stopped),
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
    fn take_char(&mut self, stopped: impl Fn() -> bool) -> io::Result<bool> {
        let Some(character) = self.next_char(stopped)? else {
            return Ok(false);
        };
        if self.line_begins && character == '\u{1a}' {
            // The rest of the line goes with it, whose end is there already.
            while !matches!(self.next_char(|| false)?, Some('\n') | None) {}
            return Ok(false);
        }
        self.line_begins = character == '\n';
        self.left = character.len_utf8();
        character.encode_utf8(&mut self.rest[4 - self.left..]);
        Ok(true)
    }

    /// The next character, `None` where the console gives no more; `Interrupted` once `stopped`
    /// says so before its first unit, as the other is there already. A Ctrl+C or Ctrl+Break ends
    /// the console's read, and its handler records it a moment later; one that a handler of the
    /// program's own took ends nothing.
    fn next_char(&self, stopped: impl Fn() -> bool) -> io::Result<Option<char>> {
        let mut first = true;
        crate::input::utf16_char(|unit| {
            loop {
                if first && stopped() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                match console_unit(self.input.as_raw_handle(), unit) {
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
}
