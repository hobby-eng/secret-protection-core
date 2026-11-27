//! The console of a hidden line on Windows: echo, line editing and, unless kept, Ctrl+C as a
//! signal off, the mode read back, and restored after. Only the standard handles are used; a
//! worker has no console (`DETACHED_PROCESS`), so its parent reads the line. A console control
//! handler can put the mode back ([`restore_on_signal`]). Also standard input read a byte at a
//! time, and the private screen's sequences on standard error.
#![allow(
    unsafe_code,
    reason = "the console and file calls of Windows are foreign functions"
)]

use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_OPERATION_ABORTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    SetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
    ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
    FlushConsoleInputBuffer, GetConsoleMode, GetStdHandle, INPUT_RECORD, KEY_EVENT,
    PeekConsoleInputW, ReadConsoleInputW, ReadConsoleW, STD_ERROR_HANDLE, STD_HANDLE,
    STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleMode, WriteConsoleW,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use crate::input::CtrlC;

/// What a hidden line switches off: echo, the console's own line editing, and Ctrl+C as a
/// signal, so that every way out of the reading restores the mode. A reading that leaves Ctrl+C
/// a signal keeps the processed input on.
const SWITCHED_OFF: CONSOLE_MODE = ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT;

/// The bit that marks a mode kept in [`SAVED`] or [`SCREEN_MODE`], above the mode's 32 bits.
const HELD: u64 = 1 << 32;

/// The input mode a console handler puts back ([`restore_on_signal`]), of the hidden console
/// that claimed it, kept before the switch; 0 for none.
static SAVED: AtomicU64 = AtomicU64::new(0);

/// Set once a console handler takes up putting the input mode back, until a hidden console claims
/// it again: every reading ends there. [`FLUSHED`] tells whether its flush went through.
static RESTORED: AtomicBool = AtomicBool::new(false);
static FLUSHED: AtomicBool = AtomicBool::new(false);

/// Whether a hidden reading has the console switched now: a second would take the first's mode
/// for the one to restore, and leave the echo off after both. A process has one console.
static SWITCHED: AtomicBool = AtomicBool::new(false);

/// The mode of standard error's console before a private screen asked for control sequences.
static SCREEN_MODE: AtomicU64 = AtomicU64::new(0);

/// A console that shows nothing typed on it until [`HiddenTerminal::restore`] or the drop.
pub(crate) struct HiddenTerminal {
    input: HANDLE,
    /// Where the prompt may go: standard error, then standard output, those that are character
    /// devices, as a console is; never a file or pipe they were redirected to. One that refuses
    /// the console write is passed over: a handle without write access, or a device such as NUL
    /// that is no console. A console output needs no read access, so no mode is read here.
    outputs: Vec<HANDLE>,
    original: CONSOLE_MODE,
    restored: bool,
    /// Whether the switch read back, after which input is dropped on the way out too.
    switched: bool,
    /// Whether it holds the mode a console handler puts back.
    claimed: bool,
}

// SAFETY: its handles are this process's standard handles, which every thread may use, and it
// holds nothing bound to the thread that made it; it is moved or shared like its Unix twin.
unsafe impl Send for HiddenTerminal {}
// SAFETY: as above; every method that reads or changes the console takes it mutably.
unsafe impl Sync for HiddenTerminal {}

impl HiddenTerminal {
    /// The console of standard input, switched, and refused unless the switch reads back: echo
    /// and line editing off, Ctrl+C a key or, for `CtrlC::Signal`, the console's signal. Keys
    /// that type no character, such as the arrows, come as escape sequences where the console
    /// takes virtual-terminal input, as on Windows 10 from 1607.
    pub(crate) fn open(ctrl_c: CtrlC) -> io::Result<Self> {
        let input = standard(STD_INPUT_HANDLE);
        let (off, on) = match ctrl_c {
            CtrlC::Key => (SWITCHED_OFF, 0),
            CtrlC::Signal => (
                SWITCHED_OFF & !ENABLE_PROCESSED_INPUT,
                ENABLE_PROCESSED_INPUT,
            ),
        };
        // The console is claimed before its mode is read: another reading's hidden mode is no
        // mode to put back.
        if SWITCHED.swap(true, Ordering::AcqRel) {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "another hidden reading has the console switched; nothing was read",
            ));
        }
        let Some(original) = mode(input) else {
            SWITCHED.store(false, Ordering::Release);
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "standard input is no console",
            ));
        };
        // From the moment before the switch a console handler can put the mode back. Its marks
        // are cleared first: no other reading has the console switched, so none still needs them.
        RESTORED.store(false, Ordering::Release);
        FLUSHED.store(false, Ordering::Release);
        let claimed = (SAVED.compare_exchange(
            0,
            HELD | u64::from(original),
            Ordering::AcqRel,
            Ordering::Relaxed,
        ))
        .is_ok();
        let mut console = Self {
            input,
            outputs: [STD_ERROR_HANDLE, STD_OUTPUT_HANDLE]
                .into_iter()
                .map(standard)
                .filter(|&handle| character_device(handle))
                .collect(),
            original,
            restored: false,
            switched: false,
            claimed,
        };
        let hidden = (original & !off) | on;
        // SAFETY: the console input handle of this process, and a mode; a console older than
        // virtual-terminal input refuses that bit, and gets the mode without it.
        let set = unsafe {
            SetConsoleMode(input, hidden | ENABLE_VIRTUAL_TERMINAL_INPUT) != 0
                || SetConsoleMode(input, hidden) != 0
        };
        if !set {
            return Err(io::Error::last_os_error());
        }
        // A console handler that put the mode back meanwhile ended the reading before it began.
        let handled = || claimed && RESTORED.load(Ordering::Acquire);
        if mode(input).is_none_or(|now| now & off != 0 || now & on != on) {
            if handled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            return Err(io::Error::other(
                "the console did not turn its echo off; nothing was read",
            ));
        }
        console.switched = true;
        // The keys waiting now, which the console may have shown, or that another program put
        // in, are no part of the line: a console that cannot drop them is refused.
        // SAFETY: the console input handle of this process.
        if unsafe { FlushConsoleInputBuffer(input) } == 0 {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                error.kind(),
                format!("the input waiting before the reading could not be dropped: {error}"),
            ));
        }
        if handled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(console)
    }

    /// Writes `text` to the console, if one shows it.
    pub(crate) fn write(&mut self, text: &str) -> io::Result<()> {
        use windows_sys::Win32::Foundation::{
            ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, ERROR_INVALID_HANDLE,
        };
        let wide = zeroize::Zeroizing::new(text.encode_utf16().collect::<Vec<u16>>());
        while let Some(&output) = self.outputs.first() {
            match write_wide(output, &wide) {
                Err(error)
                    if [
                        ERROR_ACCESS_DENIED,
                        ERROR_INVALID_HANDLE,
                        ERROR_INVALID_FUNCTION,
                    ]
                    .iter()
                    .any(|&code| error.raw_os_error() == i32::try_from(code).ok()) =>
                {
                    self.outputs.remove(0);
                }
                written => return written,
            }
        }
        Ok(())
    }

    /// The next character typed, or `None` when the console gives no more. A character beyond
    /// the first 65,536 comes as two UTF-16 units, read into a buffer that is wiped. A Ctrl+Break
    /// makes the wait for a character `Interrupted` where `interruptible`; a Ctrl+C that the
    /// console's handler takes does not end a wait for single keys. Once a console handler has
    /// put the mode back, every reading is `Interrupted`.
    pub(crate) fn next_char(&mut self, interruptible: bool) -> io::Result<Option<char>> {
        let mut first = true;
        let claimed = self.claimed;
        crate::input::utf16_char(|unit| {
            loop {
                if claimed && RESTORED.load(Ordering::Acquire) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                match self.read_unit(unit) {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                        if first && interruptible {
                            return Err(error);
                        }
                    }
                    // A key that came after a console handler put the mode back is no key here.
                    _ if claimed && RESTORED.load(Ordering::Acquire) => {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    read => {
                        first = false;
                        return read;
                    }
                }
            }
        })
    }

    /// Reads one UTF-16 unit into `unit`; `false` when the console gave none.
    fn read_unit(&mut self, unit: &mut u16) -> io::Result<bool> {
        let mut read = 0;
        // SAFETY: ReadConsoleW writes at most one unit, into `unit`, which lives for the call.
        let done = unsafe {
            ReadConsoleW(
                self.input,
                ptr::from_mut(unit).cast(),
                1,
                &mut read,
                ptr::null(),
            )
        };
        if done == 0 {
            return Err(io::Error::last_os_error());
        }
        // A Ctrl+Break, which stays a signal, ends a read with nothing and this error.
        // SAFETY: reads this thread's last error, which ReadConsoleW set.
        if read == 0 && unsafe { GetLastError() } == ERROR_OPERATION_ABORTED {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(read == 1)
    }

    /// Whether a key that types a character waits, or comes within `wait`; other input, such as
    /// a key let go or the window resized, is read and dropped on the way.
    pub(crate) fn key_within(&mut self, wait: Duration) -> io::Result<bool> {
        let deadline = Instant::now().checked_add(wait);
        loop {
            if self.claimed && RESTORED.load(Ordering::Acquire) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if self.key_waiting()? {
                return Ok(true);
            }
            let left = deadline.map_or(wait, |end| end.saturating_duration_since(Instant::now()));
            if left.is_zero() {
                return Ok(false);
            }
            // Waits of 100 ms at most, so that a restore by a console handler ends the wait soon.
            let slice = left.min(Duration::from_millis(100));
            let milliseconds = u32::try_from(slice.as_millis().max(1)).unwrap_or(100);
            // SAFETY: waits on the console input handle of this process.
            match unsafe { WaitForSingleObject(self.input, milliseconds) } {
                WAIT_OBJECT_0 | WAIT_TIMEOUT => {}
                _ => return Err(io::Error::last_os_error()),
            }
        }
    }

    /// Whether the first input waiting is a key pressed that types a character; input before it
    /// that types none is read and dropped.
    fn key_waiting(&mut self) -> io::Result<bool> {
        loop {
            // SAFETY: an all-zero INPUT_RECORD is valid, and PeekConsoleInputW writes at most
            // one into it.
            let mut record: INPUT_RECORD = unsafe { std::mem::zeroed() };
            let mut count = 0;
            // SAFETY: room for one record, which lives for the call.
            if unsafe { PeekConsoleInputW(self.input, &mut record, 1, &mut count) } == 0 {
                return Err(io::Error::last_os_error());
            }
            if count == 0 {
                return Ok(false);
            }
            if u32::from(record.EventType) == KEY_EVENT {
                // SAFETY: a key event's record holds a key event.
                let key = unsafe { record.Event.KeyEvent };
                // SAFETY: the character of a key event, as UTF-16, is a plain unit.
                if key.bKeyDown != 0 && unsafe { key.uChar.UnicodeChar } != 0 {
                    return Ok(true);
                }
            }
            // SAFETY: as above: takes the record just looked at out of the queue.
            if unsafe { ReadConsoleInputW(self.input, &mut record, 1, &mut count) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }

    /// Puts back the mode it found, once, and gives up the mode a console handler puts back.
    /// What was typed after Enter, such as the rest of a pasted text, goes just before the
    /// console echoes again: a key typed between the flush and the change of mode goes to the
    /// next reader.
    pub(crate) fn restore(&mut self) -> io::Result<()> {
        if std::mem::replace(&mut self.restored, true) {
            return Ok(());
        }
        let restored = self.put_back();
        if std::mem::take(&mut self.claimed) {
            SAVED.store(0, Ordering::Release);
        }
        SWITCHED.store(false, Ordering::Release);
        restored
    }

    fn put_back(&mut self) -> io::Result<()> {
        // After a console handler's restore the keys typed since, which the console showed, stay
        // for the next reader, as on Unix, where its own flush went through.
        let handled = self.claimed && FLUSHED.load(Ordering::Acquire);
        // SAFETY: the console input handle of this process.
        let flushed =
            !self.switched || handled || unsafe { FlushConsoleInputBuffer(self.input) } != 0;
        // SAFETY: as above, and the mode read before the switch.
        if unsafe { SetConsoleMode(self.input, self.original) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if mode(self.input) != Some(self.original) {
            return Err(io::Error::other("the console did not take back its mode"));
        }
        if !flushed {
            return Err(io::Error::other(
                "the input left after the reading could not be dropped",
            ));
        }
        Ok(())
    }
}

impl Drop for HiddenTerminal {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// Puts back the input mode that a hidden console changed, if one has it changed, from a console
/// control handler, which runs in a thread of its own; the keys waiting are dropped first.
pub(crate) fn restore_on_signal() {
    let saved = SAVED.load(Ordering::Acquire);
    let Ok(original) = CONSOLE_MODE::try_from(saved & !HELD) else {
        return;
    };
    if saved & HELD == 0 {
        return;
    }
    let input = standard(STD_INPUT_HANDLE);
    // Readings end from here on, whatever the calls below achieve.
    RESTORED.store(true, Ordering::Release);
    // SAFETY: the console input handle of this process, and the mode read before the switch.
    let flushed = unsafe {
        let flushed = FlushConsoleInputBuffer(input) != 0;
        SetConsoleMode(input, original);
        flushed
    };
    FLUSHED.store(flushed, Ordering::Release);
}

/// Runs `work` and puts the thread's last error back as it was, as the Unix side keeps `errno`.
pub(crate) fn keeping_errno(work: impl FnOnce()) {
    // SAFETY: reads this thread's last error.
    let before = unsafe { GetLastError() };
    work();
    // SAFETY: sets this thread's last error.
    unsafe { SetLastError(before) };
}

/// Whether standard input is a console, or a terminal of MSYS or Cygwin, as mintty gives one: a
/// pipe that echoes what is typed, which its name tells, as the standard library tells it. Asked
/// of the system by the raw handle, which may be no valid one.
pub(crate) fn input_is_terminal() -> bool {
    let input = standard(STD_INPUT_HANDLE);
    if input.is_null() || input == INVALID_HANDLE_VALUE {
        return false;
    }
    mode(input).is_some() || msys_terminal(input)
}

/// Whether `handle` is the pipe of an MSYS or Cygwin terminal: `msys-` or `cygwin-` and `-pty`
/// in its name.
fn msys_terminal(handle: HANDLE) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_TYPE_PIPE, FileNameInfo, GetFileInformationByHandleEx, GetFileType,
    };
    /// FILE_NAME_INFO with room for a name of 260 units.
    #[repr(C)]
    struct NameInfo {
        length: u32,
        name: [u16; 260],
    }
    // SAFETY: reads the type of a handle of this process; an invalid one answers unknown.
    if unsafe { GetFileType(handle) } != FILE_TYPE_PIPE {
        return false;
    }
    let mut info = NameInfo {
        length: 0,
        name: [0; 260],
    };
    let size = u32::try_from(std::mem::size_of::<NameInfo>()).unwrap_or(0);
    // SAFETY: writes at most `size` bytes into `info`, which lives for the call.
    if unsafe { GetFileInformationByHandleEx(handle, FileNameInfo, (&raw mut info).cast(), size) }
        == 0
    {
        return false;
    }
    let units = usize::try_from(info.length / 2).unwrap_or(usize::MAX);
    let Some(name) = info.name.get(..units) else {
        return false;
    };
    let name = String::from_utf16_lossy(name);
    let name = name.rsplit('\\').next().unwrap_or(&name);
    (name.starts_with("msys-") || name.starts_with("cygwin-")) && name.contains("-pty")
}

/// Reads one byte of standard input, which is no console, into `byte`; `false` at the end of the
/// input, when there is none and when the writer of a pipe has closed it.
pub(crate) fn read_input_byte(byte: &mut u8) -> io::Result<bool> {
    let input = standard(STD_INPUT_HANDLE);
    if input.is_null() {
        return Ok(false);
    }
    if input == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut read = 0;
    // SAFETY: ReadFile writes at most one byte, into `byte`, which lives for the call.
    if unsafe { ReadFile(input, ptr::from_mut(byte), 1, &mut read, ptr::null_mut()) } == 0 {
        // SAFETY: reads this thread's last error, which ReadFile set.
        if unsafe { GetLastError() } == ERROR_BROKEN_PIPE {
            return Ok(false);
        }
        return Err(io::Error::last_os_error());
    }
    Ok(read == 1)
}

/// Writes `bytes`, the private screen's sequences, whole to standard error; no allocation, as a
/// console control handler may call it.
pub(crate) fn write_screen(bytes: &[u8]) -> io::Result<()> {
    let output = standard(STD_ERROR_HANDLE);
    let mut rest = bytes;
    while !rest.is_empty() {
        let length = u32::try_from(rest.len()).unwrap_or(u32::MAX);
        let mut written = 0;
        // SAFETY: WriteFile reads `length` bytes of `rest`, which live for the call.
        if unsafe { WriteFile(output, rest.as_ptr(), length, &mut written, ptr::null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        match usize::try_from(written) {
            Ok(0) | Err(_) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => rest = rest.get(written..).unwrap_or_default(),
        }
    }
    Ok(())
}

/// Asks standard error's console to carry out control sequences, and refuses unless it reads
/// back doing so; the mode found comes back when the screen is left ([`screen_left`]).
pub(crate) fn screen_possible() -> io::Result<()> {
    let output = standard(STD_ERROR_HANDLE);
    let found = mode(output)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "standard error is no console"))?;
    let wanted = found | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    // SAFETY: the console output handle of this process, and a mode.
    let set = unsafe { SetConsoleMode(output, wanted) } != 0;
    if !set || mode(output).is_none_or(|now| now & wanted != wanted) {
        // SAFETY: as above, and the mode read before.
        unsafe { SetConsoleMode(output, found) };
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the console does not carry out control sequences",
        ));
    }
    SCREEN_MODE.store(HELD | u64::from(found), Ordering::Release);
    Ok(())
}

/// Puts back the mode standard error's console had before the private screen.
pub(crate) fn screen_left() {
    let saved = SCREEN_MODE.swap(0, Ordering::AcqRel);
    if let Ok(found) = CONSOLE_MODE::try_from(saved & !HELD)
        && saved & HELD != 0
    {
        // SAFETY: the console output handle of this process, and the mode read before.
        unsafe { SetConsoleMode(standard(STD_ERROR_HANDLE), found) };
    }
}

/// Whether standard output and standard error are one console screen buffer: the same kernel
/// object, as a console can have several buffers. Handles opened apart count as different.
pub(crate) fn output_on_screen() -> bool {
    use windows_sys::Win32::Foundation::CompareObjectHandles;
    let (output, error) = (standard(STD_OUTPUT_HANDLE), standard(STD_ERROR_HANDLE));
    // SAFETY: compares two handles of this process; an invalid one answers false.
    mode(output).is_some()
        && mode(error).is_some()
        && unsafe { CompareObjectHandles(output, error) } != 0
}

/// As [`write_screen`]: a console takes no flow control from a handler's point of view.
pub(crate) fn write_screen_now(bytes: &[u8]) -> io::Result<()> {
    write_screen(bytes)
}

/// Writes `text` whole to standard error's console, as UTF-16 in a buffer that is wiped.
pub(crate) fn write_text(text: &str) -> io::Result<()> {
    let wide = zeroize::Zeroizing::new(text.encode_utf16().collect::<Vec<u16>>());
    write_wide(standard(STD_ERROR_HANDLE), &wide)
}

/// A standard handle of this process, which it keeps open; a missing one is no console.
fn standard(which: STD_HANDLE) -> HANDLE {
    // SAFETY: GetStdHandle takes an integer and returns a handle or an invalid one.
    unsafe { GetStdHandle(which) }
}

/// The mode of the console behind `handle`, or `None` when it is no console.
fn mode(handle: HANDLE) -> Option<CONSOLE_MODE> {
    let mut mode = 0;
    // SAFETY: writes the mode into `mode`, and fails when the handle is no console.
    (unsafe { GetConsoleMode(handle, &mut mode) } != 0).then_some(mode)
}

/// Whether `handle` is a character device, as a console is; a file or pipe is not.
pub(super) fn character_device(handle: HANDLE) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_CHAR, GetFileType};
    // SAFETY: reads the type of a handle of this process; an invalid one answers unknown.
    (unsafe { GetFileType(handle) }) == FILE_TYPE_CHAR
}

/// Writes `wide` whole to the console `output`, again for what a partial write left.
fn write_wide(output: HANDLE, wide: &[u16]) -> io::Result<()> {
    let mut rest = wide;
    while !rest.is_empty() {
        let length = u32::try_from(rest.len()).unwrap_or(u32::MAX);
        let mut written = 0;
        // SAFETY: WriteConsoleW reads `length` units of `rest`, which live for the call.
        if unsafe { WriteConsoleW(output, rest.as_ptr(), length, &mut written, ptr::null()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        match usize::try_from(written) {
            Ok(0) | Err(_) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => rest = rest.get(written..).unwrap_or_default(),
        }
    }
    Ok(())
}
