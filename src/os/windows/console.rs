// long: the hidden console, its handler's slot, the private screen's console and the saved modes, which share their claims and turns.
//! The console of a hidden line on Windows: echo, line editing and, unless kept, Ctrl+C as a
//! signal off, the mode read back, and restored after. Only the standard handles are used; a
//! worker has no console (`DETACHED_PROCESS`), so its parent reads the line. A console control
//! handler can put the mode back ([`restore_on_signal`]). Also standard input read a byte at a
//! time, and the private screen's sequences on standard error.
#![allow(
    unsafe_code,
    reason = "the console and file calls of Windows are foreign functions"
)]

use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::ManuallyDrop;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_OPERATION_ABORTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR,
    SetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT,
    ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
    FlushConsoleInputBuffer, GetConsoleMode, GetNumberOfConsoleInputEvents, GetStdHandle,
    INPUT_RECORD, KEY_EVENT, KEY_EVENT_RECORD, LEFT_CTRL_PRESSED, PeekConsoleInputW,
    RIGHT_CTRL_PRESSED, ReadConsoleInputW, ReadConsoleW, SHIFT_PRESSED, STD_ERROR_HANDLE,
    STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleMode, WriteConsoleW,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use crate::input::CtrlC;
use crate::os::claim::Claim;

/// What a hidden line switches off: echo, the console's own line editing, and Ctrl+C as a
/// signal, so that every way out of the reading restores the mode. A reading that leaves Ctrl+C
/// a signal keeps the processed input on.
const SWITCHED_OFF: CONSOLE_MODE = ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT;

/// The bit that marks a mode kept in [`SAVED`] or [`SCREEN_MODE`], above the mode's 32 bits.
const HELD: u64 = 1 << 32;

/// Where a claim's lease lies in [`SAVED`], above [`HELD`].
const LEASE_SHIFT: u32 = 33;

/// The input mode a console handler puts back ([`restore_on_signal`]), of the hidden console
/// that claimed it, kept before the switch, with [`HELD`] and the claim's lease in one word, so
/// that a handler reads a claim and its lease together; 0 for none.
static SAVED: AtomicU64 = AtomicU64::new(0);

/// The claims counted, each a lease of its own.
static LEASES: AtomicU64 = AtomicU64::new(0);

/// The lease a console handler took up the restore of, at which every reading of that claim ends,
/// marked before the handler waits for its turn; and the lease whose flush went through. A late
/// handler's never matches a newer claim's.
static CANCELLED: AtomicU64 = AtomicU64::new(0);
static FLUSHED: AtomicU64 = AtomicU64::new(0);

/// The claim's own copy of its console input handle, which a console handler restores through:
/// never a standard handle looked up again, which may name another console by then.
static SAVED_INPUT: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(ptr::null_mut());

/// Whether a hidden reading has the console switched now: a second would take the first's mode
/// for the one to restore, and leave the echo off after both. A process has one console.
static CLAIM: Claim = Claim::new();

/// The mode of the private screen's console buffer before it asked for control sequences.
static SCREEN_MODE: AtomicU64 = AtomicU64::new(0);

/// The input's claim and release, a console handler's restore, and a look at the input that takes
/// a record out, take turns: a handler never flushes between a look and its read, and a late one
/// never puts its mode back over a newer claim's.
static TURN: Mutex<()> = Mutex::new(());

/// The private screen's own handle of the console buffer it was entered on, a copy of standard
/// error's; null while no session holds one.
static SCREEN_OUTPUT: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(ptr::null_mut());

/// The session [`SCREEN_OUTPUT`] and [`SCREEN_MODE`] were opened for, 0 for none: only that
/// session puts the mode back and closes the handle.
static SCREEN_OWNER: AtomicUsize = AtomicUsize::new(0);

/// Whether anything of the session may be on its console. Until then there is nothing to clear, and
/// a clearing would take what the main screen shows.
static SCREEN_SHOWN: AtomicBool = AtomicBool::new(false);

/// The private screen's opening, writes, mode and closing take turns.
static SCREEN_TURN: Mutex<()> = Mutex::new(());

/// The turn of `lock`, whatever a panic left in it.
fn turn_of(lock: &Mutex<()>) -> MutexGuard<'_, ()> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The turn of `lock` within a moment, for a handler, which waits no longer: `None` past it.
fn turn_soon(lock: &Mutex<()>) -> Option<MutexGuard<'_, ()>> {
    turn_by(lock, Instant::now() + Duration::from_millis(50))
}

/// The turn of `lock` by `deadline`, or `None` past it, a free turn included, and a turn taken
/// just as it passed: the work it would let begin is late.
fn turn_by(lock: &Mutex<()>, deadline: Instant) -> Option<MutexGuard<'_, ()>> {
    while Instant::now() < deadline {
        let turn = match lock.try_lock() {
            Ok(turn) => turn,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                std::thread::yield_now();
                continue;
            }
        };
        return (Instant::now() < deadline).then_some(turn);
    }
    None
}

/// How many UTF-16 units of a text go to the console at a time.
const UNITS_AT_A_TIME: usize = 256;

/// Writes `text` whole to the console buffer `output` as UTF-16, [`UNITS_AT_A_TIME`] units at a
/// time, through a buffer on the caller's stack that is wiped after: in [`crate::strict`] work
/// that stack is the protected one, which has every guarantee the work requires, and no copy of
/// the text goes to the heap. A part never ends between the two halves of a surrogate pair.
fn write_text(output: HANDLE, text: &str) -> io::Result<()> {
    in_parts(text, |part| write_wide(output, part))
}

/// Gives `text` to `write` as UTF-16, [`UNITS_AT_A_TIME`] units at a time, from the wiped buffer
/// on the caller's stack that [`write_text`] names; the first error ends it.
fn in_parts(text: &str, mut write: impl FnMut(&[u16]) -> io::Result<()>) -> io::Result<()> {
    let mut units = zeroize::Zeroizing::new([0_u16; UNITS_AT_A_TIME]);
    let mut encoded = text.encode_utf16();
    let mut held = None;
    loop {
        let mut filled = 0;
        for unit in held.take().into_iter().chain(encoded.by_ref()) {
            if let Some(slot) = units.get_mut(filled) {
                *slot = unit;
                filled += 1;
            }
            if filled == UNITS_AT_A_TIME {
                break;
            }
        }
        if filled == 0 {
            return Ok(());
        }
        // A high surrogate at a full part's end waits for its low half, which comes next.
        let last = units.get(filled - 1).copied().unwrap_or_default();
        if filled == UNITS_AT_A_TIME && (0xD800..0xDC00).contains(&last) {
            held = Some(last);
            filled -= 1;
        }
        write(units.get(..filled).unwrap_or_default())?;
    }
}

/// A console that shows nothing typed on it until [`HiddenTerminal::restore`] or the drop. Its
/// handles are its own copies, taken once and checked, closed after the restore: standard handles
/// that another thread changes or closes meanwhile move neither the reading nor its restore.
pub(crate) struct HiddenTerminal {
    input: OwnedHandle,
    /// Where the prompt may go: standard error, then standard output, those that are character
    /// devices, as a console is; never a file or pipe they were redirected to. One that refuses
    /// the console write is passed over: a handle without write access, or a device such as NUL
    /// that is no console. A console output needs no read access, so no mode is read here.
    outputs: Vec<OwnedHandle>,
    original: CONSOLE_MODE,
    restored: bool,
    /// Whether the switch read back, after which input is dropped on the way out too.
    switched: bool,
    /// A Ctrl+C that the opening's flush dropped, typed once the switch had made it a key: it
    /// comes first, as the person meant to cancel.
    ctrl_c_kept: bool,
    /// The lease of the mode a console handler puts back, where it holds it.
    lease: Option<u64>,
}

impl HiddenTerminal {
    /// The console of standard input, switched, and refused unless the switch reads back: echo
    /// and line editing off, Ctrl+C a key or, for `CtrlC::Signal`, the console's signal. Keys
    /// that type no character, such as the arrows, come as escape sequences where the console
    /// takes virtual-terminal input, as on Windows 10 from 1607. The console's waiting input is
    /// flushed whole, so a bound on what is dropped (`_dropped`) is Unix's alone.
    pub(crate) fn open(ctrl_c: CtrlC, _dropped: usize) -> io::Result<Self> {
        // A console's screen buffer has a mode too, whose bits mean other things there.
        let owned = owned_handle(standard(STD_INPUT_HANDLE))
            .ok()
            .filter(|owned| input_buffer(owned.as_raw_handle()))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "standard input is no console")
            })?;
        let input = owned.as_raw_handle();
        let (off, on) = match ctrl_c {
            CtrlC::Key => (SWITCHED_OFF, 0),
            CtrlC::Signal => (
                SWITCHED_OFF & !ENABLE_PROCESSED_INPUT,
                ENABLE_PROCESSED_INPUT,
            ),
        };
        // The console is claimed before its mode is read: another reading's hidden mode is no
        // mode to put back.
        if !CLAIM.take() {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "a hidden reading, a hidden echo or a restore has the console; nothing was read",
            ));
        }
        let Some(original) = mode(input) else {
            CLAIM.give_up();
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "standard input is no console",
            ));
        };
        // From the moment before the switch a console handler can put the mode back, under a
        // lease of the claim's own, which no earlier handler's mark names.
        let turn = turn_of(&TURN);
        let claimed = next_lease(&LEASES)
            .ok_or_else(|| {
                io::Error::other(
                    "the console's claims of this process are used up; nothing was read",
                )
            })
            .and_then(|lease| {
                SAVED
                    .compare_exchange(
                        0,
                        lease << LEASE_SHIFT | HELD | u64::from(original),
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    )
                    .map(|_| lease)
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::ResourceBusy,
                            "the console's restore is held by another claim; nothing was read",
                        )
                    })
            })
            // No switch that a console handler could not put back: the claim needs its lease and
            // a copy of the input handle of its own, else it is given up and nothing changes.
            .and_then(|lease| match duplicate(input) {
                Ok(copy) => Ok((lease, copy)),
                Err(error) => {
                    SAVED.store(0, Ordering::Release);
                    Err(error)
                }
            });
        let (lease, copy) = match claimed {
            Ok(claimed) => claimed,
            Err(error) => {
                drop(turn);
                CLAIM.give_up();
                return Err(error);
            }
        };
        let old = SAVED_INPUT.swap(copy, Ordering::AcqRel);
        if !old.is_null() {
            // SAFETY: a copy an earlier claim made, which nothing else holds.
            unsafe { CloseHandle(old) };
        }
        drop(turn);
        let lease = Some(lease);
        let mut console = Self {
            input: owned,
            outputs: [STD_ERROR_HANDLE, STD_OUTPUT_HANDLE]
                .into_iter()
                .filter_map(|which| owned_handle(standard(which)).ok())
                .filter(|copy| character_device(copy.as_raw_handle()))
                .collect(),
            original,
            restored: false,
            switched: false,
            ctrl_c_kept: false,
            lease,
        };
        // Looked at once the claim is up, which a panic hook that seals later finds and puts back.
        if crate::screen::sealed() {
            return Err(crate::screen::ending());
        }
        let hidden = (original & !off) | on;
        // A console handler that put the mode back meanwhile ended the reading before it began.
        let handled = || cancelled(lease);
        // The switch, its read-back and the first flush in the turn a handler's restore takes:
        // that restore comes before them all or after, so that keys typed after it stay.
        let turn = turn_of(&TURN);
        let switched = (|| {
            // A handler that put the mode back since the claim, its turn already taken, leaves
            // nothing to switch: the mode it put back stays.
            if handled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            // SAFETY: the console input handle of this process, and a mode; a console older than
            // virtual-terminal input refuses that bit, and gets the mode without it.
            let set = unsafe {
                SetConsoleMode(input, hidden | ENABLE_VIRTUAL_TERMINAL_INPUT) != 0
                    || SetConsoleMode(input, hidden) != 0
            };
            if !set {
                return Err(io::Error::last_os_error());
            }
            if mode(input).is_none_or(|now| now & off != 0 || now & on != on) {
                if handled() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                return Err(io::Error::other(
                    "the console did not turn its echo off; nothing was read",
                ));
            }
            console.switched = true;
            // The keys waiting now, which the console may have shown, or that another program
            // put in, are no part of the line: a console that cannot drop them is refused. A
            // Ctrl+C among them is looked for first.
            console.ctrl_c_kept = ctrl_c_waiting(input);
            // SAFETY: the console input handle of this process.
            if unsafe { FlushConsoleInputBuffer(input) } == 0 {
                let error = io::Error::last_os_error();
                return Err(io::Error::new(
                    error.kind(),
                    format!("the input waiting before the reading could not be dropped: {error}"),
                ));
            }
            Ok(())
        })();
        // Out of the turn before any way out: the drop's restore takes it again.
        drop(turn);
        switched?;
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
        while let Some(output) = self.outputs.first() {
            match write_text(output.as_raw_handle(), text) {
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
        let lease = self.lease;
        if self.ctrl_c_kept && !cancelled(lease) {
            self.ctrl_c_kept = false;
            return Ok(Some(CTRL_C));
        }
        crate::input::utf16_char(|unit| {
            loop {
                if cancelled(lease) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                match console_unit(self.input.as_raw_handle(), unit) {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                        if first && interruptible {
                            return Err(error);
                        }
                    }
                    // A key that came after a console handler put the mode back is no key here.
                    _ if cancelled(lease) => {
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

    /// Whether a key that types a character waits, or comes within `wait`; other input, such as
    /// a key let go or the window resized, is read and dropped on the way, 64 records at a time
    /// between looks at the time and at a console handler's restore. The records waiting when it
    /// is called are all looked at, whatever the time, so that a key typed already is found with
    /// no time to wait, and with no time none that comes after is; once a time given is up, so are
    /// those waiting then.
    pub(crate) fn key_within(&mut self, wait: Duration) -> io::Result<bool> {
        let lease = self.lease;
        if self.ctrl_c_kept && !cancelled(lease) {
            return Ok(true);
        }
        let input = self.input.as_raw_handle();
        looks_within(
            wait,
            || records_waiting(input),
            || cancelled(lease),
            |budget| self.key_waiting(budget),
            |slice| {
                // SAFETY: waits on the console input handle of this process.
                match unsafe { WaitForSingleObject(input, whole_milliseconds(slice)) } {
                    WAIT_OBJECT_0 | WAIT_TIMEOUT => Ok(()),
                    _ => Err(io::Error::last_os_error()),
                }
            },
        )
    }

    /// Whether the first input waiting is a key that types a character, input before it that
    /// types none read and dropped: `Some(false)` with nothing waiting, `None` with `budget`
    /// records dropped and more to look at. A record is taken out only in its turn, so that no
    /// handler's flush comes between the look and the read, which would then wait; another reader
    /// of the console's input, outside this process's turns, can still empty the queue between
    /// them, so the reading must be the console's only reader. Each record is wiped after.
    fn key_waiting(&mut self, budget: usize) -> io::Result<Option<bool>> {
        let input = self.input.as_raw_handle();
        for _ in 0..budget {
            let _turn = turn_of(&TURN);
            // A handler that restored the console before this turn took its queue with it.
            if cancelled(self.lease) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let mut record = Record::new();
            let mut count = 0;
            // SAFETY: room for one record, which lives for the call.
            if unsafe { PeekConsoleInputW(input, &raw mut record.0, 1, &mut count) } == 0 {
                return Err(io::Error::last_os_error());
            }
            if count == 0 {
                return Ok(Some(false));
            }
            if u32::from(record.0.EventType) == KEY_EVENT {
                // SAFETY: a key event's record holds a key event, read in place rather than copied.
                if types_a_character(unsafe { &record.0.Event.KeyEvent }) {
                    return Ok(Some(true));
                }
            }
            // SAFETY: as above: takes the record just looked at out of the queue.
            if unsafe { ReadConsoleInputW(input, &raw mut record.0, 1, &mut count) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(None)
    }

    /// Puts back the mode it found, once, and gives up the mode a console handler puts back.
    /// What was typed after Enter, such as the rest of a pasted text, goes just before the
    /// console echoes again: a key typed between the flush and the change of mode goes to the
    /// next reader.
    pub(crate) fn restore(&mut self) -> io::Result<()> {
        if std::mem::replace(&mut self.restored, true) {
            return Ok(());
        }
        // In the turn a console handler's restore takes: its flush, and the keys typed after it,
        // which stay for the next reader, are seen whole or not at all.
        let turn = turn_of(&TURN);
        let restored = self.put_back();
        if self.lease.take().is_some() {
            SAVED.store(0, Ordering::Release);
            let copy = SAVED_INPUT.swap(ptr::null_mut(), Ordering::AcqRel);
            if !copy.is_null() {
                // SAFETY: the copy this claim made, which nothing else holds.
                unsafe { CloseHandle(copy) };
            }
        }
        drop(turn);
        CLAIM.give_up();
        restored
    }

    fn put_back(&mut self) -> io::Result<()> {
        let input = self.input.as_raw_handle();
        // After a console handler's restore the keys typed since, which the console showed, stay
        // for the next reader, as on Unix, where its own flush went through.
        let handled = self
            .lease
            .is_some_and(|lease| FLUSHED.load(Ordering::Acquire) == lease);
        // SAFETY: the console input handle of this process.
        let flushed = !self.switched || handled || unsafe { FlushConsoleInputBuffer(input) } != 0;
        // SAFETY: as above, and the mode read before the switch.
        if unsafe { SetConsoleMode(input, self.original) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if mode(input) != Some(self.original) {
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

/// The next claim's lease from `counter`: 31 bits, never 0 and never given twice; none once they
/// are used up, as a handler's mark only grows and a lease that wrapped would miss it.
fn next_lease(counter: &AtomicU64) -> Option<u64> {
    counter
        .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
            count.checked_add(1).filter(|&next| next < 1 << 31)
        })
        .ok()
        .map(|count| count + 1)
}

/// Whether a console handler took up the restore of the claim `lease`, where there is one.
fn cancelled(lease: Option<u64>) -> bool {
    lease.is_some_and(|lease| CANCELLED.load(Ordering::Acquire) == lease)
}

/// Nothing to wait for on Windows: a console handler restores in the console's turn, which the
/// panic hook's own restore takes after it.
pub(crate) const fn handlers_done(_deadline: Instant) {}

/// The panic hook's last pass, once the program's own hook has run: the mode of a claim still
/// held put back once more, whatever handler put it back before, in the console's turn by
/// 50 ms; the keys typed meanwhile dropped where it was hidden again, kept where it was back. A
/// reading still switching may hide it again after: a best effort. Whether the mode reads back, or
/// none was switched.
pub(crate) fn restore_input_finally() -> bool {
    let saved = SAVED.load(Ordering::Acquire);
    if saved & HELD == 0 {
        return true;
    }
    CANCELLED.fetch_max(saved >> LEASE_SHIFT, Ordering::AcqRel);
    let Some(_turn) = turn_soon(&TURN) else {
        return false;
    };
    // Another claim's by now, or none: the one looked at put its mode back itself.
    if SAVED.load(Ordering::Acquire) != saved {
        return true;
    }
    let input = SAVED_INPUT.load(Ordering::Acquire);
    let Ok(original) = CONSOLE_MODE::try_from(saved & u64::from(u32::MAX)) else {
        return false;
    };
    if input.is_null() || mode(input) == Some(original) {
        return !input.is_null();
    }
    // SAFETY: the claim's own copy of its console input handle, and the mode read before the
    // switch.
    unsafe {
        FlushConsoleInputBuffer(input);
        SetConsoleMode(input, original);
    }
    mode(input) == Some(original)
}

/// Puts back the input mode that a hidden console changed, if one has it changed, from a console
/// control handler, which runs in a thread of its own; the keys waiting are dropped first. The
/// claim's readings end from the start, even where the handler's turn does not come.
pub(crate) fn restore_on_signal() {
    let saved = SAVED.load(Ordering::Acquire);
    if saved & HELD == 0 {
        return;
    }
    let lease = saved >> LEASE_SHIFT;
    // Leases only grow: a late handler's older one leaves a newer claim's mark as it is.
    CANCELLED.fetch_max(lease, Ordering::AcqRel);
    let Some(_turn) = turn_soon(&TURN) else {
        return;
    };
    // The claim looked at may be gone by now, or another's.
    let input = SAVED_INPUT.load(Ordering::Acquire);
    let Ok(original) = CONSOLE_MODE::try_from(saved & u64::from(u32::MAX)) else {
        return;
    };
    if SAVED.load(Ordering::Acquire) != saved || input.is_null() {
        return;
    }
    // Put back once: keys typed after that are the next reader's, not to be dropped.
    if FLUSHED.load(Ordering::Acquire) == lease {
        return;
    }
    // SAFETY: the claim's own copy of its console input handle, and the mode read before the
    // switch.
    let flushed = unsafe { FlushConsoleInputBuffer(input) != 0 };
    // SAFETY: as above.
    let back = unsafe { SetConsoleMode(input, original) != 0 } && mode(input) == Some(original);
    // Marked only once the mode is back too: the reading's own restore then skips its flush.
    if flushed && back {
        FLUSHED.store(lease, Ordering::Release);
    }
}

/// Ctrl+C as a key, as the console hands it over without its own handling of it.
const CTRL_C: char = '\u{3}';

/// The most records the opening looks at for a Ctrl+C before it drops them all.
const RECORDS_LOOKED_AT: u32 = 1 << 16;

/// How many input records the opening looks at a time.
const RECORDS_AT_A_TIME: u32 = 64;

/// Whether a key press of Ctrl+C waits among the console's first [`RECORDS_LOOKED_AT`] input
/// records. They are looked at [`RECORDS_AT_A_TIME`] at a time in a buffer on the caller's stack,
/// as [`write_text`] writes, and then taken out, as the opening drops them all after; the buffer
/// is wiped as it goes, as the other records may be a secret typed ahead. Records taken out only
/// as they were looked at, as `key_waiting` takes them, so the reading must be the console's
/// only reader.
fn ctrl_c_waiting(input: HANDLE) -> bool {
    let mut records: [Record; RECORDS_AT_A_TIME as usize] = std::array::from_fn(|_| Record::new());
    let mut seen = false;
    let mut looked_at = 0_u32;
    while looked_at < RECORDS_LOOKED_AT {
        let count = match records_waiting(input) {
            Err(_) | Ok(0) => break,
            Ok(count) => count,
        };
        let asked = count
            .min(RECORDS_AT_A_TIME)
            .min(RECORDS_LOOKED_AT - looked_at);
        let mut read = 0;
        // SAFETY: room for `asked` records, at most RECORDS_AT_A_TIME, a `Record` being an
        // INPUT_RECORD alone, which live for the call.
        let looked =
            unsafe { PeekConsoleInputW(input, records.as_mut_ptr().cast(), asked, &mut read) } != 0;
        if !looked || read == 0 || read > asked {
            break;
        }
        let ctrl_c = records
            .iter()
            .take(usize::try_from(read).unwrap_or(0))
            .fold(false, |seen, record| {
                // SAFETY: a key event's record holds a key event, read in place; its character,
                // as UTF-16, is a plain unit.
                let ctrl_c = u32::from(record.0.EventType) == KEY_EVENT
                    && unsafe {
                        let key = &record.0.Event.KeyEvent;
                        key.bKeyDown != 0 && key.uChar.UnicodeChar == CTRL_C as u16
                    };
                seen | ctrl_c
            });
        seen |= ctrl_c;
        let mut taken = 0;
        // SAFETY: as above: takes out the `read` records just looked at, the first ones still.
        let took =
            unsafe { ReadConsoleInputW(input, records.as_mut_ptr().cast(), read, &mut taken) } != 0;
        if !took || taken != read {
            break;
        }
        looked_at += read;
    }
    seen
}

/// The Shift key, `VK_SHIFT` of winuser.h.
const VK_SHIFT: u16 = 0x10;
/// The Alt key, `VK_MENU` of winuser.h; Ctrl lies between the two.
const VK_MENU: u16 = 0x12;

/// Whether a key event types a character: a key pressed that has one or stands for U+0000, or the
/// release of Alt, which brings the character whose code was typed on the numeric keypad while Alt
/// was held.
fn types_a_character(key: &KEY_EVENT_RECORD) -> bool {
    let pressed = key.bKeyDown != 0;
    // SAFETY: the character of a key event, as UTF-16, is a plain unit, compared where it lies.
    if unsafe { key.uChar.UnicodeChar != 0 } {
        pressed || key.wVirtualKeyCode == VK_MENU
    } else {
        pressed && stands_for_nul(key)
    }
}

/// Whether the press `key`, which has no character, stands for U+0000. So the console host queues
/// Ctrl+Space and Ctrl+@ where it takes virtual-terminal input: as the key that types U+0000 on the
/// keyboard's layout, with the scan code 0, which no key of a keyboard has. A reading gets it only
/// with the very Shift, Ctrl and Alt of that layout, which an older host does not always put there,
/// and would wait for the next key where this told it of one it does not get. The layout is
/// user32.dll's to tell, which is not loaded for this, so the one of the US layout counts, with
/// Ctrl and Shift.
fn stands_for_nul(key: &KEY_EVENT_RECORD) -> bool {
    let held = |keys| key.dwControlKeyState & keys != 0;
    key.wVirtualScanCode == 0
        && !(VK_SHIFT..=VK_MENU).contains(&key.wVirtualKeyCode)
        && held(SHIFT_PRESSED)
        && held(LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)
}

/// The time of one wait for input as Windows takes it: no more than `slice` is asked for. The wait
/// can still end a tick of the system's timer later. A last part under a millisecond is no wait at
/// all, and the looks that follow each other then end with it.
fn whole_milliseconds(slice: Duration) -> u32 {
    u32::try_from(slice.as_millis()).unwrap_or(100)
}

/// The looks of [`HiddenTerminal::key_within`], with the console's calls given: `count` tells how
/// many records wait now, `cancelled` a console handler's restore, `look` looks at as many records
/// as it is given at most, as `key_waiting` does, and `wait_for_input` waits up to the time it is
/// given. The records waiting at the call are looked at first, by their number, whatever the time;
/// with no time to wait that is all. Else each wait is followed by a look, and the time's end by
/// one at what waits then, by its number again: a key that came in time is among it, also where
/// this thread was held up.
fn looks_within(
    wait: Duration,
    mut count: impl FnMut() -> io::Result<u32>,
    cancelled: impl Fn() -> bool,
    mut look: impl FnMut(usize) -> io::Result<Option<bool>>,
    mut wait_for_input: impl FnMut(Duration) -> io::Result<()>,
) -> io::Result<bool> {
    const AT_A_TIME: usize = 64;
    let deadline = Instant::now().checked_add(wait);
    let mut look_at_waiting = |look: &mut dyn FnMut(usize) -> io::Result<Option<bool>>| {
        let mut waiting = usize::try_from(count()?).unwrap_or(usize::MAX);
        while waiting > 0 {
            if cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let records = waiting.min(AT_A_TIME);
            match look(records)? {
                Some(found) => return Ok(found),
                None => waiting -= records,
            }
        }
        Ok(false)
    };
    if look_at_waiting(&mut look)? {
        return Ok(true);
    }
    loop {
        if cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if wait.is_zero() {
            return Ok(false);
        }
        let left = deadline.map_or(wait, |end| end.saturating_duration_since(Instant::now()));
        if left.is_zero() {
            return look_at_waiting(&mut look);
        }
        // Waits of 100 ms at most, so that a restore by a console handler ends the wait soon.
        wait_for_input(left.min(Duration::from_millis(100)))?;
        if look(AT_A_TIME)? == Some(true) {
            return Ok(true);
        }
    }
}

/// Reads one UTF-16 unit of the console `input` into `unit`; `false` when it gave none, and
/// `Interrupted` where a Ctrl+C or Ctrl+Break ended the read.
pub(super) fn console_unit(input: HANDLE, unit: &mut u16) -> io::Result<bool> {
    gives_a_unit(|read| {
        // SAFETY: ReadConsoleW writes at most one unit, into `unit`, which lives for the call.
        unsafe { ReadConsoleW(input, ptr::from_mut(unit).cast(), 1, read, ptr::null()) }
    })
}

/// Whether `read_console`, a call of ReadConsoleW for one unit, gave it, as [`console_unit`] tells;
/// the call answers as ReadConsoleW does and writes how many units it read.
fn gives_a_unit(read_console: impl FnOnce(&mut u32) -> i32) -> io::Result<bool> {
    let mut read = 0;
    // A call that succeeds leaves the error of an earlier one, such as a read ended by Ctrl+C.
    // SAFETY: sets this thread's last error alone.
    unsafe { SetLastError(NO_ERROR) };
    if read_console(&mut read) == 0 {
        return Err(io::Error::last_os_error());
    }
    // A read that a signal of the console ends gives nothing and this error.
    // SAFETY: reads this thread's last error, which only ReadConsoleW can have set since.
    if read == 0 && unsafe { GetLastError() } == ERROR_OPERATION_ABORTED {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(read == 1)
}

/// How many input records wait in the console's queue.
fn records_waiting(input: HANDLE) -> io::Result<u32> {
    let mut count = 0;
    // SAFETY: writes the number of records waiting into a local.
    if unsafe { GetNumberOfConsoleInputEvents(input, &mut count) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(count)
}

/// An input record whose bytes are wiped when it goes: the next key looked at is a secret's.
#[repr(transparent)]
struct Record(INPUT_RECORD);

impl Record {
    fn new() -> Self {
        // SAFETY: an all-zero INPUT_RECORD is valid.
        Self(unsafe { std::mem::zeroed() })
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        // SAFETY: the record's own bytes, which nothing else refers to as it goes; its padding is
        // wiped without being taken for bytes that were written.
        unsafe {
            crate::os::wipe_unwritten(
                (&raw mut self.0).cast(),
                std::mem::size_of::<INPUT_RECORD>(),
            );
        }
    }
}

/// Runs `work` and puts the thread's last error back as it was, as the Unix side keeps `errno`.
pub(crate) fn keeping_errno(work: impl FnOnce()) {
    // SAFETY: reads this thread's last error.
    let before = unsafe { GetLastError() };
    work();
    // SAFETY: sets this thread's last error.
    unsafe { SetLastError(before) };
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

/// Standard input a byte at a time through a copy of its handle that the reader owns
/// ([`owned_copy`]), taken once: the copy is what is checked to be no console and no terminal of
/// MSYS or Cygwin, and what is read. `false` at the end of the input, when there is none and when
/// the writer of a pipe has closed it.
pub(crate) fn input_bytes() -> io::Result<impl FnMut(&mut u8) -> io::Result<bool>> {
    use std::os::windows::io::AsRawHandle;
    let input = standard(STD_INPUT_HANDLE);
    if input == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let input = if input.is_null() {
        None
    } else {
        Some(owned_copy(input)?)
    };
    if input.as_ref().is_some_and(|copy| {
        mode(copy.as_raw_handle()).is_some() || msys_terminal(copy.as_raw_handle())
    }) {
        return Err(crate::os::input_is_a_terminal());
    }
    // std reads a closed pipe as its end.
    Ok(move |byte: &mut u8| match &input {
        None => Ok(false),
        Some(input) => Ok(Read::read(&mut &*input, std::slice::from_mut(byte))? == 1),
    })
}

/// A copy of `handle` that this process owns, as a file that closes it: `DuplicateHandle` fails on
/// a value that names no handle. std reads and writes it with `NtReadFile` and `NtWriteFile`, waits
/// on the handle where the call is pending, as `ReadFile` and `WriteFile` do, and ends the process
/// where its own operation is still pending after that wait, rather than return while the kernel
/// may still write the status block on its stack.
pub(super) fn owned_copy(handle: HANDLE) -> io::Result<File> {
    let copy = duplicate(handle)?;
    // SAFETY: a handle this call made, which nothing else holds; the file closes it.
    Ok(unsafe { File::from_raw_handle(copy) })
}

/// A copy of `handle` that this process owns and closes; fails where it names nothing.
fn owned_handle(handle: HANDLE) -> io::Result<OwnedHandle> {
    let copy = duplicate(handle)?;
    // SAFETY: a handle this call made, which nothing else holds.
    Ok(unsafe { OwnedHandle::from_raw_handle(copy) })
}

/// A new handle of this process for what `handle` names; fails where it names nothing, as for a
/// standard handle that is null or `INVALID_HANDLE_VALUE`, which `DuplicateHandle` would take for
/// the process itself.
fn duplicate(handle: HANDLE) -> io::Result<HANDLE> {
    use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no such standard handle",
        ));
    }
    let mut copy = ptr::null_mut();
    // SAFETY: copies a handle value of this process into this process, written into `copy`; a
    // value that names no handle fails.
    let copied = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle,
            GetCurrentProcess(),
            &raw mut copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    } != 0;
    if copied {
        Ok(copy)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The session's own handle, as a file that is never closed, written through std as
/// [`owned_copy`] says.
///
/// # Safety
///
/// `handle` stays open while the file is used.
unsafe fn borrowed(handle: HANDLE) -> ManuallyDrop<File> {
    // SAFETY: the caller keeps the handle open, and `ManuallyDrop` never closes it.
    ManuallyDrop::new(unsafe { File::from_raw_handle(handle) })
}

/// Nothing to prepare on Windows: a copy of standard error's console handle is made at each entry.
#[expect(
    clippy::unnecessary_wraps,
    reason = "Unix opens a descriptor here, which can fail"
)]
pub(crate) const fn screen_prepare() -> io::Result<Option<i32>> {
    Ok(None)
}

/// Opens the handle the session `id` writes to, in the turn of the writes: a copy of standard
/// error's console buffer handle, taken first, and that copy checked, asked to carry out control
/// sequences and refused unless it reads back doing so. The mode found comes back when the screen
/// is left ([`screen_mode_back`]).
pub(crate) fn screen_open(id: usize) -> io::Result<()> {
    let _turn = turn_of(&SCREEN_TURN);
    let copy = duplicate(standard(STD_ERROR_HANDLE))?;
    // A console's input handle has a mode too, whose bits mean other things there, such as echo.
    let Some(found) = mode(copy).filter(|_| screen_buffer(copy)) else {
        // SAFETY: the copy just made, closed once.
        unsafe { CloseHandle(copy) };
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "standard error is no console screen buffer",
        ));
    };
    let wanted = found | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    // SAFETY: the copy just made, and a mode.
    let set = unsafe { SetConsoleMode(copy, wanted) } != 0;
    if !set || mode(copy).is_none_or(|now| now & wanted != wanted) {
        // SAFETY: as above, the mode read before, and the copy closed once.
        unsafe {
            SetConsoleMode(copy, found);
            CloseHandle(copy);
        }
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the console does not carry out control sequences",
        ));
    }
    SCREEN_MODE.store(HELD | u64::from(found), Ordering::Release);
    SCREEN_OWNER.store(id, Ordering::Release);
    SCREEN_SHOWN.store(false, Ordering::Release);
    let old = SCREEN_OUTPUT.swap(copy, Ordering::AcqRel);
    if !old.is_null() {
        // SAFETY: a copy this module made, which nothing else holds.
        unsafe { CloseHandle(old) };
    }
    Ok(())
}

/// Writes `bytes` whole to the session's console buffer while `session` holds, which is asked in
/// the turn of the writes. A console paused with the Pause key, or selecting text, holds the write
/// until it goes on: by a `deadline`, the write goes from a thread of its own, which takes the turn
/// itself, and one not over by then is `TimedOut`, tried but not confirmed.
pub(crate) fn screen_write(
    bytes: &'static [u8],
    session: impl Fn() -> io::Result<()> + Send + 'static,
    cleared: Option<Box<dyn FnOnce() + Send>>,
    deadline: Option<Instant>,
) -> io::Result<()> {
    let Some(deadline) = deadline else {
        let _turn = turn_of(&SCREEN_TURN);
        return write_in_turn(bytes, &session, cleared);
    };
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let (sender, answer) = std::sync::mpsc::sync_channel(1);
    // The thread that makes the write records its success itself, in the turn, even after the
    // caller gave up waiting for it.
    std::thread::Builder::new().spawn(move || {
        let result = turn_by(&SCREEN_TURN, deadline).map_or_else(
            || Err(io::ErrorKind::TimedOut.into()),
            |_turn| write_in_turn(bytes, &session, cleared),
        );
        let _ = sender.send(result);
    })?;
    answer
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the console has not taken the write by the deadline",
            ))
        })
}

/// Writes `bytes` to the session's console buffer where `session` holds, in the caller's turn,
/// and runs `cleared`, which a clearing has, there once they went out, or at once where nothing was
/// shown that they would clear. The switch comes before every text, so that this is where a session
/// begins to show anything: from just before the write, as one that fails does not tell how much of
/// it went out.
fn write_in_turn(
    bytes: &[u8],
    session: &impl Fn() -> io::Result<()>,
    cleared: Option<Box<dyn FnOnce() + Send>>,
) -> io::Result<()> {
    session()?;
    if cleared.is_none() || SCREEN_SHOWN.load(Ordering::Acquire) {
        SCREEN_SHOWN.store(true, Ordering::Release);
        write_bytes(SCREEN_OUTPUT.load(Ordering::Acquire), bytes)?;
    }
    cleared.into_iter().for_each(|cleared| cleared());
    Ok(())
}

/// Writes `text` whole to the session's console buffer, as UTF-16 through a buffer on the
/// caller's stack that is wiped ([`write_text`]).
pub(crate) fn screen_text(text: &str, session: impl Fn() -> io::Result<()>) -> io::Result<()> {
    let _turn = turn_of(&SCREEN_TURN);
    session()?;
    let output = SCREEN_OUTPUT.load(Ordering::Acquire);
    if output.is_null() {
        return Err(io::ErrorKind::NotConnected.into());
    }
    write_text(output, text)
}

/// Puts back the mode of the session `id`'s console buffer, in the turn of the writes, which is
/// waited for until `deadline` where one is given, and whether it reads back so; nothing to put
/// back where the mode held is another session's or none.
pub(crate) fn screen_mode_back(id: usize, deadline: Option<Instant>) -> bool {
    let turn = match deadline {
        None => Some(turn_of(&SCREEN_TURN)),
        Some(deadline) => turn_by(&SCREEN_TURN, deadline),
    };
    turn.is_some() && (SCREEN_OWNER.load(Ordering::Acquire) != id || mode_back())
}

/// Puts back the mode the console buffer had, in the caller's turn, and whether it reads back so:
/// the saved mode is let go only then, so that a refusal can be tried again.
fn mode_back() -> bool {
    let saved = SCREEN_MODE.load(Ordering::Acquire);
    if saved & HELD == 0 {
        return true;
    }
    let output = SCREEN_OUTPUT.load(Ordering::Acquire);
    let Ok(found) = CONSOLE_MODE::try_from(saved & !HELD) else {
        return false;
    };
    // SAFETY: the session's copy of the console handle, and the mode read before.
    let back = !output.is_null()
        && unsafe { SetConsoleMode(output, found) } != 0
        && mode(output) == Some(found);
    if back {
        SCREEN_MODE.store(0, Ordering::Release);
    }
    back
}

/// The number under which the inventory lists the handle the session `id` writes to; `None` where
/// it is not up.
pub(crate) fn screen_channel(id: usize) -> Option<i32> {
    let output = SCREEN_OUTPUT.load(Ordering::Acquire);
    (SCREEN_OWNER.load(Ordering::Acquire) == id && !output.is_null())
        .then(|| i32::try_from(output.addr()).unwrap_or(i32::MAX))
}

/// Closes the handle of the session `id`, in the turn of the writes, where it is still that
/// session's.
pub(crate) fn screen_close(id: usize) {
    let _turn = turn_of(&SCREEN_TURN);
    let owned = SCREEN_OWNER.compare_exchange(id, 0, Ordering::AcqRel, Ordering::Relaxed);
    let output = SCREEN_OUTPUT.load(Ordering::Acquire);
    if owned.is_ok() && !output.is_null() {
        // A session let go without its leave, as where the clearing could not be written, gives
        // the mode back all the same; where even that fails, the mode is let go with the handle,
        // so that `SavedTerminal::restore` can put back the modes it saved.
        mode_back();
        SCREEN_MODE.store(0, Ordering::Release);
        SCREEN_OUTPUT.store(ptr::null_mut(), Ordering::Release);
        // SAFETY: a copy this module made, which nothing else holds.
        unsafe { CloseHandle(output) };
    }
}

/// Writes `bytes` whole to the session's `output`, in the turn of the writes; no allocation.
fn write_bytes(output: HANDLE, bytes: &[u8]) -> io::Result<()> {
    if output.is_null() {
        return Err(io::ErrorKind::NotConnected.into());
    }
    // SAFETY: the session's copy, which `screen_close` closes only in the turn this call is in.
    let output = unsafe { borrowed(output) };
    (&*output).write_all(bytes)
}

/// The console screen buffers of standard output and standard error that carry out control
/// sequences while asked to ([`crate::ControlSequences`]); one set in a process.
static SEQUENCES: Mutex<[Option<Asked>; 2]> = Mutex::new([const { None }; 2]);

/// Whether a value of [`ConsoleModes`] is there.
static ASKING: AtomicBool = AtomicBool::new(false);

/// The copy of its output handle that a [`QuietTerminal`] holds, null without one, and whether that
/// buffer is to go on carrying out control sequences once its mode is back; both changed in
/// [`SCREEN_TURN`].
static QUIET_OUTPUT: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(ptr::null_mut());
static QUIET_ACTS: AtomicBool = AtomicBool::new(false);

/// What a screen buffer's mode holds while it carries out control sequences.
const ACTS: CONSOLE_MODE = ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;

/// One screen buffer that carries out control sequences while asked to, through a copy of its
/// handle.
struct Asked {
    output: OwnedHandle,
    /// The mode to put back, the last one put back meanwhile where one was; `None` where there is
    /// nothing to put back.
    end: Option<CONSOLE_MODE>,
}

impl Asked {
    /// Asks the screen buffer behind the standard handle `which`; `None` where it carries out no
    /// control sequences. `first` is the one asked before it, whose buffer this may be too.
    fn ask(which: STD_HANDLE, first: Option<&Self>) -> io::Result<Option<Self>> {
        let handle = standard(which);
        if !screen_buffer(handle) {
            return Ok(None);
        }
        let output = owned_handle(handle)?;
        let copy = output.as_raw_handle();
        // Asked already: the first puts back what it found.
        if first.is_some_and(|first| one_buffer(copy, first.output.as_raw_handle())) {
            return Ok(Some(Self { output, end: None }));
        }
        let Some(found) = mode(copy) else {
            return Ok(None);
        };
        // A private screen up on the buffer has asked for them, and must leave them on at its end.
        if let Some(kept) = screen_keeps(copy) {
            SCREEN_MODE.store(HELD | u64::from(kept | ACTS), Ordering::Release);
            return Ok(Some(Self::of(output, kept)));
        }
        let asked = Self::of(output, found);
        if asked.end.is_none() {
            return Ok(Some(asked));
        }
        let wanted = found | ACTS;
        // SAFETY: the copy just made, and a mode.
        let set = unsafe { SetConsoleMode(copy, wanted) } != 0;
        if set && mode(copy).is_some_and(|now| now & wanted == wanted) {
            return Ok(Some(asked));
        }
        // An older console refuses, and keeps the mode it had.
        asked.put_back();
        Ok(None)
    }

    /// A buffer whose mode is `found` before it is asked: one that carries out control sequences
    /// already goes on, with nothing to put back.
    fn of(output: OwnedHandle, found: CONSOLE_MODE) -> Self {
        Self {
            output,
            end: (found & ACTS != ACTS).then_some(found),
        }
    }

    /// Puts the mode back, in the turn of the private screen's writes, and whether it reads back:
    /// a screen up on the same buffer, whose clearing needs the sequences, puts it back at its end.
    fn put_back(&self) -> bool {
        let Some(end) = self.end else {
            return true;
        };
        let output = self.output.as_raw_handle();
        if screen_keeps(output).is_some() {
            SCREEN_MODE.store(HELD | u64::from(end), Ordering::Release);
            return true;
        }
        // SAFETY: the copy this value holds, and the mode read before.
        let set = unsafe { SetConsoleMode(output, end) } != 0;
        set && mode(output) == Some(end)
    }
}

/// The mode `now` of a buffer without the control sequences that this crate asked it for, where it
/// is to go back to `end`.
const fn without_asked(now: CONSOLE_MODE, end: CONSOLE_MODE) -> CONSOLE_MODE {
    if now & ACTS == ACTS {
        now & (end | !ACTS)
    } else {
        now
    }
}

/// The mode of `output`, which reads `now`, that is its own: without what a private screen or a
/// [`crate::ControlSequences`] of this process has asked it for and puts back at its end, whichever
/// ends first. Asked in the turn of the private screen's writes.
fn own_mode(output: HANDLE, now: CONSOLE_MODE) -> CONSOLE_MODE {
    let asked = SEQUENCES.lock().unwrap_or_else(PoisonError::into_inner);
    let mut own = screen_keeps(output).unwrap_or(now);
    for asked in asked.iter().flatten() {
        if let Some(end) = asked.end
            && one_buffer(output, asked.output.as_raw_handle())
        {
            own = without_asked(own, end);
        }
    }
    own
}

/// The mode to set on `output` now for `saved` to be back: with the control sequences left on while
/// a [`crate::ControlSequences`] has asked this buffer for them, whose end then puts `saved` back:
/// only the last mode put back counts. Asked in the turn of the private screen's writes.
fn saved_beside_sequences(output: HANDLE, saved: CONSOLE_MODE) -> CONSOLE_MODE {
    let mut asked = SEQUENCES.lock().unwrap_or_else(PoisonError::into_inner);
    let mut wanted = saved;
    for asked in asked.iter_mut().flatten() {
        if one_buffer(output, asked.output.as_raw_handle()) {
            asked.end = Some(saved);
            wanted |= ACTS;
        }
    }
    wanted
}

/// Has `output` carry out control sequences from now on, also once a private screen, a
/// [`crate::ControlSequences`] or a [`crate::HiddenEcho`] that is there now has put its mode back.
/// Asked in the turn of the private screen's writes.
fn keep_acting(output: HANDLE) {
    let quiet = QUIET_OUTPUT.load(Ordering::Acquire);
    if !quiet.is_null() && one_buffer(output, quiet) {
        QUIET_ACTS.store(true, Ordering::Release);
    }
    if let Some(kept) = screen_keeps(output) {
        SCREEN_MODE.store(HELD | u64::from(kept | ACTS), Ordering::Release);
    }
    let mut asked = SEQUENCES.lock().unwrap_or_else(PoisonError::into_inner);
    for asked in asked.iter_mut().flatten() {
        if one_buffer(output, asked.output.as_raw_handle()) {
            asked.end = asked.end.map(|end| end | ACTS);
        }
    }
}

/// The mode a private screen that is up puts back at its end, where `output` is its buffer; asked
/// in the turn of its writes.
fn screen_keeps(output: HANDLE) -> Option<CONSOLE_MODE> {
    let screen = SCREEN_OUTPUT.load(Ordering::Acquire);
    let kept = SCREEN_MODE.load(Ordering::Acquire);
    (kept & HELD != 0 && !screen.is_null() && one_buffer(output, screen))
        .then(|| CONSOLE_MODE::try_from(kept & !HELD).ok())
        .flatten()
}

/// Whether two handles lead to one screen buffer: to one kernel object, or, opened apart as two
/// openings of `CONOUT$` are, to one whose mode changed through the first reads back through the
/// second. The mode changed for that moment only says whether the console draws the grid lines a
/// program sets on its cells, and is put back at once.
fn one_buffer(one: HANDLE, other: HANDLE) -> bool {
    use windows_sys::Win32::Foundation::CompareObjectHandles;
    use windows_sys::Win32::System::Console::ENABLE_LVB_GRID_WORLDWIDE;
    // SAFETY: compares two handles of this process, which the caller holds open.
    if unsafe { CompareObjectHandles(one, other) } != 0 {
        return true;
    }
    let Some(found) = mode(one).filter(|&found| mode(other) == Some(found)) else {
        return false;
    };
    let changed = found ^ ENABLE_LVB_GRID_WORLDWIDE;
    // SAFETY: a handle the caller holds open, and a mode.
    let seen = unsafe { SetConsoleMode(one, changed) } != 0 && mode(other) == Some(changed);
    // SAFETY: as above, and the mode just read.
    unsafe { SetConsoleMode(one, found) };
    seen
}

/// The hold on [`SEQUENCES`]: which streams carry out control sequences, until it is let go.
pub(crate) struct ConsoleModes {
    pub(crate) stdout: bool,
    pub(crate) stderr: bool,
    restored: bool,
}

impl ConsoleModes {
    pub(crate) fn ask() -> io::Result<Self> {
        if ASKING.swap(true, Ordering::AcqRel) {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "this process has asked its console for control sequences already",
            ));
        }
        let mut modes = Self {
            stdout: false,
            stderr: false,
            restored: false,
        };
        let _screen = turn_of(&SCREEN_TURN);
        // Looked at in the turn the exit's restore takes after it seals: a mode changed before
        // that is put back by it.
        if crate::screen::sealed() {
            return Err(crate::screen::ending());
        }
        let mut asked = SEQUENCES.lock().unwrap_or_else(PoisonError::into_inner);
        // A handle that cannot be copied is no console asked: the drop puts the other back.
        let [output, error] = &mut *asked;
        *output = Asked::ask(STD_OUTPUT_HANDLE, None)?;
        modes.stdout = output.is_some();
        *error = Asked::ask(STD_ERROR_HANDLE, output.as_ref())?;
        modes.stderr = error.is_some();
        drop(asked);
        Ok(modes)
    }

    /// Puts the modes back, once.
    pub(crate) fn restore(&mut self) -> io::Result<()> {
        if std::mem::replace(&mut self.restored, true) {
            return Ok(());
        }
        let back = sequences_back(None);
        ASKING.store(false, Ordering::Release);
        if back {
            Ok(())
        } else {
            Err(io::Error::other("the console did not take its mode back"))
        }
    }
}

impl Drop for ConsoleModes {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// Puts back the modes of the buffers asked to carry out control sequences, by `deadline` where
/// one is given, and whether all read back; nothing to do where none was.
pub(crate) fn sequences_back(deadline: Option<Instant>) -> bool {
    let turn = match deadline {
        None => Some(turn_of(&SCREEN_TURN)),
        Some(deadline) => turn_by(&SCREEN_TURN, deadline),
    };
    let Some(_screen) = turn else {
        return false;
    };
    // Held only for moments, in the screen's turn.
    let mut asked = SEQUENCES.lock().unwrap_or_else(PoisonError::into_inner);
    let mut back = true;
    for kept in asked.iter_mut() {
        back &= kept.take().is_none_or(|asked| asked.put_back());
    }
    back
}

/// Whether standard error's console screen buffer carries out control sequences once asked to,
/// as it then keeps doing.
pub(crate) fn console_acts_on_sequences() -> bool {
    let error = standard(STD_ERROR_HANDLE);
    // In the turn in which a screen or a `ConsoleModes` changes the mode or puts it back.
    let _turn = turn_of(&SCREEN_TURN);
    let Some(found) = mode(error).filter(|_| screen_buffer(error)) else {
        return false;
    };
    let wanted = found | ACTS;
    // SAFETY: standard error's console handle, which this process keeps open, and a mode.
    let set = unsafe { SetConsoleMode(error, wanted) } != 0;
    let acts = set && mode(error).is_some_and(|now| now & wanted == wanted);
    if acts {
        keep_acting(error);
    }
    acts
}

/// Whether standard output and standard error are one console screen buffer: the same kernel
/// object, as a console can have several buffers. Handles opened apart count as different.
pub(crate) fn output_on_screen() -> bool {
    use windows_sys::Win32::Foundation::CompareObjectHandles;
    let (output, error) = (standard(STD_OUTPUT_HANDLE), standard(STD_ERROR_HANDLE));
    // SAFETY: compares two handles of this process; an invalid one answers false.
    screen_buffer(output)
        && screen_buffer(error)
        && unsafe { CompareObjectHandles(output, error) } != 0
}

/// Whether `handle` is a console's input buffer, which only it can count the input events of.
fn input_buffer(handle: HANDLE) -> bool {
    use windows_sys::Win32::System::Console::GetNumberOfConsoleInputEvents;
    let mut events = 0;
    // SAFETY: asks about a handle of this process, writing into `events`, which lives for it.
    unsafe { GetNumberOfConsoleInputEvents(handle, &raw mut events) != 0 }
}

/// Whether `handle` is a console screen buffer, which output goes to; a console's input handle
/// is not.
fn screen_buffer(handle: HANDLE) -> bool {
    screen_info(handle).is_some()
}

/// What the console screen buffer behind `handle` says of itself, `None` for no screen buffer.
fn screen_info(
    handle: HANDLE,
) -> Option<windows_sys::Win32::System::Console::CONSOLE_SCREEN_BUFFER_INFO> {
    use windows_sys::Win32::System::Console::{
        CONSOLE_SCREEN_BUFFER_INFO, GetConsoleScreenBufferInfo,
    };
    // SAFETY: an all-zero CONSOLE_SCREEN_BUFFER_INFO is valid; the call fills it or fails.
    let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: asks about a handle of this process, writing into `info`, which lives for the call.
    (unsafe { GetConsoleScreenBufferInfo(handle, &raw mut info) } != 0).then_some(info)
}

/// The modes of the console, with copies of its handles, kept for [`crate::TerminalState`].
pub(crate) struct SavedTerminal {
    input: OwnedHandle,
    input_mode: CONSOLE_MODE,
    /// The screen buffer of standard error, else of standard output, where one is a console.
    output: Option<(OwnedHandle, CONSOLE_MODE)>,
}

impl SavedTerminal {
    /// The modes as they are while no reading of this process has the console switched
    /// ([`Claim::unswitched`]), refused while one or a hidden echo is there, and the output's own
    /// ([`own_mode`]): what the crate changed for a while is nothing to put back later.
    pub(crate) fn save() -> io::Result<Self> {
        let saved = CLAIM.unswitched(|| Self::read(&turn_of(&SCREEN_TURN)))?;
        saved.ok_or_else(reading_busy)
    }

    /// [`SavedTerminal::save`] without its look at the claim, for who holds it, in
    /// [`SCREEN_TURN`]'s turn.
    fn read(_turn: &MutexGuard<'_, ()>) -> io::Result<Self> {
        let no_console = || io::Error::new(io::ErrorKind::NotFound, "standard input is no console");
        let input = owned_handle(standard(STD_INPUT_HANDLE))
            .ok()
            .filter(|owned| input_buffer(owned.as_raw_handle()))
            .ok_or_else(no_console)?;
        let input_mode = mode(input.as_raw_handle()).ok_or_else(no_console)?;
        let output = [STD_ERROR_HANDLE, STD_OUTPUT_HANDLE]
            .into_iter()
            .filter_map(|which| owned_handle(standard(which)).ok())
            .filter(|owned| screen_buffer(owned.as_raw_handle()))
            .find_map(|owned| {
                let output = owned.as_raw_handle();
                let own = own_mode(output, mode(output)?);
                Some((owned, own))
            });
        Ok(Self {
            input,
            input_mode,
            output,
        })
    }

    /// Drops the input waiting unread, then sets the modes back, and reads them back; control
    /// sequences asked for and not let go of stay on until they are. It holds
    /// the claim a hidden reading takes meanwhile: refused while one has the console switched,
    /// and no reading switches it before the modes are read back.
    pub(crate) fn restore(&self) -> io::Result<()> {
        self.without_screen(|| claimed(|| self.put_back(0)))
    }

    /// `restore` in the screen's turn, so that no session opens or puts its mode back meanwhile;
    /// refused while one holds the modes.
    fn without_screen(&self, restore: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let _turn = turn_of(&SCREEN_TURN);
        if SCREEN_MODE.load(Ordering::Acquire) & HELD != 0 {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "a private screen of this process holds the console's modes until it is cleared",
            ));
        }
        restore()
    }

    /// The modes back, the output's with `more` as well: each is tried, whatever came of the ones
    /// before and of the flush, and the first failure is the error.
    fn put_back(&self, more: CONSOLE_MODE) -> io::Result<()> {
        let input = self.input.as_raw_handle();
        // SAFETY: a console input handle this value owns a copy of.
        let mut outcome = match unsafe { FlushConsoleInputBuffer(input) } {
            0 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        };
        let both = [(input, self.input_mode)]
            .into_iter()
            .chain(self.output.as_ref().map(|(output, mode)| {
                let output = output.as_raw_handle();
                (output, saved_beside_sequences(output, *mode | more))
            }));
        for (handle, wanted) in both {
            // SAFETY: a console handle this value owns a copy of, and a mode read from it.
            let set = if unsafe { SetConsoleMode(handle, wanted) } == 0 {
                Err(io::Error::last_os_error())
            } else if mode(handle) != Some(wanted) {
                Err(io::Error::other("the console did not take its modes back"))
            } else {
                Ok(())
            };
            outcome = outcome.and(set);
        }
        outcome
    }
}

/// The console's modes kept while a command runs ([`crate::HiddenEcho`]), with the claim a hidden
/// reading takes: a console shows the keys only as a program reads them, so nothing is switched.
pub(crate) struct QuietTerminal {
    saved: SavedTerminal,
    restored: bool,
}

impl QuietTerminal {
    pub(crate) fn hide() -> io::Result<Self> {
        if !CLAIM.take() {
            return Err(reading_busy());
        }
        let saved = if crate::screen::sealed() {
            Err(crate::screen::ending())
        } else {
            let turn = turn_of(&SCREEN_TURN);
            let saved = SavedTerminal::read(&turn);
            if let Ok(saved) = &saved
                && let Some((output, _)) = &saved.output
            {
                QUIET_ACTS.store(false, Ordering::Release);
                QUIET_OUTPUT.store(output.as_raw_handle(), Ordering::Release);
            }
            saved
        };
        match saved {
            Ok(saved) => Ok(Self {
                saved,
                restored: false,
            }),
            Err(error) => {
                CLAIM.give_up();
                Err(error)
            }
        }
    }

    /// Drops the input waiting unread and puts back the modes found, whatever the command left,
    /// once; the output goes on carrying out control sequences where it was asked to for good
    /// meanwhile ([`console_acts_on_sequences`]).
    pub(crate) fn restore(&mut self) -> io::Result<()> {
        if std::mem::replace(&mut self.restored, true) {
            return Ok(());
        }
        let restored = self.saved.without_screen(|| {
            let asked = QUIET_ACTS.load(Ordering::Acquire);
            self.saved.put_back(if asked { ACTS } else { 0 })
        });
        let turn = turn_of(&SCREEN_TURN);
        QUIET_OUTPUT.store(ptr::null_mut(), Ordering::Release);
        drop(turn);
        CLAIM.give_up();
        restored
    }
}

impl Drop for QuietTerminal {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// The refusal of a second hidden reading, restore or hidden echo at once.
fn reading_busy() -> io::Error {
    io::Error::new(
        io::ErrorKind::ResourceBusy,
        "a hidden reading, a hidden echo or another restore of this process has the console",
    )
}

/// Runs `work` with the claim a hidden reading takes, given back on every way out; refused while
/// a hidden reading or another restore holds it.
fn claimed<R>(work: impl FnOnce() -> io::Result<R>) -> io::Result<R> {
    struct Taken;
    impl Drop for Taken {
        fn drop(&mut self) {
            CLAIM.give_up();
        }
    }
    if !CLAIM.take() {
        return Err(reading_busy());
    }
    let _taken = Taken;
    work()
}

/// The columns and rows of the window of the console on standard error, else on standard output
/// ([`crate::terminal_size`]).
pub(crate) fn terminal_size() -> Option<(u16, u16)> {
    [STD_ERROR_HANDLE, STD_OUTPUT_HANDLE]
        .into_iter()
        .find_map(|which| {
            let window = screen_info(standard(which))?.srWindow;
            let columns =
                u16::try_from(i32::from(window.Right) - i32::from(window.Left) + 1).ok()?;
            let rows = u16::try_from(i32::from(window.Bottom) - i32::from(window.Top) + 1).ok()?;
            (columns > 0 && rows > 0).then_some((columns, rows))
        })
}

/// A standard handle of this process, which it keeps open; a missing one is no console.
pub(super) fn standard(which: STD_HANDLE) -> HANDLE {
    // SAFETY: GetStdHandle takes an integer and returns a handle or an invalid one.
    unsafe { GetStdHandle(which) }
}

/// The mode of the console behind `handle`, or `None` when it is no console.
pub(super) fn mode(handle: HANDLE) -> Option<CONSOLE_MODE> {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The control sequences that this crate asked for are none of a buffer's own mode, but where
    /// they were on before.
    #[test]
    fn what_was_asked_for_is_no_mode_of_the_buffers_own() {
        const PROCESSED: CONSOLE_MODE = ENABLE_PROCESSED_OUTPUT;
        const TERMINAL: CONSOLE_MODE = ENABLE_VIRTUAL_TERMINAL_PROCESSING;
        const OTHER: CONSOLE_MODE = 0x8;
        for (now, end, own) in [
            // Not asked for, and asked for, where both were off.
            (OTHER, 0, OTHER),
            (OTHER | ACTS, 0, OTHER),
            // Where one of the two was on: that one stays.
            (OTHER | PROCESSED, PROCESSED, OTHER | PROCESSED),
            (OTHER | ACTS, PROCESSED, OTHER | PROCESSED),
            (OTHER | TERMINAL, TERMINAL, OTHER | TERMINAL),
            (OTHER | ACTS, TERMINAL, OTHER | TERMINAL),
            // Where both were on they stay on.
            (OTHER | ACTS, ACTS, OTHER | ACTS),
            (ACTS, ACTS, ACTS),
            // A mode the program set itself meanwhile, with neither or one, is taken as it is.
            (0, ACTS, 0),
            (PROCESSED, ACTS, PROCESSED),
        ] {
            assert_eq!(without_asked(now, end), own, "{now:#x} {end:#x}");
        }
    }

    /// The output's mode goes back also where the input's does not, and the failure is told: here
    /// the input is no console.
    #[test]
    fn each_mode_goes_back_whatever_came_of_the_other() {
        use windows_sys::Win32::System::Console::{AllocConsole, ENABLE_WRAP_AT_EOL_OUTPUT};
        // SAFETY: AllocConsole takes nothing; it fails where the process has a console already.
        unsafe { AllocConsole() };
        let open = |name| {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(name);
            file.map(OwnedHandle::from)
        };
        let Ok(output) = open("CONOUT$") else {
            crate::os::not_checked("the modes of a console: this process gets none");
            return;
        };
        let console = output.as_raw_handle();
        let before = mode(console).unwrap();
        let saved = SavedTerminal {
            input: open("NUL").unwrap(),
            input_mode: 0,
            output: Some((output, before ^ ENABLE_WRAP_AT_EOL_OUTPUT)),
        };
        assert!(saved.put_back(0).is_err());
        assert_eq!(mode(console), Some(before ^ ENABLE_WRAP_AT_EOL_OUTPUT));
        // SAFETY: a console output handle that `saved` owns, and the mode read from it.
        assert_ne!(unsafe { SetConsoleMode(console, before) }, 0);
    }

    /// A press that has a character types it, and so does the release of Alt after a code typed
    /// on the numeric keypad; other releases and keys without a character type none, but for the
    /// press that the console makes of Ctrl+@: no keyboard's key, with Ctrl and Shift.
    #[test]
    fn a_key_types_when_pressed_or_when_alt_brings_its_character() {
        const VK_CONTROL: u16 = 0x11;
        const VK_2: u16 = 0x32;
        const VK_R: u16 = 0x52;
        const BOTH: u32 = LEFT_CTRL_PRESSED | SHIFT_PRESSED;
        for (down, code, scan, held, unit, types) in [
            (true, VK_R, 0x13, 0, u16::from(b'r'), true),
            (false, VK_R, 0x13, 0, u16::from(b'r'), false),
            (true, VK_MENU, 0x38, 0, 0, false),
            (false, VK_MENU, 0x38, 0, 0, false),
            (false, VK_MENU, 0x38, 0, 0xe9, true),
            (true, VK_2, 0, BOTH, 0, true),
            (true, VK_2, 0, RIGHT_CTRL_PRESSED | SHIFT_PRESSED, 0, true),
            (false, VK_2, 0, BOTH, 0, false),
            (true, VK_2, 0x03, BOTH, 0, false),
            (true, VK_2, 0, LEFT_CTRL_PRESSED, 0, false),
            (true, VK_2, 0, SHIFT_PRESSED, 0, false),
            (true, VK_SHIFT, 0, BOTH, 0, false),
            (true, VK_CONTROL, 0, BOTH, 0, false),
        ] {
            // SAFETY: an all-zero key event is valid; what matters is filled in below.
            let mut key: KEY_EVENT_RECORD = unsafe { std::mem::zeroed() };
            key.bKeyDown = i32::from(down);
            key.wVirtualKeyCode = code;
            key.wVirtualScanCode = scan;
            key.dwControlKeyState = held;
            key.uChar.UnicodeChar = unit;
            assert_eq!(
                types_a_character(&key),
                types,
                "{down} {code:#x} {scan:#x} {held:#x} {unit:#x}"
            );
        }
    }

    /// A text goes out in parts of 256 UTF-16 units at most, whole and in order, and no part ends
    /// between the two halves of a surrogate pair, wherever the pair falls; an error of a part
    /// ends the writing there.
    #[test]
    fn a_text_goes_out_in_parts_that_keep_pairs_whole() {
        for before in [0, 1, 254, 255, 256, 257, 511, 512, 1000] {
            let text = format!("{}\u{1f511}{}", "a".repeat(before), "\u{1f512}".repeat(300));
            let mut parts: Vec<Vec<u16>> = Vec::new();
            in_parts(&text, |part| {
                parts.push(part.to_vec());
                Ok(())
            })
            .unwrap();
            assert!(
                parts
                    .iter()
                    .all(|part| !part.is_empty() && part.len() <= UNITS_AT_A_TIME),
                "{before}"
            );
            assert!(
                parts.iter().all(|part| String::from_utf16(part).is_ok()),
                "{before}"
            );
            assert_eq!(parts.concat(), text.encode_utf16().collect::<Vec<_>>());
        }
        let mut calls = 0;
        let failed = in_parts(&"a".repeat(600), |_| {
            calls += 1;
            Err(io::ErrorKind::BrokenPipe.into())
        });
        assert_eq!(
            failed.map_err(|error| error.kind()),
            Err(io::ErrorKind::BrokenPipe)
        );
        assert_eq!(calls, 1);
    }

    /// A look with no time to wait takes the records waiting when it began, 64 at a time, and not
    /// one more, though others come at every turn: it finds a key among them, and none that came
    /// after, right behind the last of them.
    #[test]
    fn a_look_without_time_ends_however_many_records_come() {
        use std::cell::Cell;
        for (waiting, key) in [
            (0, None),
            (0, Some(0)),
            (1, None),
            (1, Some(0)),
            (1, Some(1)),
            (63, None),
            (63, Some(62)),
            (63, Some(63)),
            (64, None),
            (64, Some(63)),
            (64, Some(64)),
            (65, None),
            (65, Some(65)),
            (130, None),
            (2000, None),
            (65, Some(64)),
            (130, Some(100)),
            (2000, Some(1999)),
        ] {
            let (looks, taken) = (Cell::new(0_usize), Cell::new(0_usize));
            let found = looks_within(
                Duration::ZERO,
                || Ok(waiting),
                || false,
                |budget| {
                    looks.set(looks.get() + 1);
                    let first = taken.get();
                    taken.set(first + budget);
                    // The key where it lies among the records; around it a queue that never
                    // empties, as 64 records come at every turn.
                    Ok(key
                        .is_some_and(|at| (first..first + budget).contains(&at))
                        .then_some(true))
                },
                |_| panic!("no time to wait"),
            )
            .unwrap();
            let records = usize::try_from(waiting).unwrap();
            let key = key.filter(|&at| at < records);
            assert_eq!(found, key.is_some(), "{waiting}, {key:?}");
            let expected = key.map_or(records.div_ceil(64), |at| at / 64 + 1);
            assert_eq!(looks.get(), expected, "{waiting}, {key:?}");
            if key.is_none() {
                assert_eq!(taken.get(), records, "{waiting}");
            }
        }
        let cancelled = looks_within(
            Duration::ZERO,
            || Ok(2000),
            || true,
            |_| Ok(None),
            |_| Ok(()),
        );
        assert_eq!(
            cancelled.map_err(|error| error.kind()),
            Err(io::ErrorKind::Interrupted)
        );
    }

    /// A key that ends a wait is found, and so is one that waits once the time is up, though no
    /// wait saw it come, behind more records than one look takes too; a time without one is waited
    /// out, and a handler's restore ends the wait.
    #[test]
    fn a_key_that_comes_in_time_is_found() {
        use std::cell::Cell;
        let (short, long) = (Duration::from_millis(20), Duration::from_mins(1));
        let comes = Cell::new(false);
        let found = looks_within(
            long,
            || Ok(0),
            || false,
            |_| Ok(Some(comes.get())),
            |_| {
                comes.set(true);
                Ok(())
            },
        );
        assert!(found.unwrap());

        let (counts, seen) = (Cell::new(0), Cell::new(0));
        let start = Instant::now();
        let held_up = looks_within(
            short,
            || {
                counts.set(counts.get() + 1);
                Ok(if counts.get() == 1 { 0 } else { 100 })
            },
            || false,
            |records| {
                // Nothing shows while there is time; then the key is the last of the 100.
                if start.elapsed() < short {
                    return Ok(Some(false));
                }
                seen.set(seen.get() + records);
                Ok((seen.get() >= 100).then_some(true))
            },
            |slice| {
                std::thread::sleep(slice.max(short));
                Ok(())
            },
        );
        assert!(held_up.unwrap());

        let start = Instant::now();
        let pause = |slice| {
            std::thread::sleep(slice);
            Ok(())
        };
        let none = looks_within(short, || Ok(1), || false, |_| Ok(Some(false)), pause);
        assert!(!none.unwrap());
        assert!(start.elapsed() >= short);

        let restored = Cell::new(false);
        let ended = looks_within(
            long,
            || Ok(0),
            || restored.get(),
            |_| Ok(Some(false)),
            |_| {
                restored.set(true);
                Ok(())
            },
        );
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::Interrupted);
    }

    /// A wait asks Windows for no more than the time that is left, to the last part of a
    /// millisecond, and one of less than that ends all the same, with a look at what came.
    #[test]
    fn no_wait_for_a_key_asks_for_more_than_is_left() {
        for (left, asked) in [
            (0, 0),
            (1, 0),
            (499, 0),
            (500, 0),
            (999, 0),
            (1000, 1),
            (1001, 1),
            (1999, 1),
            (100_000, 100),
        ] {
            assert_eq!(
                whole_milliseconds(Duration::from_micros(left)),
                asked,
                "{left}"
            );
        }
        for wait in [1, 700, 2300].map(Duration::from_micros) {
            let (start, looks) = (Instant::now(), std::cell::Cell::new(0));
            let found = looks_within(
                wait,
                || {
                    looks.set(looks.get() + 1);
                    Ok(0)
                },
                || false,
                |_| Ok(Some(false)),
                |slice| {
                    assert!(slice <= wait);
                    std::thread::sleep(Duration::from_millis(whole_milliseconds(slice).into()));
                    Ok(())
                },
            );
            assert!(!found.unwrap());
            assert!(start.elapsed() >= wait);
            // At the call and once the time was up.
            assert_eq!(looks.get(), 2, "{wait:?}");
        }
    }

    /// A pipe is no console screen buffer and gives no size.
    #[test]
    fn a_pipe_gives_no_screen_size() {
        use std::os::windows::io::AsRawHandle;
        let (reader, writer) = std::io::pipe().unwrap();
        assert!(screen_info(reader.as_raw_handle()).is_none());
        assert!(screen_info(writer.as_raw_handle()).is_none());
    }

    /// A turn past its deadline is refused, free or not; one within it comes.
    #[test]
    fn a_turn_past_its_deadline_is_refused_even_when_free() {
        let lock = Mutex::new(());
        assert!(turn_by(&lock, Instant::now()).is_none());
        assert!(turn_by(&lock, Instant::now() + crate::patience::COMING).is_some());
    }

    /// A restore holds the claim a hidden reading takes, from its check to the read-back: a
    /// second claim meanwhile, a reading's or a restore's, is refused; it is given back on an
    /// error too.
    #[test]
    fn a_restore_holds_the_reading_claim_throughout() {
        let held = claimed(|| {
            let second = claimed(|| Ok(())).map_err(|error| error.kind());
            assert_eq!(second, Err(io::ErrorKind::ResourceBusy));
            assert!(CLAIM.is_held());
            Ok(())
        });
        assert!(held.is_ok());
        let failed = claimed(|| Err::<(), _>(io::Error::other("a failed restore")));
        assert_eq!(failed.unwrap_err().to_string(), "a failed restore");
        assert!(!CLAIM.is_held());
    }

    /// Leases run from 1 to the last of 31 bits and then end: none is given twice, so a
    /// handler's mark of an earlier claim never matches a later one.
    #[test]
    fn leases_end_rather_than_wrap() {
        let counter = AtomicU64::new(0);
        assert_eq!(next_lease(&counter), Some(1));
        counter.store((1 << 31) - 2, Ordering::Release);
        assert_eq!(next_lease(&counter), Some((1 << 31) - 1));
        assert_eq!(next_lease(&counter), None);
        assert_eq!(next_lease(&counter), None);
    }

    /// A read that gives nothing ends the input, whatever error an earlier call left; only one that
    /// a Ctrl+C or Ctrl+Break ended is `Interrupted`, which ReadConsoleW tells by that error.
    #[test]
    fn a_read_that_gives_nothing_is_interrupted_only_by_its_own_error() {
        let left = |error| {
            // SAFETY: sets this thread's last error alone.
            unsafe { SetLastError(error) };
        };
        let kind = |found: io::Result<bool>| found.map_err(|error| error.kind());
        left(ERROR_OPERATION_ABORTED);
        assert_eq!(kind(gives_a_unit(|_| 1)), Ok(false));
        let ended = gives_a_unit(|_| {
            left(ERROR_OPERATION_ABORTED);
            1
        });
        assert_eq!(kind(ended), Err(io::ErrorKind::Interrupted));
        left(ERROR_OPERATION_ABORTED);
        let given = gives_a_unit(|read| {
            *read = 1;
            1
        });
        assert_eq!(kind(given), Ok(true));
        let failed = gives_a_unit(|_| {
            left(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED);
            0
        });
        assert_eq!(kind(failed), Err(io::ErrorKind::PermissionDenied));
    }

    /// A session let go whose mode cannot go back, as on a handle that is no console, lets go of
    /// the mode with its handle, so that the modes saved before can be put back after it.
    #[test]
    fn a_session_let_go_lets_go_of_its_mode_even_where_it_cannot_go_back() {
        use std::os::windows::io::AsRawHandle;
        let (reader, _writer) = std::io::pipe().unwrap();
        let id = usize::MAX - 48;
        {
            let _turn = turn_of(&SCREEN_TURN);
            let copy = duplicate(reader.as_raw_handle()).unwrap();
            SCREEN_MODE.store(HELD | 7, Ordering::Release);
            SCREEN_OWNER.store(id, Ordering::Release);
            assert!(SCREEN_OUTPUT.swap(copy, Ordering::AcqRel).is_null());
        }
        screen_close(id);
        assert_eq!(SCREEN_MODE.load(Ordering::Acquire) & HELD, 0);
        assert!(SCREEN_OUTPUT.load(Ordering::Acquire).is_null());
        assert_eq!(SCREEN_OWNER.load(Ordering::Acquire), 0);
    }
}
