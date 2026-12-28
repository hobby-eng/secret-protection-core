//! The Windows console a hidden reading switches, as a person types on it: a role of this program
//! runs on a pseudo console of its own (ConPTY), the keys go in as a terminal sends them, and what
//! the console shows comes back.

use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use std::{mem, ptr};

use secret_protection_core::{
    ControlSequences, CtrlC, Guarantee, HiddenEcho, HiddenInput, LineEnd, PrivateScreen, Secret,
    SecretLine, StandardInput, StopHandling, StopSignal, StrictError, TerminalState,
    on_stop_signal, read_hidden_line, repeated_stop_signal, restore_terminal_before_exit,
    stop_signal, strict, write_secret_to_stderr,
};
use windows_sys::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    COORD, CTRL_BREAK_EVENT, CTRL_C_EVENT, ClosePseudoConsole, CreatePseudoConsole,
    ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_OUTPUT,
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, FlushConsoleInputBuffer, GenerateConsoleCtrlEvent,
    GetConsoleMode, GetNumberOfConsoleInputEvents, GetStdHandle, HPCON, INPUT_RECORD, KEY_EVENT,
    LEFT_CTRL_PRESSED, SHIFT_PRESSED, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    SetConsoleCtrlHandler, SetConsoleMode, SetStdHandle, WriteConsoleInputW,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject,
};

/// The Alt key, `VK_MENU` of winuser.h.
const VK_MENU: u16 = 0x12;

/// The keys of the `console-keys` role, each set typed once its prompt shows: a line with a
/// letter taken back, an arrow and a character beyond the first 65,536; a line that Ctrl+C
/// cancels; and single keys.
pub(crate) fn hidden_readings_take_the_keys_typed_on_a_console() {
    let mut console = OnConsole::start("console-keys");
    console.type_after("[line]", "public wordz\x7fs \x1b[D\u{1f600}\r");
    console.type_after("[cancel]", "abc\x03");
    console.type_after("[keys]", "a\x7f\x1b[A\x03\r");
    console.type_after("[state]", "the rest of a paste");
    let (code, shown) = console.end();
    assert_eq!(code, 0, "the role failed; the console showed:\n{shown}");
    // The two writers' characters beyond the first 65,536 came whole, each after 255 units.
    for written in ['\u{1f511}', '\u{1f512}'] {
        assert!(shown.contains(written), "no {written:?} shown:\n{shown}");
    }
    assert!(
        !shown.contains('\u{fffd}'),
        "a broken character shown:\n{shown}"
    );
    for typed in ["public", "wordz", "abc", "\u{1f600}"] {
        assert!(
            !shown.contains(typed),
            "the console showed {typed:?}:\n{shown}"
        );
    }
}

/// The `console-keys` role, on the pseudo console its parent made: each reading takes the keys as
/// typed and puts the console's mode back after.
pub(crate) fn console_keys_role() {
    let input = take_the_console();
    assert!(secret_protection_core::terminal_acts_on_sequences());
    let mode = || {
        let mut mode = 0;
        // SAFETY: writes the mode of the console input handle into `mode`.
        assert_ne!(unsafe { GetConsoleMode(input, &mut mode) }, 0);
        mode
    };
    let before = mode();
    let mut line = SecretLine::with_capacity(64);
    assert_eq!(
        read_hidden_line("[line]", &mut line).unwrap(),
        LineEnd::Entered
    );
    assert_eq!(line.as_str(), "public words \u{1f600}");
    assert_eq!(mode(), before);
    assert_eq!(
        read_hidden_line("[cancel]", &mut line).unwrap(),
        LineEnd::Cancelled
    );
    assert_eq!(line.as_str(), "");
    assert_eq!(mode(), before);
    let mut keys = HiddenInput::open(CtrlC::Key).unwrap();
    keys.write("[keys]").unwrap();
    let mut next = || keys.next_char().unwrap().unwrap();
    assert_eq!(next(), 'a');
    // A terminal's DEL comes as the console's Backspace.
    assert!(matches!(next(), '\u{8}' | '\u{7f}'));
    assert_eq!([next(), next(), next()], ['\u{1b}', '[', 'A']);
    assert_eq!(next(), '\u{3}');
    assert_eq!(next(), '\r');
    assert!(!keys.key_within(Duration::from_millis(200)).unwrap());
    // Key releases waiting before a character, as many as one look takes and around it: a look
    // with no time to wait finds the character all the same, and none where none follows.
    for releases in [63, 64, 65, 130] {
        for typed in [Some('x'), None] {
            put_keys(input, releases, typed);
            let found = keys.key_within(Duration::ZERO).unwrap();
            assert_eq!(found, typed.is_some(), "{releases} releases, {typed:?}");
            if let Some(typed) = typed {
                assert_eq!(keys.next_char().unwrap(), Some(typed));
            }
        }
    }
    keys_that_type_otherwise(&mut keys, input);
    // Releases that keep coming while such a look runs: it looks at those waiting when it was
    // called, so it ends, and finds a character among them.
    // A look can end within one time slice of the other thread: then no release came while it
    // ran, and the look is tried again with a new queue, five times at most. A wrong answer fails
    // at once.
    for typed in [Some('y'), None] {
        let mut came = 0;
        for _ in 0..5 {
            put_keys(input, 200, typed);
            let found;
            (found, came) = with_records_coming(input, || keys.key_within(Duration::ZERO).unwrap());
            assert_eq!(found, typed.is_some(), "{typed:?}");
            if let Some(typed) = typed {
                assert_eq!(keys.next_char().unwrap(), Some(typed));
            }
            // SAFETY: the console input handle of this role.
            assert_ne!(unsafe { FlushConsoleInputBuffer(input) }, 0);
            if came > 0 {
                break;
            }
        }
        assert!(
            came > 0,
            "no release came while a look ran, in five tries, {typed:?}"
        );
    }
    keys.restore().unwrap();
    assert_eq!(mode(), before);
    // A Ctrl+C typed before an opening, behind more records than one look takes, is the first key,
    // and the rest waiting then is dropped.
    put_keys(input, 70, Some('\u{3}'));
    put_keys(input, 1, Some('z'));
    let mut keys = HiddenInput::open(CtrlC::Key).unwrap();
    assert_eq!(keys.next_char().unwrap(), Some('\u{3}'));
    assert!(!keys.key_within(Duration::ZERO).unwrap());
    // Both writers take a text whose 256th UTF-16 unit is the first half of a character beyond the
    // first 65,536: a part of 256 units ends before that half, and the console shows it whole.
    keys.write(&format!("{}\u{1f511}", "k".repeat(255)))
        .unwrap();
    keys.restore().unwrap();
    let screen = PrivateScreen::enter().unwrap();
    screen
        .write(&format!("{}\u{1f512}", "s".repeat(255)))
        .unwrap();
    // The handle it writes through is in the inventory under the number it tells, while it is up.
    let number = screen.channel().unwrap();
    assert!(listed(number), "{number}");
    screen.leave().unwrap();
    assert!(!listed(number), "{number}");
    assert_eq!(mode(), before);
    // In strict work the writers and the look at the keys waiting copy what they hold only into the
    // work's own locked stack: they work there, the look at an opening included.
    let number = input.addr();
    let ran = strict(&[Guarantee::Locked], 256 << 10, move || {
        writers_and_look(number)
    });
    assert!(matches!(ran, Ok(Ok(()))), "{ran:?}");
    assert_eq!(mode(), before);
    // A step that ends with the console switched and keys typed and unread: both go.
    let state = TerminalState::save().unwrap();
    let switched = before & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT);
    // SAFETY: the console input handle this role opened, and a mode.
    let set = unsafe { SetConsoleMode(input, switched) };
    assert_ne!(set, 0);
    write_secret_to_stderr("[state]").unwrap();
    let waiting = || {
        let mut events = 0;
        // SAFETY: writes the number of input events waiting into `events`.
        let read = unsafe { GetNumberOfConsoleInputEvents(input, &mut events) };
        assert_ne!(read, 0);
        events
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while waiting() == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_ne!(waiting(), 0);
    state.restore().unwrap();
    assert_eq!(mode(), before);
    assert_eq!(waiting(), 0);
    // While a hidden reading has the console, its saved modes do not go back over the switch.
    let keys = HiddenInput::open(CtrlC::Key).unwrap();
    let refused = state.restore().map_err(|error| error.kind());
    assert_eq!(refused, Err(std::io::ErrorKind::ResourceBusy));
    assert_ne!(mode() & ENABLE_ECHO_INPUT, ENABLE_ECHO_INPUT);
    keys.restore().unwrap();
    assert_eq!(mode(), before);
    // Saved modes do not go back while a private screen is up, whose clearing needs them.
    let saved = TerminalState::save().unwrap();
    let screen = PrivateScreen::enter().unwrap();
    let refused = saved.restore().map_err(|error| error.kind());
    assert_eq!(refused, Err(std::io::ErrorKind::ResourceBusy));
    // Stopped by a signal's handler, it holds them still, until its leave clears it.
    secret_protection_core::restore_terminal_on_signal();
    let stopped = saved.restore().map_err(|error| error.kind());
    assert_eq!(stopped, Err(std::io::ErrorKind::ResourceBusy));
    screen.leave().unwrap();
    saved.restore().unwrap();
    // Ctrl+Break on the console is recorded and handed to the stop thread, and ends nothing.
    StopHandling::new().install().unwrap();
    let (sender, received) = std::sync::mpsc::channel();
    let sender = Mutex::new(sender);
    on_stop_signal(move |signal| {
        let _ = sender.lock().unwrap().send(signal);
    })
    .unwrap();
    // SAFETY: sends Ctrl+Break to the processes of this console, which this role alone is on.
    assert_ne!(unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0) }, 0);
    let handed = received.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(
        (handed, stop_signal()),
        (StopSignal::Interrupt, Some(StopSignal::Interrupt))
    );
    // A process that ignores Ctrl+C, as one started in a new group, takes it again where asked.
    let ctrl_c = || {
        // SAFETY: as above, Ctrl+C.
        assert_ne!(unsafe { GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) }, 0);
    };
    // SAFETY: no handler: the call only has the process ignore Ctrl+C.
    assert_ne!(unsafe { SetConsoleCtrlHandler(None, 1) }, 0);
    ctrl_c();
    let ignored = received.recv_timeout(Duration::from_secs(1));
    assert_eq!(ignored, Err(std::sync::mpsc::RecvTimeoutError::Timeout));
    assert_eq!(repeated_stop_signal(), None);
    StopHandling::new().unblock_signals().install().unwrap();
    ctrl_c();
    let handed = received.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(
        (handed, repeated_stop_signal()),
        (StopSignal::Interrupt, Some(StopSignal::Interrupt))
    );
}

/// Keys that type a character otherwise than by a press that has it: Alt's release brings the one
/// whose code was typed on the numeric keypad meanwhile, and Ctrl+Shift+2, which types U+0000 on a
/// US keyboard, whose layout this needs, is queued without a character.
fn keys_that_type_otherwise(keys: &mut HiddenInput, input: HANDLE) {
    let mut nul = key_record(true, 0x32, 0);
    nul.Event.KeyEvent.wVirtualScanCode = 3;
    nul.Event.KeyEvent.dwControlKeyState = LEFT_CTRL_PRESSED | SHIFT_PRESSED;
    for (record, typed) in [(key_record(false, VK_MENU, 0xe9), '\u{e9}'), (nul, '\0')] {
        put_records(input, &[record]);
        assert!(keys.key_within(Duration::ZERO).unwrap(), "{typed:?}");
        assert_eq!(keys.next_char().unwrap(), Some(typed));
    }
}

/// Puts `releases` key releases into the console's input, then a press of `typed` where one is
/// given, as keys typed ahead of a look come.
fn put_keys(input: HANDLE, releases: usize, typed: Option<char>) {
    let mut records: Vec<INPUT_RECORD> = (0..releases)
        .map(|_| key_record(false, 0, u16::from(b'r')))
        .collect();
    records
        .extend(typed.map(|typed| key_record(true, 0, u16::try_from(u32::from(typed)).unwrap())));
    put_records(input, &records);
}

/// A key event as a console records it: pressed or let go, its virtual key and its character.
fn key_record(down: bool, virtual_key: u16, unit: u16) -> INPUT_RECORD {
    // SAFETY: an all-zero INPUT_RECORD is valid; its key event is filled in below.
    let mut record: INPUT_RECORD = unsafe { mem::zeroed() };
    record.EventType = u16::try_from(KEY_EVENT).unwrap();
    record.Event.KeyEvent.bKeyDown = i32::from(down);
    record.Event.KeyEvent.wRepeatCount = 1;
    record.Event.KeyEvent.wVirtualKeyCode = virtual_key;
    record.Event.KeyEvent.uChar.UnicodeChar = unit;
    record
}

/// Puts `records` into the console's input, all of them.
fn put_records(input: HANDLE, records: &[INPUT_RECORD]) {
    let mut written = 0;
    // SAFETY: the console input handle of this role, and records that live for the call.
    let put = unsafe {
        WriteConsoleInputW(
            input,
            records.as_ptr(),
            u32::try_from(records.len()).unwrap(),
            &mut written,
        )
    };
    assert_ne!(put, 0);
    assert_eq!(usize::try_from(written).unwrap(), records.len());
}

/// What `look` gives while another thread puts key releases into the console's input, 64 at a
/// time, from the moment both are ready until `look` is done, and how many puts went in while it
/// ran. The putting stops however `look` ends, and a look not done in 10 seconds ends the role.
fn with_records_coming<T>(input: HANDLE, look: impl FnOnce() -> T) -> (T, usize) {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    /// Stops the putting when dropped, on an unwind too.
    struct Stop<'a>(&'a AtomicBool);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    let done = AtomicBool::new(false);
    let puts = AtomicUsize::new(0);
    let ready = std::sync::Barrier::new(2);
    // A handle is a number of this process's, the same on every thread.
    let input = input.addr();
    let (looked, finished) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            if finished.recv_timeout(Duration::from_secs(10))
                == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            {
                eprintln!("a look with no time to wait did not end in 10 seconds");
                std::process::exit(5);
            }
        });
        // A pause between puts, as a person's keys come, so that the console still answers the
        // look: puts without one held the console for longer than the watchdog's time.
        let putting = scope.spawn(|| {
            ready.wait();
            while !done.load(Ordering::Acquire) {
                put_keys(ptr::without_provenance_mut(input), 64, None);
                puts.fetch_add(1, Ordering::AcqRel);
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        let stop = Stop(&done);
        ready.wait();
        let before = puts.load(Ordering::Acquire);
        let answer = look();
        let came = puts.load(Ordering::Acquire) - before;
        drop(stop);
        drop(looked);
        putting.join().unwrap();
        (answer, came)
    })
}

/// Both writers, and the look at the keys waiting at an opening, each once: a Ctrl+C typed
/// before the opening behind 70 releases on the console input `input` is the first key.
fn writers_and_look(input: usize) -> std::io::Result<()> {
    put_keys(ptr::without_provenance_mut(input), 70, Some('\u{3}'));
    let mut keys = HiddenInput::open(CtrlC::Key)?;
    let first = keys.next_char()?;
    if first != Some('\u{3}') {
        return Err(std::io::Error::other(format!(
            "the first key was {first:?}"
        )));
    }
    keys.write("[strict keys]")?;
    keys.restore()?;
    let screen = PrivateScreen::enter()?;
    screen.write("[strict screen]")?;
    screen.leave()
}

/// A console that closes while the private screen writes to it, as a window closed by its user,
/// once part of that write shows: the write fails and the role leaves its screen and ends with 0,
/// or Windows ends the process for the close (`STATUS_CONTROL_C_EXIT`), within 30 seconds either
/// way; which of the two it was is said.
pub(crate) fn a_console_closing_during_a_write_ends_it() {
    let mut console = OnConsole::start("console-closing");
    // A row of 100, shorter than the console is wide, which its output shows whole.
    console.type_after(&"c".repeat(100), "");
    let (code, shown) = console.close_while_running();
    match code {
        Some(0) => println!("    (the write failed, and the role left its screen)"),
        Some(0xC000_013A) => println!("    (Windows ended the role for the console's close)"),
        _ => panic!("the role ended with {code:x?}; the console showed:\n{shown}"),
    }
}

/// The `console-closing` role: writes through the private screen, a mebibyte of units at a time,
/// until a write fails, then leaves the screen and ends with 0; with 3 once a minute went by.
pub(crate) fn console_closing_role() {
    let _input = take_the_console();
    let screen = PrivateScreen::enter().unwrap();
    let text = "c".repeat(1 << 20);
    let until = Instant::now() + Duration::from_secs(60);
    while Instant::now() < until {
        if screen.write(&text).is_err() {
            // The console is gone: the leave can write nothing, and puts back what it holds.
            let _ = screen.leave();
            std::process::exit(0);
        }
    }
    std::process::exit(3);
}

/// Strict work that requires a locked stack where Windows refuses the lock does not run: neither
/// writer, nor the look at the keys waiting, copies anything.
pub(crate) fn strict_work_without_a_lock_writes_nothing() {
    let console = OnConsole::start("console-unlockable");
    let (code, shown) = console.end();
    if code == u32::try_from(crate::support::SKIPPED).unwrap() {
        return crate::support::skip(
            "this process may not put itself in a job that limits its working set",
        );
    }
    assert_eq!(code, 0, "the role failed; the console showed:\n{shown}");
}

/// The `console-unlockable` role: in a job whose working set holds a mebibyte at least and 16 at
/// most, a lock of 8 MiB is refused, and strict work on a stack of that size with it.
pub(crate) fn console_unlockable_role() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let input = take_the_console().addr();
    if !in_a_small_working_set() {
        std::process::exit(crate::support::SKIPPED);
    }
    let ran = AtomicBool::new(false);
    let refused = strict(&[Guarantee::Locked], 8 << 20, || {
        ran.store(true, Ordering::Release);
        writers_and_look(input)
    });
    assert!(
        matches!(refused, Err(StrictError::NotGuaranteed(Guarantee::Locked))),
        "{refused:?}"
    );
    assert!(!ran.load(Ordering::Acquire));
}

/// Puts this process in a new job whose working set stays between 1 and 16 MiB, which the process
/// cannot move; whether Windows took it.
fn in_a_small_working_set() -> bool {
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_WORKINGSET,
        JOBOBJECT_BASIC_LIMIT_INFORMATION, JobObjectBasicLimitInformation, SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    // SAFETY: a new job without a name; its handle stays open for the role's life.
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return false;
    }
    let limits = JOBOBJECT_BASIC_LIMIT_INFORMATION {
        LimitFlags: JOB_OBJECT_LIMIT_WORKINGSET,
        MinimumWorkingSetSize: 1 << 20,
        MaximumWorkingSetSize: 16 << 20,
        ..Default::default()
    };
    // SAFETY: the limits live for the call, of the size given; the job is the one just made, and
    // the process the pseudo handle of this one.
    unsafe {
        SetInformationJobObject(
            job,
            JobObjectBasicLimitInformation,
            (&raw const limits).cast(),
            u32::try_from(mem::size_of::<JOBOBJECT_BASIC_LIMIT_INFORMATION>()).unwrap(),
        ) != 0
            && AssignProcessToJobObject(job, GetCurrentProcess()) != 0
    }
}

/// Lines typed on a console come whole to a reader of the whole input, until one begins with
/// Ctrl+Z, and a Ctrl+C ends a reading in the middle of a line.
pub(crate) fn a_console_is_read_whole() {
    let mut console = OnConsole::start("console-whole");
    // The console shows what is typed once a read waits for the line: a Ctrl+C before that ends no
    // read, and the reader need not notice it until Enter.
    console.type_after("[break]", "abc#");
    console.type_after("#", "\x03");
    console.type_after("[whole]", "z\u{e4}\u{1f600} \x1a\rsecond\r\x1a rest\r");
    console.type_after("[after]", "third\r");
    let (code, shown) = console.end();
    assert_eq!(code, 0, "the role failed; the console showed:\n{shown}");
}

/// The `console-whole` role, on the pseudo console its parent made.
pub(crate) fn console_whole_role() {
    take_the_console();
    StopHandling::new().unblock_signals().install().unwrap();
    let mut input = StandardInput::open().unwrap();
    let number = input.channel().unwrap();
    assert!(listed(number), "{number}");
    write_secret_to_stderr("[break]").unwrap();
    let error = input.read(&mut [0; 64]).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Other, "{error}");
    assert_eq!(stop_signal(), Some(StopSignal::Interrupt));
    secret_protection_core::forget_cancel();
    write_secret_to_stderr("[whole]").unwrap();
    // A byte at a time, then by a reader of a secret: a character is given in parts.
    let mut first = [0; 4];
    for byte in &mut first {
        assert_eq!(input.read(std::slice::from_mut(byte)).unwrap(), 1);
    }
    assert_eq!(&first, b"z\xc3\xa4\xf0");
    let rest = Secret::read_from(&mut input, 64, &[]).unwrap();
    assert_eq!(rest.as_bytes(), b"\x9f\x98\x80 \x1a\r\nsecond\r\n");
    write_secret_to_stderr("[after]").unwrap();
    let mut after = [0; 7];
    input.read_exact(&mut after).unwrap();
    assert_eq!(&after, b"third\r\n");
}

/// A stop that no key of the console gave comes before the line or the end typed after it, which
/// the next readings give. Whether the reading waited when the stop was recorded is not seen here:
/// that one during the console's read ends the reading is checked in the library's
/// `os::windows::input`.
pub(crate) fn a_stop_comes_before_a_line_typed_after_it() {
    let mut console = OnConsole::start("console-stop");
    console.type_after("[first]", "line\r");
    console.type_after("[second]", "\x1a\r");
    let (code, shown) = console.end();
    assert_eq!(code, 0, "the role failed; the console showed:\n{shown}");
}

/// The `console-stop` role, on the pseudo console its parent made.
pub(crate) fn console_stop_role() {
    take_the_console();
    let mut input = StandardInput::open().unwrap();
    for (told, expected) in [("[first]", &b"line\r\n"[..]), ("[second]", b"")] {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                // Time for the reading to come to its wait; one that begins later ends all the
                // same.
                std::thread::sleep(Duration::from_millis(300));
                secret_protection_core::record_cancel();
                std::io::stderr().write_all(told.as_bytes()).unwrap();
            });
            let error = input.read(&mut [0; 64]).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::Other, "{error}");
        });
        secret_protection_core::forget_cancel();
        let mut rest = Vec::new();
        while !rest.ends_with(b"\n") {
            let mut byte = [0; 1];
            if input.read(&mut byte).unwrap() == 0 {
                break;
            }
            rest.push(byte[0]);
        }
        assert_eq!(rest, expected);
    }
}

/// The console's modes come back after each way this crate switches them.
pub(crate) fn the_modes_of_a_console_come_back() {
    let (code, shown) = OnConsole::start("console-modes").end();
    assert_eq!(code, 0, "the role failed; the console showed:\n{shown}");
}

/// The `console-modes` role, with standard output and standard error opened apart, as two openings
/// of the console's one screen buffer.
pub(crate) fn console_modes_role() {
    let input = take_the_console();
    let output = open_console("CONOUT$");
    // SAFETY: the handle is this process's and stays open for its life.
    assert_ne!(unsafe { SetStdHandle(STD_ERROR_HANDLE, output) }, 0);
    let mode = |handle: HANDLE| {
        let mut mode = 0;
        // SAFETY: writes the mode of a console handle of this role into `mode`.
        assert_ne!(unsafe { GetConsoleMode(handle, &mut mode) }, 0);
        mode
    };
    let set = |handle: HANDLE, mode: u32| {
        // SAFETY: a console handle of this role, and a mode.
        assert_ne!(unsafe { SetConsoleMode(handle, mode) }, 0);
    };
    set(output, mode(output) & !ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    let (keys, plain) = (mode(input), mode(output));
    let acts = || mode(output) & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0;
    let enabled = || {
        let sequences = ControlSequences::enable().unwrap();
        assert!(sequences.on_stdout() && sequences.on_stderr() && acts());
        sequences
    };
    let sequences = enabled();
    let second = ControlSequences::enable().map(drop).unwrap_err();
    assert_eq!(second.kind(), std::io::ErrorKind::ResourceBusy);
    sequences.restore().unwrap();
    assert_eq!(mode(output), plain);
    // Saved modes put back meanwhile leave the sequences on until they are let go: saved before
    // they were asked for or after, on a buffer that carried them out already or not, with
    // standard error an opening of its own or standard output's.
    let on = plain | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    // SAFETY: asks for a standard handle of this process.
    let shared = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    for error in [shared, output] {
        // SAFETY: the handle is this process's and stays open for its life.
        assert_ne!(unsafe { SetStdHandle(STD_ERROR_HANDLE, error) }, 0);
        let before = TerminalState::save().unwrap();
        for found in [plain, on] {
            set(output, found);
            let sequences = enabled();
            let since = TerminalState::save().unwrap();
            set(input, keys & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT));
            since.restore().unwrap();
            assert!(acts() && mode(input) == keys);
            drop(sequences);
            assert_eq!(mode(output), found);
            let sequences = enabled();
            before.restore().unwrap();
            assert!(acts());
            sequences.restore().unwrap();
            assert_eq!(mode(output), plain, "found {found:#x}");
            // Of several put back while they are on, the last counts, whichever came before it.
            for (states, ends) in [
                ([&before, &since], found),
                ([&since, &before], plain),
                ([&since, &since], found),
            ] {
                set(output, found);
                let sequences = enabled();
                for state in states {
                    state.restore().unwrap();
                    assert!(acts() && mode(input) == keys);
                }
                sequences.restore().unwrap();
                assert_eq!(mode(output), ends, "found {found:#x}");
                // SAFETY: asks for a standard handle of this process.
                let error = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
                assert_eq!(mode(error), ends, "found {found:#x}");
            }
            set(output, plain);
        }
    }
    // Let go under a private screen, they stay on until the screen, which needs them, is left.
    let sequences = enabled();
    let screen = PrivateScreen::enter().unwrap();
    drop(sequences);
    assert!(acts());
    screen.leave().unwrap();
    assert_eq!(mode(output), plain);
    // Asked for under one, they stay on after it.
    let screen = PrivateScreen::enter().unwrap();
    let sequences = enabled();
    screen.leave().unwrap();
    assert!(acts());
    drop(sequences);
    assert_eq!(mode(output), plain);
    // What a command left switched comes back at the end of a hidden echo.
    let echo = HiddenEcho::hide().unwrap();
    assert!(HiddenInput::open(CtrlC::Key).is_err());
    set(input, keys & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT));
    echo.restore().unwrap();
    assert_eq!(mode(input), keys);
    // Before an exit everything comes back, whoever holds it, and nothing switches again.
    let (sequences, reading) = (enabled(), HiddenInput::open(CtrlC::Key).unwrap());
    let screen = PrivateScreen::enter().unwrap();
    assert_ne!(mode(input), keys);
    std::thread::spawn(restore_terminal_before_exit)
        .join()
        .unwrap()
        .unwrap();
    assert_eq!((mode(input), mode(output)), (keys, plain));
    drop((sequences, reading, screen));
    assert!(ControlSequences::enable().is_err());
    assert!(HiddenEcho::hide().is_err());
    assert!(HiddenInput::open(CtrlC::Key).is_err());
    assert!(PrivateScreen::enter().is_err());
    assert_eq!((mode(input), mode(output)), (keys, plain));
}

/// The console of this process, opened by its name.
fn open_console(name: &str) -> HANDLE {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: opens the console of this process by its name, which lives for the call.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    assert_ne!(handle, INVALID_HANDLE_VALUE, "no console {name:?}");
    handle
}

/// Whether the inventory of this process's channels holds the handle `number` tells.
fn listed(number: i32) -> bool {
    let open = secret_protection_core::open_channels().unwrap();
    (open.channels.iter()).any(|channel| channel.descriptor == number)
}

/// Makes the console this process is attached to its standard input, output and error, whatever
/// handles it started with, and returns the input.
fn take_the_console() -> HANDLE {
    let (input, output) = (open_console("CONIN$"), open_console("CONOUT$"));
    // SAFETY: the handles are this process's and stay open for its life.
    unsafe {
        assert_ne!(SetStdHandle(STD_INPUT_HANDLE, input), 0);
        assert_ne!(SetStdHandle(STD_OUTPUT_HANDLE, output), 0);
        assert_ne!(SetStdHandle(STD_ERROR_HANDLE, output), 0);
    }
    input
}

/// A role of this program on a pseudo console of its own: what [`OnConsole::type_after`] writes is
/// typed there, and what the console shows is collected.
struct OnConsole {
    console: HPCON,
    keys: File,
    shown: Arc<Mutex<Vec<u8>>>,
    reader: JoinHandle<()>,
    process: OwnedHandle,
}

impl OnConsole {
    fn start(role: &str) -> Self {
        let (console_input, keys) = pipe();
        let (shown_output, console_output) = pipe();
        let mut console: HPCON = 0;
        let size = COORD { X: 120, Y: 40 };
        // SAFETY: the console reads the one pipe and writes the other, through copies of its own.
        let made = unsafe {
            CreatePseudoConsole(
                size,
                console_input.as_raw_handle(),
                console_output.as_raw_handle(),
                0,
                &mut console,
            )
        };
        assert_eq!(made, 0, "no pseudo console: {made:#x}");
        drop((console_input, console_output));
        let shown = Arc::new(Mutex::new(Vec::new()));
        let collected = Arc::clone(&shown);
        let reader = std::thread::spawn(move || {
            let mut shown_output = File::from(shown_output);
            let mut buffer = [0_u8; 4096];
            while let Ok(read @ 1..) = shown_output.read(&mut buffer) {
                collected.lock().unwrap().extend_from_slice(&buffer[..read]);
            }
        });
        let process = spawn_on(console, role);
        Self {
            console,
            keys: File::from(keys),
            shown,
            reader,
            process,
        }
    }

    /// Types `keys` once the console shows `prompt`, which a reading writes after its switch.
    fn type_after(&mut self, prompt: &str, keys: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let shows = || self.text().contains(prompt);
        while !shows() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let shown = shows();
        if !shown {
            // SAFETY: ends the child, whose handle this value holds.
            unsafe { TerminateProcess(self.process.as_raw_handle(), 1) };
        }
        assert!(shown, "no {prompt:?} on the console:\n{}", self.text());
        self.keys.write_all(keys.as_bytes()).unwrap();
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.shown.lock().unwrap()).into_owned()
    }

    /// Closes the console while the role runs, then waits for the role to end and the close to
    /// be done, 30 seconds at most for both, and returns the role's exit code, `None` where it did
    /// not end, and what the console showed.
    fn close_while_running(self) -> (Option<u32>, String) {
        let until = Instant::now() + Duration::from_secs(30);
        let console = self.console;
        let (closed, closing) = std::sync::mpsc::channel();
        // A close that waits for the console's clients, as on some Windows, waits on its own
        // thread.
        std::thread::spawn(move || {
            // SAFETY: closes the console made in `start`, once; its pipes then end the reader.
            unsafe { ClosePseudoConsole(console) };
            let _ = closed.send(());
        });
        let left = || until.saturating_duration_since(Instant::now());
        let process = self.process.as_raw_handle();
        let milliseconds = u32::try_from(left().as_millis()).unwrap_or(u32::MAX);
        // SAFETY: waits on the child's handle, which this value holds.
        let ended = unsafe { WaitForSingleObject(process, milliseconds) } == WAIT_OBJECT_0;
        let closed_in_time = closing.recv_timeout(left()).is_ok();
        let code = if ended {
            let mut code = 0;
            // SAFETY: writes the exit code of the ended child into `code`.
            assert_ne!(unsafe { GetExitCodeProcess(process, &mut code) }, 0);
            Some(code)
        } else {
            // SAFETY: ends the child, whose handle this value holds.
            unsafe { TerminateProcess(process, 1) };
            None
        };
        // Until the close is done the console's output stays open, and the reader with it.
        assert!(
            closed_in_time,
            "the console did not close within 30 seconds; the role ended with {code:x?}"
        );
        drop(self.keys);
        self.reader.join().unwrap();
        let shown = String::from_utf8_lossy(&self.shown.lock().unwrap()).into_owned();
        (code, shown)
    }

    /// Waits for the role to end, closes the console, and returns the role's exit code and what
    /// the console showed.
    fn end(self) -> (u32, String) {
        let process = self.process.as_raw_handle();
        // SAFETY: waits on the child's handle, which this value holds.
        let ended = unsafe { WaitForSingleObject(process, 60_000) } == WAIT_OBJECT_0;
        if !ended {
            // SAFETY: as above.
            unsafe { TerminateProcess(process, 1) };
        }
        assert!(ended, "the role did not end:\n{}", self.text());
        let mut code = 0;
        // SAFETY: writes the exit code of the ended child into `code`.
        assert_ne!(unsafe { GetExitCodeProcess(process, &mut code) }, 0);
        // SAFETY: closes the console made in `start`, once; its pipes then end the reader.
        unsafe { ClosePseudoConsole(self.console) };
        drop(self.keys);
        self.reader.join().unwrap();
        let shown = String::from_utf8_lossy(&self.shown.lock().unwrap()).into_owned();
        (code, shown)
    }
}

/// A new pipe: its reading end, then its writing end.
fn pipe() -> (OwnedHandle, OwnedHandle) {
    let (mut read, mut write) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: writes the two new handles, which no child inherits.
    let made = unsafe { CreatePipe(&mut read, &mut write, ptr::null(), 0) };
    assert_ne!(made, 0);
    // SAFETY: the handles were just made and nothing else owns them.
    unsafe {
        (
            OwnedHandle::from_raw_handle(read),
            OwnedHandle::from_raw_handle(write),
        )
    }
}

/// Starts this program in `role`, attached to `console`, with no handle of this process: its
/// standard handles are left invalid, so that none of this process's comes before the console.
fn spawn_on(console: HPCON, role: &str) -> OwnedHandle {
    let mut size = 0;
    // SAFETY: asks only for the size of a list of one attribute.
    unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut size) };
    let mut list = vec![0_u64; size.div_ceil(8)];
    let attributes: LPPROC_THREAD_ATTRIBUTE_LIST = list.as_mut_ptr().cast();
    // SAFETY: the list has the room the first call asked for and lives until it is deleted.
    unsafe {
        assert_ne!(
            InitializeProcThreadAttributeList(attributes, 1, 0, &mut size),
            0
        );
        assert_ne!(
            UpdateProcThreadAttribute(
                attributes,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                // The attribute's value is the console's handle itself.
                ptr::without_provenance(console.cast_unsigned()),
                mem::size_of::<HPCON>(),
                ptr::null_mut(),
                ptr::null(),
            ),
            0
        );
    }
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = INVALID_HANDLE_VALUE;
    startup.StartupInfo.hStdOutput = INVALID_HANDLE_VALUE;
    startup.StartupInfo.hStdError = INVALID_HANDLE_VALUE;
    startup.lpAttributeList = attributes;
    let program = std::env::current_exe().unwrap();
    let mut line: Vec<u16> = format!("\"{}\"", program.display())
        .encode_utf16()
        .chain([0])
        .collect();
    // This process's variables and the role, sorted by name without regard to case, as Windows
    // keeps a block.
    let mut variables: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(name, _)| name != crate::ROLE)
        .chain([(crate::ROLE.into(), role.into())])
        .collect();
    variables.sort_by_key(|(name, _)| name.to_ascii_uppercase());
    let mut environment: Vec<u16> = Vec::new();
    for (name, value) in &variables {
        environment.extend(name.encode_wide().chain([u16::from(b'=')]));
        environment.extend(value.encode_wide().chain([0]));
    }
    environment.push(0);
    let mut started = PROCESS_INFORMATION::default();
    // SAFETY: every pointer names a value that lives for the call; no handle is inherited.
    let created = unsafe {
        CreateProcessW(
            ptr::null(),
            line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            environment.as_ptr().cast(),
            ptr::null(),
            &startup.StartupInfo,
            &mut started,
        )
    };
    // SAFETY: the list was initialized above and nothing uses it any more.
    unsafe { DeleteProcThreadAttributeList(attributes) };
    assert_ne!(created, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: the handles of the new process and thread, which this function owns.
    unsafe {
        drop(OwnedHandle::from_raw_handle(started.hThread));
        OwnedHandle::from_raw_handle(started.hProcess)
    }
}
