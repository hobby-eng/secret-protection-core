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
    CtrlC, HiddenInput, LineEnd, PrivateScreen, SecretLine, StopHandling, StopSignal,
    TerminalState, on_stop_signal, read_hidden_line, stop_signal, write_secret_to_stderr,
};
use windows_sys::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    COORD, CTRL_BREAK_EVENT, ClosePseudoConsole, CreatePseudoConsole, ENABLE_ECHO_INPUT,
    ENABLE_LINE_INPUT, GenerateConsoleCtrlEvent, GetConsoleMode, GetNumberOfConsoleInputEvents,
    HPCON, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleMode, SetStdHandle,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject,
};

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
    keys.restore().unwrap();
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
}

/// Makes the console this process is attached to its standard input, output and error, whatever
/// handles it started with, and returns the input.
/// Puts `releases` key releases into the console's input, then a press of `typed` where one is
/// given, as keys typed ahead of a look come.
fn put_keys(input: HANDLE, releases: usize, typed: Option<char>) {
    use windows_sys::Win32::System::Console::{INPUT_RECORD, KEY_EVENT, WriteConsoleInputW};
    let key = |down: bool, unit: u16| {
        // SAFETY: an all-zero INPUT_RECORD is valid; its key event is filled in below.
        let mut record: INPUT_RECORD = unsafe { mem::zeroed() };
        record.EventType = u16::try_from(KEY_EVENT).unwrap();
        record.Event.KeyEvent.bKeyDown = i32::from(down);
        record.Event.KeyEvent.wRepeatCount = 1;
        record.Event.KeyEvent.uChar.UnicodeChar = unit;
        record
    };
    let mut records: Vec<INPUT_RECORD> =
        (0..releases).map(|_| key(false, u16::from(b'r'))).collect();
    records.extend(typed.map(|typed| key(true, u16::try_from(u32::from(typed)).unwrap())));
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

fn take_the_console() -> HANDLE {
    let open = |name: &str| {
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
    };
    let (input, output) = (open("CONIN$"), open("CONOUT$"));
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
