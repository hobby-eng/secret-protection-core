//! The modes of a console's output and input after this crate gave them back, for AUD-098-FUN001 to
//! FUN003. `console LOG` writes a line a case to LOG; it needs a console, under Wine a
//! pseudo-terminal. Exit 1 where control sequences or the input's mode stay other than before.
use secret_protection_core::{
    ControlSequences, CtrlC, HiddenEcho, HiddenInput, PrivateScreen, TerminalState,
};
use std::ptr;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Console::*;

fn open(name: &str) -> HANDLE {
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let h = unsafe {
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
    assert_ne!(
        h,
        INVALID_HANDLE_VALUE,
        "{}",
        std::io::Error::last_os_error()
    );
    h
}
fn mode(h: HANDLE) -> u32 {
    let mut m = 0;
    assert_ne!(unsafe { GetConsoleMode(h, &mut m) }, 0);
    m
}
fn main() {
    let log = std::env::args().nth(1).unwrap();
    let mut wrong = false;
    let mut said = String::new();
    let (input, output) = (open("CONIN$"), open("CONOUT$"));
    unsafe {
        SetStdHandle(STD_INPUT_HANDLE, input);
        SetStdHandle(STD_OUTPUT_HANDLE, output);
        SetStdHandle(STD_ERROR_HANDLE, output);
    }
    let vt = ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    let plain = (mode(output) & !ENABLE_VIRTUAL_TERMINAL_PROCESSING) | ENABLE_PROCESSED_OUTPUT;
    let set = |h, m| assert_ne!(unsafe { SetConsoleMode(h, m) }, 0);
    let mut say = |what: &str, keys: u32| {
        said.push_str(&format!(
            "{what}: output {:#x} (sequences {}), input {:#x} (as before {})\n",
            mode(output),
            mode(output) & vt == vt,
            mode(input),
            mode(input) == keys
        ));
        // Asked alone (G), the question may leave them on, as the guide says.
        let on = mode(output) & vt == vt;
        wrong |= mode(input) != keys || on != what.starts_with(['E', 'F', 'G']);
        std::fs::write(&log, &said).unwrap();
    };
    set(output, plain);
    let keys = mode(input);
    say("A at the start", keys);
    let screen = PrivateScreen::enter().unwrap();
    let echo = HiddenEcho::hide().unwrap();
    screen.leave().unwrap();
    say("A hidden echo begun under a screen, the screen left", keys);
    let r = echo.restore();
    say(&format!("A after HiddenEcho::restore {r:?}"), keys);
    set(output, plain);
    let screen = PrivateScreen::enter().unwrap();
    let state = TerminalState::save().unwrap();
    screen.leave().unwrap();
    say("B saved under a screen, the screen left", keys);
    let r = state.restore();
    say(&format!("B after TerminalState::restore {r:?}"), keys);
    set(output, plain);
    let reading = HiddenInput::open(CtrlC::Key).unwrap();
    let state = TerminalState::save();
    reading.restore().unwrap();
    say("C saved during a reading, the reading restored", keys);
    // A save refused leaves nothing to put back.
    let r = state.map(|state| state.restore());
    say(&format!("C after TerminalState::restore {r:?}"), keys);
    set(input, keys);
    set(output, plain);
    let sequences = ControlSequences::enable().unwrap();
    let state = TerminalState::save().unwrap();
    let echo = HiddenEcho::hide().unwrap();
    sequences.restore().unwrap();
    let r = echo.restore();
    say(
        &format!(
            "D hidden echo begun under ControlSequences let go before it, after its restore {r:?}"
        ),
        keys,
    );
    set(output, plain);
    let r = state.restore();
    say(
        &format!(
            "D TerminalState saved under ControlSequences let go before it, after its restore {r:?}"
        ),
        keys,
    );
    set(output, plain);
    let screen = PrivateScreen::enter().unwrap();
    let acts = secret_protection_core::terminal_acts_on_sequences();
    screen.leave().unwrap();
    say(
        &format!("E terminal_acts_on_sequences {acts} under a screen, the screen left"),
        keys,
    );
    set(output, plain);
    let sequences = ControlSequences::enable().unwrap();
    let acts = secret_protection_core::terminal_acts_on_sequences();
    sequences.restore().unwrap();
    say(
        &format!("F terminal_acts_on_sequences {acts} under ControlSequences, it let go"),
        keys,
    );
    set(output, plain);
    let acts = secret_protection_core::terminal_acts_on_sequences();
    say(&format!("G terminal_acts_on_sequences {acts} alone"), keys);
    std::process::exit(i32::from(wrong));
}
