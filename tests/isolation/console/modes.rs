//! What the console's modes are once everything that this crate switches for a while is let go: a
//! private screen, [`ControlSequences`], a hidden echo and a state kept and put back, alone and in
//! every order.

use std::io::ErrorKind;

use secret_protection_core::{
    ControlSequences, CtrlC, HiddenEcho, HiddenInput, PrivateScreen, TerminalState,
    restore_terminal_before_exit,
};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Console::{
    ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_OUTPUT,
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_ERROR_HANDLE,
    STD_OUTPUT_HANDLE, SetConsoleMode, SetStdHandle,
};

use super::{OnConsole, open_console, take_the_console};
use crate::support::refusal;

/// The mode of the console handle `handle`.
fn mode(handle: HANDLE) -> u32 {
    let mut mode = 0;
    // SAFETY: writes the mode of a console handle of this role into `mode`.
    assert_ne!(unsafe { GetConsoleMode(handle, &mut mode) }, 0);
    mode
}

fn set(handle: HANDLE, mode: u32) {
    // SAFETY: a console handle of this role, and a mode.
    assert_ne!(unsafe { SetConsoleMode(handle, mode) }, 0);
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
    let busy = HiddenInput::open(CtrlC::Key).map(drop);
    assert_eq!(busy.unwrap_err().kind(), ErrorKind::ResourceBusy);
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
    let ending = Some(crate::support::ENDING.to_owned());
    assert_eq!(refusal(ControlSequences::enable()), ending);
    assert_eq!(refusal(HiddenEcho::hide()), ending);
    assert_eq!(refusal(HiddenInput::open(CtrlC::Key)), ending);
    assert_eq!(refusal(PrivateScreen::enter()), ending);
    assert_eq!((mode(input), mode(output)), (keys, plain));
}

/// Every order of the steps below ends with the console's own mode.
pub(crate) fn no_order_leaves_a_console_changed() {
    let (code, shown) = OnConsole::start("console-orders").end();
    let last = shown.get(shown.len().saturating_sub(2000)..);
    assert_eq!(
        code, 0,
        "the role failed; the console showed last:\n{last:?}"
    );
}

/// Every order of five steps that change the mode of the console's output, put it back or keep it
/// for later, against the one rule for all of them: what this crate changed for a while is never
/// taken for the console's own mode. That one changes only as `terminal_acts_on_sequences` asks for
/// it, which lasts past everything but a state kept before, and as a state kept goes back; it is there once everything is let go, and until then the
/// console carries control sequences out as long as anything needs them.
///
/// A state is put back only once one was kept: an order with that step before is a shorter one.
pub(crate) fn console_orders_role() {
    const STEPS: u32 = 6;
    const LENGTH: u32 = 5;
    const KEEP: u32 = 3;
    const PUT_BACK: u32 = 4;
    let _input = take_the_console();
    let output = open_console("CONOUT$");
    // SAFETY: the handle is this process's and stays open for its life.
    assert_ne!(unsafe { SetStdHandle(STD_ERROR_HANDLE, output) }, 0);
    let now = || mode(output);
    set(output, now() & !ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    let plain = now();
    let on = plain | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    for order in 0..STEPS.pow(LENGTH) {
        let steps = (0..LENGTH).map(|place| order / STEPS.pow(place) % STEPS);
        if steps.clone().find(|step| [KEEP, PUT_BACK].contains(step)) == Some(PUT_BACK) {
            continue;
        }
        let mut own = plain;
        set(output, own);
        let (mut screen, mut sequences, mut echo, mut state) = (None, None, None, None);
        for (place, step) in steps.enumerate() {
            match step {
                0 => match screen.take() {
                    None => screen = Some(PrivateScreen::enter().unwrap()),
                    Some(up) => PrivateScreen::leave(up).unwrap(),
                },
                1 => match sequences.take() {
                    None => sequences = Some(ControlSequences::enable().unwrap()),
                    Some(asked) => ControlSequences::restore(asked).unwrap(),
                },
                2 => match echo.take() {
                    None => echo = Some((HiddenEcho::hide().unwrap(), own)),
                    // Refused while a screen is up, which holds the mode, and then let go all the
                    // same.
                    Some((hidden, kept)) => {
                        let back = HiddenEcho::restore(hidden).map_err(|error| error.kind());
                        if screen.is_none() {
                            assert_eq!(back, Ok(()), "order {order}");
                            own = kept;
                        } else {
                            assert_eq!(back, Err(ErrorKind::ResourceBusy), "order {order}");
                        }
                    }
                },
                KEEP => match TerminalState::save() {
                    Ok(saved) if echo.is_none() => state = Some((saved, own)),
                    saved => {
                        let refused = saved.map(drop).map_err(|error| error.kind());
                        assert_eq!(refused, Err(ErrorKind::ResourceBusy), "order {order}");
                        assert!(echo.is_some(), "order {order}");
                    }
                },
                PUT_BACK => {
                    if let Some((saved, kept)) = &state {
                        let back = saved.restore().map_err(|error| error.kind());
                        if screen.is_none() && echo.is_none() {
                            assert_eq!(back, Ok(()), "order {order}");
                            own = *kept;
                        } else {
                            assert_eq!(back, Err(ErrorKind::ResourceBusy), "order {order}");
                        }
                    }
                }
                _ => {
                    assert!(secret_protection_core::terminal_acts_on_sequences());
                    own = on;
                    // Also after a hidden echo that is there.
                    if let Some((_, kept)) = &mut echo {
                        *kept = on;
                    }
                }
            }
            let needed = screen.is_some() || sequences.is_some();
            let expected = if needed { on } else { own };
            assert_eq!(now(), expected, "order {order}, step {place}");
        }
        if let Some(screen) = screen {
            screen.leave().unwrap();
        }
        drop(sequences);
        assert_eq!(now(), own, "order {order}");
        if let Some((hidden, kept)) = echo {
            hidden.restore().unwrap();
            assert_eq!(now(), kept, "order {order}");
        }
    }
}
