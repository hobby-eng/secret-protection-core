//! What `read_hidden_line` makes of typed input: a Unix terminal sends UTF-8, the Windows console
//! UTF-16, and the editor drops escape sequences and refuses, keeps or drops control keys. The
//! first byte sets the line's capacity, the second which input the rest is and what control keys
//! do. The line is compared with a model of it, written apart from the crate's own steps.
#![no_main]

use libfuzzer_sys::fuzz_target;
use secret_protection_core::{ControlKeys, LineEnd, fuzzing};

#[path = "../../tests/support/typed_line.rs"]
mod typed_line;

fuzz_target!(|bytes: &[u8]| {
    let [capacity, kind, input @ ..] = bytes else {
        return;
    };
    let capacity = usize::from(*capacity);
    let controls = match (kind >> 1) % 3 {
        0 => ControlKeys::Refuse,
        1 => ControlKeys::Keep,
        _ => ControlKeys::Drop,
    };
    // What was typed, up to where it is no text, and whether it ends there.
    let ((text, broken), (ended, line)) = if kind & 1 == 0 {
        let typed = match std::str::from_utf8(input) {
            Ok(text) => (text.chars().collect(), false),
            Err(error) => {
                let valid = String::from_utf8_lossy(&input[..error.valid_up_to()]);
                (valid.chars().collect::<Vec<char>>(), true)
            }
        };
        (typed, fuzzing::edit_utf8(input, capacity, controls))
    } else {
        let units: Vec<u16> = input
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        let typed: Vec<_> = char::decode_utf16(units.iter().copied()).collect();
        let text: Vec<char> = typed
            .iter()
            .map_while(|key| key.as_ref().ok().copied())
            .collect();
        let broken = text.len() < typed.len();
        (
            (text, broken),
            fuzzing::edit_utf16(&units, capacity, controls),
        )
    };
    // The line never outgrows its capacity. Dropped control keys never reach it, and a refused
    // one never reaches a line taken. The only errors are input that is no text and, at Enter, a
    // line longer than allowed, a key whose character was not told for certain and, where they are
    // refused, a control key.
    assert!(line.len() <= capacity);
    let held = line.chars().any(char::is_control);
    match controls {
        ControlKeys::Drop => assert!(!held),
        ControlKeys::Refuse => assert!(!(held && matches!(ended, Ok(LineEnd::Entered)))),
        ControlKeys::Keep => {}
    }
    // And it is, to the character, what the keys typed make of it.
    let found = (ended.map_err(|error| error.kind()), line);
    assert!(
        found == typed_line::expected(&text, broken, capacity, controls),
        "the line is not what was typed"
    );
});
