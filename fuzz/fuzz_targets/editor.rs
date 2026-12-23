//! What `read_hidden_line` makes of typed input: a Unix terminal sends UTF-8, the Windows console
//! UTF-16, and the editor drops escape sequences and refuses, keeps or drops control keys. The
//! first byte sets the line's capacity, the second which input the rest is and what control keys
//! do. The line is compared with a model of it, written apart from the crate's own steps.
#![no_main]

use std::io::ErrorKind;

use libfuzzer_sys::fuzz_target;
use secret_protection_core::{ControlKeys, LineEnd, fuzzing};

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
    // one never reaches a line taken. The only errors are input that is no text, a line longer
    // than allowed and, where they are refused, a control key at Enter.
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
        found == expected(&text, broken, capacity, controls),
        "the line is not what was typed"
    );
});

/// The keys that count, in order: `text` without the escape sequences of arrow, function and mouse
/// keys, found with a look ahead where the crate goes a key at a time. An Escape alone gives
/// nothing, and a control key inside a sequence ends it and counts, but for Delete and the C1
/// controls in a mouse report, which are part of it.
fn keys(text: &[char]) -> Vec<char> {
    let (mut kept, mut at) = (Vec::new(), 0);
    // How many characters from `at` on are of a kind, `most` at most.
    let run = |at: usize, most: usize, kind: &dyn Fn(char) -> bool| {
        let rest = text.get(at..).unwrap_or_default();
        rest.iter().take(most).take_while(|&&key| kind(key)).count()
    };
    while let Some(&key) = text.get(at) {
        at += 1;
        if key != '\u{1b}' {
            kept.push(key);
            continue;
        }
        match (text.get(at), text.get(at + 1)) {
            // F1 to F5 of the Linux console: a second bracket and a letter.
            (Some('['), Some('[')) => at += 2 + run(at + 2, 1, &|key| !key.is_control()),
            // A mouse report: three characters after the M.
            (Some('['), Some('M')) => at += 2 + run(at + 2, 3, &|key| key >= ' '),
            (Some('['), _) => {
                at += 1 + run(at + 1, usize::MAX, &|key| (' '..='?').contains(&key));
                at += run(at, 1, &|key| ('@'..='~').contains(&key));
            }
            (Some('O'), _) => {
                at += 1 + run(at + 1, usize::MAX, &|key| ('0'..='?').contains(&key));
                // Enter of the keypad.
                if text.get(at) == Some(&'M') {
                    kept.push('\r');
                }
                at += run(at, 1, &|key| !key.is_control());
            }
            // Alt with a key: the key.
            (Some(&key), _) if !key.is_control() => {
                kept.push(key);
                at += 1;
            }
            _ => {}
        }
    }
    kept
}

/// How the line ends and what it holds, worked out from every key typed, each kept with whether it
/// found room: one that did not leaves none for those after it until it is taken back.
fn expected(
    text: &[char],
    broken: bool,
    capacity: usize,
    controls: ControlKeys,
) -> (Result<LineEnd, ErrorKind>, String) {
    let mut typed: Vec<(char, bool)> = Vec::new();
    let mut bytes = 0;
    let held = |typed: &[(char, bool)]| -> String {
        typed.iter().filter(|key| key.1).map(|key| key.0).collect()
    };
    for key in keys(text) {
        let whole = typed.last().is_none_or(|last| last.1);
        match key {
            '\r' | '\n' => {
                let line = held(&typed);
                let ended = if !whole {
                    Err(ErrorKind::InvalidInput)
                } else if controls == ControlKeys::Refuse && line.chars().any(char::is_control) {
                    Err(ErrorKind::InvalidData)
                } else {
                    Ok(LineEnd::Entered)
                };
                return (ended, line);
            }
            '\u{7f}' | '\u{8}' => {
                if let Some((last, true)) = typed.pop() {
                    bytes -= last.len_utf8();
                }
            }
            '\u{15}' => {
                typed.clear();
                bytes = 0;
            }
            '\u{3}' => return (Ok(LineEnd::Cancelled), held(&typed)),
            '\u{4}' | '\u{1a}' if typed.is_empty() => {
                return (Ok(LineEnd::EndOfInput), String::new());
            }
            key if key.is_control() && controls == ControlKeys::Drop => {}
            key => {
                let room = whole && bytes + key.len_utf8() <= capacity;
                bytes += if room { key.len_utf8() } else { 0 };
                typed.push((key, room));
            }
        }
    }
    let ended = if broken {
        Err(ErrorKind::InvalidData)
    } else {
        Ok(LineEnd::EndOfInput)
    };
    (ended, held(&typed))
}
