//! A model of the line that keys typed at a hidden prompt make, written apart from the crate's own
//! steps: it looks ahead where the crate goes a key at a time. The unit tests of `src/input.rs`
//! and the fuzz target `editor` compare the crate with it.

use std::io::ErrorKind;

use super::{ControlKeys, LineEnd};

/// The keys that count, in order: `text` without the escape sequences of arrow, function and mouse
/// keys, found with a look ahead where the crate goes a key at a time; `None` for a key whose
/// character its sequence does not tell. An Escape alone gives nothing, and a control key inside a
/// sequence ends it and counts, but for Delete and the C1 controls in a mouse report, which are
/// part of it.
fn keys(text: &[char]) -> Vec<Option<char>> {
    let (mut kept, mut at) = (Vec::new(), 0);
    // How many characters from `at` on are of a kind, `most` at most.
    let run = |at: usize, most: usize, kind: &dyn Fn(char) -> bool| {
        let rest = text.get(at..).unwrap_or_default();
        rest.iter().take(most).take_while(|&&key| kind(key)).count()
    };
    while let Some(&key) = text.get(at) {
        at += 1;
        if key != '\u{1b}' {
            kept.push(Some(key));
            continue;
        }
        match (text.get(at), text.get(at + 1)) {
            // F1 to F5 of the Linux console: a second bracket and a letter.
            (Some('['), Some('[')) => at += 2 + run(at + 2, 1, &|key| !key.is_control()),
            // A mouse report: three characters after the M.
            (Some('['), Some('M')) => at += 2 + run(at + 2, 3, &|key| key >= ' '),
            (Some('['), _) => {
                let digits = run(at + 1, usize::MAX, &|key| key.is_ascii_digit());
                if digits > 0 && text.get(at + 1 + digits) == Some(&'$') {
                    // rxvt's Shift with Home, Delete and others: a number and a dollar sign.
                    at += digits + 2;
                } else {
                    let first = at + 1;
                    at = first + run(first, usize::MAX, &|key| (' '..='?').contains(&key));
                    let inside: String = text[first..at].iter().collect();
                    if let Some(&last) = text.get(at)
                        && ('@'..='~').contains(&last)
                    {
                        kept.extend(encoded(&inside, last));
                        at += 1;
                    }
                }
            }
            (Some('O'), _) => {
                at += 1 + run(at + 1, usize::MAX, &|key| ('0'..='?').contains(&key));
                // The keypad: each letter stands for the character drawn below it.
                let letters = " IMXjklmnopqrstuvwxy".chars();
                let drawn = " \t\r=*+?-?/0123456789".chars();
                let last = text.get(at).copied().filter(|key| !key.is_control());
                kept.extend(
                    letters
                        .zip(drawn)
                        .filter(|&(letter, _)| last == Some(letter))
                        .map(|(_, drawn)| (drawn != '?').then_some(drawn)),
                );
                at += usize::from(last.is_some());
            }
            // Alt with a key: the key.
            (Some(&key), _) if !key.is_control() => {
                kept.push(Some(key));
                at += 1;
            }
            _ => {}
        }
    }
    kept
}

/// The key that a program left the terminal to encode, from what stands `inside` ESC [ and its
/// `last` character: outside, nothing for a sequence that is no such key, or one that brings no
/// character; inside, nothing where the character is not certain.
fn encoded(inside: &str, last: char) -> Option<Option<char>> {
    if inside.is_empty() || inside.contains(|key| (' '..='/').contains(&key) || key > ';') {
        return None;
    }
    // One of more digits than a number holds is no character's.
    let number = |part: &str| match part {
        "" => 0,
        _ => part.parse().unwrap_or(u32::MAX),
    };
    let fields: Vec<Vec<u32>> = inside
        .split(';')
        .map(|field| field.split(':').map(number).collect())
        .collect();
    if last == 'u' {
        return kittys(&fields);
    }
    let one = |field: &Vec<u32>| <[u32; 1]>::try_from(&field[..]).ok().map(|[one]| one);
    let whole: Option<Vec<u32>> = fields.iter().map(one).collect();
    let key = match (last, whole.as_deref()) {
        // The Windows console's own: key, scan code, character, down, modifiers and repeats.
        ('_', _) if fields.len() > 6 => None,
        ('_', Some(&[_, _, 0, ..] | &[_] | &[_, _])) => return None,
        ('_', Some(&[18, _, _])) => None,
        ('_', Some(&[_, _, _])) => return None,
        ('_', Some(&[key, _, code, down, ref rest @ ..])) => {
            if down == 0 && key != 18 {
                return None;
            }
            // By its number in a code page that nothing here tells.
            if key == 18 && code >= 128 {
                return Some(None);
            }
            match rest.get(1).copied().unwrap_or(1) {
                0 | 1 => return (code != 27).then(|| char::from_u32(code)),
                2..=65535 if matches!(code, 3 | 10 | 13 | 21) => char::from_u32(code),
                _ => None,
            }
        }
        // xterm's: 27, modifiers and one more, the character.
        ('~', Some(&[27, modifiers, code])) => char::from_u32(code).and_then(|key| {
            if key.is_control() || private(key) != Some(key) || (modifiers.max(1) - 1) & 4 == 0 {
                private(key)
            } else {
                with_ctrl(key, modifiers)
            }
        }),
        ('~', _) if fields.len() < 3 || fields[0][0] != 27 => return None,
        ('~' | '_', _) => None,
        _ => return None,
    };
    // Escape itself, and a key that brings no character.
    (key != Some('\u{1b}')).then_some(key)
}

/// The same for kitty's form, and xterm's other one, from the parts of its `fields`: the character
/// without Shift, with it and on another layout; modifiers and one more, and 3 for a key let go;
/// what it typed.
fn kittys(fields: &[Vec<u32>]) -> Option<Option<char>> {
    let part = |field: usize, part: usize| {
        let parts = fields.get(field).map_or(&[][..], |parts| &parts[..]);
        parts.get(part).copied().unwrap_or(0)
    };
    let (event, typed, modifiers) = (part(1, 1), part(2, 0), part(1, 0));
    if event == 3 {
        return None;
    }
    let known = fields.iter().zip([3, 2, 1]);
    if event > 3 || fields.len() > 3 || known.into_iter().any(|(parts, most)| parts.len() > most) {
        return Some(None);
    }
    let held = modifiers.saturating_sub(1) & !128;
    let key = if typed != 0 {
        char::from_u32(typed)
    } else if part(0, 1) != 0 && held == 1 {
        char::from_u32(part(0, 1)).and_then(private)
    } else {
        char::from_u32(part(0, 0)).and_then(|key| {
            if held == 0 || key.is_control() || private(key) != Some(key) {
                private(key)
            } else {
                with_ctrl(key, modifiers)
            }
        })
    };
    (key != Some('\u{1b}')).then_some(key)
}

/// What `key` stands for among kitty's numbers for keys without a character, Escape here, or among
/// those of its keypad.
fn private(key: char) -> Option<char> {
    match u32::from(key) {
        57414 => Some('\r'),
        57399..=57416 => None,
        57344..=63743 => Some('\u{1b}'),
        _ => Some(key),
    }
}

/// The control character of `key` with Ctrl, and Shift or a lock at most, held.
fn with_ctrl(key: char, modifiers: u32) -> Option<char> {
    let only_ctrl = modifiers.saturating_sub(1) & !(1 | 64 | 128) == 4;
    let place = "@abcdefghijklmnopqrstuvwxyz[\\]^_".find(key.to_ascii_lowercase());
    let place = if key == ' ' { Some(0) } else { place };
    let code = place.filter(|_| only_ctrl)?;
    char::from_u32(u32::try_from(code).ok()?)
}

/// How the line ends and what it holds, worked out from every key typed, each kept with whether it
/// found room: one that did not leaves none for those after it until it is taken back, and neither
/// does one whose character is not certain.
pub(super) fn expected(
    text: &[char],
    broken: bool,
    capacity: usize,
    controls: ControlKeys,
) -> (Result<LineEnd, ErrorKind>, String) {
    let mut typed: Vec<(Option<char>, bool)> = Vec::new();
    let mut bytes = 0;
    let held = |typed: &[(Option<char>, bool)]| -> String {
        let held = typed.iter().filter(|key| key.1);
        held.filter_map(|key| key.0).collect()
    };
    for key in keys(text) {
        let whole = typed.last().is_none_or(|last| last.1);
        let Some(key) = key else {
            typed.push((None, false));
            continue;
        };
        match key {
            '\r' | '\n' => {
                let line = held(&typed);
                let first_out = typed.iter().find(|key| !key.1);
                let ended = if let Some((first_out, _)) = first_out {
                    Err(match first_out {
                        Some(_) => ErrorKind::InvalidInput,
                        None => ErrorKind::InvalidData,
                    })
                } else if controls == ControlKeys::Refuse && line.chars().any(char::is_control) {
                    Err(ErrorKind::InvalidData)
                } else {
                    Ok(LineEnd::Entered)
                };
                return (ended, line);
            }
            '\u{7f}' | '\u{8}' => {
                if let Some((Some(last), true)) = typed.pop() {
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
                typed.push((Some(key), room));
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
