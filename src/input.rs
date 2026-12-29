//! A GUI can forward individual keystrokes to a worker that holds the text in a [`SecretLine`].
//! The GUI sees each key event. Its toolkit and the application control any copies they retain.
//! On a terminal, [`read_hidden_line`] reads the keys into a line without showing them, and
//! [`HiddenInput`] switches the terminal for a program that edits its line itself;
//! [`read_secret_line`] reads a line of a script's standard input, and [`StandardInput`] gives all
//! of it to a reader, with no buffer in between.

#[cfg(any(unix, windows))]
use std::io;

use zeroize::Zeroize;

use crate::protect::{Secret, SecretError};

#[cfg(any(unix, windows))]
mod hidden;
#[cfg(any(unix, windows))]
mod keys;
#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod on_a_terminal;
#[cfg(any(unix, windows))]
mod piped;
#[cfg(any(unix, windows))]
mod state;
#[cfg(any(unix, windows))]
mod whole;

/// What a line of typed keys becomes, worked out apart from [`edit`].
#[cfg(all(test, any(unix, windows)))]
#[path = "../tests/support/typed_line.rs"]
mod typed_line;

#[cfg(any(unix, windows))]
pub use hidden::{CtrlC, HiddenInput};
#[cfg(any(unix, windows))]
use keys::{Sequence, Typed};
#[cfg(all(fuzzing, any(unix, windows)))]
pub(crate) use piped::{DROPPED_BYTES, line_of};
#[cfg(any(unix, windows))]
pub use piped::{read_secret_line, read_secret_line_with};
#[cfg(any(unix, windows))]
pub use state::{HiddenEcho, TerminalState};
#[cfg(any(unix, windows))]
pub use whole::StandardInput;

/// The sizes a reading of a secret works with: the stack it wipes below itself after it, the
/// margin that wiping leaves above the stack's end, and the most bytes it drops; and what a
/// hidden line does with control keys. The short forms ([`read_hidden_line`],
/// [`read_secret_line`], [`HiddenInput::open`]) take the least of each size; a program may raise
/// the sizes, never lower them. Only [`read_hidden_line`] refuses control keys:
/// [`read_secret_line`] takes every byte as it comes, and a [`HiddenInput`] hands every key over.
#[cfg(any(unix, windows))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reading {
    cleared_stack: usize,
    stack_margin: usize,
    dropped: usize,
    control_keys: ControlKeys,
}

/// What [`read_hidden_line_with`] does with a control key it has no use for, such as Tab, NUL or
/// Ctrl+W: the keys that edit, take, cancel or end the line, and Escape with the sequences that
/// arrow and function keys send, keep their meaning in every choice.
#[cfg(any(unix, windows))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlKeys {
    /// The line is refused at Enter, with `InvalidData`, while it holds one, so that a pasted
    /// secret is never taken as another one; Backspace or Ctrl+U can take it out first.
    Refuse,
    /// It goes into the line as typed, for a program that checks the line itself.
    Keep,
    /// It leaves nothing, as 0.3.1 did.
    Drop,
}

#[cfg(any(unix, windows))]
impl Reading {
    /// The least stack a reading that holds a whole line asks to have wiped below itself after it:
    /// far more than such a reading takes. The wipe stops [`Reading::stack_margin`] above the
    /// stack's end, so near it covers less, down to nothing.
    pub const LEAST_CLEARED_STACK_BYTES: usize = 16 << 10;
    /// The least budget of what a reading drops ([`Reading::dropped`]): of the keys waiting before
    /// and after a hidden reading on Unix, and of the rest of a line too long for
    /// [`read_secret_line`]. A fuzzing build takes 64 bytes, so that its short inputs reach the
    /// bound.
    pub const LEAST_DROPPED_BYTES: usize = piped::DROPPED_BYTES;

    /// The least of each size.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            cleared_stack: Self::LEAST_CLEARED_STACK_BYTES,
            stack_margin: crate::STACK_END_MARGIN_BYTES,
            dropped: Self::LEAST_DROPPED_BYTES,
            control_keys: ControlKeys::Refuse,
        }
    }

    /// Asks for a wipe of `bytes` of the stack below a reading that holds a whole line, after it,
    /// rounded up as [`crate::clear_stack_bytes`] rounds and cut short as it is near the stack's
    /// end; less than the least is raised to it. A [`HiddenInput`] hands each key over and leaves
    /// its stack to the program.
    #[must_use]
    pub const fn cleared_stack(mut self, bytes: usize) -> Self {
        self.cleared_stack = if bytes > Self::LEAST_CLEARED_STACK_BYTES {
            bytes
        } else {
            Self::LEAST_CLEARED_STACK_BYTES
        };
        self
    }

    /// Leaves `bytes` free above the stack's end when the stack below a reading is wiped, as the
    /// margin of [`crate::clear_stack_steps`], in steps of 4 KiB; less than
    /// [`crate::STACK_END_MARGIN_BYTES`] is raised to it.
    #[must_use]
    pub const fn stack_margin(mut self, bytes: usize) -> Self {
        self.stack_margin = if bytes > crate::STACK_END_MARGIN_BYTES {
            bytes
        } else {
            crate::STACK_END_MARGIN_BYTES
        };
        self
    }

    /// Drops at most `bytes`: on Unix of the keys waiting before and after a hidden reading, such
    /// as the rest of a long paste, past which a reading ends with an error (Windows drops the
    /// console's whole input); of the rest of a line too long for [`read_secret_line_with`], after
    /// the byte that did not fit; one byte more may be read there, to tell a line that ends at the
    /// bound from one that goes on. Less than the least is raised to it.
    #[must_use]
    pub const fn dropped(mut self, bytes: usize) -> Self {
        self.dropped = if bytes > Self::LEAST_DROPPED_BYTES {
            bytes
        } else {
            Self::LEAST_DROPPED_BYTES
        };
        self
    }

    /// Does with the control keys of a hidden line what `keys` says; a [`HiddenInput`] hands
    /// every key over, and [`read_secret_line`] takes every byte as it comes.
    #[must_use]
    pub const fn control_keys(mut self, keys: ControlKeys) -> Self {
        self.control_keys = keys;
        self
    }

    /// The stack wiped after a reading that holds a whole line.
    #[must_use]
    pub const fn cleared_stack_bytes(&self) -> usize {
        self.cleared_stack
    }

    /// The margin left above the stack's end when the stack below a reading is wiped.
    #[must_use]
    pub const fn stack_margin_bytes(&self) -> usize {
        self.stack_margin
    }

    /// The most bytes dropped.
    #[must_use]
    pub const fn dropped_bytes(&self) -> usize {
        self.dropped
    }

    /// What a hidden line does with control keys.
    #[must_use]
    pub const fn control_key_handling(&self) -> ControlKeys {
        self.control_keys
    }
}

#[cfg(any(unix, windows))]
impl Default for Reading {
    fn default() -> Self {
        Self::new()
    }
}

/// What a window sends for one key of a secret field.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Keystroke {
    /// A character typed.
    Char(char),
    /// The last character taken back (Backspace).
    RemoveLast,
    /// Every character taken back.
    Clear,
}

impl Keystroke {
    /// The bytes that carry it to the worker: a tag byte, then for a character its UTF-8 bytes.
    /// They come in a value that wipes itself when dropped.
    pub fn to_bytes(self) -> KeystrokeBytes {
        let mut bytes = [0; 5];
        let length = match self {
            Self::Char(character) => {
                bytes[0] = 1;
                1 + character.encode_utf8(&mut bytes[1..]).len()
            }
            Self::RemoveLast => {
                bytes[0] = 2;
                1
            }
            Self::Clear => {
                bytes[0] = 3;
                1
            }
        };
        KeystrokeBytes { bytes, length }
    }

    /// The keystroke that [`Keystroke::to_bytes`] made, or `None` for any other bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [1, rest @ ..] => {
                let text = std::str::from_utf8(rest).ok()?;
                let mut characters = text.chars();
                let character = characters.next()?;
                characters.next().is_none().then_some(Self::Char(character))
            }
            [2] => Some(Self::RemoveLast),
            [3] => Some(Self::Clear),
            _ => None,
        }
    }
}

/// The bytes of one [`Keystroke`], wiped when dropped. Drop it as soon as it is sent; the
/// `Keystroke` itself is a plain value that nothing wipes, so keep none around either.
pub struct KeystrokeBytes {
    bytes: [u8; 5],
    length: usize,
}

impl KeystrokeBytes {
    /// The bytes to send.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

impl Drop for KeystrokeBytes {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl std::fmt::Debug for KeystrokeBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeystrokeBytes(hidden)")
    }
}

impl std::fmt::Debug for Keystroke {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Char(_) => "Keystroke::Char(hidden)",
            Self::RemoveLast => "Keystroke::RemoveLast",
            Self::Clear => "Keystroke::Clear",
        })
    }
}

/// A line of secret text collected one character at a time, in a [`Secret`] of a fixed capacity
/// in bytes: what a worker keeps of a password typed in a window.
pub struct SecretLine {
    secret: Secret,
    characters: usize,
}

impl SecretLine {
    /// An empty line that holds up to `bytes` bytes of UTF-8.
    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            secret: Secret::with_capacity(bytes),
            characters: 0,
        }
    }

    /// Applies one keystroke; a character that does not fit is refused with [`SecretError::Full`]
    /// and changes nothing.
    pub fn apply(&mut self, keystroke: Keystroke) -> Result<(), SecretError> {
        match keystroke {
            Keystroke::Char(character) => self.push(character),
            Keystroke::RemoveLast => {
                self.remove_last();
                Ok(())
            }
            Keystroke::Clear => {
                self.clear();
                Ok(())
            }
        }
    }

    /// Appends a character.
    pub fn push(&mut self, character: char) -> Result<(), SecretError> {
        let mut bytes = [0; 4];
        let pushed = self
            .secret
            .push(character.encode_utf8(&mut bytes).as_bytes());
        bytes.zeroize();
        pushed?;
        self.characters += 1;
        Ok(())
    }

    /// Takes back the last character and wipes its bytes; on an empty line, nothing.
    pub fn remove_last(&mut self) {
        let bytes = self.secret.as_bytes();
        // The last character starts at the last byte that is not a continuation byte.
        if let Some(start) = bytes.iter().rposition(|&byte| byte & 0xC0 != 0x80) {
            self.secret.truncate(start);
            self.characters -= 1;
        }
    }

    /// Takes back every character and wipes their bytes.
    pub fn clear(&mut self) {
        self.secret.truncate(0);
        self.characters = 0;
    }

    /// How many characters it holds: all a window needs, to draw dots.
    pub fn characters(&self) -> usize {
        self.characters
    }

    /// The text, in protected pages.
    pub fn as_secret(&self) -> &Secret {
        &self.secret
    }

    /// The text as a string; every push was a whole character, so it is always UTF-8.
    pub fn as_str(&self) -> &str {
        self.secret.as_str().unwrap_or_default()
    }
}

impl std::fmt::Debug for SecretLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretLine({} characters, hidden)", self.characters)
    }
}

/// How a hidden line ended.
#[cfg(any(unix, windows))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineEnd {
    /// Enter took the line.
    Entered,
    /// The input ended: Ctrl+D or Ctrl+Z on an empty line. A terminal that was closed is an error
    /// on Unix instead, as its settings cannot go back.
    EndOfInput,
    /// Ctrl+C cancelled the line.
    Cancelled,
}

/// Reads a line typed on the terminal into `line` and shows none of it: echo, line editing and
/// signal keys are off while it reads, as the terminal reports back, and restored after, a failed
/// restore being an error. A Unix input set not to wait is refused, as is a terminal that a
/// [`HiddenInput`] has switched. In a build that aborts on a panic, the first call installs a
/// panic hook that puts the terminal back: set the program's own hook before it, as one set later
/// replaces it. Keys, errors and which terminal: docs/API.md. The short form of
/// [`read_hidden_line_with`] with the least sizes.
#[cfg(any(unix, windows))]
pub fn read_hidden_line(prompt: &str, line: &mut SecretLine) -> io::Result<LineEnd> {
    read_hidden_line_with(prompt, line, Reading::new())
}

/// [`read_hidden_line`] with the sizes of `reading`: the stack wiped below the reading after it,
/// and the most of the waiting keys dropped before and after it on Unix; and what it does with
/// control keys.
#[cfg(any(unix, windows))]
pub fn read_hidden_line_with(
    prompt: &str,
    line: &mut SecretLine,
    reading: Reading,
) -> io::Result<LineEnd> {
    // Refused at once once a panic hook sealed, with no wait for a reading at work; the switch
    // looks again once its claim is up.
    crate::screen::restore_on_abort();
    if crate::screen::sealed() {
        line.clear();
        return Err(crate::screen::ending());
    }
    // One reading at a time: a second would take the first's hidden settings for the ones to
    // restore.
    static READING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _reading = READING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    line.clear();
    // Each character passes through the stack on its way into the line: wiped after.
    let ended = crate::stack::with_cleared(reading.cleared_stack, reading.stack_margin, || {
        let mut terminal = crate::os::HiddenTerminal::open(CtrlC::Key, reading.dropped)?;
        let edited = terminal
            .write(prompt)
            .and_then(|()| edit(line, reading.control_keys, || terminal.next_char(false)));
        // Back first, so that output that cannot drain keeps no key hidden; a terminal left
        // changed is the error that counts most, and is returned before anything is written.
        let restored = terminal.restore();
        // The Enter typed was not shown: what comes next starts a line of its own. The line
        // counts whether or not this lands.
        if restored.is_ok() {
            let _ = terminal.write("\r\n");
        }
        restored.and(edited)
    });
    if !matches!(ended, Ok(LineEnd::Entered)) {
        line.clear();
    }
    ended
}

/// Edits `line` with the keys that `next` reads, until Enter, Ctrl+C or the end of the input.
/// Escape sequences give the character their key carries, if any ([`keys`]), and the control keys
/// it has no use for go as `controls` says. Keys typed once the line is full, or once one was not
/// told for certain, are counted: Backspace takes them back first, and a line is taken only when it
/// fits whole and every key of it was read.
#[cfg(any(unix, windows))]
pub(crate) fn edit(
    line: &mut SecretLine,
    controls: ControlKeys,
    mut next: impl FnMut() -> io::Result<Option<char>>,
) -> io::Result<LineEnd> {
    let mut sequence = Sequence::Outside;
    let mut over = 0_usize;
    // Whether the first of the keys kept out is one that was not told for certain.
    let mut unread = false;
    while let Some(typed) = next()? {
        let (after, key) = sequence.step(typed);
        sequence = after;
        let key = match key {
            Typed::Nothing => continue,
            Typed::Key(key) => Some(key),
            Typed::Unread => None,
        };
        match key {
            None => {
                unread |= over == 0;
                over = one_more(over)?;
            }
            // Read at Enter, so that Backspace and Ctrl+U take a control key out as any other.
            Some('\r' | '\n')
                if over == 0
                    && controls == ControlKeys::Refuse
                    && line.as_str().chars().any(char::is_control) =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the line holds a control key, such as a tab, which this reading refuses",
                ));
            }
            Some('\r' | '\n') if over == 0 => return Ok(LineEnd::Entered),
            Some('\r' | '\n') if unread => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the terminal sent a key in a form that does not tell its character for \
                     certain, as another program may have left it to: `reset` ends that",
                ));
            }
            Some('\r' | '\n') => return Err(too_long()),
            Some('\u{7f}' | '\u{8}') if over > 0 => {
                over -= 1;
                unread &= over > 0;
            }
            Some('\u{7f}' | '\u{8}') => line.remove_last(),
            Some('\u{15}') => {
                line.clear();
                (over, unread) = (0, false);
            }
            Some('\u{3}') => return Ok(LineEnd::Cancelled),
            Some('\u{4}' | '\u{1a}') if line.characters() == 0 && over == 0 => {
                return Ok(LineEnd::EndOfInput);
            }
            Some('\u{1b}') => sequence = Sequence::Escape,
            Some(key) if key.is_control() && controls == ControlKeys::Drop => {}
            Some(_) if over > 0 => over = one_more(over)?,
            // A key that does not fit stays out, and so does every key after it.
            Some(key) => over += usize::from(line.push(key).is_err()),
        }
    }
    Ok(LineEnd::EndOfInput)
}

/// One more key past a full line. A count that would leave the range of `usize`, which takes
/// four billion keys on a 32-bit system, refuses the line rather than wrap or panic.
#[cfg(any(unix, windows))]
fn one_more(over: usize) -> io::Result<usize> {
    over.checked_add(1).ok_or_else(too_long)
}

#[cfg(any(unix, windows))]
fn too_long() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "the line is longer than allowed",
    )
}

/// The next character of UTF-8 input, whose bytes `read_byte` puts one at a time into a buffer
/// that is wiped when the character is whole; `false` from it is the end of the input. `None` at
/// the end, an error for bytes that are no UTF-8 or end inside a character.
#[cfg(any(unix, all(fuzzing, windows)))]
pub(crate) fn utf8_char(
    mut read_byte: impl FnMut(&mut u8) -> io::Result<bool>,
) -> io::Result<Option<char>> {
    let mut bytes = zeroize::Zeroizing::new([0u8; 4]);
    let mut length = 0;
    loop {
        match read_byte(&mut bytes[length])? {
            true => length += 1,
            false if length == 0 => return Ok(None),
            false => return Err(not_utf8()),
        }
        match std::str::from_utf8(&bytes[..length]) {
            Ok(text) => return Ok(text.chars().next()),
            Err(error) if error.error_len().is_none() && length < bytes.len() => {}
            Err(_) => return Err(not_utf8()),
        }
    }
}

/// The next character of UTF-16 input, as the Windows console gives it, one unit at a time into
/// a buffer that is wiped; a character beyond the first 65,536 takes two. `None` at the end.
#[cfg(any(windows, all(any(fuzzing, test), unix)))]
pub(crate) fn utf16_char(
    mut read_unit: impl FnMut(&mut u16) -> io::Result<bool>,
) -> io::Result<Option<char>> {
    let mut units = zeroize::Zeroizing::new([0_u16; 2]);
    if !read_unit(&mut units[0])? {
        return Ok(None);
    }
    let length = if (0xD800..0xDC00).contains(&units[0]) {
        if !read_unit(&mut units[1])? {
            return Err(not_utf16());
        }
        2
    } else {
        1
    };
    match char::decode_utf16(units[..length].iter().copied()).next() {
        Some(Ok(character)) => Ok(Some(character)),
        _ => Err(not_utf16()),
    }
}

#[cfg(any(unix, all(fuzzing, windows)))]
fn not_utf8() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "the terminal sent bytes that are not UTF-8",
    )
}

#[cfg(any(windows, all(any(fuzzing, test), unix)))]
fn not_utf16() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "the console sent UTF-16 that is no text",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each keystroke crosses as bytes and comes back as itself; other bytes are no keystroke,
    /// and the debug text of a character hides it.
    #[test]
    fn keystrokes_cross_as_bytes_and_hide_their_character() {
        for keystroke in [
            Keystroke::Char('ж'),
            Keystroke::RemoveLast,
            Keystroke::Clear,
        ] {
            assert_eq!(
                Keystroke::from_bytes(keystroke.to_bytes().as_bytes()),
                Some(keystroke)
            );
        }
        for other in [&[][..], &[1], &[1, 0xFF], &[1, b'a', b'b'], &[2, 0], &[4]] {
            assert_eq!(Keystroke::from_bytes(other), None, "{other:?}");
        }
        assert_eq!(
            format!("{:?}", Keystroke::Char('ж')),
            "Keystroke::Char(hidden)"
        );
        assert_eq!(format!("{:?}", Keystroke::Clear), "Keystroke::Clear");
        assert_eq!(
            format!("{:?}", Keystroke::RemoveLast),
            "Keystroke::RemoveLast"
        );
    }

    #[test]
    fn keystrokes_build_and_take_back_a_line() {
        let mut line = SecretLine::with_capacity(16);
        for character in "пароль1".chars() {
            let bytes = Keystroke::Char(character).to_bytes();
            line.apply(Keystroke::from_bytes(bytes.as_bytes()).unwrap())
                .unwrap();
        }
        assert_eq!((line.as_str(), line.characters()), ("пароль1", 7));
        line.apply(Keystroke::RemoveLast).unwrap();
        line.apply(Keystroke::RemoveLast).unwrap();
        assert_eq!((line.as_str(), line.characters()), ("парол", 5));
        // The bytes cut are gone, and wiped.
        assert_eq!(line.as_secret().as_bytes().len(), 10);
        assert_eq!(line.push('щ'), Ok(()));
        assert_eq!(line.push('é'), Ok(()));
        assert_eq!(line.push('x'), Ok(()));
        assert_eq!(line.push('ж'), Err(SecretError::Full { capacity: 16 }));
        assert_eq!(line.as_str(), "паролщéx");
        line.apply(Keystroke::Clear).unwrap();
        assert_eq!((line.as_str(), line.characters()), ("", 0));
        line.remove_last();
        assert_eq!(line.characters(), 0);
        assert_eq!(format!("{line:?}"), "SecretLine(0 characters, hidden)");
        line.push('ж').unwrap();
        assert_eq!(format!("{line:?}"), "SecretLine(1 characters, hidden)");
        assert_eq!(
            format!("{:?}", Keystroke::Char('a')),
            "Keystroke::Char(hidden)"
        );
        // Each keystroke carries only its own bytes, whatever was sent before it.
        assert_eq!(Keystroke::Char('€').to_bytes().as_bytes().len(), 4);
        assert_eq!(Keystroke::Char('a').to_bytes().as_bytes(), [1, b'a']);
        assert_eq!(Keystroke::RemoveLast.to_bytes().as_bytes(), [2]);
        assert_eq!(Keystroke::Clear.to_bytes().as_bytes(), [3]);
        assert_eq!(
            format!("{:?}", Keystroke::Char('a').to_bytes()),
            "KeystrokeBytes(hidden)"
        );
        assert_eq!(Keystroke::from_bytes(&[1, b'a', b'b']), None);
        assert_eq!(Keystroke::from_bytes(&[1]), None);
        assert_eq!(Keystroke::from_bytes(&[4]), None);
    }

    /// How typing `keys` into a line of `capacity` bytes ended, and the line it left, control
    /// keys refused.
    #[cfg(any(unix, windows))]
    fn typed(keys: &str, capacity: usize) -> (Result<LineEnd, std::io::ErrorKind>, String) {
        typed_with(keys, capacity, ControlKeys::Refuse)
    }

    /// As [`typed`], with control keys as `controls` says. The model that the fuzz target `editor`
    /// holds the crate to must say the same, so that every line expected here is checked on both.
    #[cfg(any(unix, windows))]
    fn typed_with(
        keys: &str,
        capacity: usize,
        controls: ControlKeys,
    ) -> (Result<LineEnd, std::io::ErrorKind>, String) {
        let mut line = SecretLine::with_capacity(capacity);
        let mut left = keys.chars();
        let ended = edit(&mut line, controls, || Ok(left.next())).map_err(|error| error.kind());
        let found = (ended, line.as_str().to_owned());
        let text: Vec<char> = keys.chars().collect();
        let model = typed_line::expected(&text, false, capacity, controls);
        assert_eq!(found, model, "{keys:?}: the crate, and the model of it");
        found
    }

    /// The crate and the model agree on every short escape sequence, whatever comes in it, with a
    /// key and Enter after it.
    #[cfg(any(unix, windows))]
    #[test]
    fn every_short_escape_sequence_is_read_as_the_model_reads_it() {
        const KEYS: [char; 13] = [
            '[', 'O', 'M', '$', ';', '?', '7', '~', 'a', ' ', '\u{1b}', '\u{7f}', '\u{9b}',
        ];
        let mut sequences = vec!["\u{1b}".to_owned()];
        for _ in 0..4 {
            let longer = sequences
                .iter()
                .flat_map(|sequence| KEYS.iter().map(move |key| format!("{sequence}{key}")));
            sequences = longer.collect();
            for sequence in &sequences {
                let _ = typed_with(&format!("{sequence}x\r"), 64, ControlKeys::Keep);
            }
        }
        assert_eq!(sequences.len(), KEYS.len().pow(4));
    }

    /// The same for the keys that a terminal encodes, as another program may leave it to: every
    /// form of them, with numbers of each kind in every place.
    #[cfg(any(unix, windows))]
    #[test]
    fn every_encoded_key_is_read_as_the_model_reads_it() {
        const NUMBERS: [&str; 34] = [
            "",
            "0",
            "1",
            "2",
            "3",
            "5",
            "6",
            "9",
            "18",
            "27",
            "32",
            "49",
            "65",
            "69",
            "97",
            "99",
            "127",
            "129",
            "55296",
            "57344",
            "57401",
            "57414",
            "57417",
            "4294967296",
            "97:65",
            "97::99",
            "97:65:99",
            "1:1",
            "2:2",
            "2:3",
            "5:3",
            "1:4",
            "1:3:1",
            "65:66",
        ];
        for first in NUMBERS {
            for second in NUMBERS {
                for third in NUMBERS {
                    let numbers = format!("{first};{second};{third}");
                    let two = numbers.rsplit_once(';').map_or("", |two| two.0);
                    for form in [
                        format!("{first}u"),
                        format!("{two}u"),
                        format!("{numbers}u"),
                        format!("?{two}u"),
                        format!("{two}~"),
                        format!("{numbers}~"),
                        format!("{numbers}_"),
                        format!("{numbers};1_"),
                        format!("{numbers};0;8;1_"),
                        format!("65;30;{third};{first};{second};1_"),
                        format!("65;30;{third};1;0;{second}_"),
                        format!("65;30;{third};1;0;1;{second}_"),
                    ] {
                        for keys in [format!("a\x1b[{form}b\r"), format!("a\x1b[{form}\x7fb\r")] {
                            let _ = typed_with(&keys, 64, ControlKeys::Refuse);
                        }
                    }
                }
            }
        }
    }

    /// A key that carries a character counts as it, however the terminal sends it: digits and
    /// signs of a keypad in application mode, and the keys that xterm, kitty and the Windows
    /// console encode where another program left them to. One whose character is not certain
    /// refuses the line at Enter, unless Backspace or Ctrl+U takes it out.
    #[cfg(any(unix, windows))]
    #[test]
    fn no_key_with_a_character_is_dropped_unsaid() {
        let taken = |line: &str| (Ok(LineEnd::Entered), line.to_owned());
        let unread = |line: &str| (Err(std::io::ErrorKind::InvalidData), line.to_owned());
        // The keypad in application mode.
        let digits: String = ('p'..='y').map(|key| format!("\x1bO{key}")).collect();
        assert_eq!(typed(&format!("{digits}\x1bOM"), 64), taken("0123456789"));
        let signs = "\x1bOm\x1bOj\x1bOk\x1bOo\x1bOX\x1bO ";
        assert_eq!(typed(&format!("{signs}\r"), 64), taken("-*+/= "));
        // A comma from xterm, a plus from the Linux console; a dot from xterm, and a comma too from
        // the Linux console.
        assert_eq!(typed("a\x1bOlb\r", 64), unread("a"));
        assert_eq!(typed("a\x1bOnb\r", 64), unread("a"));
        assert_eq!(typed("a\x1bOlb\x7f\x7fc\r", 64), taken("ac"));
        assert_eq!(typed("a\x1bOl\x15c\r", 64), taken("c"));
        // xterm's modifyOtherKeys: Ctrl+Shift+A, Shift+B, Alt+C, Ctrl+U, Ctrl+C.
        assert_eq!(typed("x\x1b[27;6;65~\r", 64).0, unread("").0);
        assert_eq!(typed("x\x1b[27;2;66~\x1b[27;3;67~\r", 64), taken("xBC"));
        assert_eq!(typed("x\x1b[27;5;117~y\r", 64), taken("y"));
        assert_eq!(typed("x\x1b[27;5;99~", 64).0, Ok(LineEnd::Cancelled));
        // kitty's: a letter, its Shift, Enter, Backspace, Ctrl+C, Escape, Enter on the keypad.
        assert_eq!(typed("\x1b[97ub\x1b[13u", 64), taken("ab"));
        assert_eq!(typed("\x1b[97;2ub\r", 64), unread(""));
        assert_eq!(typed("ab\x1b[127uc\x1b[13;2u", 64), taken("ac"));
        assert_eq!(typed("x\x1b[99;5u", 64).0, Ok(LineEnd::Cancelled));
        assert_eq!(typed("a\x1b[27u[b\x1b[57414u", 64), taken("a[b"));
        // An arrow of its keypad gives nothing, a digit of it is not told for certain; what the
        // terminal answers about the mode is no key.
        assert_eq!(typed("a\x1b[57417ub\x1b[?1ub\r", 64), taken("abb"));
        assert_eq!(typed("a\x1b[57400ub\r", 64), unread("a"));
        // The Windows console's: a down, a up, Shift alone, Ctrl+C.
        assert_eq!(
            typed(
                "\x1b[65;30;97;1;0;1_\x1b[65;30;97;0;0;1_\x1b[16;42;0;1;16;1_\r",
                64
            ),
            taken("a")
        );
        assert_eq!(typed("\x1b[67;46;3;1;8;1_", 64).0, Ok(LineEnd::Cancelled));
        assert_eq!(
            typed("\x1b[67;46;3;1;8;2_\r", 64),
            (Ok(LineEnd::Cancelled), String::new())
        );
        // Alt let go after a number on the keypad: the console may give the character's number in
        // the old code page there, 233 being é in one and another letter in the next, and its own
        // mark of that does not come through. Those below 128 are the same in all.
        assert_eq!(typed("a\x1b[18;56;98;0;0;1_\r", 64), taken("ab"));
        for state in [0, 32] {
            let line = format!("a\x1b[18;56;233;0;{state};1_\r");
            assert_eq!(typed(&line, 64), unread("a"));
        }
        assert_eq!(
            typed("a\x1b[85;22;21;1;8;2_b\x1b[13;28;13;1;0;2_", 64),
            taken("b")
        );
        assert_eq!(typed("a\x1b[65;30;97;1;0;2_\r", 64), unread("a"));
        assert_eq!(typed("\x1b[67;46;3;1;8;65536_\r", 64), unread(""));
        // A key not told for certain after a line that is full: that is said first.
        let full = Err(std::io::ErrorKind::InvalidInput);
        assert_eq!(typed("abc\x1bOl\r", 2).0, full);
        assert_eq!(typed("ab\x1bOlc\r", 2), unread("ab"));
        assert_eq!(typed("ab\x1bOl\x7fcd\r", 2).0, full);
    }

    /// What kitty says more of a key where a program asked it to: that it repeats or was let go, the
    /// character it makes with Shift, and what it typed.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_key_let_go_is_none_and_one_told_with_shift_counts_so() {
        let taken = |line: &str| (Ok(LineEnd::Entered), line.to_owned());
        let unread = |line: &str| (Err(std::io::ErrorKind::InvalidData), line.to_owned());
        // Down, repeated and let go: a letter, Backspace, an arrow; then Enter let go and down.
        assert_eq!(
            typed("\x1b[97;1:1u\x1b[97;1:2u\x1b[97;1:3ub\x1b[98;1:3u\r", 64),
            taken("aab")
        );
        assert_eq!(typed("ab\x1b[127u\x1b[127;1:3u\r", 64), taken("a"));
        assert_eq!(typed("a\x1b[1;1:3D\x1b[3;1:3~b\r", 64), taken("ab"));
        assert_eq!(typed("\x1b[13;1:3ua\x1b[13;1:1u", 64), taken("a"));
        assert_eq!(
            typed("a\x1b[99;5:3ub\x1b[99;5:1u", 64).0,
            Ok(LineEnd::Cancelled)
        );
        assert_eq!(typed("a\x1b[97;1:4ub\r", 64), unread("a"), "no event known");
        // The character with Shift counts with Shift alone, and the key of another layout never.
        assert_eq!(typed("\x1b[97:65;2u\x1b[49:33;130u\r", 64), taken("A!"));
        assert_eq!(typed("\x1b[97:65u\x1b[1092::97u\r", 64), taken("aф"));
        assert_eq!(
            typed("a\x1b[97:65;66ub\r", 64),
            unread("a"),
            "Caps Lock too"
        );
        assert_eq!(typed("a\x1b[97:65;4ub\r", 64), unread("a"), "Alt too");
        // What it typed is told, whatever the key: with Shift, on the keypad, with no key at all.
        assert_eq!(
            typed("\x1b[97;2;65u\x1b[57400;129;49u\x1b[0;;229u\r", 64),
            taken("A1å")
        );
        assert_eq!(
            typed("a\x1b[97;;101:769ub\r", 64),
            unread("a"),
            "two of them"
        );
    }

    /// Enter takes the line; Backspace and Ctrl+U edit it; the keys that send escape sequences
    /// leave nothing.
    #[cfg(any(unix, windows))]
    #[test]
    fn keys_edit_a_line_until_enter() {
        let taken = |line: &str| (Ok(LineEnd::Entered), line.to_owned());
        assert_eq!(typed("pass\r", 64), taken("pass"));
        assert_eq!(typed("pass\n", 64), taken("pass"));
        assert_eq!(typed("pas\u{7f}ss\u{8}t\r", 64), taken("past"));
        assert_eq!(typed("old\u{15}new\r", 64), taken("new"));
        // An arrow, a modified arrow, F1 and F5.
        assert_eq!(
            typed("a\x1b[Ab\x1b[1;5Cc\x1bOPd\x1b[15~e\r", 64),
            taken("abcde")
        );
        // Shift+Home, Shift+Delete and F21 of rxvt, which end in `$`, a parameter byte elsewhere:
        // a terminal's report of a mode has more before it.
        assert_eq!(
            typed("1\x1b[7$2345\x1b[3$a6\x1b[23$b\r", 64),
            taken("12345a6b")
        );
        assert_eq!(typed("a\x1b[?2026;1$yb\x1b[4;1$yc\r", 64), taken("abc"));
        // F1 with a modifier as SS3 with parameters, F1 on the Linux console, a mouse report.
        assert_eq!(
            typed("a\x1bO2Pb\x1bO1;5Pc\x1b[[Ad\x1b[M !!e\r", 64),
            taken("abcde")
        );
        // Enter on the keypad in application mode.
        assert_eq!(typed("abc\x1bOM", 64), taken("abc"));
        // A key after an Escape alone counts; Enter ends a sequence left unfinished.
        assert_eq!(typed("\x1bx\r", 64), taken("x"));
        assert_eq!(typed("ab\x1b[1\r", 64), taken("ab"));
        assert_eq!(typed("\x1bO\r", 64), taken(""));
        assert_eq!(typed("a\x1b[M\rb", 64), taken("a"));
        // A mouse report at column 95 holds DEL, which is no Backspace there.
        assert_eq!(typed("a\x1b[M \x7f!b\r", 64), taken("ab"));
        // At column 162 and row 96 the two bytes of the place read as one character, U+0080, and
        // the next key passes for the row: a letter, and Backspace as DEL, but not Ctrl+H or Enter.
        assert_eq!(typed("a\x1b[M \u{80}bc\r", 64), taken("ac"));
        assert_eq!(typed("a\x1b[M \u{80}\x7fc\r", 64), taken("ac"));
        assert_eq!(typed("a\x1b[M \u{80}\x08c\r", 64), taken("c"));
        assert_eq!(typed("a\x1b[M \u{80}\rc", 64), taken("a"));
        // Without a click both take the letter back.
        assert_eq!(typed("a\x7fc\r", 64), taken("c"));
        assert_eq!(typed("a\x08c\r", 64), taken("c"));
        // SGR mouse reports, a press and a release, at a column and row past 223.
        assert_eq!(
            typed("a\x1b[<0;300;240Mb\x1b[<0;300;240mc\r", 64),
            taken("abc")
        );
        assert_eq!(typed("пароль é\r", 64), taken("пароль é"));
    }

    /// Tab, Ctrl+W, NUL and a C1 control refuse the line at Enter unless Backspace or Ctrl+U
    /// took them out, go into it, or leave nothing, as the reading says; the keys that edit,
    /// cancel or end the line, and the escape sequences, mean the same in every choice.
    #[cfg(any(unix, windows))]
    #[test]
    fn control_keys_are_refused_kept_or_dropped() {
        let taken = |line: &str| (Ok(LineEnd::Entered), line.to_owned());
        let controls = "a\tb\u{17}c\u{0}d\u{85}e\r";
        assert_eq!(typed(controls, 64).0, Err(std::io::ErrorKind::InvalidData));
        assert_eq!(typed("ab\tc\u{7f}\u{7f}d\r", 64), taken("abd"));
        assert_eq!(typed("a\tb\u{15}cd\r", 64), taken("cd"));
        assert_eq!(
            typed_with(controls, 64, ControlKeys::Keep),
            taken("a\tb\u{17}c\u{0}d\u{85}e")
        );
        assert_eq!(typed_with(controls, 64, ControlKeys::Drop), taken("abcde"));
        for choice in [ControlKeys::Refuse, ControlKeys::Keep, ControlKeys::Drop] {
            assert_eq!(
                typed_with("a\x1b[Ab\x1bxc\u{7f}\r", 64, choice),
                taken("abx")
            );
            assert_eq!(typed_with("\t\u{3}", 64, choice).0, Ok(LineEnd::Cancelled));
            assert_eq!(typed_with("\u{4}", 64, choice).0, Ok(LineEnd::EndOfInput));
        }
        // A key kept that does not fit is counted as any other.
        assert_eq!(
            typed_with("abc\t\r", 3, ControlKeys::Keep).0,
            Err(std::io::ErrorKind::InvalidInput)
        );
        assert_eq!(Reading::new().control_key_handling(), ControlKeys::Refuse);
        assert_eq!(
            Reading::new()
                .control_keys(ControlKeys::Keep)
                .control_key_handling(),
            ControlKeys::Keep
        );
    }

    /// Ctrl+C cancels; Ctrl+D or Ctrl+Z on an empty line, or no more keys, end the input; on a
    /// line with text, Ctrl+D and Ctrl+Z are control keys as any other.
    #[cfg(any(unix, windows))]
    #[test]
    fn keys_cancel_or_end_the_input() {
        let ended = |line: &str| (Ok(LineEnd::EndOfInput), line.to_owned());
        assert_eq!(typed("ab\u{3}cd\r", 64).0, Ok(LineEnd::Cancelled));
        assert_eq!(typed("\u{4}", 64), ended(""));
        assert_eq!(typed("\u{1a}", 64), ended(""));
        assert_eq!(typed("ab", 64), ended("ab"));
        assert_eq!(
            typed_with("a\u{4}b\u{1a}c\r", 64, ControlKeys::Drop),
            (Ok(LineEnd::Entered), "abc".to_owned())
        );
        assert_eq!(
            typed("a\u{4}b\r", 64).0,
            Err(std::io::ErrorKind::InvalidData)
        );
        assert_eq!(typed("ab\u{15}\u{4}", 64), ended(""));
    }

    /// Keys typed once the line is full stay out of it and are counted: the line is refused at
    /// Enter unless Backspace or Ctrl+U took them back.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_line_too_long_is_refused_whole() {
        let refused = Err(std::io::ErrorKind::InvalidInput);
        let taken = |line: &str| (Ok(LineEnd::Entered), line.to_owned());
        assert_eq!(typed("abcdef\r", 4).0, refused);
        assert_eq!(typed("abcdef\u{7f}\u{7f}\r", 4), taken("abcd"));
        assert_eq!(typed("abcdef\u{7f}\u{7f}\u{7f}\r", 4), taken("abc"));
        assert_eq!(typed("abcdef\u{15}xy\r", 4), taken("xy"));
        // A wide character that does not fit keeps every later key out, even one that would fit.
        assert_eq!(typed("abcd€e\r", 5).0, refused);
        assert_eq!(typed("abcd€e\u{7f}\u{7f}\r", 5), taken("abcd"));
        // Ctrl+D ends nothing while keys are kept out.
        assert_eq!(typed("x\u{4}\r", 0).0, refused);
    }

    /// A failed read ends the editing with its error.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_failed_read_ends_the_editing() {
        let mut line = SecretLine::with_capacity(8);
        let failed = edit(&mut line, ControlKeys::Refuse, || {
            Err(std::io::Error::other("gone"))
        });
        assert_eq!(
            failed.map_err(|error| error.to_string()),
            Err("gone".to_owned())
        );
    }

    /// Bytes become characters one whole character at a time; bytes that are no UTF-8, or end
    /// inside a character, are an error.
    #[cfg(unix)]
    #[test]
    fn utf8_input_becomes_characters() {
        fn chars(input: &[u8]) -> io::Result<String> {
            let mut rest = input;
            let mut text = String::new();
            while let Some(character) = utf8_char(|byte| {
                let Some((&first, after)) = rest.split_first() else {
                    return Ok(false);
                };
                *byte = first;
                rest = after;
                Ok(true)
            })? {
                text.push(character);
            }
            Ok(text)
        }
        assert_eq!(chars("aé🔍".as_bytes()).unwrap(), "aé🔍");
        for bad in [&[0xff][..], &[0xe2, 0x82], &[0xc3, 0x28]] {
            assert_eq!(
                chars(bad).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{bad:?}"
            );
        }
    }

    /// Units become characters, a pair of surrogates one; a lone surrogate is an error.
    #[cfg(any(unix, windows))]
    #[test]
    fn utf16_input_becomes_characters() {
        fn chars(input: &[u16]) -> io::Result<String> {
            let mut rest = input;
            let mut text = String::new();
            while let Some(character) = utf16_char(|unit| {
                let Some((&first, after)) = rest.split_first() else {
                    return Ok(false);
                };
                *unit = first;
                rest = after;
                Ok(true)
            })? {
                text.push(character);
            }
            Ok(text)
        }
        assert_eq!(chars(&[0x61, 0xD83D, 0xDD0D]).unwrap(), "a🔍");
        for bad in [&[0xD83D][..], &[0xDC00], &[0xD83D, 0x61]] {
            assert_eq!(
                chars(bad).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "{bad:?}"
            );
        }
    }

    /// The count of keys past a full line refuses the line where it would leave its range.
    #[cfg(any(unix, windows))]
    #[test]
    fn the_count_past_a_full_line_stays_bounded() {
        assert_eq!(one_more(1).unwrap(), 2);
        assert_eq!(
            one_more(usize::MAX).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
