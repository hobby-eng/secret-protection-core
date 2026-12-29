//! [`TerminalFilter`]: what a worker writes to the terminal, as its parent passes it on, with
//! everything dropped that a terminal would act on beyond drawing text.

use zeroize::Zeroize;

const ESC: u8 = 0x1b;
/// The final bytes of the CSI sequences that pass: colours and styles, cursor moves, erasing.
const FINALS: &[u8] = b"mABCDEFGHfJK";
/// The one private mode that passes, set and reset: the private screen.
const PRIVATE: &[u8] = b"?1049";
/// Maximum CSI body length, excluding the introducer and final byte: room for both colours in 24
/// bits, an underline's too, with the styles before them.
const LONGEST: usize = 64;
/// What gives a terminal back that a worker left with the private screen up: cleared, then left.
const CLEAR_AND_LEAVE: &[u8] = b"\x1b[2J\x1b[H\x1b[?1049l";
/// The room of the buffer that what passes is gathered in before it is handed on.
const CHUNK: usize = 256;

/// The stream of a worker's write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TerminalStream {
    /// Standard output.
    Output,
    /// Standard error.
    Error,
}

impl TerminalStream {
    const fn slot(self) -> usize {
        match self {
            Self::Output => 0,
            Self::Error => 1,
        }
    }
}

/// Filters what a worker writes, a stream at a time, for its parent to pass on to the terminal.
/// Text passes, with tab, line feed, carriage return and backspace, and the CSI sequences that
/// draw: colours and styles (`m`), whose values may be parted by colons too, cursor moves (`A` to
/// `H`, `f`), erasing (`J`, `K`) and the private screen (`?1049h`, `?1049l`). Everything else a
/// terminal acts on is dropped: OSC, which sets the clipboard and the title, DCS, APC, PM and SOS,
/// the C1 controls, other modes, the choice of a character set (`ESC ( B`) and every other escape
/// sequence, the queries a terminal answers into the program's input, and a sequence with more
/// than 64 bytes between `ESC [` and its last one. A worker taken over can still
/// show any text, and with the private screen's switches take the terminal back to its main screen:
/// while a `PrivateScreen` of the program's own is up, pass a worker's writes on through
/// [`TerminalFilter::without_private_screen`] alone. A sequence split between writes is judged
/// whole. What passes is UTF-8 text and those sequences: the terminal is to read UTF-8. A write
/// that did not reach the terminal whole may end inside a sequence or a character: the caller then
/// writes nothing more of the worker's and gives the terminal back as [`TerminalFilter::left_up`]
/// says. It keeps the few bytes of a sequence or a character it is in the middle of in its own
/// arrays, wiped when it is dropped. What passes is gathered in a buffer of 256 bytes on the stack,
/// handed on in pieces and wiped when the call returns or unwinds, not where the process aborts; a
/// copy `hand_on` makes is the caller's. `Debug` shows nothing of them.
#[derive(Default)]
pub struct TerminalFilter {
    states: [State; 2],
    /// Whether the private screen is up on each stream's terminal, as what reached it set it; on
    /// the first alone where both streams reach one screen.
    up: [bool; 2],
    /// Whether both streams reach one screen ([`TerminalFilter::one_screen`]).
    one_screen: bool,
    /// Whether the private screen's switches are dropped
    /// ([`TerminalFilter::without_private_screen`]).
    no_switches: bool,
    /// The stream that last switched that one screen.
    switched_by: Option<TerminalStream>,
    /// The last private-screen switch handed on since the last [`TerminalFilter::delivered`]:
    /// `Some(true)` an enter.
    last_switch: [Option<bool>; 2],
    /// Whether an enter was handed on since then.
    entered: [bool; 2],
}

impl std::fmt::Debug for TerminalFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalFilter")
            .field("up", &self.up)
            .finish_non_exhaustive()
    }
}

/// The filter's place in a stream.
#[derive(Default)]
enum State {
    #[default]
    Text,
    /// After ESC.
    Escape,
    /// Inside an escape sequence, after a byte between ESC and its last one, such as `(` before the
    /// character set it chooses: dropped up to its final byte.
    Intermediate,
    /// Inside a CSI sequence: its bytes after ESC [.
    Csi([u8; LONGEST], usize),
    /// Inside a CSI sequence longer than any that passes, dropped up to its final byte.
    Overlong,
    /// Inside a string sequence, dropped up to its end.
    String,
    /// After ESC inside a string sequence: `\` ends it.
    StringEscape,
    /// Possible UTF-8 string terminator (C2 9C), even across writes.
    StringC2,
    /// Inside a UTF-8 character: its bytes so far, how many there are and how many it takes.
    Utf8([u8; 4], usize, usize),
}

impl Drop for State {
    fn drop(&mut self) {
        match self {
            Self::Csi(body, _) => body.zeroize(),
            Self::Utf8(bytes, _, _) => bytes.zeroize(),
            _ => {}
        }
    }
}

/// What passes, gathered in a buffer of the stack and handed on in pieces; wiped when dropped.
struct Out<'a, F: FnMut(&[u8])> {
    buffer: [u8; CHUNK],
    length: usize,
    hand_on: &'a mut F,
}

impl<F: FnMut(&[u8])> Out<'_, F> {
    fn push(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if self.length == CHUNK {
                self.flush();
            }
            self.buffer[self.length] = byte;
            self.length += 1;
        }
    }

    fn flush(&mut self) {
        let length = std::mem::take(&mut self.length);
        if length > 0 {
            (self.hand_on)(&self.buffer[..length]);
        }
    }
}

impl<F: FnMut(&[u8])> Drop for Out<'_, F> {
    fn drop(&mut self) {
        self.buffer.zeroize();
    }
}

impl TerminalFilter {
    /// A filter at the start of both streams, with no private screen up, each stream reaching a
    /// screen of its own.
    pub fn new() -> Self {
        Self::default()
    }

    /// A filter for a worker whose two streams reach one screen, as they do where both are the
    /// same terminal: a private screen entered through one stream and left through the other is
    /// left, and [`TerminalFilter::left_up`] names that screen once, by the stream that last
    /// switched it. Each stream is still read apart. Each write is acknowledged with
    /// [`TerminalFilter::delivered`] before the next one on either stream, in the order they
    /// reached the screen.
    pub fn one_screen() -> Self {
        Self {
            one_screen: true,
            ..Self::default()
        }
    }

    /// A filter that drops the private screen's switches too, so that the terminal stays on the
    /// screen it shows: for a program that has a private screen of its own up while it passes the
    /// writes on. A worker's leave would take the terminal back to its main screen, where what the
    /// program shows next stays in the scrollback. [`TerminalFilter::left_up`] names nothing with
    /// it, whatever the streams reach.
    pub fn without_private_screen() -> Self {
        Self {
            no_switches: true,
            ..Self::default()
        }
    }

    /// The slot of the screen `stream` reaches.
    fn screen(&self, stream: TerminalStream) -> usize {
        if self.one_screen { 0 } else { stream.slot() }
    }

    /// Filters `bytes`, written to `stream`, and hands what passes to `hand_on`, in as many pieces
    /// as it takes, in order: none where nothing passes, as of a sequence that is dropped or of the
    /// first bytes of one, so that the calls of `hand_on` do not count the writes. Call
    /// [`TerminalFilter::delivered`] after such a write too. Joined, the pieces of a call are whole
    /// characters and sequences, but one piece may end inside a character or a sequence: a sink
    /// that reads each piece as text on its own, as `str::from_utf8` does, must join them first.
    pub fn filter(&mut self, stream: TerminalStream, bytes: &[u8], mut hand_on: impl FnMut(&[u8])) {
        let slot = stream.slot();
        let mut out = Out {
            buffer: [0; CHUNK],
            length: 0,
            hand_on: &mut hand_on,
        };
        for &byte in bytes {
            if let Some(switch) = step(&mut self.states[slot], byte, self.no_switches, &mut out) {
                self.last_switch[slot] = Some(switch);
                self.entered[slot] |= switch;
            }
        }
        out.flush();
    }

    /// Records whether what [`TerminalFilter::filter`] handed on for `stream` since the last call
    /// reached the terminal `whole`: an enter of the private screen that may have reached it
    /// counts, a leave only where all did. Call it after each write, before the next one on either
    /// stream: with [`TerminalFilter::one_screen`] the screen is taken to be as the last write
    /// acknowledged left it, so the writes must be acknowledged in the order they reached it.
    pub fn delivered(&mut self, stream: TerminalStream, whole: bool) {
        let (slot, screen) = (stream.slot(), self.screen(stream));
        let last = self.last_switch[slot].take();
        let entered = std::mem::take(&mut self.entered[slot]);
        let up = if whole { last } else { entered.then_some(true) };
        if let Some(up) = up {
            self.up[screen] = up;
            self.switched_by = Some(stream);
        }
    }

    /// The streams whose terminal a worker left with the private screen up, and what gives each
    /// back: the screen cleared, so that a secret shown there does not stay, then left.
    pub fn left_up(&self) -> Vec<(TerminalStream, &'static [u8])> {
        if self.one_screen {
            let by = self.switched_by.unwrap_or(TerminalStream::Error);
            return self.up[0]
                .then_some((by, CLEAR_AND_LEAVE))
                .into_iter()
                .collect();
        }
        [TerminalStream::Output, TerminalStream::Error]
            .into_iter()
            .filter(|stream| self.up[stream.slot()])
            .map(|stream| (stream, CLEAR_AND_LEAVE))
            .collect()
    }

    /// Records that `stream`'s terminal was given back.
    pub fn given_back(&mut self, stream: TerminalStream) {
        let screen = self.screen(stream);
        self.up[screen] = false;
    }
}

/// Takes `byte` in `state`, handing on to `out` what passes; a private-screen switch that passes,
/// as none does with `no_switches`, comes back, `true` for an enter.
fn step<F: FnMut(&[u8])>(
    state: &mut State,
    byte: u8,
    no_switches: bool,
    out: &mut Out<'_, F>,
) -> Option<bool> {
    let mut switch = None;
    *state = match std::mem::take(state) {
        State::Text => text(byte, out),
        State::Utf8(mut bytes, mut length, needed) => {
            if !(0x80..=0xBF).contains(&byte) {
                // A character cut short is dropped, and the byte read as text.
                text(byte, out)
            } else {
                bytes[length] = byte;
                length += 1;
                if length < needed {
                    State::Utf8(bytes, length, needed)
                } else {
                    character(&bytes[..length], out)
                }
            }
        }
        State::Escape => match byte {
            b'[' => State::Csi([0; LONGEST], 0),
            b']' | b'P' | b'X' | b'^' | b'_' => State::String,
            0x20..=0x2F => State::Intermediate,
            ESC => State::Escape,
            _ => State::Text,
        },
        State::Intermediate => match byte {
            0x20..=0x2F => State::Intermediate,
            ESC => State::Escape,
            _ => State::Text,
        },
        State::Csi(mut body, length) => match byte {
            0x40..=0x7E => {
                let body = &body[..length];
                let switches = body == PRIVATE;
                if allowed(body, byte) && !(switches && no_switches) {
                    out.push(&[ESC, b'[']);
                    out.push(body);
                    out.push(&[byte]);
                    if switches {
                        switch = Some(byte == b'h');
                    }
                }
                State::Text
            }
            0x20..=0x3F if length < LONGEST => {
                body[length] = byte;
                State::Csi(body, length + 1)
            }
            0x20..=0x3F => State::Overlong,
            ESC => State::Escape,
            _ => State::Text,
        },
        State::Overlong => match byte {
            0x20..=0x3F => State::Overlong,
            ESC => State::Escape,
            _ => State::Text,
        },
        State::StringEscape if byte == b'\\' => State::Text,
        State::StringC2 if byte == 0x9c => State::Text,
        State::String | State::StringEscape | State::StringC2 => match byte {
            0x07 => State::Text,
            ESC => State::StringEscape,
            0xc2 => State::StringC2,
            _ => State::String,
        },
    };
    switch
}

/// `byte` as text: printable ASCII, tab, line feed, carriage return and backspace pass; a byte
/// that begins a UTF-8 character waits for it; any other is dropped, a lone continuation byte too.
fn text<F: FnMut(&[u8])>(byte: u8, out: &mut Out<'_, F>) -> State {
    let begun = |needed| {
        let mut bytes = [0; 4];
        bytes[0] = byte;
        State::Utf8(bytes, 1, needed)
    };
    match byte {
        ESC => State::Escape,
        b'\t' | b'\n' | b'\r' | 0x08 | 0x20..=0x7E => {
            out.push(&[byte]);
            State::Text
        }
        0xC2..=0xDF => begun(2),
        0xE0..=0xEF => begun(3),
        0xF0..=0xF4 => begun(4),
        _ => State::Text,
    }
}

/// A whole UTF-8 character: it passes, but U+009B, which begins a CSI sequence, U+0090, U+0098
/// and U+009D to U+009F, which begin strings, and the other C1 controls; bytes that make no
/// character are dropped.
fn character<F: FnMut(&[u8])>(bytes: &[u8], out: &mut Out<'_, F>) -> State {
    let Some(character) = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.chars().next())
    else {
        return State::Text;
    };
    match u32::from(character) {
        0x9B => State::Csi([0; LONGEST], 0),
        0x90 | 0x98 | 0x9D..=0x9F => State::String,
        0x80..=0x9F => State::Text,
        _ => {
            out.push(bytes);
            State::Text
        }
    }
}

/// Whether the CSI sequence of `body` and `last` passes. A colon parts the values of one colour or
/// style (ISO 8613-6), as in `4:3` and `38:2::205:214:244`; no other sequence that draws has one.
fn allowed(body: &[u8], last: u8) -> bool {
    if body.starts_with(b"?") {
        return matches!(last, b'h' | b'l') && body == PRIVATE;
    }
    FINALS.contains(&last)
        && body
            .iter()
            .all(|&byte| matches!(byte, b'0'..=b'9' | b';') || (byte == b':' && last == b'm'))
}

/// Whether `output` holds only what [`TerminalFilter`] is documented to let through, read by a list
/// of its own that shares no rule with the filter: a filter that lets more through finds nothing
/// wrong with it when it reads it again.
#[cfg(any(test, fuzzing))]
fn only_listed(output: &[u8]) -> bool {
    let Ok(mut rest) = std::str::from_utf8(output) else {
        return false;
    };
    while let Some(character) = rest.chars().next() {
        let length = if character == '\u{1b}' {
            let end = rest.find(|character: char| matches!(character, '@'..='Z' | '\\'..='~'));
            let Some(sequence) = end.and_then(|end| rest.get(2..=end)) else {
                return false;
            };
            let drawn = sequence.trim_start_matches(|part: char| matches!(part, '0'..='9' | ';'));
            let styled =
                drawn.trim_start_matches(|part: char| matches!(part, '0'..='9' | ';' | ':'));
            let passes = styled == "m"
                || matches!(
                    drawn,
                    "A" | "B" | "C" | "D" | "E" | "F" | "G" | "H" | "f" | "J" | "K"
                );
            // 64 bytes and the final one.
            let passes = passes && sequence.len() <= 65;
            if !(rest.starts_with("\u{1b}[") && (passes || matches!(sequence, "?1049h" | "?1049l")))
            {
                return false;
            }
            sequence.len() + 2
        } else if matches!(character, '\t' | '\n' | '\r' | '\u{8}') || !character.is_control() {
            character.len_utf8()
        } else {
            return false;
        };
        rest = &rest[length..];
    }
    true
}

/// Filters `data` as a worker's writes, cut and sent to the two streams as its first byte says,
/// and checks that what passes is only what may ([`only_listed`]), that it passes a new filter
/// unchanged, that the screens told to be up are those the switches passed left up and that one
/// given back is down, that as much passes where both streams reach one screen, and that no switch
/// of the private screen passes a filter without it. For the fuzz target `terminal_filter` and the
/// test below.
#[cfg(any(test, fuzzing))]
pub(crate) fn filter_any(data: &[u8]) {
    let passed = filter_all(data, TerminalFilter::new());
    let one_screen = filter_all(data, TerminalFilter::one_screen());
    assert!(
        passed == one_screen,
        "what passes turns on how many screens the streams reach"
    );
    let kept = filter_all(data, TerminalFilter::without_private_screen());
    for (all, kept) in passed.into_iter().zip(kept) {
        let switch = |rest: &[u8]| rest.starts_with(b"\x1b[?1049");
        assert!(
            !kept.windows(7).any(switch),
            "a filter without the private screen let a switch through"
        );
        let mut rest = all.as_slice();
        let mut without = Vec::new();
        while let Some((&byte, after)) = rest.split_first() {
            // The switches, of eight bytes, are all that the two filters part over.
            rest = if switch(rest) {
                &rest[8..]
            } else {
                without.push(byte);
                after
            };
        }
        assert!(without == kept, "the two filters part over more");
    }
}

#[cfg(any(test, fuzzing))]
fn filter_all(data: &[u8], mut filter: TerminalFilter) -> [Vec<u8>; 2] {
    let (no_switches, one_screen) = (filter.no_switches, filter.one_screen);
    let mut passed = [Vec::new(), Vec::new()];
    // The stream whose switch left each screen up, read from what passed alone.
    let mut up: [Option<TerminalStream>; 2] = [None, None];
    let Some((&first, rest)) = data.split_first() else {
        return passed;
    };
    for (index, write) in rest.chunks(usize::from(first % 32) + 1).enumerate() {
        let stream = if (first >> (index % 8)) & 1 == 0 {
            TerminalStream::Output
        } else {
            TerminalStream::Error
        };
        let mut handed_on = Vec::new();
        filter.filter(stream, write, |piece| handed_on.extend_from_slice(piece));
        let whole = index % 3 != 0;
        filter.delivered(stream, whole);
        let switches: Vec<bool> = (handed_on.windows(8))
            .filter_map(|sequence| match sequence {
                b"\x1b[?1049h" => Some(true),
                b"\x1b[?1049l" => Some(false),
                _ => None,
            })
            .collect();
        let entered = switches.contains(&true).then_some(true);
        let now = if whole {
            switches.last().copied()
        } else {
            entered
        };
        if let Some(now) = now {
            up[if one_screen { 0 } else { stream.slot() }] = now.then_some(stream);
        }
        let told: Vec<_> = (filter.left_up().iter())
            .map(|(stream, _)| *stream)
            .collect();
        assert!(
            told.iter().eq(up.iter().flatten()),
            "the screens told to be up are not those left up"
        );
        passed[stream.slot()].extend_from_slice(&handed_on);
    }
    assert!(!no_switches || filter.left_up().is_empty());
    for (stream, _) in filter.left_up() {
        filter.given_back(stream);
    }
    assert!(filter.left_up().is_empty(), "a screen given back stays up");
    for (stream, all) in [TerminalStream::Output, TerminalStream::Error]
        .into_iter()
        .zip(&passed)
    {
        assert!(
            only_listed(all),
            "the filter let through what is not listed"
        );
        let mut again = Vec::new();
        TerminalFilter::new().filter(stream, all, |piece| again.extend_from_slice(piece));
        assert!(again == *all, "the filter let through what it drops");
    }
    passed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(bytes: &[u8]) -> Vec<u8> {
        let mut all = Vec::new();
        TerminalFilter::new().filter(TerminalStream::Output, bytes, |piece| {
            all.extend_from_slice(piece);
        });
        all
    }

    #[test]
    fn a_string_ends_only_at_a_whole_terminator_across_writes() {
        for end in ["\u{9c}", "\x1b\\", "\x07"] {
            let input = format!("A\u{9d}x\u{dc}y{end}B");
            for cut in 0..=input.len() {
                let mut filter = TerminalFilter::new();
                let mut output = Vec::new();
                let (a, b) = input.as_bytes().split_at(cut);
                for part in [a, b] {
                    filter.filter(TerminalStream::Output, part, |p| {
                        output.extend_from_slice(p)
                    });
                }
                assert_eq!(output, b"AB");
            }
        }
        assert_eq!(shown(b"\x1b]a\x9cb\x1b\x1b\\ok"), b"ok");
    }

    /// Random writes of sequences that pass and that do not, whole switches of the private screen
    /// among them, C1 controls and UTF-8, through a filter of each form: what passes passes again,
    /// the screens left up are told, and nothing panics.
    #[test]
    fn what_passes_the_filter_passes_it_again() {
        let mut state = 0x9FB2_1C65_1E98_DF25_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let alphabet = b"\x1b[]P_\\?1049hlmHJK;0123456789\x07\x9b\x9d\xc2\xe7\x9a\x84a\n";
        let mut data = Vec::new();
        for _ in 0..5_000 {
            data.clear();
            let length = next() % 200;
            for _ in 0..length {
                let pick = next();
                let [_, any, listed, ..] = pick.to_le_bytes();
                match pick % 32 {
                    0 => data.extend_from_slice(b"\x1b[?1049h"),
                    1 => data.extend_from_slice(b"\x1b[?1049l"),
                    2..10 => data.push(any),
                    _ => data.push(alphabet[usize::from(listed) % alphabet.len()]),
                }
            }
            filter_any(&data);
        }
    }

    /// Text and the sequences that draw pass unchanged, a write longer than the buffer too.
    #[test]
    fn what_draws_passes() {
        let long = "word ".repeat(200);
        for written in [
            "plain text, é and 的\r\n\ttab".as_bytes(),
            b"\x1b[1;36mMnemoCode\x1b[0m",
            b"\x1b[48;2;10;20;30m \x1b[0m",
            b"\x1b[?1049h\x1b[2J\x1b[H\x1b[3A\x1b[2B\x1b[4C\x1b[2D\x1b[5G\x1b[J\x1b[2K\x1b[?1049l",
            long.as_bytes(),
        ] {
            assert_eq!(shown(written), written);
        }
    }

    /// Colours and styles pass as terminal programs write them, whole and split anywhere: both
    /// colours in 24 bits with styles before them, the forms with colons that ISO 8613-6 gives a
    /// colour and a style's kind, and a body of 64 bytes.
    #[test]
    fn colours_and_styles_pass_in_every_form() {
        let styles = "0;1;3;4:3;38:2::205:214:244;48:2::137:180:250;58:2::255:255:255";
        let longest = format!("0{styles}");
        assert_eq!(longest.len(), 64);
        for body in [
            "38;2;205;214;244;48;2;137;180;250",
            "0;1;3;4;38;2;205;214;244;48;2;137;180;250",
            "4:3",
            "38:5:123",
            "38:2::205:214:244",
            styles,
            &longest,
        ] {
            let written = format!("a\x1b[{body}mb\x1b[0m");
            for cut in 0..=written.len() {
                let (before, after) = written.as_bytes().split_at(cut);
                let mut filter = TerminalFilter::new();
                let mut all = Vec::new();
                for part in [before, after] {
                    filter.filter(TerminalStream::Output, part, |piece| {
                        all.extend_from_slice(piece);
                    });
                }
                assert_eq!(all, written.as_bytes(), "{body} cut at {cut}");
            }
        }
        // One byte more, and a colon before any other final byte or among a mode's.
        for dropped in [
            format!("a\x1b[00{styles}mb"),
            "a\x1b[2:3Hb".into(),
            "a\x1b[4:3Kb".into(),
            "a\x1b[?4:3mb".into(),
            "a\x1b[?1049:hb".into(),
        ] {
            assert_eq!(shown(dropped.as_bytes()), b"ab", "{dropped:?}");
        }
    }

    /// What a terminal would act on beyond drawing is dropped.
    #[test]
    fn what_a_terminal_would_act_on_is_dropped() {
        // The clipboard and the title, ended by BEL or ST; a query; modes; C1 controls.
        assert_eq!(shown(b"a\x1b]52;c;cGhyYXNl\x07b"), b"ab");
        assert_eq!(shown(b"a\x1b]0;title\x1b\\b"), b"ab");
        assert_eq!(shown(b"a\x1bP1$qm\x1b\\b"), b"ab");
        assert_eq!(shown(b"a\x1b[6nb\x1b[cc\x1b[21td"), b"abcd");
        assert_eq!(shown(b"a\x1b[?2004hb\x1b[20hc\x1b[?25ld"), b"abcd");
        // A space makes the cursor's A another command, which moves the screen to the side.
        assert_eq!(shown(b"a\x1b[1 Ab"), b"ab");
        assert_eq!(shown("a\u{9d}52;c;x\u{7}b\u{9b}6nc".as_bytes()), b"abc");
        assert_eq!(shown(b"a\x07b\x00c\x7fd"), b"abcd");
        // A lead byte cut short, then a lone continuation byte, make no C1 control.
        assert_eq!(shown(b"a\xc2\x1bA\x9db"), b"ab");
        assert_eq!(shown(b"a\x9d\xe7\x9a\x84b"), "a的b".as_bytes());
        for longer in [65, 100, 1000] {
            let long = [b"\x1b[".as_slice(), &vec![b'1'; longer], b"m"].concat();
            assert_eq!(shown(&long), b"");
        }
    }

    /// An escape sequence with bytes between ESC and its last one, as a terminal's library sends to
    /// choose a character set with each colour, goes whole, wherever the writes part it, and one
    /// that begins inside another is read from its own start.
    #[test]
    fn an_escape_sequence_goes_with_every_byte_of_it() {
        for (written, passes) in [
            // ncurses' end of a style for xterm, and line drawing on and off.
            (&b"a\x1b(B\x1b[mb"[..], &b"a\x1b[mb"[..]),
            (b"a\x1b(0\x1b(Bb", b"ab"),
            (b"a\x1b%Gb\x1b#8c\x1b Fd\x1b$(Be\x1b*0f", b"abcdef"),
            (b"a\x1b7b\x1b8c\x1bMd\x1b=e\x1bcf", b"abcdef"),
            // One begun anew, or cut short by a control, whose text after it stays.
            (b"a\x1b\x1b[1mb", b"a\x1b[1mb"),
            (b"a\x1b(\x1b[1mb", b"a\x1b[1mb"),
            (b"a\x1b(\x1b]0;title\x07b", b"ab"),
            (b"a\x1b(\x18b", b"ab"),
        ] {
            for cut in 0..=written.len() {
                let mut filter = TerminalFilter::new();
                let mut all = Vec::new();
                for part in [&written[..cut], &written[cut..]] {
                    filter.filter(TerminalStream::Output, part, |piece| {
                        all.extend_from_slice(piece);
                    });
                }
                let (all, written) = (all.escape_ascii(), written.escape_ascii());
                let passes = passes.escape_ascii().to_string();
                assert_eq!(all.to_string(), passes, "{written} cut at {cut}");
            }
        }
    }

    /// A caller that panics gets its piece once, and the filter goes on with the next write.
    #[test]
    fn a_panicking_caller_gets_its_piece_once() {
        let calls = std::cell::Cell::new(0);
        let mut filter = TerminalFilter::new();
        let said = crate::panics::panic_of(|| {
            filter.filter(TerminalStream::Output, b"words", |_| {
                calls.set(calls.get() + 1);
                panic!("the caller's own");
            });
        });
        assert_eq!(said.as_deref(), Some("the caller's own"));
        assert_eq!(calls.get(), 1);
        let mut after = Vec::new();
        filter.filter(TerminalStream::Output, b"more", |piece| {
            after.extend_from_slice(piece);
        });
        assert_eq!(after, b"more");
    }

    /// What passes of a write is handed on in as many pieces as it takes: none where nothing does,
    /// as of a sequence that is dropped or the first byte of a character, and two where it is a
    /// byte longer than the buffer.
    #[test]
    fn a_write_is_handed_on_in_as_many_pieces_as_it_takes() {
        const NONE: [usize; 0] = [];
        let mut filter = TerminalFilter::new();
        let mut pieces = |bytes: &[u8]| {
            let mut lengths = Vec::new();
            filter.filter(TerminalStream::Output, bytes, |piece| {
                lengths.push(piece.len());
            });
            lengths
        };
        assert_eq!(pieces(b"a"), [1]);
        assert_eq!(pieces(b"\x1b(B"), NONE);
        assert_eq!(pieces(b"b"), [1]);
        let (first, second) = "é".as_bytes().split_at(1);
        assert_eq!(pieces(first), NONE);
        assert_eq!(pieces(second), [2]);
        assert_eq!(pieces(b""), NONE);
        assert_eq!(pieces(&[b'x'; CHUNK]), [CHUNK]);
        assert_eq!(pieces(&[b'x'; CHUNK + 1]), [CHUNK, 1]);
    }

    /// A sequence split between writes is judged whole, and the two streams are apart.
    #[test]
    fn a_sequence_split_between_writes_is_judged_whole() {
        let mut filter = TerminalFilter::new();
        let mut all = Vec::new();
        for write in [b"a\x1b]52;c;".as_slice(), b"secret\x07b\x1b[1", b"mc"] {
            filter.filter(TerminalStream::Output, write, |piece| {
                all.extend_from_slice(piece);
            });
        }
        assert_eq!(all, b"ab\x1b[1mc");
        let mut filter = TerminalFilter::new();
        filter.filter(TerminalStream::Error, b"\x1b]0;", |_| {});
        let mut output = Vec::new();
        filter.filter(TerminalStream::Output, b"text", |piece| {
            output.extend_from_slice(piece);
        });
        assert_eq!(output, b"text");
    }

    /// A private screen left up is cleared and left; a leave not delivered whole is not trusted.
    #[test]
    fn a_private_screen_left_up_is_cleared_and_left() {
        let mut filter = TerminalFilter::new();
        let send = |filter: &mut TerminalFilter, stream, bytes: &[u8], whole| {
            filter.filter(stream, bytes, |_| {});
            filter.delivered(stream, whole);
        };
        let error = TerminalStream::Error;
        send(&mut filter, error, b"\x1b[?10", true);
        send(&mut filter, error, b"49h\x1b[2J\x1b[Hword word", true);
        assert_eq!(filter.left_up(), [(error, CLEAR_AND_LEAVE)]);
        filter.given_back(error);
        assert!(filter.left_up().is_empty());
        // A leave on standard output leaves standard error's screen up.
        send(&mut filter, error, b"\x1b[?1049h", true);
        send(&mut filter, TerminalStream::Output, b"\x1b[?1049l", true);
        assert_eq!(filter.left_up(), [(error, CLEAR_AND_LEAVE)]);
        send(&mut filter, error, b"\x1b[2J\x1b[H\x1b[?1049l", false);
        assert_eq!(filter.left_up(), [(error, CLEAR_AND_LEAVE)]);
        send(&mut filter, error, b"\x1b[2J\x1b[H\x1b[?1049l", true);
        assert!(filter.left_up().is_empty());
        // An enter that may have reached it counts; a leave inside a dropped string does not.
        send(&mut filter, error, b"\x1b[?1049hword", false);
        send(&mut filter, error, b"\x1b]0;\x1b[?1049l\x07", true);
        assert_eq!(filter.left_up(), [(error, CLEAR_AND_LEAVE)]);
    }

    /// While the program shows a private screen of its own, a filter without the switches lets a
    /// worker take the terminal neither off it nor onto another, whole and split anywhere, and what
    /// the worker draws passes as before.
    #[test]
    fn a_program_keeps_its_own_private_screen() {
        let written = b"a\x1b[?1049lb\x1b[1mc\x1b[?1049hd\xc2\x9b?1049le\x1b[2J";
        for cut in 0..=written.len() {
            let (before, after) = written.split_at(cut);
            let mut filter = TerminalFilter::without_private_screen();
            let mut all = Vec::new();
            for (stream, part) in [
                (TerminalStream::Error, before),
                (TerminalStream::Error, after),
            ] {
                filter.filter(stream, part, |piece| all.extend_from_slice(piece));
                filter.delivered(stream, true);
                assert!(filter.left_up().is_empty());
            }
            assert_eq!(all, b"ab\x1b[1mcde\x1b[2J", "cut at {cut}");
        }
    }

    /// Where both streams reach one screen, a leave through the other stream leaves it, and the
    /// screen is named once, by the stream that last switched it; a leave not delivered whole
    /// leaves it up.
    #[test]
    fn one_screen_is_left_through_either_stream() {
        let mut filter = TerminalFilter::one_screen();
        let send = |filter: &mut TerminalFilter, stream, bytes: &[u8], whole| {
            filter.filter(stream, bytes, |_| {});
            filter.delivered(stream, whole);
        };
        let (output, error) = (TerminalStream::Output, TerminalStream::Error);
        send(&mut filter, error, b"\x1b[?1049hword word", true);
        assert_eq!(filter.left_up(), [(error, CLEAR_AND_LEAVE)]);
        send(&mut filter, output, b"\x1b[2J\x1b[H\x1b[?1049l", false);
        assert_eq!(filter.left_up(), [(error, CLEAR_AND_LEAVE)]);
        send(&mut filter, output, b"\x1b[2J\x1b[H\x1b[?1049l", true);
        assert!(filter.left_up().is_empty());
        send(&mut filter, output, b"\x1b[?1049h", true);
        assert_eq!(filter.left_up(), [(output, CLEAR_AND_LEAVE)]);
        filter.given_back(error);
        assert!(filter.left_up().is_empty());
    }
}
