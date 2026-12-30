//! `TerminalFilter`. `docs/API.md`, "A worker's writes to the terminal", and the documentation of the
//! type: UTF-8 text passes, with tab, line feed, carriage return and backspace, and the CSI sequences
//! that draw: `m`, whose values colons may part too, `A` to `H`, `f`, `J`, `K`, and `?1049h` and
//! `?1049l`, each with at most 64 bytes between `ESC [` and its last one. All else is dropped: other
//! controls, bytes that are not UTF-8, OSC, DCS, APC, PM, SOS and every other escape sequence.
//!
//! The reference takes all that a stream was sent so far at once and looks ahead for the end of each
//! sequence, whose form is that of ECMA-48 (5.4 control sequences, 5.6 strings) and ECMA-35 (13.2
//! escape sequences), where the library goes a byte at a time through states.

use secret_protection_core::{TerminalFilter, TerminalStream};

/// How far the sequence at the front of an input goes.
enum End {
    /// So many bytes.
    At(usize),
    /// Its end is not there yet.
    Open,
    /// No document says how a terminal, or the filter, reads on: a control or a byte above 127
    /// inside a sequence, or inside a string an Escape that no backslash follows or a cancel.
    Unsaid,
}

/// How many bytes from `at` on lie in `range`.
fn run(input: &[u8], at: usize, range: std::ops::RangeInclusive<u8>) -> usize {
    input[at..].iter().take_while(|byte| range.contains(byte)).count()
}

/// The end of the escape sequence at the front of `input`. One that an Escape cuts ends before it.
fn escape(input: &[u8]) -> End {
    let last_in = |at: usize, range: std::ops::RangeInclusive<u8>| match input.get(at) {
        None => End::Open,
        Some(0x1b) => End::At(at),
        Some(byte) if range.contains(byte) => End::At(at + 1),
        Some(_) => End::Unsaid,
    };
    match input.get(1) {
        Some(b'[') => {
            let parameters = run(input, 2, 0x30..=0x3f);
            let between = run(input, 2 + parameters, 0x20..=0x2f);
            last_in(2 + parameters + between, 0x40..=0x7e)
        }
        Some(b']' | b'P' | b'X' | b'^' | b'_') => string(input),
        _ => last_in(1 + run(input, input.len().min(1), 0x20..=0x2f), 0x30..=0x7e),
    }
}

/// The end of the string at the front of `input`: past `ESC \` or U+009C, and for OSC past BEL.
fn string(input: &[u8]) -> End {
    for at in 2..input.len() {
        match &input[at..] {
            [0x1b, b'\\', ..] | [0xc2, 0x9c, ..] => return End::At(at + 2),
            [0x07, ..] if input[1] == b']' => return End::At(at + 1),
            [0x1b] => return End::Open,
            [0x1b | 0x07 | 0x18 | 0x1a, ..] => return End::Unsaid,
            _ => {}
        }
    }
    End::Open
}

/// Whether a whole sequence is one of those that pass.
fn draws(sequence: &[u8], switches: bool) -> bool {
    let Some([body @ .., last]) = sequence.strip_prefix(b"\x1b[") else {
        return false;
    };
    let numbers = |parts: &[u8]| (body.iter()).all(|b| b.is_ascii_digit() || parts.contains(b));
    body.len() <= 64
        && match last {
            b'm' => numbers(b";:"),
            b'A'..=b'H' | b'f' | b'J' | b'K' => numbers(b";"),
            b'h' | b'l' => switches && body == b"?1049",
            _ => false,
        }
}

/// What passes of `input`, all that one stream was sent so far, and whether the documents say so up
/// to its end. `switches`: whether the private screen's pass.
fn passed(input: &[u8], switches: bool) -> (Vec<u8>, bool) {
    let (mut out, mut rest) = (Vec::new(), input);
    while let Some(&byte) = rest.first() {
        let mut taken = 1;
        if byte == 0x1b {
            match escape(rest) {
                End::At(end) => {
                    if draws(&rest[..end], switches) {
                        out.extend(&rest[..end]);
                    }
                    taken = end;
                }
                End::Open => return (out, true),
                End::Unsaid => return (out, false),
            }
        } else if byte < 0x80 {
            if matches!(byte, b' '..=b'~' | b'\t' | b'\n' | b'\r' | 0x08) {
                out.push(byte);
            }
        } else if let Some(length) = (2..=rest.len().min(4)).find(|&n| str::from_utf8(&rest[..n]).is_ok()) {
            taken = length;
            // A C1 control in UTF-8. ECMA-48, 5.3: ESC and the byte less 0x40 mean the same.
            if byte == 0xc2 && rest[1] < 0xa0 {
                if matches!(rest[1], 0x90 | 0x98 | 0x9b | 0x9d..=0x9f) {
                    let same = [&[0x1b, rest[1] - 0x40], &rest[2..]].concat();
                    match escape(&same) {
                        // Dropped with what it begins; of one that would draw no document says it.
                        End::At(end) if !draws(&same[..end], true) => taken = end,
                        End::Open => return (out, true),
                        _ => return (out, false),
                    }
                }
            } else {
                out.extend(&rest[..length]);
            }
        } else if str::from_utf8(rest).is_err_and(|e| e.valid_up_to() == 0 && e.error_len().is_none()) {
            // The first bytes of a character, whose others may come.
            return (out, true);
        }
        rest = &rest[taken..];
    }
    (out, true)
}

/// The streams whose private screen is up, by the switches that passed.
struct Screens {
    one: bool,
    up: [bool; 2],
    last: usize,
}

impl Screens {
    /// `sent` passed on `stream` and reached the terminal `whole` or perhaps in part: an enter that
    /// may have reached it counts, a leave only where all did.
    fn sent(&mut self, stream: usize, sent: &[u8], whole: bool) {
        let find = |switch: &[u8]| sent.windows(switch.len()).rposition(|part| part == switch);
        let (enter, leave) = (find(b"\x1b[?1049h"), find(b"\x1b[?1049l"));
        if enter.is_none() && (leave.is_none() || !whole) {
            return;
        }
        let up = !whole || enter > leave;
        self.up = if self.one { [up; 2] } else { self.up };
        self.up[stream] = up;
        self.last = stream;
    }

    fn named(&self) -> Vec<usize> {
        let mut streams = vec![0, 1];
        streams.retain(|&at| self.up[at] && (!self.one || at == self.last));
        streams
    }
}

const STREAMS: [TerminalStream; 2] = [TerminalStream::Output, TerminalStream::Error];

/// Pieces of a worker's writes that make whole sequences likely, wherever a write ends.
const PIECES: [&[u8]; 49] = [
    b"\x1b", b"[", b"\x1b[", b"m", b"H", b"J", b"1", b"38;5;123", b";", b":", b"4:3", b"?1049", b"h",
    b"l", b"\x1b[?1049h", b"\x1b[?1049l", b"\x1b[?25l", b"\x1b[6n", b"\x1b[38:2::205:214:244m",
    b"0123456789;123456789;123456789;123456789;123456789;123456789;12",
    b"0123456789;123456789;123456789;123456789;123456789;123456789;123", b"text", b"\r\n", b"\t\x08",
    b"\x00", b"\x7f", b"\x07", b"\x18", b"\\", b"\x1b\\", b"\x1b]52;c;", b"\x1bP", b"\x1b_", b"\x1b^",
    b"\x1bX", b"\x1b(", b"B", b"\x1b7", b" ", b"\xc3\xa9", b"\xe2\x82", b"\xac", b"\xf0\x9f\x98\x80",
    b"\xc2", b"\x9b", b"\x9c", b"\x9d", b"\xff", b"\x1b[>4;2m",
];

/// The first byte picks the filter and the form. Then each write: a byte that says its stream,
/// whether it is delivered whole, whether a screen is given back after it and how long it is, and
/// its bytes, as they are or each the number of a piece.
pub fn compare(bytes: &[u8]) {
    let Some((&form, mut rest)) = bytes.split_first() else {
        return;
    };
    let kind = form % 3;
    let mut filter = match kind {
        0 => TerminalFilter::new(),
        1 => TerminalFilter::one_screen(),
        _ => TerminalFilter::without_private_screen(),
    };
    let mut screens = Screens { one: kind == 1, up: [false; 2], last: 0 };
    let (mut sent, mut out) = ([Vec::new(), Vec::new()], [Vec::new(), Vec::new()]);
    while let Some((&head, after)) = rest.split_first() {
        let (stream, whole) = (usize::from(head & 1), head & 2 == 0);
        let (given, next) = after.split_at(usize::from(head >> 3).min(after.len()));
        rest = next;
        let write = if form & 0x80 == 0 {
            given.iter().flat_map(|&at| PIECES[usize::from(at) % PIECES.len()]).copied().collect()
        } else {
            given.to_vec()
        };
        sent[stream].extend(&write);
        let (expected, said) = passed(&sent[stream], kind != 2);
        let mut pieces = Vec::new();
        filter.filter(STREAMS[stream], &write, |piece| pieces.push(piece.to_vec()));
        filter.delivered(STREAMS[stream], whole);
        if !said {
            return;
        }
        let before = out[stream].len();
        assert_eq!(expected[..before], out[stream], "what passed before stays");
        let new = &expected[before..];
        assert_eq!(pieces.concat(), new, "of {:?}, the last write {write:?}", sent[stream]);
        assert_eq!(pieces.is_empty(), new.is_empty(), "no call where nothing passes");
        screens.sent(stream, new, whole);
        out[stream] = expected;
        let named = screens.named();
        let told = filter.left_up();
        let told: Vec<_> = told.iter().map(|&(stream, back)| {
            assert!(back.starts_with(b"\x1b[2J") && back.ends_with(b"\x1b[?1049l"));
            STREAMS.iter().position(|&one| one == stream).unwrap()
        }).collect();
        assert_eq!(told, named, "screens up after {:?} on {stream}, whole: {whole}", sent[stream]);
        if head & 4 != 0 && let Some(&stream) = named.first() {
            filter.given_back(STREAMS[stream]);
            screens.up = if screens.one { [false; 2] } else { screens.up };
            screens.up[stream] = false;
        }
    }
}

pub fn vectors() {
    let digits = "1".repeat(64);
    let (fits, long) = (format!("a\x1b[{digits}mb"), format!("a\x1b[{digits}1mb"));
    for (input, expected) in [
        ("a\tb\r\n\u{8}c", "a\tb\r\n\u{8}c"),
        ("\0a\u{b}\u{7f}\u{7}b", "ab"),
        ("\x1b[1;31mred\x1b[0m", "\x1b[1;31mred\x1b[0m"),
        ("\x1b[4:3mx\x1b[38:2::1:2:3m", "\x1b[4:3mx\x1b[38:2::1:2:3m"),
        ("\x1b[2:3Hx\x1b[2;3Hy", "x\x1b[2;3Hy"),
        ("\x1b[2J\x1b[K\x1b[A", "\x1b[2J\x1b[K\x1b[A"),
        ("\x1b[6nx\x1b[cy\x1b[?25lz\x1b[>4;2mw", "xyzw"),
        ("\x1b]52;c;aGk=\x07x\x1b]0;t\x1b\\y\x1bPq\x1b\\z", "xyz"),
        ("\x1b(B\x1b7x\x1bcy", "xy"),
        ("é€😀\u{85}\u{9c}x", "é€😀x"),
        ("\u{9d}52;c;aGk=\u{9c}x\u{9b}6ny", "xy"),
        ("a\x1b[31", "a"),
        (&fits, &fits),
        (&long, "ab"),
    ] {
        let (found, said) = passed(input.as_bytes(), true);
        assert_eq!((String::from_utf8(found).unwrap().as_str(), said), (expected, true), "{input:?}");
    }
    let screen = b"\x1b[?1049hx\x1b[?1049l";
    assert_eq!(passed(screen, true).0, screen);
    assert_eq!(passed(screen, false).0, b"x");
    assert_eq!(passed(b"a\xff\xc3b\xe2\x82", true), (b"ab".to_vec(), true));
}
