//! The keys that a terminal sends as an escape sequence: which of them carry a character, and
//! which one. Arrow, function and mouse keys carry none. A keypad in application mode and the
//! keys that xterm, kitty and the Windows console encode, where another program left the terminal
//! to it, carry one: it counts as typed, or is told as not read, and is never dropped unsaid.

/// What came of the characters read so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Typed {
    /// Nothing: part of a sequence, or a key without a character.
    Nothing,
    Key(char),
    /// A key with a character that its sequence does not tell for certain.
    Unread,
}

/// How far an escape sequence has come.
#[derive(Clone, Copy)]
pub(super) enum Sequence {
    Outside,
    /// After ESC.
    Escape,
    /// After ESC [, until a final byte.
    Control(Parameters),
    /// After ESC [ [, as the Linux console sends F1 to F5: one key more.
    Console,
    /// After ESC O, through its parameters to a final byte.
    Shift,
    /// The bytes still to come of a mouse report, after ESC [ M.
    Mouse(u8),
}

impl Sequence {
    /// The state after `key`, and what came of it. A control key ends any sequence and counts, so
    /// that Enter is never swallowed; DEL and the C1 controls are part of a mouse report, whose
    /// bytes are all 0x20 and above.
    pub(super) fn step(self, key: char) -> (Self, Typed) {
        use {Sequence as S, Typed as T};
        match self {
            S::Outside => (S::Outside, T::Key(key)),
            // A mouse report's bytes are 0x20 and above, DEL (column or row 95) among them; a key
            // below ends it and counts.
            S::Mouse(left) if key >= ' ' => (
                if left > 1 {
                    S::Mouse(left - 1)
                } else {
                    S::Outside
                },
                T::Nothing,
            ),
            _ if key.is_control() => (S::Outside, T::Key(key)),
            S::Escape => match key {
                '[' => (S::Control(Parameters::NONE), T::Nothing),
                'O' => (S::Shift, T::Nothing),
                // After an Escape alone, as the Escape key sends it, a key counts as itself.
                _ => (S::Outside, T::Key(key)),
            },
            S::Control(Parameters::NONE) if key == '[' => (S::Console, T::Nothing),
            S::Control(Parameters::NONE) if key == 'M' => (S::Mouse(3), T::Nothing),
            // rxvt ends Shift+Home, Shift+Delete and others in `$` after their number. A
            // terminal's report of a mode, which holds that byte too, has more before it.
            S::Control(so_far) if key == '$' && so_far.one_number() => (S::Outside, T::Nothing),
            S::Control(so_far) => match key {
                ' '..='?' => (S::Control(so_far.with(key)), T::Nothing),
                '@'..='~' => (S::Outside, so_far.key(key)),
                _ => (S::Outside, T::Key(key)),
            },
            S::Shift if ('0'..='?').contains(&key) => (S::Shift, T::Nothing),
            S::Shift => (S::Outside, keypad(key)),
            S::Console => (S::Outside, T::Nothing),
            S::Mouse(_) => (S::Outside, T::Key(key)),
        }
    }
}

/// The key of a keypad in application mode that ends ESC O with `last`. The Linux console sends
/// `/`, `*` and `-` of it as others send F2 to F4: those give nothing, as F2 to F4.
fn keypad(last: char) -> Typed {
    Typed::Key(match last {
        'p' => '0',
        'q' => '1',
        'r' => '2',
        's' => '3',
        't' => '4',
        'u' => '5',
        'v' => '6',
        'w' => '7',
        'x' => '8',
        'y' => '9',
        'j' => '*',
        'k' => '+',
        'm' => '-',
        'o' => '/',
        'X' => '=',
        ' ' => ' ',
        'I' => '\t',
        'M' => '\r',
        // A comma from xterm, a plus from the Linux console, which sends its comma and its dot both
        // as others send the dot.
        'l' | 'n' => return Typed::Unread,
        _ => return Typed::Nothing,
    })
}

/// What came between ESC [ and the final byte: numbers with a semicolon between two, as far as it
/// was that.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Parameters {
    /// The numbers, each up to a colon, after which kitty says more of it.
    numbers: [u32; 6],
    /// How many there are, one left empty, which is 0, among them.
    count: usize,
    /// The part of the last number that comes now, counted from 0.
    part: usize,
    /// The second part of the first number: the character that the key makes with Shift.
    shifted: u32,
    /// The second part of the second number: whether the key went down, repeats or was let go.
    event: u32,
    /// Whether a number has more than one part.
    parted: bool,
    /// Whether that is all of it: there may be more numbers, and more parts of one.
    whole: bool,
    /// Whether it holds what only a report and other sequences have, never a key.
    other: bool,
}

impl Parameters {
    const NONE: Self = Self {
        numbers: [0; 6],
        count: 0,
        part: 0,
        shifted: 0,
        event: 0,
        parted: false,
        whole: true,
        other: false,
    };

    /// These with the character `next`, one between a space and a question mark.
    fn with(mut self, next: char) -> Self {
        self.count = self.count.max(1);
        let number = match (self.count, self.part) {
            (count, 0) => self.numbers.get_mut(count - 1),
            (1, 1) => Some(&mut self.shifted),
            (2, 1) => Some(&mut self.event),
            _ => None,
        };
        match (next, next.to_digit(10)) {
            (_, Some(digit)) => {
                if let Some(number) = number {
                    *number = number.saturating_mul(10).saturating_add(digit);
                }
            }
            (';', _) => (self.count, self.part) = (self.count.saturating_add(1), 0),
            (':', _) => {
                (self.part, self.parted) = (self.part.saturating_add(1), true);
                // The third part of the first is the key of another layout, which types nothing.
                self.whole &= matches!((self.count, self.part), (1, 1 | 2) | (2, 1));
            }
            _ => self.other = true,
        }
        self
    }

    const fn one_number(self) -> bool {
        self.count == 1 && !self.parted && !self.other
    }

    /// The key that these and `last` stand for.
    fn key(self, last: char) -> Typed {
        /// The number of Alt on the Windows console, which ends a character typed by its number.
        const ALT: u32 = 18;
        let [first, second, third, fourth, _, sixth] = self.numbers;
        let whole = !self.parted && self.count <= self.numbers.len();
        match (last, self.count) {
            (_, 0) => Typed::Nothing,
            _ if self.other => Typed::Nothing,
            // xterm's: 27, the modifiers, the character. Else a function key.
            ('~', ..3) => Typed::Nothing,
            ('~', _) if first != 27 => Typed::Nothing,
            // kitty's, and xterm's other one.
            ('u', _) => self.kitty(),
            ('~' | '_', _) if !whole => Typed::Unread,
            ('~', 3) => encoded(third, second, true),
            // The Windows console's: the key, its scan code, the character, whether it went down,
            // the modifiers, how often.
            ('_', _) if third == 0 => Typed::Nothing,
            ('_', _) if fourth == 0 && first != ALT => Typed::Nothing,
            // Alt's release completes a numeric keypad entry. The console may tell the number that
            // the character has in the old code page then, and sends its mark of that cut off
            // (`_makeWin32Output`): below 128 all code pages agree.
            ('_', _) if first == ALT && third >= 128 => Typed::Unread,
            // Several of a line ending or of Ctrl+U do here what one does. A repeated text or
            // editing key is refused rather than taken once without a word.
            ('_', 4..=6) if u16::try_from(sixth).is_ok() => match char::from_u32(third) {
                Some(key @ ('\u{3}' | '\r' | '\n' | '\u{15}')) => Typed::Key(key),
                Some(key) if sixth <= 1 => plain(key),
                _ => Typed::Unread,
            },
            ('~' | '_', _) => Typed::Unread,
            _ => Typed::Nothing,
        }
    }

    /// The key that these stand for in kitty's form: the character without Shift and, where the
    /// terminal says so, the one with it; the modifiers and what happened to the key; the text it
    /// typed.
    fn kitty(self) -> Typed {
        const SHIFT: u32 = 1;
        const LET_GO: u32 = 3;
        let [key, modifiers, text, ..] = self.numbers;
        match (self.event, self.shifted) {
            (LET_GO, _) => Typed::Nothing,
            (event, _) if event > LET_GO || !self.whole || self.count > 3 => Typed::Unread,
            _ if text != 0 => char::from_u32(text).map_or(Typed::Unread, plain),
            (_, 1..) if held(modifiers) == SHIFT => encoded(self.shifted, 0, false),
            _ => encoded(key, modifiers, false),
        }
    }
}

/// What of the `modifiers`, their sum and one more, may change what a key makes: Num Lock does not.
const fn held(modifiers: u32) -> u32 {
    const NUM_LOCK: u32 = 128;
    modifiers.saturating_sub(1) & !NUM_LOCK
}

/// The key with the number `code`, held with `modifiers`, their sum and one more. The character is
/// the one the key makes with Shift where it `has_shift`; else that is not told, nor what Caps Lock
/// makes of it.
fn encoded(code: u32, modifiers: u32, has_shift: bool) -> Typed {
    const SHIFT: u32 = 1;
    const CTRL: u32 = 4;
    const CAPS_LOCK: u32 = 64;
    let held = held(modifiers);
    let Some(key) = char::from_u32(code) else {
        return Typed::Unread;
    };
    match key {
        _ if key.is_control() => plain(key),
        // kitty numbers the keys that have no character of their own: of its keypad, Enter is
        // certain, and the others depend on the layout.
        '\u{e046}' => Typed::Key('\r'),
        '\u{e037}'..='\u{e048}' => Typed::Unread,
        '\u{e000}'..='\u{f8ff}' => Typed::Nothing,
        ' ' | '@'..='_' | 'a'..='z' if held & !(SHIFT | CAPS_LOCK) == CTRL => {
            char::from_u32(code & 0x1f).map_or(Typed::Unread, plain)
        }
        _ if held == 0 || (has_shift && held & CTRL == 0) => Typed::Key(key),
        _ => Typed::Unread,
    }
}

/// The key `key`, whole: Escape begins no sequence here, and gives nothing.
fn plain(key: char) -> Typed {
    match key {
        '\u{1b}' => Typed::Nothing,
        _ => Typed::Key(key),
    }
}
