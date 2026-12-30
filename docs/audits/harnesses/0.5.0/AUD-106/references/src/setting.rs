//! The worker's setting. `docs/TECHNICAL.md`, "Launch and peer checks": known option bits in
//! canonical unsigned decimal and a terminal flag; Windows adds the pipe's name and the nonce and
//! wants a zero flag; after its prefix the name holds the parent's number in 8 lowercase hexadecimal
//! digits, a dot and 32 random ones, and the nonce has 32. Which bits are known, and how the pipe's
//! name starts, no guide says: both were taken from the constants of `src/protect/options.rs` (eight
//! flags from bit 0 on, the memory limit in the 32 bits from bit 16 on) and `src/worker.rs`.

use secret_protection_core::fuzzing;

const PREFIX: &str = r"\\.\pipe\secret-protection-core.";
/// Every power of two that an option or the memory limit has.
const KNOWN: [std::ops::Range<u32>; 2] = [0..8, 16..48];

/// The bits that `text` names, digit by digit; `None` where it is no canonical decimal of 64 bits.
fn decimal(text: &str) -> Option<u128> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) || text.len() > 20 {
        return None;
    }
    let mut value = 0;
    for character in text.chars() {
        value = value * 10 + u128::from("0123456789".find(character)? as u32);
    }
    (value < 1 << 64).then_some(value)
}

/// `bits` less every power of two that no option has.
fn known(bits: u128) -> u128 {
    let powers = KNOWN.into_iter().flatten().map(|power| 1_u128 << power);
    powers.filter(|power| bits / power % 2 == 1).sum()
}

/// What a worker on Unix reads: options and flag, and nothing after them.
fn unix(text: &str) -> Option<(u64, bool, &str)> {
    let fields: Vec<&str> = text.split(',').collect();
    let [options, flag] = fields[..] else {
        return None;
    };
    let options = decimal(options).filter(|&bits| known(bits) == bits)?;
    let terminal = ["0", "1"].iter().position(|&digit| digit == flag)? == 1;
    Some((options as u64, terminal, ""))
}

/// Whether `rest` is a pipe's name and a nonce of a worker without the terminal.
fn channel(terminal: bool, rest: Option<&str>) -> bool {
    let shape = format!("{PREFIX}{}.{},{}", "h".repeat(8), "h".repeat(32), "h".repeat(32));
    let same = |(given, form): (char, char)| match form {
        'h' => "0123456789abcdef".contains(given),
        _ => given == form,
    };
    // An h of the shape stands for a digit: the prefix holds none, as `vectors` checks.
    !terminal
        && rest.is_some_and(|rest| {
            rest.chars().count() == shape.len() && rest.chars().zip(shape.chars()).all(same)
        })
}

/// What a text is built of where the input asks for it: the numbers at each limit, the fields'
/// own characters and their neighbours.
const PIECES: [&str; 28] = [
    "0", "1", "2", "5", "255", "256", "65535", "65536", "281474976645120", "281474976645375",
    "281474976710655", "281474976710656", "18446744073709551615", "18446744073709551616", ",", "0,1",
    "+", "-", " ", "\n", "\u{660}", PREFIX, r"\\.\pipe\", "00001f2a", ".", ":", "0123456789abcdef",
    "0123456789ABCDEF",
];

/// The input is the text; after `#` it is eight bytes of option bits, after `~` numbers of pieces.
pub fn compare(bytes: &[u8]) {
    if let Some(pieces) = bytes.strip_prefix(b"~") {
        let piece = |&at: &u8| PIECES[usize::from(at) % PIECES.len()];
        return texts(&pieces.iter().map(piece).collect::<String>());
    }
    if let Some(number) = bytes.strip_prefix(b"#").and_then(|rest| rest.first_chunk::<8>()) {
        let bits = u64::from_le_bytes(*number);
        // API.md, "Fuzz builds only": a bit from 48 on discards the memory limit too.
        let kept = if bits >> 48 == 0 { bits } else { bits % 256 };
        let expected = known(u128::from(kept)) as u64;
        assert_eq!(fuzzing::options_again(bits), expected, "{bits:#x}");
        for (text, flag) in [(format!("{bits},0"), false), (format!("{bits},1"), true)] {
            assert_eq!(fuzzing::setting(&text), unix(&text), "{text:?}");
            assert_eq!(unix(&text), (expected == bits).then_some((bits, flag, "")), "{text:?}");
        }
        return;
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        texts(text);
    }
}

/// `text` as a setting and as what follows one on Windows.
fn texts(text: &str) {
    if cfg!(unix) {
        assert_eq!(fuzzing::setting(text), unix(text), "{text:?}");
    }
    for terminal in [false, true] {
        let read = fuzzing::windows_channel(terminal, Some(text));
        assert_eq!(read, channel(terminal, Some(text)), "{terminal} {text:?}");
        assert!(!fuzzing::windows_channel(terminal, None));
    }
}

pub fn vectors() {
    assert!(!PREFIX.contains('h'));
    // Bits 0 and 2; bit 7; a limit of 1 MiB; the greatest: eight flags and a limit of 2^32 - 1 MiB.
    let most = (1_u64 << 48) - (1 << 16) + 255;
    for (text, expected) in [
        ("5,0", Some((5, false, ""))),
        ("128,1", Some((128, true, ""))),
        ("0,0", Some((0, false, ""))),
        ("65536,0", Some((65536, false, ""))),
        ("281474976645375,1", Some((most, true, ""))),
        ("256,0", None),
        ("281474976710656,0", None),
        ("18446744073709551616,0", None),
        ("05,0", None),
        ("+5,0", None),
        ("5,2", None),
        ("5,00", None),
        ("5", None),
        ("5,0,", None),
        ("5,0,x", None),
        (" 5,0", None),
        (",0", None),
        ("", None),
    ] {
        assert_eq!(unix(text), expected, "{text:?}");
    }
    let name = r"\\.\pipe\secret-protection-core.0000beef.00112233445566778899aabbccddeeff";
    let good = format!("{name},ffeeddccbbaa99887766554433221100");
    assert!(channel(false, Some(&good)) && !channel(true, Some(&good)) && !channel(false, None));
    for bad in [&good[1..], &good[..good.len() - 1], &good.to_uppercase(), &good.replace('.', ",")] {
        assert!(!channel(false, Some(bad)), "{bad}");
    }
}
