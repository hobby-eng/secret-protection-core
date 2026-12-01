//! [`displayable`] and [`displayable_os`]: a line of text from outside, such as a file's name, made
//! safe to show on a terminal that reads UTF-8, and [`undisplayable`], the characters they escape.

use std::borrow::Cow;
use std::ffi::OsStr;

/// How the escape of a character starts.
const CHARACTER: &str = "\\u{";
/// How the escape of a byte that is not part of UTF-8 starts.
const BYTE: &str = "\\x{";

/// `text` with each character [`undisplayable`] names written as its code point in hexadecimal,
/// as `\u{202e}`, and a backslash that `u{` or `x{` follows as `\u{5c}`, so that no such character
/// reaches the terminal and no two texts come out the same. Characters that only look alike stay
/// as they are. Split a text of several lines first. Text with nothing to escape comes back
/// borrowed.
pub fn displayable(text: &str) -> Cow<'_, str> {
    if text
        .char_indices()
        .any(|(at, character)| escaped(text, at, character))
    {
        let mut shown = String::with_capacity(text.len());
        push_displayable(&mut shown, text);
        Cow::Owned(shown)
    } else {
        Cow::Borrowed(text)
    }
}

/// [`displayable`] for a name the system gives, such as a path, which need not be UTF-8: each byte
/// that is not part of UTF-8 is written as `\x{ff}`, where a lossy conversion would show U+FFFD
/// for all of them alike. On Windows a lone surrogate shows as the three bytes of its WTF-8 form.
pub fn displayable_os(text: &OsStr) -> Cow<'_, str> {
    if let Some(text) = text.to_str() {
        return displayable(text);
    }
    let mut shown = String::with_capacity(text.len());
    for chunk in text.as_encoded_bytes().utf8_chunks() {
        push_displayable(&mut shown, chunk.valid());
        for byte in chunk.invalid() {
            shown.push_str(&format!("{BYTE}{byte:x}}}"));
        }
    }
    Cow::Owned(shown)
}

/// Whether `character` is one a terminal acts on rather than shows, or one that turns, breaks or
/// hides text: every control and format character, the line and paragraph separators, every
/// character drawn as nothing where it is not supported, such as the variation selectors, and the
/// noncharacters. [`displayable`] escapes each of them; a program that echoes typed characters
/// asks this for each one.
pub fn undisplayable(character: char) -> bool {
    // Cc, Cf, Zl, Zp, Default_Ignorable_Code_Point and Noncharacter_Code_Point of Unicode 16.0.
    character.is_control()
        || u32::from(character) & 0xFFFE == 0xFFFE
        || matches!(
            character,
            '\u{AD}'
                | '\u{34F}'
                | '\u{600}'..='\u{605}'
                | '\u{61C}'
                | '\u{6DD}'
                | '\u{70F}'
                | '\u{890}'..='\u{891}'
                | '\u{8E2}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FDD0}'..='\u{FDEF}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// Writes `text` to `shown` as [`displayable`] shows it.
fn push_displayable(shown: &mut String, text: &str) {
    for (at, character) in text.char_indices() {
        if escaped(text, at, character) {
            shown.extend(character.escape_unicode());
        } else {
            shown.push(character);
        }
    }
}

/// Whether `character`, at `at` in `text`, is written escaped: one [`undisplayable`] names, or a
/// backslash that would start what reads as an escape.
fn escaped(text: &str, at: usize, character: char) -> bool {
    undisplayable(character)
        || (character == '\\'
            && text
                .get(at..)
                .is_some_and(|rest| rest.starts_with(CHARACTER) || rest.starts_with(BYTE)))
}

/// The bytes that `shown` stands for, each escape read back; `None` where an escape names nothing.
#[cfg(any(test, fuzzing))]
pub(crate) fn read_back(shown: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut rest = shown;
    while let Some(character) = rest.chars().next() {
        let of_a_byte = rest.starts_with(BYTE);
        if let Some(escape) = rest
            .strip_prefix(CHARACTER)
            .or_else(|| rest.strip_prefix(BYTE))
        {
            let (hex, after) = escape.split_once('}')?;
            let code = u32::from_str_radix(hex, 16).ok()?;
            if of_a_byte {
                bytes.push(u8::try_from(code).ok()?);
            } else {
                bytes.extend_from_slice(char::from_u32(code)?.encode_utf8(&mut [0; 4]).as_bytes());
            }
            rest = after;
        } else {
            bytes.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
            rest = rest.get(character.len_utf8()..)?;
        }
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The characters `displayable` escapes, written apart from its table: the controls, the
    /// separators, the format characters, those drawn as nothing and the noncharacters, as
    /// Unicode 16.0 lists them.
    const ESCAPED: &[(u32, u32)] = &[
        (0x0, 0x1F),
        (0x7F, 0x9F),
        (0xAD, 0xAD),
        (0x34F, 0x34F),
        (0x600, 0x605),
        (0x61C, 0x61C),
        (0x6DD, 0x6DD),
        (0x70F, 0x70F),
        (0x890, 0x891),
        (0x8E2, 0x8E2),
        (0x115F, 0x1160),
        (0x17B4, 0x17B5),
        (0x180B, 0x180F),
        (0x200B, 0x200F),
        (0x2028, 0x2029),
        (0x202A, 0x202E),
        (0x2060, 0x2064),
        (0x2065, 0x2065),
        (0x2066, 0x2069),
        (0x206A, 0x206F),
        (0x3164, 0x3164),
        (0xFDD0, 0xFDEF),
        (0xFE00, 0xFE0F),
        (0xFEFF, 0xFEFF),
        (0xFFA0, 0xFFA0),
        (0xFFF0, 0xFFF8),
        (0xFFF9, 0xFFFB),
        (0xFFFE, 0xFFFF),
        (0x110BD, 0x110BD),
        (0x110CD, 0x110CD),
        (0x13430, 0x1343F),
        (0x1BCA0, 0x1BCA3),
        (0x1D173, 0x1D17A),
        (0xE0000, 0xE0001),
        (0xE0002, 0xE001F),
        (0xE0020, 0xE007F),
        (0xE0080, 0xE0FFF),
    ];

    /// Whether `code` is in [`ESCAPED`] or is one of the two noncharacters ending planes 1 to 16.
    fn listed(code: u32) -> bool {
        ESCAPED
            .iter()
            .any(|&(first, last)| (first..=last).contains(&code))
            || (1..=16_u32).any(|plane| code >> 16 == plane && code & 0xFFFF >= 0xFFFE)
    }

    /// Every sequence of up to `longest` items of `alphabet`.
    fn every_text<T: Clone>(alphabet: &[T], longest: usize) -> Vec<Vec<T>> {
        let mut level = vec![Vec::new()];
        let mut texts = level.clone();
        for _ in 0..longest {
            level = level
                .iter()
                .flat_map(|text| {
                    alphabet.iter().map(move |item| {
                        let mut longer = text.clone();
                        longer.push(item.clone());
                        longer
                    })
                })
                .collect();
            texts.extend(level.iter().cloned());
        }
        texts
    }

    /// Letters of any script, wide characters, and backslashes that start no escape pass as they
    /// are, borrowed.
    #[test]
    fn plain_text_passes_unchanged() {
        for text in [
            "seed.txt карта",
            "λέξη כתובת كلمة शब्द คำ",
            "界面 한글 ひらがな 🔑",
            "C:\\Users\\u\\x\\{y}",
            "a\\u",
            "",
        ] {
            assert!(matches!(displayable(text), Cow::Borrowed(same) if same == text));
            assert!(
                matches!(displayable_os(OsStr::new(text)), Cow::Borrowed(same) if same == text)
            );
        }
    }

    /// Every code point is escaped exactly where the list names it, wherever it stands.
    #[test]
    fn every_code_point_shows_as_listed() {
        for character in (0..=0x10_FFFF).filter_map(char::from_u32) {
            let code = u32::from(character);
            assert_eq!(undisplayable(character), listed(code), "{code:x}");
            if listed(code) {
                let escape = character.escape_unicode().to_string();
                assert_eq!(
                    displayable(&format!("a{character}b")),
                    format!("a{escape}b")
                );
            } else {
                let alone = character.to_string();
                assert!(matches!(displayable(&alone), Cow::Borrowed(_)), "{code:x}");
            }
        }
    }

    /// What a terminal acts on, and the separators and tags, as a name shows them.
    #[test]
    fn sequences_separators_and_tags_show_escaped() {
        assert_eq!(
            displayable("a\x1b]52;c;cGFzdGU=\x07b"),
            "a\\u{1b}]52;c;cGFzdGU=\\u{7}b"
        );
        assert_eq!(
            displayable("x\u{9b}31m\r\n\t"),
            "x\\u{9b}31m\\u{d}\\u{a}\\u{9}"
        );
        assert_eq!(displayable("a\u{2028}b"), "a\\u{2028}b");
        assert_eq!(
            displayable("flag\u{E0067}\u{E0062}\u{E007F}"),
            "flag\\u{e0067}\\u{e0062}\\u{e007f}"
        );
        assert_eq!(displayable("photo\u{202E}gpj.exe"), "photo\\u{202e}gpj.exe");
        assert_eq!(displayable("a\u{202D}b"), "a\\u{202d}b");
    }

    /// A backslash that `u{` or `x{` follows is escaped too, so that a name spelling out an
    /// escape does not show as the name with that character or byte.
    #[test]
    fn a_spelled_out_escape_differs_from_the_character() {
        assert_eq!(displayable("a\\u{202e}b"), "a\\u{5c}u{202e}b");
        assert_eq!(displayable("a\u{202E}b"), "a\\u{202e}b");
        assert_eq!(displayable("a\\x{ff}"), "a\\u{5c}x{ff}");
        assert_eq!(displayable("\\\\u{"), "\\\\u{5c}u{");
    }

    /// Every text of up to five characters drawn from backslashes, the letters of an escape and
    /// a character that is escaped reads back from what is shown: no two come out the same.
    #[test]
    fn what_is_shown_reads_back_as_the_text() {
        let alphabet = ['\\', 'u', 'x', '{', 'f', '}', '\u{F}', 'a'];
        let texts = every_text(&alphabet, 5);
        assert_eq!(texts.len(), (0..=5).map(|n| 8_usize.pow(n)).sum::<usize>());
        for text in texts {
            let text: String = text.into_iter().collect();
            let shown = displayable(&text);
            assert!(!shown.chars().any(undisplayable), "{text:?}");
            assert_eq!(read_back(&shown), Some(text.into_bytes()));
        }
    }

    /// On Windows a lone surrogate shows as the three bytes of its WTF-8 form.
    #[cfg(windows)]
    #[test]
    fn a_lone_surrogate_shows_its_bytes() {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt as _;

        let name = OsString::from_wide(&[0x61, 0xD800]);
        assert_eq!(displayable_os(&name), "a\\x{ed}\\x{a0}\\x{80}");
    }

    /// A name that is not UTF-8 shows each byte that is not part of it, so two such names never
    /// show the same, and reads back from what is shown; one that is shows as `displayable` shows
    /// it.
    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_utf8_shows_its_bytes() {
        use std::os::unix::ffi::OsStrExt as _;

        let name = |bytes: &[u8]| displayable_os(OsStr::from_bytes(bytes)).into_owned();
        assert_eq!(name(b"backup\xff.txt"), "backup\\x{ff}.txt");
        assert_eq!(name(b"backup\xfe.txt"), "backup\\x{fe}.txt");
        assert_eq!(name("backup\u{FFFD}.txt".as_bytes()), "backup\u{FFFD}.txt");
        assert_eq!(name(b"\xe2\x80\xae\xe2\x80"), "\\u{202e}\\x{e2}\\x{80}");
        let alphabet = [b'\\', b'u', b'x', b'{', b'f', b'}', 0x0F, 0xFF];
        for bytes in every_text(&alphabet, 6) {
            let shown = name(&bytes);
            assert!(!shown.chars().any(undisplayable), "{bytes:x?}");
            assert_eq!(read_back(&shown).as_deref(), Some(&bytes[..]));
            if let Ok(text) = std::str::from_utf8(&bytes) {
                assert_eq!(displayable(text), shown);
            }
        }
    }
}
