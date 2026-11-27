//! [`displayable`]: a line of text from outside, such as a file's name, made safe to show on a
//! terminal that reads UTF-8.

use std::borrow::Cow;

/// `text` with each character a terminal would act on rather than show put as U+FFFD: every control
/// character, line breaks and tabs included, so the escape and C1 controls that start a sequence,
/// which can set the clipboard or move the cursor over what was shown, and the line and paragraph
/// separators and the marks that turn text right to left, with which one name can pass for
/// another. Split a text of several lines first. Text with none of them comes back borrowed.
pub fn displayable(text: &str) -> Cow<'_, str> {
    if text.chars().any(acted_on) {
        Cow::Owned(
            text.chars()
                .map(|character| {
                    if acted_on(character) {
                        '\u{FFFD}'
                    } else {
                        character
                    }
                })
                .collect(),
        )
    } else {
        Cow::Borrowed(text)
    }
}

/// Whether a terminal acts on `character` rather than show it, or turns or breaks the text with it.
fn acted_on(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plain text passes as it is, borrowed.
    #[test]
    fn plain_text_passes_unchanged() {
        let text = "seed.txt карта";
        assert!(matches!(displayable(text), Cow::Borrowed(same) if same == text));
    }

    /// Each character a terminal acts on shows as U+FFFD: escape and C1 introducers, bells,
    /// line breaks, tabs and separators, and every mark that turns text.
    #[test]
    fn what_a_terminal_acts_on_shows_as_a_replacement() {
        assert_eq!(
            displayable("a\x1b]52;c;cGFzdGU=\x07b"),
            "a\u{FFFD}]52;c;cGFzdGU=\u{FFFD}b"
        );
        assert_eq!(displayable("backup\u{7}.txt"), "backup\u{FFFD}.txt");
        assert_eq!(
            displayable("x\u{9b}31m\r\n\t"),
            "x\u{FFFD}31m\u{FFFD}\u{FFFD}\u{FFFD}"
        );
        assert_eq!(displayable("a\u{2028}b\u{2029}"), "a\u{FFFD}b\u{FFFD}");
        for mark in [
            '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202E}', '\u{2066}', '\u{2069}',
        ] {
            assert_eq!(
                displayable(&format!("photo{mark}gpj.exe")),
                "photo\u{FFFD}gpj.exe"
            );
        }
    }
}
