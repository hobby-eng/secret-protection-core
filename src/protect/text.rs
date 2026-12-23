//! [`SecretText`]: secret text, such as a password or a phrase, always valid UTF-8, in the pages of
//! a [`Secret`].
#![allow(
    unsafe_code,
    reason = "from_utf8_unchecked, on bytes that nothing but whole text was pushed to"
)]

use std::fmt;
use std::ops::Deref;

use zeroize::Zeroizing;

use super::{Guarantee, Secret, SecretError};

/// Secret text in the pages of a [`Secret`], with the same protection and the same wiping: always
/// valid UTF-8, so that it reads as a `str` with no check and no failure, and never grown, so that
/// no copy of it stays behind. `write!` formats into it, where `format!` would leave a copy.
pub struct SecretText(Secret);

impl SecretText {
    /// An empty text with room for `bytes` bytes, as [`Secret::with_capacity`] makes it.
    pub fn with_capacity(bytes: usize) -> Self {
        Self(Secret::with_capacity(bytes))
    }

    /// As [`Secret::try_with_capacity`]: refused where the system gives no pages.
    pub fn try_with_capacity(bytes: usize) -> Result<Self, SecretError> {
        Secret::try_with_capacity(bytes).map(Self)
    }

    /// As [`Secret::locked`]: refused where the system does not lock the pages.
    pub fn locked(bytes: usize) -> Result<Self, SecretError> {
        Secret::locked(bytes).map(Self)
    }

    /// A copy of `text` in a buffer of its size.
    pub fn copy_of(text: &str) -> Self {
        let mut copy = Self::with_capacity(text.len());
        // The room is the text's own size: it fits.
        let _ = copy.push_str(text);
        copy
    }

    /// The text in `bytes`, in the same buffer; `bytes` back where they are not UTF-8.
    pub fn from_secret(bytes: Secret) -> Result<Self, Secret> {
        if bytes.as_str().is_some() {
            Ok(Self(bytes))
        } else {
            Err(bytes)
        }
    }

    /// The buffer, as bytes.
    pub fn into_secret(self) -> Secret {
        self.0
    }

    /// The buffer, to read.
    pub const fn as_secret(&self) -> &Secret {
        &self.0
    }

    /// Appends `character`, or refuses as [`SecretText::push_str`] does.
    pub fn push(&mut self, character: char) -> Result<(), SecretError> {
        let mut encoded = Zeroizing::new([0_u8; 4]);
        self.push_str(character.encode_utf8(&mut *encoded))
    }

    /// Appends `text`, or refuses with [`SecretError::Full`] and writes nothing where it does not
    /// fit.
    pub fn push_str(&mut self, text: &str) -> Result<(), SecretError> {
        self.0.push(text.as_bytes())
    }

    /// Shortens the text to `len` bytes, or to the last whole character before them, and wipes
    /// what it cuts; a longer `len` changes nothing.
    pub fn truncate(&mut self, len: usize) {
        if let Some(end) = (0..=len.min(self.len()))
            .rev()
            .find(|&end| self.is_char_boundary(end))
        {
            self.0.truncate(end);
        }
    }

    /// The most bytes it holds.
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }

    /// Whether the system keeps the pages in memory, never in swap.
    pub fn is_locked(&self) -> bool {
        self.0.is_locked()
    }

    /// Whether the system leaves these pages out of the dumps it writes of the process.
    pub fn is_out_of_dumps(&self) -> bool {
        self.0.is_out_of_dumps()
    }

    /// Whether a child process gets none of the text, as for a [`Secret`].
    pub fn is_out_of_children(&self) -> bool {
        self.0.is_out_of_children()
    }

    /// This text where its pages have every guarantee in `required`, as [`Secret::require`]; ask it
    /// of a new one, before any secret goes in.
    pub fn require(self, required: &[Guarantee]) -> Result<Self, SecretError> {
        self.0.require(required).map(Self)
    }
}

impl Deref for SecretText {
    type Target = str;

    fn deref(&self) -> &str {
        // SAFETY: only this type writes to its buffer: `from_secret` checked what was there, only
        // whole texts are pushed after it, each whole or not at all, and `truncate` cuts between
        // characters.
        unsafe { std::str::from_utf8_unchecked(self.0.as_bytes()) }
    }
}

/// Appends what `write!` formats, piece by piece; the pieces before one that does not fit stay.
impl fmt::Write for SecretText {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.push_str(text).map_err(|_| fmt::Error)
    }

    fn write_char(&mut self, character: char) -> fmt::Result {
        self.push(character).map_err(|_| fmt::Error)
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText(hidden)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    #[test]
    fn a_text_takes_whole_characters_and_never_grows() {
        let mut text = SecretText::with_capacity(8);
        assert_eq!((&*text, text.capacity()), ("", 8));
        text.push('п').unwrap();
        text.push_str("ublic").unwrap();
        let at = text.as_ptr();
        let full = Err(SecretError::Full { capacity: 8 });
        assert_eq!(text.push('п'), full);
        assert_eq!(text.push_str("ab"), full);
        assert_eq!(&*text, "public".replace('p', "п"));
        text.push('.').unwrap();
        assert_eq!((text.len(), text.as_ptr()), (8, at));
        assert_eq!(text.is_locked(), text.as_secret().is_locked());
        assert_eq!(format!("{text:?}"), "SecretText(hidden)");
        assert_eq!(text.into_secret().as_bytes(), "пublic.".as_bytes());
    }

    /// A cut inside a character takes the whole of it away.
    #[test]
    fn a_text_is_cut_between_characters() {
        let mut text = SecretText::copy_of("aяж🔑");
        for (len, left) in [
            (99, "aяж🔑"),
            (8, "aяж"),
            (5, "aяж"),
            (4, "aя"),
            (2, "a"),
            (0, ""),
        ] {
            text.truncate(len);
            assert_eq!(&*text, left, "{len}");
        }
        assert_eq!(text.as_secret().as_bytes(), b"");
        assert_eq!(text.capacity(), 9);
    }

    #[test]
    fn write_formats_into_the_text_until_it_is_full() {
        let mut text = SecretText::with_capacity(10);
        let word = "word";
        write!(text, "{word}-{:03}", 7).unwrap();
        assert_eq!(&*text, "word-007");
        let (fits, over) = ("ab", 'c');
        assert!(write!(text, "{fits}{over}").is_err());
        assert_eq!(&*text, "word-007ab");
    }

    /// Bytes become text in their own buffer; what is no UTF-8 comes back as it was.
    #[test]
    fn bytes_become_text_in_their_own_buffer() {
        let mut line = Secret::with_capacity(32);
        line.push("public tеst".as_bytes()).unwrap();
        let at = line.as_bytes().as_ptr();
        let text = SecretText::from_secret(line).unwrap();
        assert_eq!((&*text, text.as_ptr()), ("public tеst", at));
        let mut other = Secret::with_capacity(4);
        other.push(&[b'a', 0xd0]).unwrap();
        let other = SecretText::from_secret(other).unwrap_err();
        assert_eq!(other.as_bytes(), [b'a', 0xd0]);
    }

    #[test]
    fn a_text_is_made_as_its_buffer_is() {
        assert_eq!(
            SecretText::try_with_capacity(usize::MAX).unwrap_err(),
            SecretError::NoMemory
        );
        // Whether the system locks these pages is its own to say, each time anew.
        match SecretText::locked(16) {
            Ok(text) => assert!(text.is_locked()),
            Err(error) => assert_eq!(error, SecretError::NotLocked),
        }
        let text = SecretText::with_capacity(16);
        let children = text.is_out_of_children();
        assert_eq!(children, text.as_secret().is_out_of_children());
        assert_eq!(text.is_out_of_dumps(), text.as_secret().is_out_of_dumps());
        assert_eq!(text.require(&[Guarantee::OutOfChildren]).is_ok(), children);
    }
}
