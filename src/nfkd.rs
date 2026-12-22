//! [`Nfkd`]: the Unicode NFKD of a secret text written straight into a [`Secret`], with the
//! feature `nfkd`. `unicode-normalization`'s own iterator keeps the combining marks it is still
//! ordering in a heap vector from the fifth on, which nothing wipes; this writer keeps them in the
//! secret's own pages instead, and runs with the stack cleared after it.
//!
//! A counting pass sizes the result, so that a caller can refuse a text by its length before
//! anything is written. The writing pass appends each character's full compatibility
//! decomposition; a run of non-starters that came out of canonical order is put in that order when
//! a starter or the end of the text closes it, by a stable counting sort on the canonical
//! combining class through a second [`Secret`], so that the time stays linear in the length.

use unicode_normalization::char::{canonical_combining_class, decompose_compatible};

use crate::{Secret, SecretError, with_cleared_stack};

/// The NFKD of one text, as a password or a passphrase is normalized before it is used: counted
/// first by [`Nfkd::of`], written on request by [`Nfkd::write`]. Nothing is trimmed and no case is
/// folded, but a compatibility character becomes what it decomposes to: a no-break space (U+00A0)
/// an ordinary one. `Debug` shows only the length.
pub struct Nfkd<'a> {
    text: &'a str,
    bytes: usize,
    /// Whether a non-starter follows one of a higher class, so that a run needs ordering.
    reorders: bool,
}

// A long compatibility decomposition can exceed usize on a 32-bit target.
fn add_width(bytes: usize, part: char) -> usize {
    bytes.saturating_add(part.len_utf8())
}

impl<'a> Nfkd<'a> {
    /// Counts the UTF-8 bytes of the NFKD of `text` without writing them.
    pub fn of(text: &'a str) -> Self {
        with_cleared_stack(|| {
            let (mut bytes, mut last, mut reorders) = (0, 0, false);
            for character in text.chars() {
                decompose_compatible(character, |part| {
                    bytes = add_width(bytes, part);
                    let class = canonical_combining_class(part);
                    reorders |= class != 0 && class < last;
                    last = class;
                });
            }
            Self {
                text,
                bytes,
                reorders,
            }
        })
    }

    /// The UTF-8 length, saturated at [`usize::MAX`]. A value above [`isize::MAX`]
    /// cannot fit in a buffer and [`Self::write`] refuses it.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// The NFKD in a [`Secret`] of exactly its length, or [`SecretError::NoMemory`] where the
    /// system gives no pages for it or for the second one that ordering needs; in strict work
    /// [`SecretError::NotGuaranteed`] where its pages lack a guarantee asked. The stack is cleared
    /// after the writing.
    pub fn write(self) -> Result<Secret, SecretError> {
        with_cleared_stack(|| self.written())
    }

    fn written(self) -> Result<Secret, SecretError> {
        let mut written = Secret::try_zeroed(self.bytes)?;
        // As long as the whole text, which no run outgrows, and only where a run needs it.
        let mut spare = match self.reorders {
            true => Some(Secret::try_zeroed(self.bytes)?),
            false => None,
        };
        let out = written.as_mut_bytes();
        let mut end = 0;
        // Where the run of non-starters that ends at `end` begins, the class of its last
        // character, and whether a character came after one of a higher class.
        let mut run = 0;
        let mut last = 0;
        let mut unordered = false;
        for character in self.text.chars() {
            decompose_compatible(character, |part| {
                let class = canonical_combining_class(part);
                if class == 0 && unordered {
                    order(&mut out[run..end], &mut spare);
                    unordered = false;
                } else if class != 0 && class < last {
                    unordered = true;
                }
                last = class;
                let width = part.len_utf8();
                part.encode_utf8(&mut out[end..end + width]);
                end += width;
                if class == 0 {
                    run = end;
                }
            });
        }
        if unordered {
            order(&mut out[run..end], &mut spare);
        }
        Ok(written)
    }
}

impl std::fmt::Debug for Nfkd<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Nfkd({} bytes, hidden)", self.bytes)
    }
}

/// Puts `run`, non-starters out of canonical order, in that order: a stable counting sort on the
/// canonical combining class, which keeps equal classes in their order, through `spare`, a
/// [`Secret`] as long as the whole text.
#[expect(
    clippy::expect_used,
    reason = "the count saw every run out of order that the writing pass finds, and the run holds \
              whole characters that the writing pass wrote"
)]
fn order(run: &mut [u8], spare: &mut Option<Secret>) {
    let copy = &mut spare
        .as_mut()
        .expect("the count made a spare for a text with a run out of order")
        .as_mut_bytes()[..run.len()];
    copy.copy_from_slice(run);
    let copy = std::str::from_utf8(copy).expect("the run is UTF-8 that the writing pass wrote");
    // One slot per class: first the bytes of that class, then where they go.
    let mut at = [0; 256];
    for character in copy.chars() {
        at[usize::from(canonical_combining_class(character))] += character.len_utf8();
    }
    let mut start = 0;
    for slot in &mut at {
        let bytes = *slot;
        *slot = start;
        start += bytes;
    }
    for character in copy.chars() {
        let slot = &mut at[usize::from(canonical_combining_class(character))];
        character.encode_utf8(&mut run[*slot..]);
        *slot += character.len_utf8();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_normalization::UnicodeNormalization;

    fn nfkd(text: &str) -> Vec<u8> {
        let counted = Nfkd::of(text);
        let bytes = counted.bytes();
        let written = counted.write().unwrap();
        assert_eq!(written.as_bytes().len(), bytes, "{text:?}");
        written.as_bytes().to_vec()
    }

    #[test]
    fn the_normalized_length_saturates_instead_of_wrapping() {
        assert_eq!(add_width(usize::MAX - 2, 'é'), usize::MAX);
        assert_eq!(add_width(usize::MAX - 1, 'é'), usize::MAX);
        assert_eq!(Nfkd::of("\u{fdfa}").bytes(), 33);
    }

    /// Compatibility characters decompose, a no-break space among them; ordinary spaces, at the
    /// ends too, and case stay.
    #[test]
    fn compatibility_decomposition_trims_nothing_and_folds_no_case() {
        assert_eq!(nfkd("  A\u{a0}\u{e9}\u{2460}"), "  A e\u{301}1".as_bytes());
        assert_eq!(nfkd(""), b"");
        assert_eq!(format!("{:?}", Nfkd::of("public")), "Nfkd(6 bytes, hidden)");
    }

    /// U+0F73 decomposes into U+0F71 (class 129) and U+0F72 (class 130), which join the run of
    /// the U+0F72 before it and are ordered with it; a starter ends a run, and equal classes keep
    /// their order.
    #[test]
    fn non_starters_are_ordered_across_input_characters() {
        assert_eq!(nfkd("a\u{F72}\u{F73}"), "a\u{F71}\u{F72}\u{F72}".as_bytes());
        assert_eq!(nfkd("\u{344}\u{316}"), "\u{316}\u{308}\u{301}".as_bytes());
        assert_eq!(
            nfkd("\u{301}\u{316}e\u{301}\u{300}"),
            "\u{316}\u{301}e\u{301}\u{300}".as_bytes()
        );
    }

    /// Each code point alone, between starters that end every run, as the crate's own iterator
    /// normalizes it.
    #[test]
    fn every_code_point_alone_matches_the_crate_iterator() {
        let scalars: Vec<char> = (0..=0x10_FFFF).filter_map(char::from_u32).collect();
        for block in scalars.chunks(4096) {
            let text: String = block
                .iter()
                .flat_map(|&character| [character, '|'])
                .collect();
            assert_eq!(nfkd(&text), text.nfkd().collect::<String>().as_bytes());
        }
    }

    /// Random sequences of decomposing starters, non-starters of different classes and ASCII,
    /// against the crate's own iterator; the generator is a fixed xorshift, so the run repeats.
    #[test]
    fn random_sequences_match_the_crate_iterator() {
        const POOL: [char; 18] = [
            'a', 'Z', ' ', '\u{F73}', '\u{F72}', '\u{F71}', '\u{344}', '\u{D55C}', '\u{AC00}',
            '\u{FDFA}', '\u{301}', '\u{316}', '\u{327}', '\u{334}', '\u{94D}', '\u{345}',
            '\u{1E0A}', '\u{FB01}',
        ];
        let mut state: u64 = 0x4d48_4645_2d4e_464b;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let length = next() % 24;
            let text: String = (0..length)
                .map(|_| POOL[usize::try_from(next() % POOL.len() as u64).unwrap()])
                .collect();
            assert_eq!(
                nfkd(&text),
                text.nfkd().collect::<String>().as_bytes(),
                "{text:?}"
            );
        }
    }

    /// Long runs out of canonical order, closed by a starter and by the end of the text, are
    /// ordered as the crate's own iterator orders them, in time linear in their length.
    #[test]
    fn long_runs_out_of_order_match_the_crate_iterator() {
        for text in [
            format!("a{}", "\u{316}\u{301}".repeat(20_000)),
            format!("a\u{301}{}", "\u{316}".repeat(40_000)),
            format!(
                "{}b{}",
                "\u{344}\u{327}".repeat(9_000),
                "\u{F73}\u{F71}".repeat(9_000)
            ),
        ] {
            assert_eq!(nfkd(&text), text.nfkd().collect::<String>().as_bytes());
        }
        let text = format!("a{}", "\u{316}\u{301}".repeat(80_000));
        let start = std::time::Instant::now();
        assert_eq!(
            Nfkd::of(&text).write().unwrap().as_bytes().len(),
            text.len()
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
    }
}
