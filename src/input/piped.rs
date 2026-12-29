//! [`read_secret_line`]: one line of a script's standard input, straight into a [`Secret`].

use std::io;

use zeroize::Zeroizing;

use crate::protect::Secret;

/// Default and minimum discard budget after an overlong line. Fuzz builds use a smaller
/// budget so that short inputs can reach it.
#[cfg(not(fuzzing))]
pub(crate) const DROPPED_BYTES: usize = 64 << 10;
#[cfg(fuzzing)]
pub(crate) const DROPPED_BYTES: usize = 64;

/// Reads one line of standard input into a new [`Secret`] of `capacity` bytes, without its line
/// break, a byte at a time straight from the system, so nothing after it is read ahead or copied.
/// `Ok(None)` when the input had ended. A line that does not fit, its break counted, is
/// `InvalidInput`, its rest dropped up to its break: at most `capacity` +
/// [`crate::Reading::LEAST_DROPPED_BYTES`] + 2 bytes are read. A read that fails in the middle of a
/// line gives the system's error, such as `WouldBlock` where the input is set not to wait, also
/// while the rest of a line that does not fit is dropped: what was read of the line is gone, and
/// the next call would take what follows for a line of its own.
/// A terminal is refused, as it would show the line, which [`crate::read_hidden_line`] hides; a
/// line the system gives no pages for is `OutOfMemory`. The short form of
/// [`read_secret_line_with`] with the least sizes.
pub fn read_secret_line(capacity: usize) -> io::Result<Option<Secret>> {
    read_secret_line_with(capacity, super::Reading::new())
}

/// [`read_secret_line`] with the sizes of `reading`: the stack asked to be wiped below the reading
/// after it, and the most of the rest of a line too long dropped before the reading gives up. It
/// reads at most `capacity` + that + 2 bytes: the byte that did not fit, and one that tells whether
/// the line ended at the bound.
pub fn read_secret_line_with(
    capacity: usize,
    reading: super::Reading,
) -> io::Result<Option<Secret>> {
    // Standard input is taken once: what is checked to be no terminal is what is read.
    let bytes = crate::os::input_bytes()?;
    // Each byte passes through the stack on its way into the line: wiped after.
    let (depth, margin) = (reading.cleared_stack_bytes(), reading.stack_margin_bytes());
    crate::stack::with_cleared(depth, margin, || {
        line_of(capacity, reading.dropped_bytes(), bytes)
    })
}

/// The line whose bytes `read_byte` puts one at a time into `byte`, `false` from it at the end
/// of the input, as [`read_secret_line`] describes, at most `most_dropped` bytes of the rest of a
/// line too long dropped; a line the system has no room for is refused before any byte is read.
pub(crate) fn line_of(
    capacity: usize,
    most_dropped: usize,
    mut read_byte: impl FnMut(&mut u8) -> io::Result<bool>,
) -> io::Result<Option<Secret>> {
    let mut line = Secret::try_with_capacity(capacity).map_err(crate::protect::io_error_of)?;
    let mut byte = Zeroizing::new(0_u8);
    while read_byte(&mut byte)? {
        if line.push(std::slice::from_ref(&*byte)).is_err() {
            // The rest of the line goes through the same wiped byte, up to its break.
            // One byte past the bound tells a line that ends there from one that goes on.
            let mut remaining = most_dropped;
            while *byte != b'\n' && read_byte(&mut byte)? {
                if *byte == b'\n' {
                    break;
                }
                if remaining == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "the line is longer than allowed; more than {most_dropped} bytes \
                             of its rest were dropped without reaching its end, and what \
                             follows, if anything, stays unread"
                        ),
                    ));
                }
                remaining -= 1;
            }
            return Err(super::too_long());
        }
        if *byte == b'\n' {
            break;
        }
    }
    if line.as_bytes().is_empty() {
        return Ok(None);
    }
    let break_length = match line.as_bytes() {
        [.., b'\r', b'\n'] => 2,
        [.., b'\n'] => 1,
        _ => 0,
    };
    line.truncate(line.as_bytes().len() - break_length);
    Ok(Some(line))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A line that strict work refuses comes back as that refusal, not as memory missing.
    #[test]
    fn a_strict_refusal_is_no_lack_of_memory() {
        use crate::{Guarantee, SecretError};
        let refused = crate::protect::refusing(Guarantee::Locked, || {
            line_of(8, 0, |_| panic!("a byte was read"))
        });
        let error = refused.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        let inside = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<SecretError>());
        assert_eq!(inside, Some(&SecretError::NotGuaranteed(Guarantee::Locked)));
    }

    /// A line the system has no room for is `OutOfMemory`, and no byte is read for it.
    #[test]
    fn a_line_without_room_reads_nothing() {
        let line = line_of(usize::MAX, DROPPED_BYTES, |_| panic!("a byte was read"));
        assert_eq!(
            line.err().map(|error| error.kind()),
            Some(io::ErrorKind::OutOfMemory)
        );
    }

    /// Reads the lines of `input` as standard input would give them, with `capacity` each.
    fn lines(input: &[u8], capacity: usize) -> Vec<io::Result<Option<String>>> {
        lines_dropping(input, capacity, DROPPED_BYTES)
    }

    /// [`lines`], at most `most_dropped` bytes of the rest of a line too long dropped.
    fn lines_dropping(
        input: &[u8],
        capacity: usize,
        most_dropped: usize,
    ) -> Vec<io::Result<Option<String>>> {
        let mut rest = input.iter();
        let mut read = Vec::new();
        loop {
            let line = line_of(capacity, most_dropped, |byte| {
                Ok(rest.next().map(|&next| *byte = next).is_some())
            });
            let ended = matches!(line, Ok(None));
            read.push(line.map(|line| line.map(|line| line.as_str().unwrap().to_owned())));
            if ended {
                return read;
            }
        }
    }

    #[test]
    fn each_line_comes_without_its_break_and_nothing_after_it_is_taken() {
        let read = lines(b"first\nsecond\r\n\nlast", 16);
        let read: Vec<_> = read.into_iter().map(Result::unwrap).collect();
        let expected = ["first", "second", "", "last"].map(|line| Some(line.to_owned()));
        assert_eq!(read[..4], expected);
        assert_eq!(read[4], None);
    }

    /// A script's line is taken as it comes: the tab and the other control keys that a hidden line
    /// refuses stay in it, and it does not count as edited by the keys that edit one.
    #[test]
    fn control_characters_of_a_script_stay_in_its_line() {
        for line in [
            "a\t",
            "a\tb\u{17}c\u{0}d\u{85}e",
            "ab\u{7f}\u{15}\u{3}\u{4}\u{1b}[A",
        ] {
            let read = lines(format!("{line}\n").as_bytes(), line.len() + 1);
            assert_eq!(read[0].as_ref().unwrap().as_deref(), Some(line));
        }
    }

    #[test]
    fn a_line_that_does_not_fit_with_its_break_is_refused() {
        let fitting = lines(b"1234567\n", 8);
        assert_eq!(fitting[0].as_ref().unwrap().as_deref(), Some("1234567"));
        let refused = lines(b"12345678\nnext\n", 8);
        let kind = refused[0].as_ref().map_err(io::Error::kind);
        assert_eq!(kind.err(), Some(io::ErrorKind::InvalidInput));
        // The rest of the refused line is dropped, and the next line comes whole.
        assert_eq!(refused[1].as_ref().unwrap().as_deref(), Some("next"));
        assert_eq!(refused[2].as_ref().unwrap().as_deref(), None);
        // A last line without its break fits whole.
        let last = lines(b"12345678", 8);
        assert_eq!(last[0].as_ref().unwrap().as_deref(), Some("12345678"));
    }

    /// A capacity the system gives no memory for is an error, before anything is read.
    #[test]
    fn a_capacity_past_memory_is_refused_before_reading() {
        let mut read = false;
        let line = line_of(usize::MAX, DROPPED_BYTES, |_| {
            read = true;
            Ok(false)
        });
        assert_eq!(
            line.err().map(|error| error.kind()),
            Some(io::ErrorKind::OutOfMemory)
        );
        assert!(!read);
    }

    #[test]
    fn the_last_lookahead_can_be_a_line_break_at_either_limit() {
        for (bound, input) in [(0, &b"ax\nb"[..]), (usize::MAX, b"axxx\nb")] {
            let mut bytes = input.iter().copied();
            let error = line_of(1, bound, |byte| {
                *byte = bytes.next().unwrap();
                Ok(true)
            })
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(bytes.next(), Some(b'b'));
        }
    }

    /// A read that fails ends the line it fails in: the answer is that error, also in the rest of a
    /// line too long, whose refusal it takes the place of, and what was read of the line is gone.
    /// The next call takes what follows for a line of its own.
    #[test]
    fn a_read_that_fails_ends_its_line() {
        // Before the first byte of a line, in the middle of one, and in the rest of one too long.
        for (capacity, before, after) in [(8, "", "c\n"), (8, "ab", "c\n"), (2, "abc", "c\n")] {
            let failing = std::iter::once(None);
            let mut input = (before.bytes().map(Some))
                .chain(failing)
                .chain(after.bytes().map(Some));
            let mut line = || {
                line_of(capacity, DROPPED_BYTES, |byte| match input.next() {
                    Some(Some(given)) => {
                        *byte = given;
                        Ok(true)
                    }
                    Some(None) => Err(io::ErrorKind::WouldBlock.into()),
                    None => Ok(false),
                })
                .map(|line| line.map(|line| line.as_bytes().to_vec()))
                .map_err(|error| error.kind())
            };
            assert_eq!(line(), Err(io::ErrorKind::WouldBlock), "{before}");
            assert_eq!(line(), Ok(Some(b"c".to_vec())), "{before}");
            assert_eq!(line(), Ok(None), "{before}");
        }
    }

    /// The rest of a line too long is dropped up to 64 KiB, and what lies past that stays: it comes
    /// as the next line.
    #[test]
    fn the_rest_of_a_line_too_long_is_dropped_up_to_its_bound() {
        let mut input = vec![b'x'; 9 + DROPPED_BYTES];
        input.extend_from_slice(b"ay\nnext\n");
        let read = lines(&input, 8);
        assert!(read[0].is_err());
        // A line that ends just past the bound is dropped whole.
        let mut whole = vec![b'x'; 9 + DROPPED_BYTES];
        whole.extend_from_slice(b"\nnext\n");
        let after = lines(&whole, 8);
        assert_eq!(after[1].as_ref().unwrap().as_deref(), Some("next"));
        let rest: Vec<_> = read[1..]
            .iter()
            .map(|line| line.as_ref().unwrap().clone())
            .collect();
        assert_eq!(rest, [Some("y".to_owned()), Some("next".to_owned()), None]);
    }

    /// A program that drops more reaches the end of a line the least bound gives up on, and a
    /// bound below the least is raised to it.
    #[test]
    fn a_raised_bound_drops_the_whole_rest_and_a_lower_one_is_raised() {
        let mut input = vec![b'x'; 9 + 2 * DROPPED_BYTES];
        input.extend_from_slice(b"\nnext\n");
        // The least bound gives up halfway: what is left of the line comes as a refused one.
        assert!(lines(&input, 8)[1].is_err());
        let raised = crate::Reading::new().dropped(4 * DROPPED_BYTES);
        let read = lines_dropping(&input, 8, raised.dropped_bytes());
        assert!(read[0].is_err());
        assert_eq!(read[1].as_ref().unwrap().as_deref(), Some("next"));
        let lowered = crate::Reading::new()
            .dropped(1)
            .cleared_stack(1)
            .stack_margin(1);
        assert_eq!(lowered, crate::Reading::new());
        assert_eq!(lowered.dropped_bytes(), DROPPED_BYTES);
        assert_eq!(lowered.cleared_stack_bytes(), 16 << 10);
        assert_eq!(lowered.stack_margin_bytes(), crate::STACK_END_MARGIN_BYTES);
        let raised = crate::Reading::new().stack_margin(1 << 20);
        assert_eq!(raised.stack_margin_bytes(), 1 << 20);
    }
}
