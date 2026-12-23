//! [`Secret::read_from`]: what a reader gives to its end, straight into the pages of a secret.

use std::io;

use super::{Guarantee, Secret};

/// The room of a reading's first buffer: a secret of a few KiB, such as a key file or the words of
/// a seed phrase, comes in one read, with room left to see the input's end.
const FIRST_BYTES: usize = 16 << 10;

impl Secret {
    /// What `reader` gives to its end, at most `most` bytes, read straight into the pages of a new
    /// buffer of 16 KiB, or `most` + 1 bytes where that is less, with no copy in between; a full
    /// buffer is copied into one twice its size, at most `most` + 1, and wiped.
    /// One byte more than `most` is `FileTooLarge`, `most` + 1 bytes read at most; a buffer the
    /// system gives no pages for is `OutOfMemory`, and one whose pages lack a guarantee in
    /// `required` is refused before a byte goes in, as `Other` carrying
    /// [`super::SecretError::NotGuaranteed`]. `Interrupted` reads again; the reader's other errors
    /// come as they are, and a reader that counts more bytes than it was given room for is
    /// `InvalidData`. What was read is wiped on every error.
    pub fn read_from(
        reader: impl io::Read,
        most: usize,
        required: &[Guarantee],
    ) -> io::Result<Self> {
        Self::read_into(FIRST_BYTES, reader, most, required)
    }

    /// The `bytes` bytes that `reader` gives to its end, read straight into the pages of one buffer
    /// of `bytes` + 1 made before, for an input whose size is known, as a file's: nothing is copied
    /// into a larger one, for which [`Secret::read_from`] holds up to three times the bytes for a
    /// moment. An input that has become shorter is `UnexpectedEof`, a longer one `FileTooLarge`;
    /// all else is as with [`Secret::read_from`].
    pub fn read_exact_from(
        reader: impl io::Read,
        bytes: usize,
        required: &[Guarantee],
    ) -> io::Result<Self> {
        let held = Self::read_into(usize::MAX, reader, bytes, required)?;
        if held.len < bytes {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "the input ended after {} of {bytes} bytes; what was read of it is wiped",
                    held.len
                ),
            ));
        }
        Ok(held)
    }

    /// [`Secret::read_from`] with a first buffer of `first` bytes, or of all it may need where that
    /// is less.
    fn read_into(
        first: usize,
        mut reader: impl io::Read,
        most: usize,
        required: &[Guarantee],
    ) -> io::Result<Self> {
        // One byte past `most` tells an input of `most` bytes from a longer one.
        let bound = most.saturating_add(1);
        let mut held = buffer(first.min(bound), required)?;
        loop {
            if held.len == held.capacity {
                if held.capacity >= bound {
                    return Err(too_long(most));
                }
                let mut larger = buffer(held.capacity.saturating_mul(2).min(bound), required)?;
                larger.written = true;
                larger.count_if_unlocked(larger.is_locked());
                larger.pages.as_mut_slice()[..held.len].copy_from_slice(held.as_bytes());
                larger.len = held.len;
                held = larger;
            }
            // A reader may dirty its room and then unwind, return an error or report EOF:
            // the room is wiped in every case. A read that brings bytes counts, and so does one
            // that fails or unwinds out of the reader, which the drop counts, as it may have
            // written part of what it read; an end of input does not, nor a later unwind.
            held.written = true;
            held.reading = true;
            let room = &mut held.pages.as_mut_slice()[held.len..held.capacity];
            let room_bytes = room.len();
            let read = reader.read(room);
            held.reading = false;
            if !matches!(read, Ok(0)) {
                held.count_if_unlocked(held.is_locked());
            }
            match read {
                Ok(0) => return Ok(held),
                Ok(count) if count <= room_bytes => held.len += count,
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the reader counted more bytes than it was given room for",
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }
}

/// An empty buffer of `bytes` whose pages have every guarantee in `required`.
fn buffer(bytes: usize, required: &[Guarantee]) -> io::Result<Secret> {
    Secret::try_with_capacity(bytes)
        .and_then(|secret| secret.require(required))
        .map_err(super::io_error_of)
}

/// The refusal of an input longer than `most` bytes.
fn too_long(most: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::FileTooLarge,
        format!(
            "the input is longer than {most} bytes; what was read of it is wiped, and the rest \
             is left unread"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecretError;

    /// A reader that gives a byte at a time, each after an interruption.
    struct Trickle<'a> {
        bytes: &'a [u8],
        interrupted: bool,
    }

    impl io::Read for Trickle<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.interrupted = !self.interrupted;
            if self.interrupted {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let Some((first, rest)) = self.bytes.split_first() else {
                return Ok(0);
            };
            buffer[0] = *first;
            self.bytes = rest;
            Ok(1)
        }
    }

    /// Bytes that do not repeat in step with the buffers' sizes, so that a copy to the wrong
    /// place shows.
    fn counting(length: usize) -> Vec<u8> {
        (0..=250_u8).cycle().take(length).collect()
    }

    #[test]
    fn a_reader_can_dirty_the_room_even_at_eof() {
        struct Dirty;
        impl io::Read for Dirty {
            fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
                room.fill(42);
                Ok(0)
            }
        }
        let mut empty = Secret::read_from(Dirty, 4, &[]).unwrap();
        assert!(empty.written && !empty.counted && !empty.reading);
        empty.push(&[]).unwrap();
        assert!(empty.as_mut_bytes().is_empty() && !empty.counted);
        empty.push(b"x").unwrap();
        assert_eq!(empty.counted, !empty.is_locked());
    }

    /// An input within the bound comes whole, in a first buffer no larger than the bound.
    #[test]
    fn an_input_within_the_bound_comes_whole() {
        let words = b"abandon ability able";
        let secret = Secret::read_from(&words[..], 64, &[]).unwrap();
        assert_eq!(secret.as_bytes(), words);
        assert_eq!(secret.capacity(), 65);
        assert!(
            Secret::read_from(io::empty(), 0, &[])
                .unwrap()
                .as_bytes()
                .is_empty()
        );
    }

    /// An input of `most` bytes is taken, one byte more is refused, and nothing past that byte is
    /// read: at the first buffer's end, past it, and across a doubling.
    #[test]
    fn one_byte_past_the_bound_is_refused_and_no_more_is_read() {
        for most in [0, 7, FIRST_BYTES - 1, FIRST_BYTES, 3 * FIRST_BYTES] {
            let input = counting(most + 10);
            let exact = Secret::read_from(&input[..most], most, &[]).unwrap();
            assert_eq!(exact.as_bytes(), &input[..most], "{most}");
            let mut rest = &input[..];
            let refused = Secret::read_from(&mut rest, most, &[]).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::FileTooLarge, "{most}");
            assert_eq!(rest.len(), 9, "{most}");
        }
    }

    /// A long input passes through doubled buffers and comes in order, read whole at once or a
    /// byte at a time between interruptions.
    #[test]
    fn a_long_input_grows_through_doubled_buffers() {
        let input = counting(100_000);
        let secret = Secret::read_from(&input[..], 1 << 20, &[]).unwrap();
        assert_eq!(secret.as_bytes(), input);
        assert_eq!(secret.capacity(), 8 * FIRST_BYTES);
        let trickle = Trickle {
            bytes: &input[..40_000],
            interrupted: false,
        };
        let trickled = Secret::read_from(trickle, 1 << 20, &[]).unwrap();
        assert_eq!(trickled.as_bytes(), &input[..40_000]);
    }

    /// An input of the size named comes whole into the one buffer made for it, in pieces too, and
    /// one that became shorter or longer is refused, with nothing read past the first byte more.
    #[test]
    fn an_input_of_a_known_size_comes_into_one_buffer() {
        for bytes in [0, 7, FIRST_BYTES, 3 * FIRST_BYTES] {
            let input = counting(bytes + 10);
            let exact = Secret::read_exact_from(&input[..bytes], bytes, &[]).unwrap();
            assert_eq!(exact.as_bytes(), &input[..bytes], "{bytes}");
            assert_eq!(exact.capacity(), bytes + 1);
            let trickle = Trickle {
                bytes: &input[..bytes],
                interrupted: false,
            };
            let trickled = Secret::read_exact_from(trickle, bytes, &[]).unwrap();
            assert_eq!(trickled.as_bytes(), exact.as_bytes(), "{bytes}");
            let mut rest = &input[..];
            let longer = Secret::read_exact_from(&mut rest, bytes, &[]).unwrap_err();
            assert_eq!(longer.kind(), io::ErrorKind::FileTooLarge, "{bytes}");
            assert_eq!(rest.len(), 9, "{bytes}");
            let shorter = Secret::read_exact_from(&input[..bytes], bytes + 1, &[]).unwrap_err();
            assert_eq!(shorter.kind(), io::ErrorKind::UnexpectedEof, "{bytes}");
        }
        let endless = Secret::read_exact_from(io::empty(), usize::MAX, &[]).unwrap_err();
        assert_eq!(endless.kind(), io::ErrorKind::OutOfMemory);
    }

    /// A reader that counts more than its room is refused, and one that fails passes its error on.
    #[test]
    fn a_reader_that_overcounts_or_fails_is_refused() {
        struct Overcounting;
        impl io::Read for Overcounting {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                Ok(buffer.len() + 1)
            }
        }
        struct Denied;
        impl io::Read for Denied {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }
        let overcounted = Secret::read_from(Overcounting, 64, &[]).unwrap_err();
        assert_eq!(overcounted.kind(), io::ErrorKind::InvalidData);
        let denied = Secret::read_from(Denied, 64, &[]).unwrap_err();
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
    }

    /// A buffer that lacks a guarantee asked for is refused before a byte is read; one that is read
    /// has them all. `tests/secret_memory.rs` has the system refuse the lock for sure.
    #[test]
    fn a_missing_guarantee_is_refused_before_a_byte_is_read() {
        let all = [
            Guarantee::Locked,
            Guarantee::OutOfDumps,
            Guarantee::OutOfChildren,
        ];
        let mut input: &[u8] = b"words";
        match Secret::read_from(&mut input, 64, &all) {
            Ok(secret) => {
                assert_eq!(secret.as_bytes(), b"words");
                assert_eq!(secret.require(&all).err(), None);
            }
            Err(error) => {
                let carried = error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<SecretError>());
                assert!(
                    matches!(carried, Some(SecretError::NotGuaranteed(lack)) if all.contains(lack)),
                    "{error:?}"
                );
                assert_eq!(input, b"words");
            }
        }
    }
}
