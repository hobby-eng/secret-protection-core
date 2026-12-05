//! What `Secret::read_from` makes of a reader. The first two bytes set the most it takes, the
//! third how many steps follow; each step is one call of the reader, the rest of the bytes its
//! input. Once the steps run out, each call gives as much as there is room for.
#![no_main]

use std::io::{self, ErrorKind, Read};

use libfuzzer_sys::fuzz_target;
use secret_protection_core::Secret;

/// The room of a reading's first buffer, as `read_from` takes it.
const FIRST_BYTES: usize = 16 << 10;

/// A step: 0 is `Interrupted`, 1 an error of the reader's own, 2 a count past the room given,
/// any other a read of at most that many bytes less 2.
struct Steps<'a> {
    steps: &'a [u8],
    input: &'a [u8],
    taken: usize,
    failed: bool,
}

impl Read for Steps<'_> {
    fn read(&mut self, room: &mut [u8]) -> io::Result<usize> {
        let step = self.steps.split_first().map(|(&step, rest)| {
            self.steps = rest;
            step
        });
        let most = match step {
            Some(0) => return Err(ErrorKind::Interrupted.into()),
            Some(1) => {
                self.failed = true;
                return Err(io::Error::other("the reader's own"));
            }
            Some(2) => return Ok(room.len() + 1),
            Some(step) => usize::from(step - 2),
            None => room.len(),
        };
        let rest = &self.input[self.taken..];
        let count = most.min(room.len()).min(rest.len());
        room[..count].copy_from_slice(&rest[..count]);
        self.taken += count;
        Ok(count)
    }
}

fuzz_target!(|bytes: &[u8]| {
    let [high, low, count, rest @ ..] = bytes else {
        return;
    };
    let most = usize::from(u16::from_be_bytes([*high, *low]));
    let (steps, input) = rest.split_at(usize::from(*count).min(rest.len()));
    let mut reader = Steps {
        steps,
        input,
        taken: 0,
        failed: false,
    };
    match Secret::read_from(&mut reader, most, &[]) {
        // All the input, no more than `most`, in a buffer at most twice its length past the first.
        Ok(secret) => {
            assert_eq!(secret.as_bytes(), input);
            assert!(input.len() <= most);
            let bound = most + 1;
            assert!(secret.capacity() <= bound.min(FIRST_BYTES.max(2 * input.len())));
        }
        Err(error) => match error.kind() {
            // One byte past `most` was read, and no more.
            ErrorKind::FileTooLarge => {
                assert!(input.len() > most);
                assert_eq!(reader.taken, most + 1);
            }
            ErrorKind::InvalidData => {}
            ErrorKind::OutOfMemory => {}
            _ => assert!(reader.failed, "{error}"),
        },
    }
});
