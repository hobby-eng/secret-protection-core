//! What `read_secret_line` makes of a script's standard input. The first byte sets each line's
//! capacity, the rest is the input.
#![no_main]

use std::io::{self, ErrorKind};

use libfuzzer_sys::fuzz_target;
use secret_protection_core::fuzzing;

fuzz_target!(init: check_the_comparison(), |bytes: &[u8]| {
    let [capacity, input @ ..] = bytes else {
        // The empty input, which every run tries first: a line the system has no room for is
        // refused once, before any byte is taken, and the list ends there.
        let refused = fuzzing::secret_lines(b"x", usize::MAX);
        let [Err(error)] = &refused[..] else {
            panic!("{refused:?}");
        };
        assert_eq!(error.kind(), ErrorKind::OutOfMemory);
        return;
    };
    let capacity = usize::from(*capacity);
    let expected = expected(input, capacity);
    let taken = fuzzing::secret_lines(input, capacity);
    assert!(as_expected(&expected, &taken), "{expected:?}, {taken:?}");
});

/// What one reading gives.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Read<'a> {
    /// A line, without its break.
    Line(&'a [u8]),
    /// The refusal of a line that does not fit with its break, taken up to its end.
    TooLong,
    /// The refusal of one whose end was not reached within the bound of what is dropped.
    Endless,
    /// The end of the input.
    End,
}

/// What each reading of `input` gives, by the documented format alone, apart from the crate's own
/// reading: a line goes up to its `\n`, which counts against `capacity` as a `\r` before it does,
/// or to the end of the input, where a `\r` is a byte of the line as any other.
fn expected(mut input: &[u8], capacity: usize) -> Vec<Read<'_>> {
    // The byte that did not fit, those dropped after it, and the one that shows the bound passed.
    let most = capacity + 1 + fuzzing::DROPPED_BYTES + 1;
    let mut found = Vec::new();
    while !input.is_empty() {
        let end = input.iter().position(|&byte| byte == b'\n');
        let length = end.map_or(input.len(), |at| at + 1);
        let (read, length) = if length <= capacity {
            let content = match end {
                Some(at) => input[..at].strip_suffix(b"\r").unwrap_or(&input[..at]),
                None => input,
            };
            (Read::Line(content), length)
        } else if length < most || (length == most && end.is_some()) {
            (Read::TooLong, length)
        } else {
            // What follows, up to the same break, is read as a line of its own.
            (Read::Endless, most)
        };
        found.push(read);
        input = &input[length..];
    }
    found.push(Read::End);
    found
}

/// Whether the readings `taken` gave what is `expected`, each and no more; one that the system has
/// no memory for ends them early.
fn as_expected(expected: &[Read<'_>], taken: &[io::Result<Option<Vec<u8>>>]) -> bool {
    let (taken, whole) = match taken {
        [before @ .., Err(error)] if error.kind() == ErrorKind::OutOfMemory => (before, false),
        _ => (taken, true),
    };
    let same =
        |(expected, taken): (&Read<'_>, &io::Result<Option<Vec<u8>>>)| match (expected, taken) {
            (Read::Line(line), Ok(Some(taken))) => taken == line,
            (Read::End, Ok(None)) => true,
            (Read::TooLong | Read::Endless, Err(error)) => {
                let endless = error.to_string().contains("without reaching its end");
                error.kind() == ErrorKind::InvalidInput && endless == (*expected == Read::Endless)
            }
            _ => false,
        };
    let lengths = if whole {
        taken.len() == expected.len()
    } else {
        taken.len() < expected.len()
    };
    lengths && expected.iter().zip(taken).all(same)
}

/// Before the first input: what is expected is what this table says, at capacities that differ by
/// one, the crate's reading gives it, and the comparison takes no other line, refusal or end for
/// it.
fn check_the_comparison() {
    use Read::{End, Endless, Line, TooLong};
    const DROPPED: usize = fuzzing::DROPPED_BYTES;
    let long = [b'x'; DROPPED + 5];
    let ended = |length: usize| [&long[..length], b"\n"].concat();
    // The last length a break may be reached at with a capacity of 2, and the one after it.
    let (at_bound, past_bound) = (ended(2 + 1 + DROPPED), ended(2 + 1 + DROPPED + 1));
    let table: [(&[u8], usize, &[Read<'_>]); 20] = [
        (b"", 0, &[End]),
        (b"a", 0, &[TooLong, End]),
        (b"a", 1, &[Line(b"a"), End]),
        (b"\n", 0, &[TooLong, End]),
        (b"\n", 1, &[Line(b""), End]),
        (b"a\n", 1, &[TooLong, End]),
        (b"a\n", 2, &[Line(b"a"), End]),
        (b"\r\n", 1, &[TooLong, End]),
        (b"\r\n", 2, &[Line(b""), End]),
        (b"a\r\n", 2, &[TooLong, End]),
        (b"a\r\n", 3, &[Line(b"a"), End]),
        (b"a\r", 1, &[TooLong, End]),
        (b"a\r", 2, &[Line(b"a\r"), End]),
        (b"a\rb\n", 4, &[Line(b"a\rb"), End]),
        (b"a\r\r\n", 4, &[Line(b"a\r"), End]),
        (
            b"a\nbcd\n\nb",
            2,
            &[Line(b"a"), TooLong, Line(b""), Line(b"b"), End],
        ),
        (&long[..2 + 1 + DROPPED], 2, &[TooLong, End]),
        (&long[..2 + 1 + DROPPED + 1], 2, &[Endless, End]),
        (&at_bound, 2, &[TooLong, End]),
        (&past_bound, 2, &[Endless, Line(b""), End]),
    ];
    for (input, capacity, reads) in table {
        assert_eq!(expected(input, capacity), reads, "{input:?} {capacity}");
        let taken = fuzzing::secret_lines(input, capacity);
        assert!(
            as_expected(reads, &taken),
            "{input:?} {capacity}: {taken:?}"
        );
        assert!(!as_expected(&reads[..reads.len() - 1], &taken));
        assert!(!as_expected(reads, &taken[..taken.len() - 1]));
        for at in 0..reads.len() {
            for wrong in [Line(b"other"), Line(b"a\r\n"), TooLong, Endless, End] {
                let mut changed = reads.to_vec();
                changed[at] = wrong;
                assert_eq!(
                    as_expected(&changed, &taken),
                    wrong == reads[at],
                    "{changed:?}"
                );
            }
        }
    }
}
