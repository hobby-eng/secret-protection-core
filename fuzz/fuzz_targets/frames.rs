//! The frames of a worker's channel: four bytes of length, little-endian, then that many bytes.
//! The worker reads requests from its parent and the parent reads answers from its worker; either
//! side may be the one an attacker holds. The first byte sets the longest frame allowed.
#![no_main]

use libfuzzer_sys::fuzz_target;
use secret_protection_core::fuzzing;

fuzz_target!(init: check_the_comparison(), |bytes: &[u8]| {
    let Some((&most, input)) = bytes.split_first() else {
        return;
    };
    let most = usize::from(most) * 64;

    // The worker takes every whole frame from the front of the input, up to the first that is
    // longer than allowed or cut short, and answers each in a frame of its own.
    let expected = complete(input, most);
    let (taken, written) = fuzzing::requests(input, most);
    assert!(
        answered(&expected, &taken, &written),
        "{expected:?}, {taken:?}, {written:?}"
    );

    // The parent takes one answer of at most `most` bytes, exactly as the frame gives it, and no
    // other.
    let answer = fuzzing::answer(input, most).ok();
    assert_eq!(answer.as_deref(), expected.first().copied());
});

/// The complete frames at the front of `input`, none longer than `most`, by the format alone, apart
/// from the crate's own reading.
fn complete(mut input: &[u8], most: usize) -> Vec<&[u8]> {
    let mut found = Vec::new();
    while let Some((length, rest)) = input.split_first_chunk::<4>() {
        let length = u32::from_le_bytes(*length) as usize;
        if length > most || length > rest.len() {
            break;
        }
        let (frame, after) = rest.split_at(length);
        found.push(frame);
        input = after;
    }
    found
}

/// The frame that carries `bytes`.
fn frame(bytes: impl AsRef<[u8]>) -> Vec<u8> {
    let bytes = bytes.as_ref();
    let length = u32::try_from(bytes.len()).unwrap().to_le_bytes();
    [&length[..], bytes].concat()
}

/// Whether the worker took the requests `expected`, all of them and no other, and wrote back each
/// one reversed, in turn.
fn answered(expected: &[&[u8]], taken: &[Vec<u8>], written: &[u8]) -> bool {
    let replies: Vec<u8> = (expected.iter())
        .flat_map(|request| frame(request.iter().rev().copied().collect::<Vec<_>>()))
        .collect();
    taken == expected && written == replies
}

/// Before the first input: the comparison above holds for no request, one and two, of no byte, one
/// and as many as are allowed, and fails where one is left out, with its answer or without it.
fn check_the_comparison() {
    const MOST: usize = 64;
    let longest = [7_u8; MOST];
    let over = [7_u8; MOST + 1];
    let cut = &frame(longest)[..MOST];
    for (requests, rest) in [
        (&[][..], &[][..]),
        (&[], cut),
        (&[&b""[..]], &[]),
        (&[b"a"], &frame(over)),
        (&[&longest], cut),
        (&[&longest, b"ab"], &[]),
        (&[b"ab", &longest], &[1, 0, 0]),
    ] {
        let input = [requests.iter().flat_map(frame).collect(), rest.to_vec()].concat();
        assert_eq!(complete(&input, MOST), requests);
        let (taken, written) = fuzzing::requests(&input, MOST);
        assert!(answered(requests, &taken, &written));
        let Some((last, before)) = requests.split_last() else {
            continue;
        };
        let taken_less = &taken[..before.len()];
        let written_less = &written[..written.len() - frame(last).len()];
        assert!(!answered(requests, taken_less, written_less));
        assert!(!answered(requests, taken_less, &written));
        assert!(!answered(requests, &taken, written_less));
    }
}
