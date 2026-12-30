//! The frames of a worker's channel. `docs/API.md`, "Run a worker": a four-byte unsigned length and
//! then that many bytes, little-endian by `docs/TECHNICAL.md`; a receiver takes at most `most`; a
//! request above the handler's limit ends the service, a reply above the parent's is `InvalidData`.

use std::io::ErrorKind;

use secret_protection_core::fuzzing;

/// The first frame of `input` and what follows it, or how the reading of it fails.
fn first(input: &[u8], most: usize) -> Result<(&[u8], &[u8]), ErrorKind> {
    if input.len() < 4 {
        return Err(ErrorKind::UnexpectedEof);
    }
    let digit = |at: usize| u64::from(input[at]);
    let length = digit(0) + 256 * (digit(1) + 256 * (digit(2) + 256 * digit(3)));
    if length > most as u64 {
        return Err(ErrorKind::InvalidData);
    }
    let end = 4 + length as usize;
    if input.len() < end {
        return Err(ErrorKind::UnexpectedEof);
    }
    Ok((&input[4..end], &input[end..]))
}

/// The first byte sets the longest frame allowed; the rest is what the other side sent.
pub fn compare(bytes: &[u8]) {
    let Some((&most, input)) = bytes.split_first() else {
        return;
    };
    let most = usize::from(most);
    let answer = fuzzing::answer(input, most).map_err(|error| error.kind());
    let expected = first(input, most).map(|(frame, _)| frame.to_vec());
    assert_eq!(answer, expected, "one answer of at most {most} from {input:?}");

    let (mut requests, mut replies, mut rest) = (Vec::new(), Vec::new(), input);
    while let Ok((frame, after)) = first(rest, most) {
        requests.push(frame.to_vec());
        // The library's test handler answers each request with its bytes reversed.
        let length = frame.len();
        replies.extend([length % 256, length / 256, 0, 0].map(|digit| digit as u8));
        replies.extend(frame.iter().rev());
        rest = after;
    }
    let taken = fuzzing::requests(input, most);
    assert_eq!(taken, (requests, replies), "requests of at most {most} from {input:?}");
}

pub fn vectors() {
    let cut = Err(ErrorKind::UnexpectedEof);
    let long = Err(ErrorKind::InvalidData);
    for (input, most, expected) in [
        (&[][..], 9, cut),
        (&[0, 0, 0], 9, cut),
        (&[0, 0, 0, 0], 0, Ok((&[][..], &[][..]))),
        (&[2, 0, 0, 0, 7, 8, 9], 2, Ok((&[7, 8], &[9]))),
        (&[2, 0, 0, 0, 7], 2, cut),
        (&[2, 0, 0, 0, 7, 8], 1, long),
        // 256 and 2^24 bytes: the first byte of the length counts least.
        (&[0, 1, 0, 0], 255, long),
        (&[0, 0, 0, 1], 255, long),
    ] {
        assert_eq!(first(input, most), expected, "{input:?} {most}");
    }
}
