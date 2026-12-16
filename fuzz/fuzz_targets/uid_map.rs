//! What `NotAdministrator` makes of /proc/self/uid_map, which a process that made a user namespace
//! writes. The first byte picks the form. Raw: the next four bytes are the ID asked,
//! little-endian, and the rest the map, which must not panic the reader. Built: the ID, then up to
//! five ranges of three numbers each, written as the kernel writes them, a line of noise between
//! where a bit of the first byte asks; the answer is the first range that holds the ID, at its
//! offset there, where that fits 32 bits, worked out from the ranges, not from the text.
#![no_main]

use std::fmt::Write;

use libfuzzer_sys::fuzz_target;
use secret_protection_core::fuzzing;

fuzz_target!(|bytes: &[u8]| {
    let Some((&form, rest)) = bytes.split_first() else {
        return;
    };
    let Some((id, rest)) = rest.split_first_chunk::<4>() else {
        return;
    };
    let id = u32::from_le_bytes(*id);
    if form & 1 == 0 {
        if let Ok(map) = std::str::from_utf8(rest) {
            let _ = fuzzing::uid_map(map, id);
        }
        return;
    }
    let ranges: Vec<[u32; 3]> = (rest.as_chunks::<12>().0.iter())
        .take(5)
        .map(|chunk| {
            let number = |at: usize| u32::from_le_bytes(chunk[at..at + 4].try_into().unwrap());
            [number(0), number(4), number(8)]
        })
        .collect();
    let mut map = String::new();
    for (index, [inside, outside, count]) in ranges.iter().enumerate() {
        if form & (2 << index) != 0 {
            map.push_str("not a range\n");
        }
        writeln!(map, "{inside:>10} {outside:>10} {count:>10}").unwrap();
    }
    let expected = ranges.iter().find_map(|&[inside, outside, count]| {
        let offset = id.checked_sub(inside).filter(|&offset| offset < count)?;
        outside.checked_add(offset)
    });
    assert_eq!(fuzzing::uid_map(&map, id), expected, "{map}");
});
