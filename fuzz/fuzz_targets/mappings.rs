//! Exercise arbitrary map records and a known mapping with a user-chosen path.
#![no_main]

use libfuzzer_sys::fuzz_target;
use secret_protection_core::fuzzing::mapping_header;

fuzz_target!(|input: &[u8]| {
    std::hint::black_box(mapping_header(input));
    let mut stack = b"1000-2000 rw-p 00000000 00:00 0   [stack]\n".to_vec();
    stack.extend_from_slice(input);
    std::hint::black_box(mapping_header(&stack));
    let Ok(name) = std::str::from_utf8(input) else {
        return;
    };
    if name.contains('\n') {
        return;
    }
    let line = format!("1000-2000 rw-s 00000000 00:01 42   /{name}");
    let parsed = mapping_header(line.as_bytes()).unwrap();
    assert_eq!((parsed.start, parsed.length), (4096, 4096));
    assert_eq!(parsed.name.strip_prefix('/'), Some(name));
});
