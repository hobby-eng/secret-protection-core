//! Exercise arbitrary map records, and a known shared mapping with a user-chosen path of any
//! bytes, as the census reads the smaps file.
#![no_main]

use libfuzzer_sys::fuzz_target;
use secret_protection_core::fuzzing::{mapping_header, shared_mappings};

fuzz_target!(|input: &[u8]| {
    std::hint::black_box(mapping_header(input));
    std::hint::black_box(shared_mappings(input));
    let mut stack = b"1000-2000 rw-p 00000000 00:00 0   [stack]\n".to_vec();
    stack.extend_from_slice(input);
    std::hint::black_box(mapping_header(&stack));
    if input.contains(&b'\n') {
        return;
    }
    // UTF-8 or not, the path names the mapping, and reads back as text with U+FFFD for the rest.
    let mut smaps = b"1000-2000 rw-s 00000000 00:01 42   /".to_vec();
    smaps.extend_from_slice(input);
    smaps.extend_from_slice(b"\nVmFlags: rd wr sh mr mw\n");
    let found = shared_mappings(&smaps).unwrap();
    let [mapping] = found.as_slice() else {
        panic!("{} mappings", found.len());
    };
    assert_eq!((mapping.start, mapping.length), (4096, 4096));
    let path = String::from_utf8_lossy(input);
    assert_eq!(mapping.name.strip_prefix('/'), Some(&*path));
});
