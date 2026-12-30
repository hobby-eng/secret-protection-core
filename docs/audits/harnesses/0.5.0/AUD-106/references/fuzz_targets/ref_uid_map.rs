//! The library against the reference in `src/uid_map.rs`; the reference's own vectors come first.
#![no_main]

use aud106_references::uid_map;

libfuzzer_sys::fuzz_target!(init: uid_map::vectors(), |bytes: &[u8]| uid_map::compare(bytes));
