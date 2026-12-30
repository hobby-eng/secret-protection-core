//! The library against the reference in `src/frames.rs`; the reference's own vectors come first.
#![no_main]

use aud106_references::frames;

libfuzzer_sys::fuzz_target!(init: frames::vectors(), |bytes: &[u8]| frames::compare(bytes));
