//! The library against the reference in `src/terminal.rs`; the reference's own vectors come first.
#![no_main]

use aud106_references::terminal;

libfuzzer_sys::fuzz_target!(init: terminal::vectors(), |bytes: &[u8]| terminal::compare(bytes));
