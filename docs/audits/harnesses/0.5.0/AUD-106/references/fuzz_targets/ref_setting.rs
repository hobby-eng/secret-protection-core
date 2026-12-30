//! The library against the reference in `src/setting.rs`; the reference's own vectors come first.
#![no_main]

use aud106_references::setting;

libfuzzer_sys::fuzz_target!(init: setting::vectors(), |bytes: &[u8]| setting::compare(bytes));
