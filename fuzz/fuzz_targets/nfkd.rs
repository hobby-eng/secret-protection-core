//! The NFKD of a password as `Nfkd` counts and writes it, against `unicode-normalization`'s own
//! iterator: the same bytes, of the length counted first.
#![no_main]

use libfuzzer_sys::fuzz_target;
use secret_protection_core::Nfkd;
use unicode_normalization::UnicodeNormalization;

fuzz_target!(|text: &str| {
    let expected: String = text.nfkd().collect();
    let counted = Nfkd::of(text);
    assert_eq!(counted.bytes(), expected.len());
    let written = counted.write().unwrap();
    assert_eq!(written.as_bytes(), expected.as_bytes());
});
