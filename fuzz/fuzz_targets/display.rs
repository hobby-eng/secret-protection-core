//! What `displayable_os` and `displayable` make of a name from outside, such as a file's: nothing
//! they escape stays, and the name reads back from what is shown, so no two names show the same.
#![no_main]

use std::borrow::Cow;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;

use libfuzzer_sys::fuzz_target;
use secret_protection_core::{displayable, displayable_os, fuzzing, undisplayable};

fuzz_target!(|bytes: &[u8]| {
    let shown = displayable_os(OsStr::from_bytes(bytes));
    assert!(!shown.chars().any(undisplayable));
    assert_eq!(fuzzing::read_back(&shown).as_deref(), Some(bytes));
    if let Ok(text) = str::from_utf8(bytes) {
        let same = displayable(text);
        assert_eq!(same, shown);
        // Borrowed exactly when nothing needed escaping.
        assert_eq!(matches!(same, Cow::Borrowed(_)), *same == *text);
    }
});
