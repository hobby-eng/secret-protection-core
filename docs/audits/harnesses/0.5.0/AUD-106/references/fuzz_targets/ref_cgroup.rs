//! The library against the reference in `src/cgroup.rs`; the reference's own vectors come first.
#![no_main]

use aud106_references::cgroup;

libfuzzer_sys::fuzz_target!(init: cgroup::vectors(), |bytes: &[u8]| cgroup::compare(bytes));
