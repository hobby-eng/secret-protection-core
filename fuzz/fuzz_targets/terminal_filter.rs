//! What a worker writes to the terminal, through the filter its parent passes it on with.
#![no_main]

use libfuzzer_sys::fuzz_target;
use secret_protection_core::fuzzing;

fuzz_target!(|bytes: &[u8]| fuzzing::terminal_filter(bytes));
