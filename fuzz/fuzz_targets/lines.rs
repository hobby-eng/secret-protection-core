//! What `read_secret_line` makes of a script's standard input. The first byte sets each line's
//! capacity, the rest is the input.
#![no_main]

use std::io::ErrorKind;

use libfuzzer_sys::fuzz_target;
use secret_protection_core::fuzzing;

fuzz_target!(|bytes: &[u8]| {
    let [capacity, input @ ..] = bytes else {
        return;
    };
    let capacity = usize::from(*capacity);
    let mut taken = 0;
    for line in fuzzing::secret_lines(input, capacity) {
        match line {
            // Each line is the input's bytes up to its break, which is left out and taken.
            Ok(Some(line)) => {
                assert!(line.len() <= capacity && !line.contains(&b'\n'));
                assert_eq!(input.get(taken..taken + line.len()), Some(&line[..]));
                taken += line.len();
                let after = &input[taken..];
                taken += if after.starts_with(b"\r\n") {
                    2
                } else {
                    usize::from(after.starts_with(b"\n"))
                };
            }
            Ok(None) => assert_eq!(taken, input.len()),
            // The one refusal: a line that does not fit, its break counted, which is taken whole,
            // or as far as the bound of what is dropped.
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::InvalidInput);
                let rest = &input[taken..];
                let length =
                    (rest.iter().position(|&byte| byte == b'\n')).map_or(rest.len(), |at| at + 1);
                assert!(length > capacity);
                taken += length.min(capacity + 2 + fuzzing::DROPPED_BYTES);
            }
        }
    }
});
