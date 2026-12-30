//! A parent supplies one public letter on a new pseudoterminal.
#![forbid(unsafe_code)]

use secret_protection_core::{CtrlC, HiddenInput};
use std::io::{self, Write};
use std::time::{Duration, Instant};

fn main() -> io::Result<()> {
    let mut reader = HiddenInput::open(CtrlC::Key)?;
    let start = Instant::now();
    println!("ready");
    io::stdout().flush()?;
    let first = reader.key_within(Duration::from_millis(650))?;
    let elapsed = start.elapsed().as_millis();
    let queued = reader.key_within(Duration::ZERO)?;
    println!("first={first} elapsed_ms={elapsed} queued={queued}");
    if queued {
        assert_eq!(reader.next_char()?, Some('q'));
    }
    Ok(())
}
