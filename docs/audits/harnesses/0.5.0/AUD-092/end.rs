//! Compare the public readiness indication with the next character on a fresh Linux PTY.
#![forbid(unsafe_code)]

use secret_protection_core::{CtrlC, HiddenInput};
use std::io::{self, Write};
use std::time::Duration;

fn main() -> io::Result<()> {
    let mut input = HiddenInput::open(CtrlC::Key)?;
    assert!(!input.key_within(Duration::ZERO)?);
    println!("ready");
    io::stdout().flush()?;
    let ready = input.key_within(Duration::from_secs(2))?;
    let again = input.key_within(Duration::ZERO)?;
    let read = input.next_char()?;
    println!("wait={ready} zero={again} char={read:?}");
    Ok(())
}
