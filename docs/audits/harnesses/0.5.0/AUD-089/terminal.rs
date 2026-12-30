use secret_protection_core::StandardInput;
use std::io::{self, Read, Write};
use std::time::Instant;

fn main() -> io::Result<()> {
    let mut reader = StandardInput::open()?;
    let mut byte = [0_u8];
    println!("ready");
    io::stdout().flush()?;
    let start = Instant::now();
    let count = reader.read(&mut byte)?;
    println!(
        "SPC count={count} elapsed_ms={}",
        start.elapsed().as_millis()
    );
    Ok(())
}
