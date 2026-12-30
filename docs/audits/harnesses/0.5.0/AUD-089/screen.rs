use secret_protection_core::{ControlSequences, terminal_acts_on_sequences};

fn main() -> std::io::Result<()> {
    let first = terminal_acts_on_sequences();
    let both = ControlSequences::enable()?;
    println!("direct={first} guard={}", both.on_stderr());
    Ok(())
}
