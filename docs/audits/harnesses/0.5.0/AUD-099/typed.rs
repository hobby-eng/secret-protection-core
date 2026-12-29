//! `typed REPORT`: one hidden line, and what came of it, written to the file REPORT, for `typed.py`.
use secret_protection_core::{SecretLine, read_hidden_line};

fn main() {
    let report = std::env::args().nth(1).unwrap();
    let mut line = SecretLine::with_capacity(64);
    let end = read_hidden_line("Made-up word: ", &mut line).map_err(|error| error.kind());
    std::fs::write(report, format!("{end:?} {:?}", line.as_str())).unwrap();
}
