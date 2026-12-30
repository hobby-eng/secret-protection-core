//! FUN003 and SEC002: which sequences of colour and style `TerminalFilter` hands on, by length and by form, and
//! that it hands on the sequence that leaves a private screen, though the worker never entered one.
use secret_protection_core::{TerminalFilter, TerminalStream};
fn main() {
    for body in [
        "38;2;205;214;244", "38;2;20;14;44;48;2;137;180;50", "38;2;205;214;244;48;2;137;180;25", "38;2;205;214;244;48;2;137;180;250",
        "0;1;38;2;205;214;244;48;2;137;180;250", "4", "4:3", "38:2::205:214:244", "38:5:123", "58:2::1:2:3",
    ] {
        let sequence = format!("\x1b[{body}mword");
        let mut out = Vec::new();
        let mut filter = TerminalFilter::new();
        filter.filter(TerminalStream::Output, sequence.as_bytes(), |piece| out.extend_from_slice(piece));
        println!("{:>2} bytes, {body}: {}", body.len(), if out == sequence.as_bytes() { "passes" } else { "dropped" });
    }
    // A worker that never entered a private screen leaves the program's own.
    let mut filter = TerminalFilter::new();
    let mut out = Vec::new();
    filter.filter(TerminalStream::Error, b"progress \x1b[?1049lmore", |piece| out.extend_from_slice(piece));
    println!("a leave with no enter before it: {:?}, left_up {:?}", String::from_utf8_lossy(&out), filter.left_up().len());
}
