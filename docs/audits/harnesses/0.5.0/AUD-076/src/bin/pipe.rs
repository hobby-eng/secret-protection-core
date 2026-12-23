//! Verify ordering between a public cancellation request and a pipe becoming ready.
#![forbid(unsafe_code)]

use secret_protection_core::{StandardInput, forget_cancel, record_cancel, stop_signal};
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

fn reader(case: &str) -> io::Result<()> {
    let mut input = StandardInput::open()?;
    let start = std::sync::Barrier::new(2);
    let mut byte = [0];
    let first = std::thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            std::thread::sleep(Duration::from_millis(12));
            record_cancel();
            println!("R");
        });
        start.wait();
        input.read(&mut byte)
    });
    if stop_signal().is_none() {
        return Err(io::Error::other("no stop recorded"));
    }
    forget_cancel();
    let next = input.read(&mut byte)?;
    let expected = usize::from(case == "data");
    eprintln!("{case} first {first:?}, resumed {next}");
    if matches!(first, Err(e) if e.kind() == io::ErrorKind::Other)
        && next == expected
        && (expected == 0 || byte[0] == b'x')
    {
        Ok(())
    } else {
        Err(io::Error::other("stop did not precede input"))
    }
}

fn run(case: &str) -> io::Result<bool> {
    let mut child = Command::new(std::env::current_exe()?)
        .arg(case)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut signal = [0; 2];
    child
        .stdout
        .take()
        .ok_or(io::ErrorKind::BrokenPipe)?
        .read_exact(&mut signal)?;
    if signal != *b"R\n" {
        return Err(io::Error::other("missing ready marker"));
    }
    let mut out = child.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?;
    if case == "data" {
        out.write_all(b"x")?;
    }
    drop(out);
    Ok(child.wait()?.success())
}

fn main() -> io::Result<()> {
    if let Some(case) = std::env::args().nth(1) {
        return reader(&case);
    }
    let mut failures = 0;
    for _ in 0..5 {
        for case in ["data", "eof"] {
            failures += usize::from(!run(case)?);
        }
    }
    eprintln!("{failures} mismatches in 10 reads");
    if failures == 0 {
        Ok(())
    } else {
        Err(io::Error::other("standard input contract mismatch"))
    }
}
