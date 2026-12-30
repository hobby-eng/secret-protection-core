//! Print only counts and result categories for three public contracts.
#![forbid(unsafe_code)]

use secret_protection_core::{SaveOptions, TerminalFilter, TerminalStream, read_secret_line};
use std::io::Write;

fn main() {
    let root = std::env::current_dir().unwrap();
    let first = root.join("first");
    let second = root.join("second");
    let reservation = SaveOptions::new().reserve_file(&first).unwrap();
    std::fs::hard_link(&first, &second).unwrap();
    let removed = reservation.remove();
    println!(
        "remove={removed:?}, original={}, second={}",
        first.try_exists().unwrap(),
        second.try_exists().unwrap()
    );

    let mut filter = TerminalFilter::new();
    for bytes in [b"P".as_slice(), b"\x1b(B", b"Q"] {
        let mut calls = 0;
        filter.filter(TerminalStream::Output, bytes, |_| calls += 1);
        filter.delivered(TerminalStream::Output, true);
        println!("callbacks={calls}");
    }

    let first = read_secret_line(2).unwrap_err().kind();
    println!("first={first:?}");
    std::io::stdout().flush().unwrap();
    // A second public input fragment will follow the observation above.
    let mark = root.join("ready");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !mark.try_exists().unwrap() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::yield_now();
    }
    let rest = read_secret_line(2).unwrap().unwrap();
    println!("second matches suffix={}", rest.as_bytes() == b"d");
}
