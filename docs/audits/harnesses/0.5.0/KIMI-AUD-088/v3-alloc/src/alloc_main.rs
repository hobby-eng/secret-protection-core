//! Selected CHECK-API-008 allocation-failure cases from the workspace template, on public paths.

#![allow(dead_code, reason = "the workspace template exposes helpers not all called by every driver")]

#[path = "../templates/alloc_failure.rs"]
mod alloc_failure;

use std::process::ExitCode;

use alloc_failure::{Ending, Operation};
use secret_protection_core::{Secret, SecretText, SecretVec, TerminalFilter, displayable};

fn try_secret_capacity() {
    let r = Secret::try_with_capacity(4096);
    if let Ok(s) = r {
        std::hint::black_box(s.as_bytes().len());
    }
}

fn try_secret_text_capacity() {
    let r = SecretText::try_with_capacity(4096);
    if let Ok(s) = r {
        std::hint::black_box(s.capacity());
    }
}

fn try_secret_vec_capacity() {
    let r = SecretVec::<u64>::try_with_capacity(256);
    if let Ok(v) = r {
        std::hint::black_box(v.len());
    }
}

fn displayable_escaped_allocates() {
    // Contains characters `displayable` must escape, forcing an owned String allocation.
    let s = displayable(std::hint::black_box("hello\u{202e}world\u{0}\u{7}end\u{feff}"));
    std::hint::black_box(s.len());
}

fn terminal_left_up_allocates() {
    let mut f = TerminalFilter::new();
    f.filter(secret_protection_core::TerminalStream::Output, b"\x1b[?1049h", |_| {});
    f.delivered(secret_protection_core::TerminalStream::Output, true);
    let up = f.left_up();
    std::hint::black_box(up.len());
}

fn secret_read_from_bounded() {
    let data = b"synthetic public test input bytes";
    match Secret::read_from(&data[..], 4096, &[]) {
        Ok(s) => std::hint::black_box(s.as_bytes().len()),
        Err(_) => std::hint::black_box(usize::MAX),
    };
}

fn main() -> ExitCode {
    let operations = [
        Operation {
            name: "Secret::try_with_capacity (contract: error NoMemory, allowed Returned only)",
            run: try_secret_capacity,
            allowed: &[],
        },
        Operation {
            name: "SecretText::try_with_capacity (contract: error NoMemory, allowed Returned only)",
            run: try_secret_text_capacity,
            allowed: &[],
        },
        Operation {
            name: "SecretVec::try_with_capacity (contract: error NoMemory, allowed Returned only)",
            run: try_secret_vec_capacity,
            allowed: &[],
        },
        Operation {
            name: "displayable -> Cow (infallible String return: std GlobalAlloc OOM aborts via handle_alloc_error; no Panicked/Violated)",
            run: displayable_escaped_allocates,
            allowed: &[Ending::Aborted],
        },
        Operation {
            name: "TerminalFilter::left_up -> Vec (infallible Vec return: std GlobalAlloc OOM aborts; no Panicked/Violated)",
            run: terminal_left_up_allocates,
            allowed: &[Ending::Aborted],
        },
        Operation {
            name: "Secret::read_from (page OOM documented OutOfMemory; error formatting on GlobalAlloc uses std infallible io::Error text, Aborted allowed, Panicked not)",
            run: secret_read_from_bounded,
            allowed: &[Ending::Aborted],
        },
    ];
    alloc_failure::run(&operations)
}
