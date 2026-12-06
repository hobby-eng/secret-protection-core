//! Rejects a WorkArea length that cannot form a valid Rust slice on a 32-bit target.

use secret_protection_core::WorkArea;
use std::process::ExitCode;

fn main() -> ExitCode {
    if usize::BITS != 32 {
        eprintln!("NOT RUN: this acceptance probe needs a native 32-bit process");
        return ExitCode::from(77);
    }
    // No slice is formed and no page is touched. An untouched work area is released without
    // filling its pages; this probes a virtual address reservation, not a 2 GiB physical buffer.
    let bytes = isize::MAX as usize + 4097;
    let area = WorkArea::new(bytes);
    if area.is_some() {
        eprintln!("FAIL: accepted a WorkArea larger than isize::MAX");
        ExitCode::FAILURE
    } else {
        println!("PASS: refused a WorkArea larger than isize::MAX");
        ExitCode::SUCCESS
    }
}
