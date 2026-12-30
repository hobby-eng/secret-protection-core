//! CHECK-SEC-013, the time: does a comparison of equal bytes take as long as one of bytes that
//! differ in the first, in the last or in every one? First two runs that show the setup works: a
//! comparison that stops at the first difference must be told apart, and two classes made the same
//! way must not be.

use std::hint::black_box;

use machine_consumer::timing::{LEAK_T, Timing, measure, next};
use machine_consumer::{control_leaky_equal, secret_path_equal_bytes};

const LENGTHS: [usize; 4] = [16, 32, 64, 1024];
/// A million measurements for each case, in rounds that hold a thousand inputs at a time, few
/// enough to stay in the caches.
const SAMPLES: (usize, usize) = (1_000, 1_000);

/// How the second class differs from the first, whose two buffers are equal.
#[derive(Clone, Copy, Debug)]
enum Differs {
    Nowhere,
    InTheFirst,
    InTheLast,
    InEvery,
}

struct Pair {
    a: Vec<u8>,
    b: Vec<u8>,
}

fn pair(length: usize, equal: bool, differs: Differs, random: u64) -> Pair {
    let mut state = random | 1;
    let a: Vec<u8> = (0..length).map(|_| next(&mut state) as u8).collect();
    let mut b = a.clone();
    // Made in both classes, so that both leave the caches in the same state.
    let other: Vec<u8> = (0..length).map(|_| next(&mut state) as u8).collect();
    let flip = (random >> 32) as u8 | 1;
    if !equal {
        match differs {
            Differs::Nowhere => {}
            Differs::InTheFirst => b[0] ^= flip,
            Differs::InTheLast => b[length - 1] ^= flip,
            Differs::InEvery => b.copy_from_slice(&other),
        }
    }
    black_box(&other);
    Pair { a, b }
}

fn library(pair: &Pair) {
    // SAFETY: two live vectors with their own lengths.
    black_box(unsafe {
        secret_path_equal_bytes(pair.a.as_ptr(), pair.a.len(), pair.b.as_ptr(), pair.b.len())
    });
}

fn leaky(pair: &Pair) {
    // SAFETY: two live vectors of one length.
    black_box(unsafe { control_leaky_equal(pair.a.as_ptr(), pair.b.as_ptr(), pair.a.len()) });
}

fn timed(length: usize, differs: Differs, operation: fn(&Pair)) -> Timing {
    let batch = if length <= 64 { 4 } else { 1 };
    measure(
        |equal, random| pair(length, equal, differs, random),
        operation,
        SAMPLES,
        batch,
    )
}

fn load() -> String {
    std::fs::read_to_string("/proc/loadavg").unwrap_or_default()
}

fn main() {
    println!("load before: {}", load().trim());
    let mut failed = false;
    for (differs, leaks) in [(Differs::InTheFirst, true), (Differs::Nowhere, false)] {
        let timing = timed(32, differs, leaky);
        let as_expected = (timing.t > LEAK_T) == leaks;
        failed |= !as_expected;
        println!(
            "control, a comparison that stops early, 32 bytes, {differs:?}: |t| {:.2}, {}",
            timing.t,
            if as_expected {
                "as expected"
            } else {
                "NOT AS EXPECTED"
            }
        );
    }
    if failed {
        println!("the setup shows nothing: no case was measured");
        std::process::exit(2);
    }
    for length in LENGTHS {
        for differs in [Differs::InTheFirst, Differs::InTheLast, Differs::InEvery] {
            let first = timed(length, differs, library);
            print!(
                "equal_bytes, {length} bytes, {differs:?}: |t| {:.2} of {} and {} measurements",
                first.t, first.fixed, first.random
            );
            // A second run tells a leak from a chance.
            if first.t > LEAK_T {
                let second = timed(length, differs, library);
                failed |= second.t > LEAK_T;
                print!("; second run |t| {:.2}", second.t);
            }
            println!();
        }
    }
    println!("load after: {}", load().trim());
    std::process::exit(i32::from(failed));
}
