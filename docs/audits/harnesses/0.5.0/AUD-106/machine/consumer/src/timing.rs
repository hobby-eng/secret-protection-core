//! A fixed-against-random timing test in the manner of dudect: CHECK-SEC-013 of the workspace's
//! audit guide, version 3.
//!
//! Copy this file into the audit's harness crate (`docs/audits/harnesses/<version>/AUD-NNN/`), build the
//! harness in release, and call [`measure`] for each case with two classes of input: the fixed
//! class (one input, or the one the case is about, such as a difference in the first byte) and the
//! random class (a difference in the last byte, a random input). Inputs are made before the clock
//! runs, the classes are interleaved at random, and the measurements are cropped at percentiles as
//! dudect does; the largest Welch t of the crops is the result. |t| above [`LEAK_T`] shows that
//! the time depends on the class. A smaller |t| after many measurements shows only that this
//! machine, compiler and load did not reveal a difference: run on an idle machine, pinned to one
//! core, and give the number of measurements with the result.

use std::hint::black_box;
use std::time::Instant;

/// |t| above this shows a difference in time between the classes, the threshold dudect uses.
pub const LEAK_T: f64 = 4.5;

/// How many crops the measurements are tested at, besides the whole.
const CROPS: u32 = 20;

/// The outcome of one case.
#[derive(Debug)]
pub struct Timing {
    /// The largest |t| of the whole and of the crops.
    pub t: f64,
    /// How many timed batches each class had.
    pub fixed: usize,
    pub random: usize,
}

/// Times `operation` on `rounds` times `samples` inputs, each made by `input(fixed, random)` before
/// the clock runs, `batch` calls per timed sample. The template keeps the inputs of every sample at
/// once; here a round's inputs go before the next round's are made, and the statistics are taken
/// over the times of all rounds together.
pub fn measure<I>(
    mut input: impl FnMut(bool, u64) -> I,
    mut operation: impl FnMut(&I),
    (rounds, samples): (usize, usize),
    batch: u32,
) -> Timing {
    let mut state = seed();
    let mut classes = Vec::with_capacity(rounds * samples);
    let mut times = Vec::with_capacity(rounds * samples);
    let mut inputs = Vec::with_capacity(samples);
    for _ in 0..rounds {
        inputs.clear();
        for _ in 0..samples {
            let fixed = next(&mut state) & 1 == 0;
            classes.push(fixed);
            inputs.push(input(fixed, next(&mut state)));
        }
        for item in &inputs {
            let start = Instant::now();
            for _ in 0..batch {
                operation(black_box(item));
            }
            times.push(start.elapsed().as_nanos() as f64);
        }
    }
    largest_t(&classes, &times)
}

/// The largest |t| over the whole measurements and their crops below rising percentiles.
pub fn largest_t(classes: &[bool], times: &[f64]) -> Timing {
    let fixed = classes.iter().filter(|&&class| class).count();
    if times.is_empty() {
        return Timing {
            t: 0.0,
            fixed,
            random: classes.len() - fixed,
        };
    }
    let mut sorted = times.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mut largest = 0.0_f64;
    for crop in 0..=CROPS {
        let limit = if crop == CROPS {
            f64::INFINITY
        } else {
            let share = 1.0 - 0.5_f64.powf(10.0 * f64::from(crop + 1) / f64::from(CROPS));
            sorted[((sorted.len() - 1) as f64 * share) as usize]
        };
        let (fixed, random) = split(classes, times, limit);
        if fixed.len() > 1 && random.len() > 1 {
            largest = largest.max(welch_t(&fixed, &random).abs());
        }
    }
    Timing {
        t: largest,
        fixed,
        random: classes.len() - fixed,
    }
}

/// Welch's t of two samples.
pub fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let (mean_a, variance_a) = moments(a);
    let (mean_b, variance_b) = moments(b);
    let spread = (variance_a / a.len() as f64 + variance_b / b.len() as f64).sqrt();
    if spread == 0.0 {
        return 0.0;
    }
    (mean_a - mean_b) / spread
}

fn moments(sample: &[f64]) -> (f64, f64) {
    let count = sample.len() as f64;
    let mean = sample.iter().sum::<f64>() / count;
    let variance = sample.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (count - 1.0);
    (mean, variance)
}

fn split(classes: &[bool], times: &[f64], limit: f64) -> (Vec<f64>, Vec<f64>) {
    let mut fixed = Vec::new();
    let mut random = Vec::new();
    for (&class, &time) in classes.iter().zip(times) {
        if time <= limit {
            if class {
                fixed.push(time);
            } else {
                random.push(time);
            }
        }
    }
    (fixed, random)
}

/// A seed from the clock: the classes need to be unpredictable to the code, not secret.
fn seed() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    (nanos as u64) | 1
}

/// xorshift64*.
pub fn next(state: &mut u64) -> u64 {
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    state.wrapping_mul(0x2545_F491_4F6C_DD1D)
}
