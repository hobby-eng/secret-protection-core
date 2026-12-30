//! Selected V3 audit harness for KIMI-AUD-088: official NFKD vectors, dudect timing, Memcheck marks
//! and public-path secret wrappers retained in a release binary.

mod paths;

use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use secret_protection_core::{Nfkd, Secret, equal_bytes};

#[path = "../templates/timing.rs"]
mod timing;

#[path = "../templates/secret_marks.rs"]
mod secret_marks;

/// Function pointers kept alive so every wrapper is codegen'd and reachable from `main`.
static KEEP_PATHS: &[fn() -> u64] = &[
    paths::path_equal_bytes_32,
    paths::path_equal_bytes_4096,
    paths::path_secret_push_truncate,
    paths::path_secret_read_from,
    paths::path_secret_text_push,
    paths::path_secret_vec_u64,
    paths::path_closed_secret,
    paths::path_nfkd_write,
    paths::path_terminal_filter,
    paths::path_terminal_filter_variants,
    paths::path_secret_line,
    paths::path_displayable,
    paths::path_with_cleared_stack,
    paths::path_clear_stack_bytes,
];

fn run_paths() -> u64 {
    let pick = black_box(std::env::args().count() % KEEP_PATHS.len());
    let mut acc = 0_u64;
    for (i, f) in KEEP_PATHS.iter().enumerate() {
        if i == pick || black_box(i.wrapping_add(1)) % 7 == 0 {
            acc ^= black_box(f)();
        }
    }
    acc ^ black_box(KEEP_PATHS.len() as u64)
}

/// Compares `Nfkd` count and written `Secret` bytes with literal `expected` NFKD text.
fn nfkd_matches(input: &str, expected: &str) -> bool {
    let n = Nfkd::of(input);
    if n.bytes() != expected.len() {
        return false;
    }
    match n.write() {
        Ok(secret) => secret.as_bytes() == expected.as_bytes() && secret.as_str() == Some(expected),
        Err(_) => false,
    }
}

fn hex_to_string(field: &str) -> Option<String> {
    let mut out = String::new();
    for word in field.split_whitespace() {
        let code = u32::from_str_radix(word, 16).ok()?;
        out.push(char::from_u32(code)?);
    }
    Some(out)
}

fn run_nfkd_vectors(path: &str) -> ExitCode {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(error) => {
            eprintln!("cannot read vector file: {error}");
            return ExitCode::from(2);
        }
    };
    // Positive controls of the comparison itself with literal spec values (U+00E9 -> U+0065 U+0301).
    if !nfkd_matches("\u{00e9}", "e\u{0301}") || nfkd_matches("\u{00e9}", "\u{00e9}") {
        eprintln!("nfkd comparison positive control failed");
        return ExitCode::from(2);
    }
    let mut lines_checked = 0_usize;
    let mut checks_done = 0_u64;
    let mut mismatches = 0_usize;
    let mut c1_differs = 0_usize;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('@') {
            continue;
        }
        let cols: Vec<&str> = line.split(';').collect();
        if cols.len() < 5 {
            eprintln!("malformed vector line: {}", &line[..line.len().min(60)]);
            return ExitCode::from(2);
        }
        let mut strings = Vec::new();
        for field in &cols[..5] {
            match hex_to_string(field) {
                Some(s) => strings.push(s),
                None => {
                    eprintln!("invalid hex code points in vector field");
                    return ExitCode::from(2);
                }
            }
        }
        if strings[0] != strings[4] {
            c1_differs += 1;
        }
        for input in &strings {
            checks_done += 1;
            if !nfkd_matches(input, &strings[4]) {
                mismatches += 1;
                if mismatches <= 5 {
                    eprintln!("NFKD mismatch on line {} (c5 mismatch)", lines_checked + 1);
                }
            }
        }
        lines_checked += 1;
    }
    println!(
        "Unicode NormalizationTest vectors: {lines_checked} lines, {c1_differs} lines with c1 != c5, {checks_done} Nfkd input comparisons (5 per line), {mismatches} mismatches"
    );
    if mismatches == 0 && lines_checked > 10_000 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Two classes for equal_bytes: fixed differs in first byte; random differs in last byte (kind 0)
/// or random position (kind 1). `input` returns owned pair of equal-length arrays via Vec<u8>.
fn timing_case(len: usize, kind: u64) {
    let samples = 2_000_000_usize;
    let batch: u32 = if len <= 32 { 32 } else { 8 };
    let base = vec![0x5a_u8; len];
    let fixed_ref = base.clone();
    let t = timing::measure(
        |fixed, rand| {
            let mut b = base.clone();
            if fixed {
                b[0] ^= 1;
            } else if kind == 0 {
                let last = b.len() - 1;
                b[last] ^= 1;
            } else {
                let pos = (rand as usize) % b.len();
                b[pos] ^= 1;
            }
            (fixed_ref.clone(), b)
        },
        |pair| {
            let _ = black_box(equal_bytes(black_box(&pair.0), black_box(&pair.1)));
        },
        samples,
        batch,
    );
    println!(
        "timing len={len} kind={kind} samples_batches={} batch_calls={batch} fixed_batches={} random_batches={} max_abs_t={:.6}",
        samples,
        t.fixed,
        t.random,
        t.t
    );
}

fn timing_control() {
    let samples = 2_000_000_usize;
    let batch: u32 = 8;
    let base = vec![0x5a_u8; 4096];
    let fixed_ref = base.clone();
    let t = timing::measure(
        |fixed, rand| {
            let mut b = base.clone();
            if fixed {
                b[0] ^= 1;
            } else {
                let pos = (rand as usize) % b.len();
                b[pos] ^= 1;
            }
            (fixed_ref.clone(), b)
        },
        |pair| {
            let _ = black_box(black_box(&pair.0) == black_box(&pair.1));
        },
        samples,
        batch,
    );
    println!(
        "timing-control == len=4096 samples_batches={} batch_calls={batch} fixed_batches={} random_batches={} max_abs_t={:.6} expected_above_4_5={}",
        samples,
        t.fixed,
        t.random,
        t.t,
        t.t > timing::LEAK_T
    );
}

fn run_memcheck_case(mode: &str) {
    // Fixed-size stack buffers: marked secret bytes never include lengths passed to slice ct_eq.
    let a64 = [0x3c_u8; 64];
    let mut b64 = [0x3c_u8; 64];
    b64[63] = 0x3d;
    let a1024 = [0x77_u8; 1024];
    let mut b1024 = [0x77_u8; 1024];
    b1024[1023] = 0x78;
    secret_marks::mark_secret(&a64);
    secret_marks::mark_secret(&b64);
    secret_marks::mark_secret(&a1024);
    secret_marks::mark_secret(&b1024);
    let mut results = [0_u8; 400];
    for round in 0..100_usize {
        let idx = round * 2;
        match mode {
            "memcheck-control" => {
                results[idx] = u8::from(leaky_loop(&a64, &b64));
                results[idx + 1] = u8::from(leaky_loop(&a1024, &b1024));
            }
            "memcheck-eq" => {
                results[idx] = u8::from(black_box(&a64) == black_box(&b64));
                results[idx + 1] = u8::from(black_box(&a1024) == black_box(&b1024));
            }
            _ => {
                results[idx] = u8::from(equal_bytes(black_box(&a64), black_box(&b64)));
                results[idx + 1] = u8::from(equal_bytes(black_box(&a1024), black_box(&b1024)));
            }
        }
        // Flip last byte difference each round so classes vary through the loop.
        b64[63] ^= u8::from(round % 7 == 3);
        b1024[1023] ^= u8::from(round % 11 == 5);
    }
    secret_marks::mark_public(&results);
    secret_marks::mark_public(&b64);
    secret_marks::mark_public(&b1024);
    secret_marks::mark_public(&a64);
    secret_marks::mark_public(&a1024);
    // Use results only after they are marked public.
    let sum: u64 = results.iter().map(|&v| u64::from(v)).sum();
    println!("memcheck case {mode} done, public result checksum {sum} at {}", Instant::now().elapsed().as_nanos());
    std::process::exit(0);
}

/// Known-leaky early-exit loop written in plain Rust (no libc memcmp interceptor involved).
#[inline(never)]
fn leaky_loop(a: &[u8], b: &[u8]) -> bool {
    for (x, y) in a.iter().zip(b.iter()) {
        if black_box(x) != black_box(y) {
            return false;
        }
    }
    true
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("paths");
    match mode {
        "nfkd-vectors" => match args.get(2) {
            Some(path) => run_nfkd_vectors(path),
            None => ExitCode::from(2),
        },
        "timing-control" => {
            timing_control();
            ExitCode::SUCCESS
        }
        "timing-32" => {
            timing_case(32, 0);
            ExitCode::SUCCESS
        }
        "timing-32-randpos" => {
            timing_case(32, 1);
            ExitCode::SUCCESS
        }
        "timing-4096" => {
            timing_case(4096, 0);
            ExitCode::SUCCESS
        }
        "memcheck-equal-bytes" | "memcheck-control" | "memcheck-eq" => {
            run_memcheck_case(mode);
            ExitCode::SUCCESS
        }
        _ => {
            let sum = run_paths();
            let mut from_secret = Secret::with_capacity(16);
            let _ = from_secret.push(&[1, 2, 3]);
            println!("paths sum {sum}, secret len {}", from_secret.as_bytes().len());
            ExitCode::SUCCESS
        }
    }
}
