//! A worker's start and end, many times, at the limits of the system, and beside a `fork`.

use crate::support::{self, children, holds, within};
use secret_protection_core::{Options, Worker};
use std::time::{Duration, Instant};

fn started() -> Worker {
    Worker::start(Options::new(), &[]).unwrap()
}

/// The process number the worker tells.
pub fn process_of(worker: &mut Worker) -> i32 {
    let mut four = [0; 4];
    four.copy_from_slice(worker.call(b"p", 4).unwrap().as_bytes());
    i32::from_le_bytes(four)
}

pub fn request(kind: u8, number: u32) -> Vec<u8> {
    let mut request = vec![kind];
    request.extend(number.to_le_bytes());
    request
}

/// Starts, asks and ends as many workers as told, and counts what stays.
pub fn starts(rest: &[&str]) {
    let times: usize = rest.first().map_or(1000, |n| n.parse().unwrap());
    let one = || {
        let mut worker = started();
        assert_eq!(worker.call(b"e hello", 64).unwrap().as_bytes(), b"e hello");
        assert!(worker.end());
    };
    one();
    within(Duration::from_secs(5), || holds().1 <= 1);
    let before = holds();
    let start = Instant::now();
    for _ in 0..times {
        one();
    }
    let took = start.elapsed();
    within(Duration::from_secs(5), || holds().1 <= before.1);
    println!(
        "{times} starts, {:.2} ms each; descriptors, threads, mappings, KiB before {before:?}, after {:?}; children {:?}",
        took.as_secs_f64() * 1000.0 / times as f64,
        holds(),
        children()
    );
    let before = holds();
    let (mut late, mut done) = (0, 0);
    for round in 0..times / 10 {
        drop(started());
        // Deadlines around the moment of the launch and of the report.
        let limit = Duration::from_micros(50 * (round as u64 % 200));
        match Worker::start_within(Options::new(), &[], limit) {
            Ok(_) => done += 1,
            Err(_) => late += 1,
        }
    }
    within(Duration::from_secs(5), || holds().1 <= before.1);
    let gone = within(Duration::from_secs(5), || children().is_empty());
    println!(
        "{} drops and as many starts with a short time ({late} late, {done} in time): before {before:?}, after {:?}; children gone {gone}",
        times / 10,
        holds()
    );
}

/// A child of `fork` lets go of the worker it inherited: what becomes of the parent's?
pub fn fork() {
    for (way, what) in [
        ("exit", "the child ends by _exit, touching nothing (control)"),
        ("drop", "the child drops its copy of the Worker"),
        ("call", "the child calls the worker"),
    ] {
        let mut worker = started();
        let process = process_of(&mut worker);
        let start = Instant::now();
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            match way {
                "drop" => drop(worker),
                "call" => support::exit_now(i32::from(worker.call(b"e child", 64).is_ok())),
                _ => {}
            }
            support::exit_now(9);
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        std::thread::sleep(Duration::from_millis(100));
        let state = support::state(process).map(|(letter, _)| letter);
        let answer = worker
            .call(b"e parent", 64)
            .map(|answer| String::from_utf8_lossy(answer.as_bytes()).into_owned())
            .map_err(|error| format!("{:?}: {error}", error.kind()));
        println!(
            "{what}: after {:.0} ms the child ended with {}; the parent's worker: state {state:?}, its next call: {answer:?}",
            start.elapsed().as_secs_f64() * 1000.0,
            libc::WEXITSTATUS(status),
        );
    }
}

/// Times of nothing and without end, and sizes at their limits.
pub fn limits() {
    let short = |answer: std::io::Result<secret_protection_core::Secret>| {
        answer
            .map(|answer| answer.as_bytes().len())
            .map_err(|error| (error.kind(), error.to_string()))
    };
    let zero = Worker::start_within(Options::new(), &[], Duration::ZERO);
    println!("start within 0: {:?}", zero.map(|_| ()));
    let mut worker = Worker::start_within(Options::new(), &[], Duration::MAX).unwrap();
    println!("call within MAX: {:?}", short(worker.call_within(b"e x", 64, Duration::MAX)));
    worker.set_end_grace(Duration::MAX);
    let start = Instant::now();
    println!("end with a grace of MAX: {} in {:?}", worker.end(), start.elapsed());
    let mut worker = started();
    println!("call within 0: {:?}", short(worker.call_within(b"e x", 64, Duration::ZERO)));
    println!("  given up {}, next {:?}", worker.given_up(), short(worker.call(b"e", 4)));
    worker.set_end_grace(Duration::ZERO);
    println!("  its end: {}", worker.end());
    let mut worker = started();
    println!("an empty request: {:?}", short(worker.call(b"", 8)));
    println!("no answer, most 0: {:?}", short(worker.call(&request(b'b', 0), 0)));
    let whole = vec![b'e'; crate::MOST];
    println!("a request of the limit, as much back: {:?}", short(worker.call(&whole, crate::MOST)));
    println!("65 bytes where 64 may come: {:?}", short(worker.call(&request(b'b', 65), 64)));
    let mut worker = started();
    println!("a request of the limit and one: {:?}", short(worker.call(&vec![b'e'; crate::MOST + 1], 64)));
    let mut worker = started();
    let bytes = 1_usize << 32;
    // Addresses with no memory behind them: only the length is looked at.
    let mapped = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            bytes,
            libc::PROT_READ,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    assert_ne!(mapped, libc::MAP_FAILED);
    let huge = unsafe { std::slice::from_raw_parts(mapped.cast::<u8>(), bytes) };
    println!("a request of 4 GiB: {:?}", short(worker.call(huge, 64)));
    println!("  given up {}, next {:?}", worker.given_up(), short(worker.call(b"e x", 64)));
}

/// A start with fewer and fewer descriptors left.
pub fn few_descriptors() {
    let mut whole = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut whole) };
    for most in (0..=16).rev() {
        let few = libc::rlimit { rlim_cur: most, ..whole };
        let before = holds();
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &few) };
        let told = match Worker::start(Options::new(), &[]) {
            Ok(mut worker) => {
                let answer = worker.call(b"e x", 64).map(|a| a.as_bytes().len());
                format!("started; call {answer:?}; end {}", worker.end())
            }
            Err(error) => format!("{error}"),
        };
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &whole) };
        let gone = within(Duration::from_secs(3), || children().is_empty());
        let after = within(Duration::from_secs(3), || {
            (holds().0, holds().1) == (before.0, before.1)
        });
        println!("at most {most}: {told}; children gone {gone}; nothing left {after}");
    }
}

/// A worker that ends, closes, stops or breaks the frame between a request and its answer; then a
/// second call and the end.
pub fn deaths() {
    let raw = |kind: u8, bytes: &[u8]| [&[kind], bytes].concat();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("ends with 3 before the answer", request(b'x', 3)),
        ("is ended by SIGKILL before the answer", request(b'k', 9)),
        ("stops itself (SIGSTOP)", request(b'k', 19)),
        ("closes the end it answers by, goes on 300 ms", request(b'c', 300)),
        ("half a length, then ends", raw(b'R', &[1, 0])),
        ("a length of 8 and 3 bytes, then ends", raw(b'R', &[8, 0, 0, 0, 1, 2, 3])),
        ("a length of 4 GiB less 1", raw(b'r', &[0xff; 4])),
        ("a length of 8 and 3 bytes, then nothing", raw(b'r', &[8, 0, 0, 0, 1, 2, 3])),
        ("an answer and one more frame", raw(b'r', &[1, 0, 0, 0, 9, 1, 0, 0, 0, 8])),
        ("never answers", request(b's', 60_000)),
    ];
    for (what, request) in cases {
        let mut worker = started();
        let process = process_of(&mut worker);
        let start = Instant::now();
        let told = |answer: std::io::Result<secret_protection_core::Secret>| {
            answer
                .map(|answer| answer.as_bytes().to_vec())
                .map_err(|error| (error.kind(), error.to_string()))
        };
        let first = told(worker.call_within(&request, 64, Duration::from_millis(1500)));
        let took = start.elapsed();
        let second = told(worker.call(b"e x", 64));
        println!(
            "{what}: {first:?} in {took:.1?}; next {second:?}; end {}; process {:?}",
            worker.end(),
            support::state(process)
        );
    }
}
