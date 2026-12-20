//! Public API exercise. Each process owns its worker and its own accounting interval.
use secret_protection_core::{self as spc, CallEnd, Nfkd, Options, Secret, Worker};
use std::io;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

type Result = std::result::Result<(), Box<dyn std::error::Error>>;
// Grow past 4 KiB, then reuse the request buffer for short inputs.
const LIMIT: usize = 8193;
const WAIT: Duration = Duration::from_secs(5);

fn main() -> Result {
    if spc::serve(LIMIT, |input| {
        let mut reply = Secret::zeroed(input.len());
        reply.as_mut_bytes().copy_from_slice(input);
        reply
    }) {
        return Ok(());
    }
    match std::env::args().nth(1).as_deref() {
        Some("exchange") => exchanges(),
        Some("accounting") => accounting(),
        _ => Err("choose exchange or accounting".into()),
    }
}

fn exchanges() -> Result {
    let mut worker = Worker::start_within(Options::new(), &[], WAIT)?;
    let flag = AtomicBool::new(true);
    for length in [0, 1, 4095, 4096, 4097, 8192, LIMIT, 3, 0] {
        let input: Vec<_> = (0..=255_u8).cycle().take(length).collect();
        assert!(matches!(
            worker.call_cancellable(&input, length, &flag, Some(WAIT))?,
            CallEnd::Cancelled
        ));
        assert!(!worker.given_up());
        let reply = worker.call_within(&input, length, WAIT)?;
        assert_eq!(reply.as_bytes(), input);
    }
    // A deadline already reached takes precedence even if the cancel flag is set.
    let failed = worker.call_cancellable(b"end", 3, &flag, Some(Duration::ZERO));
    assert_eq!(
        failed.err().ok_or("late response accepted")?.kind(),
        io::ErrorKind::TimedOut
    );
    assert!(worker.given_up());
    assert_eq!(
        worker
            .call(b"", 0)
            .err()
            .ok_or("broken worker accepted")?
            .kind(),
        io::ErrorKind::BrokenPipe
    );
    assert!(worker.end());
    println!("9 pre-cancels, 9 replies, deadline precedence, broken state and shutdown passed");
    Ok(())
}

fn accounting() -> Result {
    let mut observations = Vec::new();
    for operation in ["control", "borrow", "eof", "nfkd"] {
        let before = spc::unlocked_counts().buffers;
        let mut owner = match operation {
            "eof" => Secret::read_from(io::empty(), 1, &[])?,
            "nfkd" => Nfkd::of("").write()?,
            _ => Secret::try_with_capacity(1)?,
        };
        if owner.is_locked() {
            return Err("run accounting with a zero lock limit".into());
        }
        if operation == "borrow" {
            assert!(owner.as_mut_bytes().is_empty());
        }
        let empty = spc::unlocked_counts().buffers - before;
        if owner.capacity() > 0 {
            owner.push(b"x")?;
        }
        let after = spc::unlocked_counts().buffers - before;
        println!("{operation} empty={empty} after={after}");
        observations.push((empty, after));
    }
    assert_eq!(observations, [(0, 1), (0, 1), (0, 1), (0, 0)]);
    Ok(())
}
