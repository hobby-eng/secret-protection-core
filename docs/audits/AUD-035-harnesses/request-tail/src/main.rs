#![allow(
    unsafe_code,
    reason = "the probe inspects the live, initialized request allocation beyond the current slice"
)]

use std::sync::atomic::{AtomicUsize, Ordering};

use secret_protection_core::{Options, Secret, Worker, serve};

const FIRST: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
const SECOND: &[u8] = b"Z";
static CALLS: AtomicUsize = AtomicUsize::new(0);

#[allow(
    clippy::expect_used,
    reason = "a failed probe step is the probe's failure"
)]
fn text(text: String) -> Secret {
    let mut reply = Secret::with_capacity(text.len());
    reply
        .push(text.as_bytes())
        .expect("fill the diagnostic reply");
    reply
}

#[allow(
    clippy::expect_used,
    reason = "a failed probe step is the probe's failure"
)]
fn answer(request: &[u8]) -> Secret {
    match CALLS.fetch_add(1, Ordering::SeqCst) {
        0 => {
            assert_eq!(request, FIRST);
            Secret::with_capacity(0)
        }
        1 => {
            assert_eq!(request, SECOND);
            // SAFETY: serve allocated a zero-initialized 4 KiB request buffer before the first
            // request. Its allocation remains alive and at least 32 bytes long for this callback;
            // both requests have initialized every byte inspected here.
            let allocation = unsafe { std::slice::from_raw_parts(request.as_ptr(), FIRST.len()) };
            let mut reply = Secret::with_capacity(allocation.len());
            reply.push(allocation).expect("fill the synthetic reply");
            reply
        }
        _ => text("unexpected extra request".to_owned()),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if serve(4096, answer) {
        return Ok(());
    }
    let mut worker = Worker::start(Options::new(), &[])?;
    assert!(worker.call(FIRST, 0)?.as_bytes().is_empty());
    let observed = worker.call(SECOND, FIRST.len())?;
    if observed.as_bytes().get(1..) == Some(&FIRST[1..]) {
        eprintln!("VULNERABLE: the shorter request left the previous request's tail in memory");
        std::process::exit(1);
    }
    assert_eq!(observed.as_bytes().get(1..), Some(&[0_u8; 31][..]));
    println!("OK: no previous request bytes remain after the shorter request");
    Ok(())
}
