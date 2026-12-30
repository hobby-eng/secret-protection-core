//! Probes of AUD-106 for the workers, the commands, the stop signals and the hold against sleep.
//! `processes NAME [ARGUMENTS]` runs one; each prints what it saw.

mod keys;
#[cfg(feature = "more")]
mod more;
mod support;
mod worker_life;
mod worker_terminal;

use secret_protection_core::{Secret, serve};
use std::time::Duration;

/// The most a request holds.
pub const MOST: usize = 8 << 20;

/// A secret with these bytes, all of them made up.
pub fn secret_of(bytes: &[u8]) -> Secret {
    let mut secret = Secret::zeroed(bytes.len());
    secret.as_mut_bytes().copy_from_slice(bytes);
    secret
}

/// What a request asks of the worker: its first byte says what, the rest how.
fn answer(request: &[u8]) -> Secret {
    let number = || {
        let mut four = [0; 4];
        four.copy_from_slice(&request[1..5]);
        u32::from_le_bytes(four)
    };
    let said = secret_of;
    match request.first() {
        // Its process number.
        Some(b'p') => said(&std::process::id().to_le_bytes()),
        // The same bytes again.
        Some(b'e') => said(request),
        // A sleep of so many milliseconds, then an answer.
        Some(b's') => {
            std::thread::sleep(Duration::from_millis(number().into()));
            said(b"slept")
        }
        // A computation of so many milliseconds that touches no channel.
        Some(b'w') => {
            let end = std::time::Instant::now() + Duration::from_millis(number().into());
            let mut word = 1_u64;
            while std::time::Instant::now() < end {
                for _ in 0..10_000 {
                    word = std::hint::black_box(word.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
                }
            }
            said(b"computed")
        }
        // An end between the request and the answer, with a code or by a signal.
        Some(b'x') => std::process::exit(number() as i32),
        Some(b'k') => {
            support::raise(number() as i32);
            said(b"raised")
        }
        // So many bytes.
        Some(b'b') => said(&vec![7; number() as usize]),
        // The bytes that follow, raw, to its standard output, then a sleep of 30 s: a peer that
        // keeps to no frame.
        Some(b'r') => {
            let raw = &request[1..];
            let wrote = unsafe { libc::write(1, raw.as_ptr().cast(), raw.len()) };
            assert_eq!(wrote, raw.len() as isize);
            std::thread::sleep(Duration::from_secs(30));
            said(b"")
        }
        // Raw bytes, then an end.
        Some(b'R') => {
            let raw = &request[1..];
            unsafe { libc::write(1, raw.as_ptr().cast(), raw.len()) };
            support::exit_now(0)
        }
        // Closes its end that answers, or the one that listens, and goes on for so many ms.
        Some(b'c') => {
            unsafe { libc::close(1) };
            std::thread::sleep(Duration::from_millis(number().into()));
            support::exit_now(0)
        }
        Some(b'C') => {
            unsafe { libc::shutdown(0, libc::SHUT_RD) };
            std::thread::sleep(Duration::from_millis(number().into()));
            said(b"deaf")
        }
        // A hidden reading on its terminal: how many bytes were read.
        Some(b'h') => worker_terminal::reads_hidden(),
        _ => said(b"?"),
    }
}

fn main() {
    if serve(MOST, answer) {
        return;
    }
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let name = arguments.first().map_or("", String::as_str);
    let rest: Vec<&str> = arguments.iter().skip(1).map(String::as_str).collect();
    match name {
        "one-key" => keys::one_key(),
        "one-key-program" => keys::program(&rest),
        "one-key-command" => keys::command(&rest),
        "early-signal" => keys::early_signal(),
        "own-handler" => keys::own_handler(),
        "starts" => worker_life::starts(&rest),
        "fork" => worker_life::fork(),
        "limits" => worker_life::limits(),
        "few-descriptors" => worker_life::few_descriptors(),
        "deaths" => worker_life::deaths(),
        "orphan" => worker_terminal::orphan(),
        "terminal-program" => worker_terminal::program(&rest),
        "parent-first" => worker_terminal::parent_first(),
        "given-up" => worker_terminal::given_up(),
        #[cfg(feature = "more")]
        "commands" => more::commands(),
        #[cfg(feature = "more")]
        "awake" => more::awake(),
        _ => {
            eprintln!("no such probe: {name:?}");
            std::process::exit(64);
        }
    }
}
