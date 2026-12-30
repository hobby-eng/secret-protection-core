//! Probes of the audit AUD-106 for the area "memory". Made-up bytes only.
use secret_protection_core as spc;
use std::hint::black_box;

const MARK: [u8; 16] = *b"AUD106-made-up-!";

fn maps(what: &str) {
    println!("-- the stack's mappings, {what}");
    let here = &raw const what as usize;
    let text = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mut before = 0;
    for line in text.lines() {
        let (range, _) = line.split_once(' ').unwrap();
        let (from, to) = range.split_once('-').unwrap();
        let (from, to) = (usize::from_str_radix(from, 16).unwrap(), usize::from_str_radix(to, 16).unwrap());
        if line.contains("[stack]") || (from <= here && here < to) || to.abs_diff(here) < 0x40000 {
            println!("{line}{}", if from <= here && here < to { "   <- the caller" } else { "" });
        }
        before = to;
    }
    black_box(before);
}

/// Leaves the mark in 32 KiB of frames below the caller.
#[inline(never)]
fn work() -> u8 {
    let mut frame = [0_u8; 32 * 1024];
    for piece in frame.chunks_exact_mut(16) {
        piece.copy_from_slice(&MARK);
    }
    black_box(&mut frame)[77]
}

/// How many copies of the mark lie in the `depth` bytes below this frame.
#[inline(never)]
fn left(depth: usize) -> usize {
    let here = 0_u8;
    let here = black_box(&raw const here) as usize;
    let mut found = 0;
    let mut at = here - depth;
    while at + 16 <= here {
        // SAFETY: the caller's work has written frames that deep, so these pages are the stack's.
        let word = unsafe { std::ptr::read_volatile(at as *const [u8; 16]) };
        found += usize::from(word == MARK);
        at += 1;
    }
    found
}

/// The first secret-handling of a program's main thread: work inside `with_cleared_stack`.
#[inline(never)]
fn cleared() {
    let value = spc::with_cleared_stack(work);
    black_box(value);
    let copies = left(24 * 1024);
    let depth = spc::clear_stack_bytes(64 * 1024);
    println!("copies of the mark below the caller after with_cleared_stack: {copies}; clear_stack_bytes(64 KiB) covered {depth}");
}

/// The control: the same work without a clearing.
#[inline(never)]
fn uncleared() {
    let value = work();
    black_box(value);
    println!("copies of the mark below the caller after the work alone: {}", left(24 * 1024));
}

/// A function that locks a buffer of its own frame and returns without unlocking it.
#[inline(never)]
fn forgets_its_lock() {
    let mut password = [0_u8; 256];
    let page = 4096;
    let at = black_box(&raw mut password) as usize & !(page - 1);
    // SAFETY: locks the page that holds the array.
    assert_eq!(unsafe { libc::mlock(at as *const _, page) }, 0);
    black_box(&password);
}

#[inline(never)]
fn deeper(work: fn()) {
    let room = [0_u8; 3 * 4096];
    black_box(&room);
    work();
    black_box(&room);
}

/// Something else in the program has a small secret of its own on the stack and locks it there, as
/// sodium_mlock, region::lock and memsec::mlock do.
#[inline(never)]
fn with_a_locked_array(unlock: bool) {
    let mut key = [7_u8; 32];
    let page = 4096;
    let at = black_box(&raw mut key) as usize & !(page - 1);
    // SAFETY: locks the page that holds the array.
    assert_eq!(unsafe { libc::mlock(at as *const _, 32 + page) }, 0);
    if unlock {
        // SAFETY: as above.
        assert_eq!(unsafe { libc::munlock(at as *const _, 32 + page) }, 0);
    }
    maps(if unlock { "after a lock and its unlock" } else { "with an array of a frame above locked" });
    // Frames between the lock and the work, as a real program has.
    let room = [0_u8; 3 * 4096];
    black_box(&room);
    cleared();
    black_box(&key);
}

#[inline(never)]
fn back_above() {
    let mut key = [7_u8; 32];
    let at = black_box(&raw mut key) as usize & !4095;
    // SAFETY: locks the pages that hold the array.
    assert_eq!(unsafe { libc::mlock(at as *const _, 32 + 4096) }, 0);
    let room = [0_u8; 3 * 4096];
    black_box(&room);
    cleared();
    // SAFETY: takes back this process's locks and touches no memory.
    unsafe { libc::munlockall() };
    maps("the lock above taken back");
    cleared();
    black_box(&key);
}

struct Empty;
impl zeroize::Zeroize for Empty {
    fn zeroize(&mut self) {}
}

fn main() {
    let which = std::env::args().nth(1).unwrap_or_default();
    match which.as_str() {
        "plain" => {
            maps("untouched");
            cleared();
        }
        "uncleared" => uncleared(),
        "leaked-below" => {
            deeper(forgets_its_lock);
            maps("after a function that locked its buffer and returned");
            cleared();
        }
        // Each lock is taken back after the first clearing, and the stack cleared once more.
        "back-below" => {
            deeper(forgets_its_lock);
            cleared();
            // SAFETY: takes back this process's locks and touches no memory.
            unsafe { libc::munlockall() };
            maps("the lock below taken back");
            cleared();
        }
        "back-above" => back_above(),
        "locked" => with_a_locked_array(false),
        "unlocked" => with_a_locked_array(true),
        "locked-later" => {
            cleared();
            with_a_locked_array(false);
        }
        "locked-thread" => std::thread::spawn(|| with_a_locked_array(false)).join().unwrap(),
        "zst" => {
            let mut values = spc::SecretVec::from_vec(vec![Empty, Empty, Empty]);
            println!("held {} of {}", values.len(), values.capacity());
            values.truncate(1);
            println!("cut to {}", values.len());
            drop(values);
            println!("dropped");
        }
        "estimate" => {
            println!("available {:?}", spc::available_memory());
            let told = spc::lockable_bytes();
            println!("lockable {told:?}");
            let mut held = Vec::new();
            let refused = loop {
                match spc::Secret::locked(4096) {
                    Ok(mut secret) => {
                        secret.push(&[1]).unwrap();
                        held.push(secret);
                    }
                    Err(error) => break error,
                }
                if held.len() == 20_000 { println!("stopped at 20000"); return; }
            };
            println!("{} locked secrets of a page, {} bytes, then {refused}; lockable {:?}", held.len(), held.len() * 4096, spc::lockable_bytes());
        }
        other => panic!("no probe {other}"),
    }
}
