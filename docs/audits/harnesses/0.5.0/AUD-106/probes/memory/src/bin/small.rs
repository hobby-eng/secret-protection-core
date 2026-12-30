//! What stays in the dead frames right below the caller after `with_cleared_stack` ran work that
//! captures, or returns, a value of 8 to 64 bytes, the size of keys: the guide promises no second
//! copy in the frames of the call in an optimized build. The caller copies the 4 KiB below its own
//! stack pointer by one instruction, before anything else can write there. x86-64 only.
use secret_protection_core as spc;
use std::arch::asm;
use std::hint::black_box;

static mut SEEN: [u8; 4096] = [0; 4096];

/// Copies the 4 KiB below the stack pointer of the function it is inlined into.
#[inline(always)]
fn look() {
    // SAFETY: reads stack that calls just used and writes the static, which one thread uses.
    unsafe {
        asm!("lea rsi, [rsp - 4096]", "mov rcx, 4096", "rep movsb",
            inout("rdi") (&raw mut SEEN).cast::<u8>() => _, out("rsi") _, out("rcx") _,
            options(nostack));
    }
}

/// How many of the words 1 to `words` of the key lie at any place of what `look` copied, and how
/// far below the caller the lowest and the highest of them.
fn seen(words: usize) -> String {
    let seen = unsafe { (&raw const SEEN).read() };
    let mut places = Vec::new();
    for word in 0..words {
        let mark = word_of(word).to_ne_bytes();
        places.extend(seen.windows(8).enumerate().filter(|(_, held)| **held == mark).map(|(at, _)| 4096 - at));
    }
    match (places.iter().min(), places.iter().max()) {
        (Some(near), Some(far)) => format!("{} words, {near} to {far} bytes below", places.len()),
        _ => "none".to_owned(),
    }
}

fn word_of(word: usize) -> u64 {
    0x4155_4431_3036_0001_u64.wrapping_mul(2 * word as u64 + 3)
}

#[inline(never)]
fn key<const N: usize>() -> [u64; N] {
    let mut key = [0; N];
    for (word, slot) in key.iter_mut().enumerate() {
        *slot = black_box(word_of(black_box(word)));
    }
    key
}

#[inline(never)]
fn used<const N: usize>(key: &[u64; N]) -> u64 {
    black_box(key).iter().fold(0, |sum, word| sum ^ word.rotate_left(7)) & 1
}

#[inline(never)]
fn captured<const N: usize>(held: &[u64; N]) -> String {
    let own = *held;
    let sum = spc::with_cleared_stack(move || used(&own));
    look();
    black_box(sum);
    seen(N)
}

#[inline(never)]
fn returned<const N: usize>() -> String {
    let given = spc::with_cleared_stack(key::<N>);
    look();
    black_box(&given);
    seen(N)
}

#[inline(never)]
fn returned_once<const N: usize>() -> String {
    let given = spc::with_cleared_stack_once(key::<N>);
    look();
    black_box(&given);
    seen(N)
}

/// The control: the same without a clearing, through a frame of its own.
#[inline(never)]
fn passed_on<const N: usize>() -> String {
    #[inline(never)]
    fn frame<const N: usize>() -> u64 {
        let mut copy = key::<N>();
        black_box(&mut copy);
        used(&copy)
    }
    let sum = frame::<N>();
    look();
    black_box(sum);
    seen(N)
}

/// One look in a process of its own, so that no caller ever held the value but the one that the
/// work gave it to.
fn one<const N: usize>(which: &str) {
    println!("{:>3} bytes, {which}: {}", N * 8, match which {
        "control" => passed_on::<N>(),
        "returned" => returned::<N>(),
        "returned-once" => returned_once::<N>(),
        _ => captured(&key::<N>()),
    });
}

fn main() {
    let which = std::env::args().nth(1).unwrap();
    match std::env::args().nth(2).unwrap().as_str() {
        "8" => one::<1>(&which),
        "16" => one::<2>(&which),
        "32" => one::<4>(&which),
        _ => one::<8>(&which),
    }
}
