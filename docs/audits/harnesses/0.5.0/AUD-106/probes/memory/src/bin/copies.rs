//! What a program that uses the crate finds below its own frame after work inside
//! `with_cleared_stack` that captures 4 KiB by value or returns 4 KiB: the guide promises no second
//! copy "in an optimized build". Run at each level of optimization a program may choose.
use secret_protection_core as spc;
use std::hint::black_box;

type Block = [u64; 512];
const CAPTURED: u64 = 0x4155_4431_3036_4341;
const RESULT: u64 = 0x4155_4431_3036_5245;
const LOCAL: u64 = 0x4155_4431_3036_4c4f;

#[inline(never)]
fn block(mark: u64) -> Block {
    [black_box(mark); 512]
}

/// How many words of the 140 KiB below this frame are the mark, given as its complement, so that
/// this look leaves no word of the mark itself.
#[inline(never)]
fn below(inverted: u64) -> usize {
    let here = 0_u64;
    let here = black_box(&raw const here) as usize & !7;
    (1..140 * 1024 / 8)
        .filter(|word| {
            // SAFETY: the clearing before wrote that deep; the main thread's stack is mapped there.
            unsafe { !std::ptr::read_volatile((here - word * 8) as *const u64) == black_box(inverted) }
        })
        .count()
}

#[inline(never)]
fn local(depth: u64) -> u64 {
    let mut words = block(LOCAL);
    black_box(&mut words);
    if depth > 0 { local(depth - 1) + (words[3] & 1) } else { words[5] & 1 }
}

#[inline(never)]
fn captures(clear: fn(Work) -> u64) -> usize {
    let held = block(CAPTURED);
    let sum = clear(Work(held));
    black_box(sum);
    below(!CAPTURED)
}

struct Work(Block);

fn main() {
    // The control: work alone leaves its locals, so the look finds what is there.
    local(3);
    println!("control, locals of work alone: {}", below(!LOCAL));
    let once = |name: &str, found: usize| println!("{name}: {found}");
    #[inline(never)]
    fn plain(work: Work) -> u64 {
        spc::with_cleared_stack(move || black_box(&work.0)[17])
    }
    #[inline(never)]
    fn steps(work: Work) -> u64 {
        spc::with_cleared_stack_steps::<spc::Step1K, 8192, _>(spc::CLEARED_STACK_BYTES, 0, move || black_box(&work.0)[17])
    }
    once("captures, with_cleared_stack", captures(plain));
    once("captures, steps of 1 KiB", captures(steps));
    let given = spc::with_cleared_stack(|| block(RESULT));
    let found = below(!RESULT);
    black_box(&given);
    once("a result, with_cleared_stack", found);
    let given = spc::with_cleared_stack_once(|| block(RESULT));
    let found = below(!RESULT);
    black_box(&given);
    once("a result, with_cleared_stack_once", found);
    let held = block(CAPTURED);
    let given = spc::with_cleared_stack(move || { let mut held = held; held[0] = 1; black_box(&held); block(RESULT) });
    let found = (below(!CAPTURED), below(!RESULT));
    black_box(&given);
    println!("both, called in main's own frame: {found:?}");
    spc::with_cleared_stack(|| black_box(local(6)));
    once("locals of the work", below(!LOCAL));
}
