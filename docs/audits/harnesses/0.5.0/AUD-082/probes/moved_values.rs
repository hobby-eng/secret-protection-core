//! SEC003: what `SecretVec::from_vec` leaves on the calling thread's stack. Linux only, synthetic marks.
//! Each line: the words of the mark found within 64 KiB below the caller after a control that leaves a copy,
//! after `from_vec`, and after `from_vec` inside `with_cleared_stack`. The control must find some; `from_vec`
//! above 0 in a release build is a copy of the values that stays on the stack.
use std::fs::File;
use std::hint::black_box;
use std::os::unix::fs::FileExt;

use secret_protection_core::{SecretVec, clear_stack, with_cleared_stack};
use zeroize::Zeroize;

const NOT_MARK: u64 = !0x5350_435f_4d4f_5645;

struct Value<const N: usize>([u64; N]);

impl<const N: usize> Zeroize for Value<N> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// Four values of the mark, written straight to the heap.
#[inline(never)]
fn values<const N: usize>() -> Vec<Value<N>> {
    let mut values: Vec<Value<N>> = Vec::with_capacity(4);
    for _ in 0..4 {
        values.push(Value([0; N]));
    }
    for word in values.iter_mut().flat_map(|value| &mut value.0) {
        *word = !black_box(NOT_MARK);
    }
    values
}

/// Runs `work` 8 KiB below the caller, so that the search's own frames do not write over what it leaves.
#[inline(never)]
fn below<A, R>(work: fn(A) -> R, argument: A) -> R {
    let mut pad = [0_u8; 8192];
    black_box(&mut pad);
    let result = black_box(work)(argument);
    black_box(&mut pad);
    result
}

#[inline(never)]
fn control<const N: usize>(values: Vec<Value<N>>) -> SecretVec<Value<N>> {
    let mut copy = Value(black_box(&values)[1].0);
    black_box(&mut copy);
    drop(zeroize::Zeroizing::new(values));
    SecretVec::with_capacity(1)
}

#[inline(never)]
fn moved<const N: usize>(values: Vec<Value<N>>) -> SecretVec<Value<N>> {
    SecretVec::from_vec(values)
}

#[inline(never)]
fn moved_and_cleared<const N: usize>(values: Vec<Value<N>>) -> SecretVec<Value<N>> {
    with_cleared_stack(|| SecretVec::from_vec(values))
}

fn marks(memory: &File, room: &mut [u8]) -> usize {
    let here = 0_u64;
    let here = black_box(&raw const here) as usize & !7;
    memory.read_exact_at(room, (here - room.len()) as u64).unwrap();
    room.chunks_exact(8)
        .filter(|word| !u64::from_ne_bytes((*word).try_into().unwrap()) == NOT_MARK)
        .count()
}

fn check<const N: usize>(memory: &File, room: &mut [u8]) {
    let mut found = [0; 3];
    for (found, work) in found
        .iter_mut()
        .zip([control::<N> as fn(_) -> _, moved::<N>, moved_and_cleared::<N>])
    {
        let values = values::<N>();
        clear_stack();
        assert_eq!(marks(memory, room), 0, "the mark was there before");
        let kept = below(work, values);
        *found = marks(memory, room);
        drop(kept);
        clear_stack();
    }
    println!(
        "values of {} bytes: control {}, from_vec {}, from_vec cleared {}",
        N * 8,
        found[0],
        found[1],
        found[2]
    );
}

fn main() {
    let memory = File::open("/proc/self/mem").unwrap();
    let mut room = vec![0_u8; 64 << 10];
    check::<1>(&memory, &mut room);
    check::<4>(&memory, &mut room);
    check::<8>(&memory, &mut room);
    check::<32>(&memory, &mut room);
    check::<128>(&memory, &mut room);
}
