// The crate's own stack.rs and registers.rs, with a copy of Slot and a floor 1 MiB below, built at
// each optimization level: does a copy of what the work captured or returned stay below the caller?
#![allow(dead_code, unused, unsafe_code)]
#[path = "stack_under_test.rs"] mod stack;
#[path = "registers_under_test.rs"] mod registers;
mod os {
    pub(crate) use crate::registers::clear_registers;
    include!("slot_copy.rs");
    pub(crate) struct StackEnd { pub(crate) end: usize, pub(crate) reached: usize }
    pub(crate) fn stack_end(here: usize, _step: usize) -> Option<StackEnd> { Some(StackEnd { end: here - (1 << 20), reached: 0 }) }
    pub(crate) fn run_on_stack<R>(_: usize, _: crate::stack::StackProperties, _: impl FnOnce(crate::stack::StackProperties) -> R) -> Result<(R, crate::stack::StackProperties), crate::stack::StackError> { Err(crate::stack::StackError::Unsupported) }
    pub(crate) struct StackThread<R>(std::convert::Infallible, std::marker::PhantomData<R>);
    impl<R> StackThread<R> {
        pub(crate) fn properties(&self) -> crate::stack::StackProperties { match self.0 {} }
        pub(crate) fn is_finished(&self) -> bool { match self.0 {} }
        pub(crate) fn join(self) -> std::thread::Result<R> { match self.0 {} }
    }
    pub(crate) fn spawn_on_stack<R>(_: usize, _: crate::stack::StackProperties, _: impl FnOnce(crate::stack::StackProperties) -> R) -> Result<StackThread<R>, crate::stack::StackError> { Err(crate::stack::StackError::Unsupported) }
}
pub use stack::*;
use std::hint::black_box;
use std::os::unix::fs::FileExt;
thread_local! { static VIEW: std::cell::RefCell<Option<(std::fs::File, Vec<u8>)>> = const { std::cell::RefCell::new(None) }; }
/// How many words below this frame hold the mark that goes in as its complement.
#[inline(never)]
fn below(complement: u64) -> usize {
    let here = 0u64;
    let here = black_box(&raw const here) as usize;
    VIEW.with_borrow_mut(|view| {
        let (memory, buffer) = view.as_mut().unwrap();
        let start = (here - buffer.len()) as u64;
        memory.read_exact_at(buffer, start).unwrap();
        let mark = (!black_box(complement)).to_le_bytes();
        let found = buffer.chunks_exact(8).filter(|word| **word == mark).count();
        if std::env::var_os("WHERE").is_some() { let size = buffer.len(); for (at, word) in buffer.chunks_exact(8).enumerate() { if word == mark { eprintln!("    {} bytes below the reader's frame", size - at * 8); } } }
        buffer.fill(0);
        found
    })
}
/// The complement in every word: the mark itself is only ever computed here.
#[inline(never)]
fn words<const N: usize>(complement: u64) -> [u64; N] { [!black_box(complement); N] }

/// Captured by move, not used after the call.
#[inline(never)]
fn moved<const N: usize>(complement: u64) -> usize {
    let secret = words::<N>(complement);
    let out = with_cleared_stack(move || black_box(&secret)[N - 1] ^ 1);
    black_box(out);
    below(complement)
}
/// Captured by move and used by the caller after the call.
#[inline(never)]
fn moved_and_kept<const N: usize>(complement: u64) -> usize {
    let secret = words::<N>(complement);
    let out = with_cleared_stack(move || black_box(&secret)[N - 1] ^ 1);
    let found = below(complement);
    black_box((out, secret));
    found
}
/// Captured by reference, used after the call.
#[inline(never)]
fn by_reference<const N: usize>(complement: u64) -> usize {
    let secret = words::<N>(complement);
    let out = with_cleared_stack(|| black_box(&secret)[N - 1] ^ 1);
    black_box(out);
    let found = below(complement);
    black_box(&secret);
    found
}
/// Returned alone.
#[inline(never)]
fn given<const N: usize>(complement: u64) -> usize {
    let secret = with_cleared_stack(|| words::<N>(complement));
    let found = below(complement);
    black_box(&secret);
    found
}
/// A single number, as a function's own argument would be, captured by move and not used after.
#[inline(never)]
fn number(complement: u64) -> usize {
    let secret = !black_box(complement);
    let out = with_cleared_stack(move || black_box(secret) ^ 1);
    black_box(out);
    below(complement)
}
fn main() {
    std::thread::Builder::new().stack_size(8 << 20).spawn(|| {
        VIEW.set(Some((std::fs::File::open("/proc/self/mem").unwrap(), vec![0; 1 << 20])));
        below(0x1111);
        let c = 0x1d8f_33aa_5521_90c7u64;
        println!("  moved {:?}  moved and kept {:?}  by reference {:?}  given {:?}  number {}",
            [moved::<1>(c ^ 1), moved::<2>(c ^ 2), moved::<3>(c ^ 3), moved::<4>(c ^ 4)],
            [moved_and_kept::<1>(c ^ 5), moved_and_kept::<2>(c ^ 6), moved_and_kept::<3>(c ^ 7), moved_and_kept::<4>(c ^ 8)],
            [by_reference::<1>(c ^ 9), by_reference::<2>(c ^ 10), by_reference::<3>(c ^ 11), by_reference::<4>(c ^ 12)],
            [given::<1>(c ^ 13), given::<2>(c ^ 14), given::<3>(c ^ 15), given::<4>(c ^ 16)], number(c ^ 17));
    }).unwrap().join().unwrap();
}
