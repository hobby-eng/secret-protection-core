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
        buffer.fill(0);
        found
    })
}
/// The complement in every word: the mark itself is only ever computed here.
#[inline(never)]
fn words<const N: usize>(complement: u64) -> [u64; N] { [!black_box(complement); N] }
#[inline(never)]
fn captured<const N: usize>(complement: u64) -> usize {
    let secret = words::<N>(complement);
    let out = with_cleared_stack(move || black_box(&secret)[N / 2] ^ 1);
    black_box(out);
    below(complement)
}
#[inline(never)]
fn returned<const N: usize>(complement: u64) -> usize {
    let secret = with_cleared_stack(|| words::<N>(complement));
    let found = below(complement);
    black_box(&secret);
    found
}
#[inline(never)]
fn both<const N: usize>(complement: u64) -> usize {
    let secret = words::<N>(complement);
    let secret = with_cleared_stack(move || { let mut s = black_box(secret); s[0] = 0; s });
    let found = below(complement);
    black_box(&secret);
    found
}
#[inline(never)]
fn uncleared<const N: usize>(complement: u64) -> usize {
    #[inline(never)] fn work<const N: usize>(c: u64) -> u64 { let s = words::<N>(c); black_box(&s)[N / 2] ^ 1 }
    black_box(work::<N>(complement));
    below(complement)
}
fn main() {
    std::thread::Builder::new().stack_size(8 << 20).spawn(|| {
        VIEW.set(Some((std::fs::File::open("/proc/self/mem").unwrap(), vec![0; 1 << 20])));
        below(0x1111); // the reader's own frames, once
        let c = 0x1d8f_33aa_5521_90c7u64;
        println!("  uncleared {:?}  captured {:?}  returned {:?}  both {:?}",
            [uncleared::<4>(c ^ 1), uncleared::<64>(c ^ 2), uncleared::<512>(c ^ 3)],
            [captured::<4>(c ^ 4), captured::<64>(c ^ 5), captured::<512>(c ^ 6), captured::<2048>(c ^ 7)],
            [returned::<4>(c ^ 8), returned::<64>(c ^ 9), returned::<512>(c ^ 10), returned::<2048>(c ^ 11)],
            [both::<4>(c ^ 12), both::<64>(c ^ 13), both::<512>(c ^ 14), both::<2048>(c ^ 15)]);
    }).unwrap().join().unwrap();
}
