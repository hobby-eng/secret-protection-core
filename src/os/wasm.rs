//! WebAssembly: where the stack ends, which the linker names. rustc's targets put the stack first in
//! linear memory, below the program's data, growing down from `__stack_high` to `__stack_low`.

#![allow(
    unsafe_code,
    reason = "the linker's symbol is reached as an extern static (RUST-07: the os modules only)"
)]

unsafe extern "C" {
    /// The lowest and the highest address of the main stack, which wasm-ld defines; only their
    /// addresses are taken.
    static __stack_low: u8;
    static __stack_high: u8;
}

/// The lowest address of the main stack, where `here` lies in it. A thread whose stack lies
/// elsewhere, as threads that share memory have theirs in the heap with no guard below, gets
/// `here` itself, so a clearing there writes nothing. The symbols' addresses are taken as integers,
/// with no unsafe block, as nothing is read through them: in rustc's layout `__stack_low` is 0.
pub(crate) fn stack_end(here: usize, _step: usize) -> Option<super::StackEnd> {
    let main = ((&raw const __stack_low) as usize)..((&raw const __stack_high) as usize);
    Some(super::StackEnd::at(if main.contains(&here) {
        main.start
    } else {
        here
    }))
}
