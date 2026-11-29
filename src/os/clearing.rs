//! The stack's clearing on x86-64, 32-bit x86 and AArch64: a function of machine code that keeps
//! no frame writes zeros from just below its caller's frame down to an end, one word after
//! another, so no byte between is left unwritten, the frame that planned the clearing included.
//! A compiled frame leaves slots it never writes, such as the 8 bytes that Apple's AArch64 stack
//! probe only reads, which a clearing made of frames would keep. Elsewhere, and under Miri, which
//! runs no machine code, `crate::stack` clears in frames.
#![allow(
    unsafe_code,
    reason = "the zeros are written by machine code below the stack pointer"
)]

/// Overwrites up to `bytes` of the calling thread's stack below the caller's frame, in whole steps
/// of `STEP_BYTES` and no lower than `END_MARGIN_BYTES` above the stack's end where the system
/// names it, and returns how many it overwrote; `None` where this build clears in frames.
#[cfg(all(
    not(miri),
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
#[inline(always)]
pub(crate) fn clear_below_caller(bytes: usize) -> Option<usize> {
    let (end, cleared) = plan(bytes);
    // SAFETY: the plan's end lies on this thread's stack, at least the margin above its end where
    // the system names it, or writes nothing; between it and this frame lie only frames that have
    // returned, the plan's own among them.
    unsafe { direct::zero_below_caller(end) };
    Some(cleared)
}

#[cfg(not(all(
    not(miri),
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
)))]
#[inline(always)]
pub(crate) const fn clear_below_caller(_bytes: usize) -> Option<usize> {
    None
}

/// Where a clearing of `bytes` below the caller ends, aligned to 16 bytes, and how many bytes it
/// overwrites: whole steps, as many as fit above the floor; an end that writes nothing where not
/// one step fits.
#[cfg(all(
    not(miri),
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
#[inline(never)]
fn plan(bytes: usize) -> (usize, usize) {
    use crate::stack::{END_MARGIN_BYTES, STEP_BYTES};
    let here = 0_u8;
    let here = std::hint::black_box(&raw const here) as usize;
    let floor = super::stack_end(here).map_or(0, |end| end.saturating_add(END_MARGIN_BYTES));
    let steps = (bytes / STEP_BYTES).min(here.saturating_sub(floor) / STEP_BYTES);
    if steps == 0 {
        return (usize::MAX, 0);
    }
    let cleared = steps * STEP_BYTES;
    ((here - cleared) & !15, cleared)
}

#[cfg(all(
    not(miri),
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
))]
mod direct {
    /// Writes zeros from the word below the caller's frame down to `end`, top down so that each
    /// page is reached in order, as a guard page that commits the next one needs; an `end` at or
    /// above the caller's frame writes nothing. Rust lets machine code use the stack below its
    /// pointer, which keeps no data of the caller's across a call.
    ///
    /// # Safety
    ///
    /// `end` is aligned to 16 bytes and lies on the calling thread's stack, above its guard and
    /// what the system keeps there, and nothing between it and the caller's frame is in use.
    #[cfg(target_arch = "x86_64")]
    #[unsafe(naked)]
    pub(super) unsafe extern "sysv64" fn zero_below_caller(end: usize) {
        // rsp points at the return address.
        core::arch::naked_asm!(
            "mov rax, rsp",
            "2:",
            "cmp rax, rdi",
            "jbe 3f",
            "sub rax, 8",
            "mov qword ptr [rax], 0",
            "jmp 2b",
            "3:",
            "ret",
        )
    }

    /// As on x86-64, with `end` passed on the stack above the return address.
    ///
    /// # Safety
    ///
    /// As on x86-64.
    #[cfg(target_arch = "x86")]
    #[unsafe(naked)]
    pub(super) unsafe extern "C" fn zero_below_caller(end: usize) {
        core::arch::naked_asm!(
            "mov ecx, dword ptr [esp + 4]",
            "mov eax, esp",
            "2:",
            "cmp eax, ecx",
            "jbe 3f",
            "sub eax, 4",
            "mov dword ptr [eax], 0",
            "jmp 2b",
            "3:",
            "ret",
        )
    }

    /// As on x86-64; the return address is in a register, so every word below the stack
    /// pointer is free.
    ///
    /// # Safety
    ///
    /// As on x86-64.
    #[cfg(target_arch = "aarch64")]
    #[unsafe(naked)]
    pub(super) unsafe extern "C" fn zero_below_caller(end: usize) {
        core::arch::naked_asm!(
            "mov x9, sp",
            "2:",
            "cmp x9, x0",
            "b.ls 3f",
            "str xzr, [x9, #-8]!",
            "b 2b",
            "3:",
            "ret",
        )
    }
}
