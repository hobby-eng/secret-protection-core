//! [`clear_registers`]: the registers a call may change, zeroed, so that a value the work left in
//! one is not saved on the stack after a clearing, as a variadic C function saves every argument
//! register at its start, a signal saves them all, and macOS's binder of a library call its
//! vector registers.
#![allow(
    unsafe_code,
    reason = "only an instruction reaches a register (RUST-07: the os modules only)"
)]

/// Zeroes the general-purpose and vector registers that the C calling convention lets a call
/// change. Those a callee must keep hold its caller's values again when the work returns, so only
/// a caller's own secret can be there. A no-op on other architectures and under Miri.
#[inline(always)]
pub(crate) fn clear_registers() {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    x86_64();
    #[cfg(all(target_arch = "x86", not(miri)))]
    x86();
    #[cfg(all(target_arch = "aarch64", not(miri)))]
    aarch64();
}

/// x86-64: the upper halves of the vector registers first, where the processor has them, then
/// the rest. Windows keeps xmm6 to xmm15, rsi and rdi across a call, which the System V
/// convention of the other systems lets a call change.
#[cfg(all(target_arch = "x86_64", not(miri)))]
#[inline(always)]
fn x86_64() {
    use std::arch::asm;
    if std::arch::is_x86_feature_detected!("avx") {
        // SAFETY: only zeroes registers the C convention lets a call change, as declared.
        unsafe { asm!("vzeroupper", clobber_abi("C"), options(nostack, nomem)) };
    }
    // SAFETY: as above; xorps needs SSE, which every x86-64 processor has.
    unsafe {
        asm!(
            "xor eax, eax",
            "xor ecx, ecx",
            "xor edx, edx",
            "xor r8d, r8d",
            "xor r9d, r9d",
            "xor r10d, r10d",
            "xor r11d, r11d",
            "xorps xmm0, xmm0",
            "xorps xmm1, xmm1",
            "xorps xmm2, xmm2",
            "xorps xmm3, xmm3",
            "xorps xmm4, xmm4",
            "xorps xmm5, xmm5",
            clobber_abi("C"),
            options(nostack, nomem),
        );
    }
    #[cfg(not(windows))]
    // SAFETY: as above; System V lets a call change these too.
    unsafe {
        asm!(
            "xor esi, esi",
            "xor edi, edi",
            "xorps xmm6, xmm6",
            "xorps xmm7, xmm7",
            "xorps xmm8, xmm8",
            "xorps xmm9, xmm9",
            "xorps xmm10, xmm10",
            "xorps xmm11, xmm11",
            "xorps xmm12, xmm12",
            "xorps xmm13, xmm13",
            "xorps xmm14, xmm14",
            "xorps xmm15, xmm15",
            clobber_abi("C"),
            options(nostack, nomem),
        );
    }
}

/// 32-bit x86: eax, ecx and edx, and the vector registers, where the processor has SSE.
#[cfg(all(target_arch = "x86", not(miri)))]
#[inline(always)]
fn x86() {
    use std::arch::asm;
    // SAFETY: only zeroes registers the C convention lets a call change, as declared.
    unsafe {
        asm!(
            "xor eax, eax",
            "xor ecx, ecx",
            "xor edx, edx",
            clobber_abi("C"),
            options(nostack, nomem),
        );
    }
    if std::arch::is_x86_feature_detected!("sse") {
        // SAFETY: as above; the processor has SSE.
        unsafe {
            asm!(
                "xorps xmm0, xmm0",
                "xorps xmm1, xmm1",
                "xorps xmm2, xmm2",
                "xorps xmm3, xmm3",
                "xorps xmm4, xmm4",
                "xorps xmm5, xmm5",
                "xorps xmm6, xmm6",
                "xorps xmm7, xmm7",
                clobber_abi("C"),
                options(nostack, nomem),
            );
        }
    }
}

/// AArch64: x0 to x17 and every vector register whole; x18 is the platform's on Apple's systems
/// and Windows, and stays. The low halves of v8 to v15, which a callee keeps, are saved and put
/// back by the compiler around the instruction, as declared.
#[cfg(all(target_arch = "aarch64", not(miri)))]
#[inline(always)]
fn aarch64() {
    use std::arch::asm;
    // SAFETY: only zeroes registers declared changed: the C convention's and v8 to v15.
    unsafe {
        asm!(
            "mov x0, xzr", "mov x1, xzr", "mov x2, xzr", "mov x3, xzr",
            "mov x4, xzr", "mov x5, xzr", "mov x6, xzr", "mov x7, xzr",
            "mov x8, xzr", "mov x9, xzr", "mov x10, xzr", "mov x11, xzr",
            "mov x12, xzr", "mov x13, xzr", "mov x14, xzr", "mov x15, xzr",
            "mov x16, xzr", "mov x17, xzr",
            "movi v0.16b, #0", "movi v1.16b, #0", "movi v2.16b, #0", "movi v3.16b, #0",
            "movi v4.16b, #0", "movi v5.16b, #0", "movi v6.16b, #0", "movi v7.16b, #0",
            "movi v8.16b, #0", "movi v9.16b, #0", "movi v10.16b, #0", "movi v11.16b, #0",
            "movi v12.16b, #0", "movi v13.16b, #0", "movi v14.16b, #0", "movi v15.16b, #0",
            "movi v16.16b, #0", "movi v17.16b, #0", "movi v18.16b, #0", "movi v19.16b, #0",
            "movi v20.16b, #0", "movi v21.16b, #0", "movi v22.16b, #0", "movi v23.16b, #0",
            "movi v24.16b, #0", "movi v25.16b, #0", "movi v26.16b, #0", "movi v27.16b, #0",
            "movi v28.16b, #0", "movi v29.16b, #0", "movi v30.16b, #0", "movi v31.16b, #0",
            out("v8") _, out("v9") _, out("v10") _, out("v11") _,
            out("v12") _, out("v13") _, out("v14") _, out("v15") _,
            clobber_abi("C"),
            options(nostack, nomem, preserves_flags),
        );
    }
}

#[cfg(all(test, target_arch = "x86_64", not(miri)))]
mod tests {
    use std::arch::asm;
    use std::hint::black_box;

    /// "SPC_RGS!", which nothing else holds.
    const MARK: u64 = 0x5350_435f_5247_5321;

    /// Work that leaves its word in a vector register and a general-purpose one, as a `memcpy` of
    /// a key leaves its last bytes in the vector registers it moved them through.
    #[inline(never)]
    fn work(mark: u64) -> u64 {
        // SAFETY: writes two registers a call may change, declared so.
        unsafe {
            asm!(
                "movq xmm4, {m}",
                "mov r10, {m}",
                m = in(reg) black_box(mark),
                out("xmm4") _,
                out("r10") _,
                options(nostack, nomem, preserves_flags),
            );
        }
        !mark
    }

    /// After a clearing no register a call may change holds what the work left there, which a
    /// variadic call or a signal would save on the stack below the clearing.
    #[test]
    fn no_register_a_call_may_change_holds_the_work_after_a_clearing() {
        let result = crate::with_cleared_stack(|| work(MARK));
        let mut saved = [0u64; 9 + 2 * 16];
        // SAFETY: stores the registers, as they are, into the array, which lives for the call.
        unsafe {
            asm!(
                "mov [{s}], rax",
                "mov [{s} + 8], rcx",
                "mov [{s} + 16], rdx",
                "mov [{s} + 24], rsi",
                "mov [{s} + 32], rdi",
                "mov [{s} + 40], r8",
                "mov [{s} + 48], r9",
                "mov [{s} + 56], r10",
                "mov [{s} + 64], r11",
                "movdqu [{s} + 72], xmm0",
                "movdqu [{s} + 88], xmm1",
                "movdqu [{s} + 104], xmm2",
                "movdqu [{s} + 120], xmm3",
                "movdqu [{s} + 136], xmm4",
                "movdqu [{s} + 152], xmm5",
                "movdqu [{s} + 168], xmm6",
                "movdqu [{s} + 184], xmm7",
                "movdqu [{s} + 200], xmm8",
                "movdqu [{s} + 216], xmm9",
                "movdqu [{s} + 232], xmm10",
                "movdqu [{s} + 248], xmm11",
                "movdqu [{s} + 264], xmm12",
                "movdqu [{s} + 280], xmm13",
                "movdqu [{s} + 296], xmm14",
                "movdqu [{s} + 312], xmm15",
                s = in(reg) saved.as_mut_ptr(),
                options(nostack, preserves_flags),
            );
        }
        assert_eq!(result, !MARK);
        assert!(!saved.contains(&MARK), "{saved:x?}");
    }
}

#[cfg(all(test, target_arch = "aarch64", not(miri)))]
mod tests {
    use std::arch::asm;
    use std::hint::black_box;

    /// "SPC_RGS!", which nothing else holds.
    const MARK: u64 = 0x5350_435f_5247_5321;

    /// Work that leaves its word in a vector register and a general-purpose one.
    #[inline(never)]
    fn work(mark: u64) -> u64 {
        // SAFETY: writes two registers a call may change, declared so.
        unsafe {
            asm!(
                "fmov d4, {m}",
                "mov x10, {m}",
                m = in(reg) black_box(mark),
                out("v4") _,
                out("x10") _,
                options(nostack, nomem, preserves_flags),
            );
        }
        !mark
    }

    /// After a clearing no register a call may change holds what the work left there.
    #[test]
    fn no_register_a_call_may_change_holds_the_work_after_a_clearing() {
        let result = crate::with_cleared_stack(|| work(MARK));
        let mut saved = [0u64; 18 + 2 * 32];
        // SAFETY: stores the registers, as they are, into the array, which lives for the call;
        // x18, the platform's on Apple's systems, is left out, and x9 holds the array's address.
        unsafe {
            asm!(
                "stp x0, x1, [x9]",
                "stp x2, x3, [x9, #16]",
                "stp x4, x5, [x9, #32]",
                "stp x6, x7, [x9, #48]",
                "str x8, [x9, #64]",
                "stp x10, x11, [x9, #80]",
                "stp x12, x13, [x9, #96]",
                "stp x14, x15, [x9, #112]",
                "stp x16, x17, [x9, #128]",
                "add x9, x9, #144",
                "stp q0, q1, [x9]",
                "stp q2, q3, [x9, #32]",
                "stp q4, q5, [x9, #64]",
                "stp q6, q7, [x9, #96]",
                "stp q8, q9, [x9, #128]",
                "stp q10, q11, [x9, #160]",
                "stp q12, q13, [x9, #192]",
                "stp q14, q15, [x9, #224]",
                "stp q16, q17, [x9, #256]",
                "stp q18, q19, [x9, #288]",
                "stp q20, q21, [x9, #320]",
                "stp q22, q23, [x9, #352]",
                "stp q24, q25, [x9, #384]",
                "stp q26, q27, [x9, #416]",
                "stp q28, q29, [x9, #448]",
                "stp q30, q31, [x9, #480]",
                inout("x9") saved.as_mut_ptr() => _,
                options(nostack, preserves_flags),
            );
        }
        assert_eq!(result, !MARK);
        assert!(!saved.contains(&MARK), "{saved:x?}");
    }
}
