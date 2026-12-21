//! [`clear_registers`]: the registers a call may change, zeroed, so that a value the work left in
//! one is not saved on the stack after a clearing, as a variadic C function saves every argument
//! register at its start, a signal saves them all, and macOS's binder of a library call its
//! vector registers.
#![allow(
    unsafe_code,
    reason = "only an instruction reaches a register (RUST-07: the os modules only)"
)]

/// Zeroes the general-purpose, vector, mask and x87 registers that the C calling convention lets
/// a call change, those the processor has, but AArch64's x18, which stays. Those a callee must
/// keep hold its caller's values again when the work returns, so only a caller's own secret can
/// be there. A no-op on other architectures and under Miri.
#[inline(always)]
pub(crate) fn clear_registers() {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    x86_64();
    #[cfg(all(target_arch = "x86", not(miri)))]
    x86();
    #[cfg(all(any(target_arch = "x86_64", target_arch = "x86"), not(miri)))]
    x86_extensions();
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
        // SAFETY: zeroes the upper halves of ymm0 to ymm15, which no convention keeps.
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

/// 32-bit x86: eax, ecx and edx, and the vector registers, where the processor has SSE, their
/// upper halves first, where it has AVX.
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
    if std::arch::is_x86_feature_detected!("avx") {
        // SAFETY: zeroes the upper halves of ymm0 to ymm7, which the convention lets a call change.
        unsafe { asm!("vzeroupper", clobber_abi("C"), options(nostack, nomem)) };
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

/// x86 and x86-64: where the processor has AVX-512, its mask registers and, in 64-bit mode, zmm16
/// to zmm31, which `vzeroupper` leaves, as an EVEX `memcpy` of glibc fills them; then the eight
/// x87 registers, the MMX ones too, which keep their last values after a pop and which a signal
/// saves: a load of a zero into each and a pop of each leave the stack empty, as it was, and its
/// control word as the program set it. Intel's AMX tiles are left as they are.
#[cfg(all(any(target_arch = "x86_64", target_arch = "x86"), not(miri)))]
#[inline(always)]
fn x86_extensions() {
    use std::arch::asm;
    if std::arch::is_x86_feature_detected!("avx512f") {
        // SAFETY: zeroes the mask registers, which every convention lets a call change.
        unsafe {
            asm!(
                "kxorw k0, k0, k0",
                "kxorw k1, k1, k1",
                "kxorw k2, k2, k2",
                "kxorw k3, k3, k3",
                "kxorw k4, k4, k4",
                "kxorw k5, k5, k5",
                "kxorw k6, k6, k6",
                "kxorw k7, k7, k7",
                clobber_abi("C"),
                options(nostack, nomem),
            );
        }
        #[cfg(target_arch = "x86_64")]
        // SAFETY: zeroes zmm16 to zmm31 whole, which every convention lets a call change.
        unsafe {
            asm!(
                "vpxord zmm16, zmm16, zmm16",
                "vpxord zmm17, zmm17, zmm17",
                "vpxord zmm18, zmm18, zmm18",
                "vpxord zmm19, zmm19, zmm19",
                "vpxord zmm20, zmm20, zmm20",
                "vpxord zmm21, zmm21, zmm21",
                "vpxord zmm22, zmm22, zmm22",
                "vpxord zmm23, zmm23, zmm23",
                "vpxord zmm24, zmm24, zmm24",
                "vpxord zmm25, zmm25, zmm25",
                "vpxord zmm26, zmm26, zmm26",
                "vpxord zmm27, zmm27, zmm27",
                "vpxord zmm28, zmm28, zmm28",
                "vpxord zmm29, zmm29, zmm29",
                "vpxord zmm30, zmm30, zmm30",
                "vpxord zmm31, zmm31, zmm31",
                clobber_abi("C"),
                options(nostack, nomem),
            );
        }
    }
    // SAFETY: the x87 stack is empty here, as every x87 register is declared changed, and the
    // eight loads and pops leave it so.
    unsafe {
        asm!(
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fstp st(0)",
            "fstp st(0)",
            "fstp st(0)",
            "fstp st(0)",
            "fstp st(0)",
            "fstp st(0)",
            "fstp st(0)",
            "fstp st(0)",
            clobber_abi("C"),
            options(nostack, nomem),
        );
    }
}

/// AArch64: x0 to x17 and every vector register whole, the bits of a scalable one past 128 too,
/// which a write of its low 128 zeroes; x18 stays on every system: it is the platform's on Apple's
/// systems, Windows and Android, and holds a shadow call stack where a program has one, while on
/// Linux a call may change it, so a value the work left there stays too. The low halves of v8 to
/// v15, which a callee keeps, are saved and put back by the compiler around the instruction, as
/// declared. Where the processor has SVE, its predicate registers too; the state of SME's
/// streaming mode is left as it is.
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
    if std::arch::is_aarch64_feature_detected!("sve") {
        // SAFETY: the processor has SVE.
        unsafe { sve_predicates() };
    }
}

/// Zeroes p0 to p15: a predicate of a search, as SVE's `strlen` makes, marks where a byte of the
/// data matched. The first-fault register, which LLVM keeps for itself, marks only how far a load
/// reached, and stays.
#[cfg(all(target_arch = "aarch64", not(miri)))]
#[target_feature(enable = "sve")]
unsafe fn sve_predicates() {
    use std::arch::asm;
    // SAFETY: only writes the predicate registers, which the C convention lets a call change,
    // declared one by one.
    unsafe {
        asm!(
            "pfalse p0.b",
            "pfalse p1.b",
            "pfalse p2.b",
            "pfalse p3.b",
            "pfalse p4.b",
            "pfalse p5.b",
            "pfalse p6.b",
            "pfalse p7.b",
            "pfalse p8.b",
            "pfalse p9.b",
            "pfalse p10.b",
            "pfalse p11.b",
            "pfalse p12.b",
            "pfalse p13.b",
            "pfalse p14.b",
            "pfalse p15.b",
            out("p0") _, out("p1") _, out("p2") _, out("p3") _,
            out("p4") _, out("p5") _, out("p6") _, out("p7") _,
            out("p8") _, out("p9") _, out("p10") _, out("p11") _,
            out("p12") _, out("p13") _, out("p14") _, out("p15") _,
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
        let (raw, before) = capture(false);
        assert_eq!(raw, !MARK);
        assert_eq!(before[7], MARK, "{before:x?}");
        assert_eq!(before[17], MARK, "{before:x?}");
        let (result, saved) = capture(true);
        assert_eq!(result, !MARK);
        assert!(!saved.contains(&MARK), "{saved:x?}");
    }

    /// Use the same capture site for the control and the clearing. Initialize the
    /// destination first so zeroing the array cannot clobber the registers under test.
    #[inline(never)]
    fn capture(clear: bool) -> (u64, [u64; 9 + 2 * 16]) {
        let mut saved = [0u64; 9 + 2 * 16];
        let ptr = saved.as_mut_ptr();
        let result = if clear {
            crate::with_cleared_stack(|| work(MARK))
        } else {
            work(MARK)
        };
        // SAFETY: stores the registers, as they are, into the array, which lives for the call.
        unsafe {
            asm!(
                "mov [r12], rax",
                "mov [r12 + 8], rcx",
                "mov [r12 + 16], rdx",
                "mov [r12 + 24], rsi",
                "mov [r12 + 32], rdi",
                "mov [r12 + 40], r8",
                "mov [r12 + 48], r9",
                "mov [r12 + 56], r10",
                "mov [r12 + 64], r11",
                "movdqu [r12 + 72], xmm0",
                "movdqu [r12 + 88], xmm1",
                "movdqu [r12 + 104], xmm2",
                "movdqu [r12 + 120], xmm3",
                "movdqu [r12 + 136], xmm4",
                "movdqu [r12 + 152], xmm5",
                "movdqu [r12 + 168], xmm6",
                "movdqu [r12 + 184], xmm7",
                "movdqu [r12 + 200], xmm8",
                "movdqu [r12 + 216], xmm9",
                "movdqu [r12 + 232], xmm10",
                "movdqu [r12 + 248], xmm11",
                "movdqu [r12 + 264], xmm12",
                "movdqu [r12 + 280], xmm13",
                "movdqu [r12 + 296], xmm14",
                "movdqu [r12 + 312], xmm15",
                in("r12") ptr,
                options(nostack, preserves_flags),
            );
        }
        (result, saved)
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
        let (raw, before) = capture(false);
        assert_eq!(raw, !MARK);
        assert_eq!(before[10], MARK, "{before:x?}");
        assert_eq!(before[26], MARK, "{before:x?}");
        let (result, saved) = capture(true);
        assert_eq!(result, !MARK);
        assert!(!saved.contains(&MARK), "{saved:x?}");
    }

    /// Use the same capture site for the control and the clearing. Initialize the
    /// destination first so zeroing the array cannot clobber the registers under test.
    #[inline(never)]
    fn capture(clear: bool) -> (u64, [u64; 18 + 2 * 32]) {
        let mut saved = [0u64; 18 + 2 * 32];
        let ptr = saved.as_mut_ptr();
        let result = if clear {
            crate::with_cleared_stack(|| work(MARK))
        } else {
            work(MARK)
        };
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
                inout("x9") ptr => _,
                options(nostack, preserves_flags),
            );
        }
        (result, saved)
    }

    /// Sets the first seven elements of p3, a pattern nothing else makes there.
    #[target_feature(enable = "sve")]
    fn leave_in_a_predicate() {
        // SAFETY: writes p3, declared changed.
        unsafe { asm!("ptrue p3.b, vl7", out("p3") _, options(nostack, nomem, preserves_flags)) };
    }

    /// The first two bytes of p3, the 16 elements of a 128-bit vector.
    #[target_feature(enable = "sve")]
    fn predicate() -> [u8; 2] {
        // The largest vector, 2048 bits, makes a predicate of 32 bytes.
        let mut whole = [0u8; 32];
        // SAFETY: stores p3 into the array, which lives for the call and is as long as any.
        unsafe {
            asm!(
                "str p3, [{w}]",
                w = in(reg) whole.as_mut_ptr(),
                options(nostack, preserves_flags),
            );
        }
        [whole[0], whole[1]]
    }

    /// Where the processor has SVE, the predicate registers are cleared too.
    #[test]
    fn no_predicate_holds_the_work_after_a_clearing() {
        if !std::arch::is_aarch64_feature_detected!("sve") {
            #[expect(clippy::print_stderr, reason = "a case that cannot run says so")]
            {
                eprintln!("skipped: the processor has no SVE");
            }
            return;
        }
        // SAFETY: the processor has SVE.
        unsafe { leave_in_a_predicate() };
        // SAFETY: as above.
        assert_eq!(unsafe { predicate() }, [0x7f, 0], "the check sees nothing");
        // SAFETY: as above.
        crate::with_cleared_stack(|| unsafe { leave_in_a_predicate() });
        // SAFETY: as above.
        assert_ne!(unsafe { predicate() }, [0x7f, 0]);
    }
}

#[cfg(all(test, any(target_arch = "x86_64", target_arch = "x86"), not(miri)))]
mod extension_tests {
    use std::arch::asm;
    use std::hint::black_box;

    /// "SPC_RGS!" with its top bit set, as an x87 register keeps a normal number's mantissa.
    const MANTISSA: u64 = 0xd350_435f_5247_5321;
    /// "SPC_YMM!" and "SPC_ZMM!", and "S!" for a mask register.
    const UPPER: u64 = 0x5350_435f_594d_4d21;
    const HIGH: u64 = 0x5350_435f_5a4d_4d21;
    const MASK: u16 = 0x5321;

    /// Loads the mantissa into an x87 register and pops it: the register keeps it, unused.
    #[inline(never)]
    fn leave_in_x87() {
        let mut number = [0u8; 10];
        number[..8].copy_from_slice(&black_box(MANTISSA).to_le_bytes());
        number[8..].copy_from_slice(&0x3fff_u16.to_le_bytes());
        // SAFETY: loads ten bytes of the array, which lives for the call, and pops them: the x87
        // stack is empty before and after, as every register of it is declared changed.
        unsafe {
            asm!(
                "fld tbyte ptr [{n}]",
                "fstp st(0)",
                n = in(reg) number.as_ptr(),
                out("st(0)") _, out("st(1)") _, out("st(2)") _, out("st(3)") _,
                out("st(4)") _, out("st(5)") _, out("st(6)") _, out("st(7)") _,
                options(nostack),
            );
        }
    }

    /// Whether an x87 register holds the mantissa, as a signal saves them, empty ones too.
    #[inline(never)]
    fn x87_holds() -> bool {
        #[repr(align(16))]
        struct Area([u8; 512]);
        let mut area = Area([0; 512]);
        // SAFETY: saves the x87 and SSE state into the 512 bytes, aligned to 16, which live for it.
        unsafe { asm!("fxsave [{a}]", a = in(reg) area.0.as_mut_ptr(), options(nostack)) };
        (0..8).any(|index| {
            let at = 32 + 16 * index;
            area.0[at..at + 8] == MANTISSA.to_le_bytes()
        })
    }

    /// An x87 register keeps its last value after a pop until a clearing loads a zero there.
    #[test]
    fn no_x87_register_holds_the_work_after_a_clearing() {
        leave_in_x87();
        assert!(x87_holds(), "the check sees nothing");
        crate::with_cleared_stack(leave_in_x87);
        assert!(!x87_holds());
    }

    /// Puts the word into the upper half of ymm4, which instructions on xmm4 leave as it is.
    #[target_feature(enable = "avx")]
    fn leave_in_upper_ymm(word: u64) {
        let bytes = black_box(word).to_le_bytes();
        // SAFETY: reads eight bytes of the array, which lives for the call, and writes ymm4.
        unsafe {
            asm!(
                "vmovq xmm4, qword ptr [{b}]",
                "vinsertf128 ymm4, ymm4, xmm4, 1",
                b = in(reg) bytes.as_ptr(),
                out("ymm4") _,
                options(nostack, preserves_flags),
            );
        }
    }

    /// The upper half of ymm4, as it is.
    #[target_feature(enable = "avx")]
    fn upper_ymm() -> [u8; 8] {
        let mut whole = [0u8; 32];
        // SAFETY: stores ymm4 into the array, which lives for the call.
        unsafe {
            asm!(
                "vmovdqu ymmword ptr [{w}], ymm4",
                w = in(reg) whole.as_mut_ptr(),
                options(nostack, preserves_flags),
            );
        }
        let mut upper = [0u8; 8];
        upper.copy_from_slice(&whole[16..24]);
        upper
    }

    /// The upper halves of the vector registers are cleared where the processor has AVX, on
    /// 32-bit x86 too, whose `xorps` leaves them.
    #[test]
    fn no_upper_half_of_a_vector_register_holds_the_work_after_a_clearing() {
        if !std::arch::is_x86_feature_detected!("avx") {
            #[expect(clippy::print_stderr, reason = "a case that cannot run says so")]
            {
                eprintln!("skipped: the processor has no AVX");
            }
            return;
        }
        // SAFETY: the processor has AVX.
        unsafe { leave_in_upper_ymm(UPPER) };
        // SAFETY: as above.
        let seen = unsafe { upper_ymm() };
        assert_eq!(seen, UPPER.to_le_bytes(), "the check sees nothing");
        // SAFETY: as above.
        crate::with_cleared_stack(|| unsafe { leave_in_upper_ymm(UPPER) });
        // SAFETY: as above.
        assert_ne!(unsafe { upper_ymm() }, UPPER.to_le_bytes());
    }

    /// Puts the word into zmm20 on x86-64 and the mask into k3.
    #[target_feature(enable = "avx512f")]
    fn leave_in_avx512(word: u64, mask: u16) {
        // SAFETY: writes the two registers, declared so.
        unsafe {
            asm!(
                "kmovw k3, {m:e}",
                m = in(reg) u32::from(black_box(mask)),
                out("k3") _,
                options(nostack, nomem, preserves_flags),
            );
        }
        #[cfg(target_arch = "x86_64")]
        // SAFETY: as above.
        unsafe {
            asm!(
                "vmovq xmm20, {w}",
                w = in(reg) black_box(word),
                out("zmm20") _,
                options(nostack, nomem, preserves_flags),
            );
        }
        #[cfg(target_arch = "x86")]
        let _ = word;
    }

    /// k3, and the low word of zmm20 on x86-64, which 32-bit x86 has not.
    #[target_feature(enable = "avx512f")]
    fn avx512() -> (u32, Option<u64>) {
        let mask: u32;
        // SAFETY: reads k3 into a general-purpose register.
        unsafe {
            asm!("kmovw {m:e}, k3", m = out(reg) mask, options(nostack, nomem, preserves_flags));
        }
        #[cfg(target_arch = "x86_64")]
        let word = {
            let low: u64;
            // SAFETY: reads the low word of zmm20 into a general-purpose register.
            unsafe {
                asm!("vmovq {l}, xmm20", l = out(reg) low, options(nostack, nomem, preserves_flags));
            }
            Some(low)
        };
        #[cfg(target_arch = "x86")]
        let word = None;
        (mask, word)
    }

    /// Where the processor has AVX-512, zmm16 to zmm31, which `vzeroupper` leaves, and the mask
    /// registers are cleared too.
    #[test]
    fn no_avx512_register_holds_the_work_after_a_clearing() {
        if !std::arch::is_x86_feature_detected!("avx512f") {
            #[expect(clippy::print_stderr, reason = "a case that cannot run says so")]
            {
                eprintln!("skipped: the processor has no AVX-512");
            }
            return;
        }
        let high = cfg!(target_arch = "x86_64").then_some(HIGH);
        // SAFETY: the processor has AVX-512.
        unsafe { leave_in_avx512(HIGH, MASK) };
        // SAFETY: as above.
        let seen = unsafe { avx512() };
        assert_eq!(seen, (u32::from(MASK), high), "the check sees nothing");
        // SAFETY: as above.
        crate::with_cleared_stack(|| unsafe { leave_in_avx512(HIGH, MASK) });
        // SAFETY: as above.
        let (mask, word) = unsafe { avx512() };
        assert_ne!(mask, u32::from(MASK));
        assert!(word.is_none_or(|word| word != HIGH));
    }
}
