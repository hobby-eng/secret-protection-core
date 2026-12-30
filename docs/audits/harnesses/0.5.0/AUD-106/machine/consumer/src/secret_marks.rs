//! Secret bytes marked for Valgrind's Memcheck, the method of Timecop: CHECK-SEC-013 of the
//! workspace's audit guide, version 3.
//!
//! Memcheck reports every conditional jump and every memory address that depends on bytes it
//! believes uninitialized. Marking a secret so makes it report each branch and each table lookup
//! that depends on the secret, at the line that makes it. Copy this file into the audit's harness
//! crate (`docs/audits/harnesses/<version>/AUD-NNN/`), mark the secret inputs with [`mark_secret`] before an
//! operation, mark its public outputs with [`mark_public`] before they are compared or printed,
//! and run the harness in release under
//! `valgrind --error-exitcode=99 --track-origins=yes <harness>`. Every report is a place where the
//! code's path or its memory access depends on the secret; a branch that only checks a public
//! length still shows when the length was derived from a marked byte, so mark only the secret.
//!
//! The marks are Valgrind's client requests, which a processor runs as no operation: outside
//! Valgrind the harness runs unchanged. x86-64 Linux only; on other targets the marks do nothing.
#![allow(unsafe_code, reason = "Valgrind's client requests are inline assembly")]

/// Memcheck's requests (`valgrind/memcheck.h`): `('M' << 24 | 'C' << 16) + n`.
const MAKE_MEM_UNDEFINED: usize = 0x4D43_0001;
const MAKE_MEM_DEFINED: usize = 0x4D43_0002;

/// Tells Memcheck that `bytes` are secret: anything that depends on them is reported.
pub fn mark_secret(bytes: &[u8]) {
    request(MAKE_MEM_UNDEFINED, bytes);
}

/// Tells Memcheck that `bytes` are public again, as a result that may be compared or shown.
pub fn mark_public(bytes: &[u8]) {
    request(MAKE_MEM_DEFINED, bytes);
}

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
fn request(code: usize, bytes: &[u8]) {
    let arguments: [usize; 6] = [code, bytes.as_ptr() as usize, bytes.len(), 0, 0, 0];
    let mut result: usize = 0;
    // SAFETY: Valgrind's client-request sequence for amd64: four rotations of rdi that add up to
    // 128 bits and so leave it as it was, then `xchg rbx, rbx`, which Valgrind recognizes and a
    // processor runs as no operation. rax holds the address of the six words, which live past the
    // block; rdx holds the default result and receives Valgrind's.
    unsafe {
        core::arch::asm!(
            "rol rdi, 3",
            "rol rdi, 13",
            "rol rdi, 61",
            "rol rdi, 51",
            "xchg rbx, rbx",
            in("rax") arguments.as_ptr(),
            inout("rdx") result,
            options(nostack)
        );
    }
    std::hint::black_box(result);
}

#[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
fn request(_code: usize, _bytes: &[u8]) {}
