#![no_std]
#[unsafe(no_mangle)]
pub fn probe() {
    // SAFETY: no instructions or operands. Only the compiler's target-specific clobbers matter.
    unsafe { core::arch::asm!("", clobber_abi("C"), options(nostack, nomem)) };
}
