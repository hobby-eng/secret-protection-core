//! Bounded Kani proofs for public pure logic of secret-protection-core.

#[cfg(kani)]
mod proofs {
    use secret_protection_core::equal_bytes;

    #[kani::proof]
    #[kani::unwind(12)]
    fn equal_bytes_matches_slice_eq_bounded() {
        let a: [u8; 8] = kani::any();
        let b: [u8; 8] = kani::any();
        let la: usize = kani::any();
        let lb: usize = kani::any();
        kani::assume(la <= 8 && lb <= 8);
        assert_eq!(equal_bytes(&a[..la], &b[..lb]), a[..la] == b[..lb]);
    }

    #[kani::proof]
    #[kani::unwind(36)]
    fn equal_bytes_self_is_true_32() {
        let a: [u8; 32] = kani::any();
        assert!(equal_bytes(&a, &a));
    }
}
