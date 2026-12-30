
#[cfg(kani)]
mod proofs {
    /// Any two slices of up to 16 bytes: `equal_bytes` says yes exactly when their lengths and all
    /// their bytes are the same. It says nothing about time.
    #[kani::proof]
    #[kani::unwind(18)]
    fn equal_bytes_is_equality() {
        const MOST: usize = 16;
        let (a, b): ([u8; MOST], [u8; MOST]) = (kani::any(), kani::any());
        let (m, n): (usize, usize) = (kani::any(), kani::any());
        kani::assume(m <= MOST && n <= MOST);
        let mut same = m == n;
        let mut at = 0;
        while same && at < m {
            same = a[at] == b[at];
            at += 1;
        }
        let said = super::equal_bytes(&a[..m], &b[..n]);
        kani::cover!(said && m == MOST, "two equal slices of the full length");
        kani::cover!(!said && m == n, "two slices of one length that differ");
        assert!(said == same, "equal exactly when lengths and bytes are");
    }
}
