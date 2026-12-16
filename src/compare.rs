//! [`equal_bytes`]: a comparison of secret bytes whose time does not tell where they differ.

/// Whether `a` and `b` hold the same bytes, in a time that does not depend on their contents: for
/// a code a person typed, a tag or a checksum of a secret, held against the one expected, where
/// `==` would stop at the first byte that differs and so tell, by how long it took, how many
/// leading bytes were right. Slices of different lengths compare unequal at once: their lengths
/// are taken to be no secret. The work is that of the `subtle` crate, whose barrier keeps the
/// compiler from cutting the loop short; it is a best effort, as no language binds the timing of a
/// processor.
#[must_use]
pub fn equal_bytes(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::equal_bytes;

    /// The same bytes are equal, empty ones too, and a difference anywhere, of one bit, or of
    /// length, makes them unequal.
    #[test]
    fn bytes_are_equal_only_when_every_one_is() {
        assert!(equal_bytes(b"", b""));
        assert!(equal_bytes(b"0123456789abcdef", b"0123456789abcdef"));
        assert!(!equal_bytes(b"", b"\0"));
        assert!(!equal_bytes(b"abc", b"abcd"));
        assert!(!equal_bytes(b"abcd", b"abc"));
        let base = [0x5a_u8; 64];
        for at in 0..base.len() {
            for bit in 0..8 {
                let mut other = base;
                other[at] ^= 1 << bit;
                assert!(!equal_bytes(&base, &other), "byte {at}, bit {bit}");
                assert!(!equal_bytes(&other, &base), "byte {at}, bit {bit}");
            }
        }
        // Every value of one byte against every other.
        for left in 0..=u8::MAX {
            for right in 0..=u8::MAX {
                assert_eq!(equal_bytes(&[left], &[right]), left == right);
            }
        }
    }
}
