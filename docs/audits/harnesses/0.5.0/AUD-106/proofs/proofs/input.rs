
#[cfg(kani)]
mod proofs {
    use super::Keystroke;
    use std::mem::ManuallyDrop;

    // The bytes made are not dropped here: their wiping ends in a line of assembly, which Kani
    // does not follow. These proofs say nothing about the wiping.

    /// Every keystroke, any character included, comes back from the bytes it is sent as.
    #[kani::proof]
    #[kani::unwind(9)]
    fn a_keystroke_comes_back_from_its_bytes() {
        let key = match kani::any::<u8>() {
            0 => Keystroke::RemoveLast,
            1 => Keystroke::Clear,
            _ => Keystroke::Char(kani::any()),
        };
        let bytes = ManuallyDrop::new(key.to_bytes());
        kani::cover!(bytes.as_bytes().len() == 5, "a character of four bytes");
        assert!(
            Keystroke::from_bytes(bytes.as_bytes()) == Some(key),
            "the keystroke comes back"
        );
    }

    /// Any bytes, up to 6 of them: those taken for a keystroke are the very ones it is sent as,
    /// so that two texts never mean one keystroke.
    #[kani::proof]
    #[kani::unwind(9)]
    fn only_the_bytes_sent_are_taken() {
        const MOST: usize = 6;
        let bytes: [u8; MOST] = kani::any();
        let length: usize = kani::any();
        kani::assume(length <= MOST);
        let bytes = &bytes[..length];
        let taken = Keystroke::from_bytes(bytes);
        kani::cover!(taken.is_some() && length == 5, "a character of four bytes");
        kani::cover!(taken.is_none() && length == 5, "five bytes that are none");
        if let Some(key) = taken {
            let sent = ManuallyDrop::new(key.to_bytes());
            assert!(sent.as_bytes() == bytes, "bytes that are taken are the ones sent");
        }
    }
}
