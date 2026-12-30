
#[cfg(kani)]
mod proofs {
    use super::{REPORT_BYTES, read_roster, setting, understood};

    /// Any 26 bytes: they are taken for a worker's report exactly when each protection's byte has
    /// a known outcome and no strange bit and the last one is 0 or 1, and then the report says the
    /// same bytes again. So no two texts mean one report.
    #[kani::proof]
    #[kani::unwind(28)]
    fn a_report_is_one_text() {
        let report: [u8; REPORT_BYTES] = kani::any();
        let last = REPORT_BYTES - 1;
        let mut sent = report[last] <= 1;
        for &byte in &report[..last] {
            sent &= byte < 16 && byte & 7 <= 4;
        }
        let read = understood(&report);
        kani::cover!(read.is_some(), "a report");
        kani::cover!(read.is_none(), "bytes that are none");
        assert!(read.is_some() == sent, "exactly what a worker sends is taken");
        if let Some((isolation, clean)) = read {
            let back = isolation.to_bytes();
            let mut same = u8::from(clean) == report[last];
            for at in 0..last {
                same &= back[at] == report[at];
            }
            assert!(same, "the report says the same bytes again");
        }
    }

    // Each length is taken by itself from here on: a slice or an allocation of unknown size makes a
    // proof larger than the memory it gets.

    /// Any text of `LENGTH` ASCII characters is taken for a worker's setting on Unix exactly when
    /// it is what a parent writes: a number without a leading zero that sets known bits alone, a
    /// comma and 0 or 1. It is read as that number and that flag. Tells whether it is taken.
    fn as_written<const LENGTH: usize>() -> bool {
        let bytes: [u8; LENGTH] = kani::any();
        let (mut ascii, mut written, mut number) = (true, true, 0_u64);
        for at in 0..LENGTH {
            ascii &= bytes[at] < 0x80;
            if at < LENGTH - 2 {
                written &= bytes[at].is_ascii_digit();
                number = number * 10 + u64::from(bytes[at] & 15);
            }
        }
        kani::assume(ascii);
        written &= bytes[LENGTH - 2] == b',' && matches!(bytes[LENGTH - 1], b'0' | b'1');
        written &= !(LENGTH > 3 && bytes[0] == b'0') && number & 0xFF00 == 0;
        // SAFETY: ASCII is UTF-8.
        #[allow(unsafe_code, reason = "a check of the text would make the proof larger")]
        let read = setting(unsafe { std::str::from_utf8_unchecked(&bytes) });
        assert!(read.is_some() == written, "exactly what a parent writes is taken");
        let Some((options, terminal, rest)) = read else {
            return false;
        };
        assert!(
            options == number && terminal == (bytes[LENGTH - 1] == b'1') && rest.is_empty(),
            "the setting is read as it was written"
        );
        true
    }

    /// In the place of the standard library's search in a text of 16 bytes or more. No text here is
    /// so long, and the proof checks that too, for it fails where this is reached. Without it Kani
    /// follows the loops of that search all the same and runs out of memory.
    fn never(_: u8, _: &[u8]) -> Option<usize> {
        unreachable!("a text of 16 bytes or more")
    }

    /// [`as_written`] for every text of 3 or 4 ASCII characters.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::stub(core::slice::memchr::memchr_aligned, never)]
    fn a_setting_is_one_text() {
        let (three, four) = (as_written::<3>(), as_written::<4>());
        kani::cover!(three && four, "a setting of each length");
        kani::cover!(!three && !four, "a text of each length that is none");
    }

    /// A list that says `count` numbers and of which `LENGTH` bytes arrive, any after the count: it
    /// is taken exactly when it is whole and its numbers rise from above 0, they are the ones
    /// sent, and no byte after them is touched. Tells whether it is taken.
    fn as_counted<const LENGTH: usize>(count: usize) -> bool {
        let mut bytes: [u8; LENGTH] = kani::any();
        bytes[..4].copy_from_slice(&(count as u32).to_le_bytes());
        let number = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let rising = LENGTH >= 4 + 4 * count
            && (count < 1 || number(4) > 0)
            && (count < 2 || number(8) > number(4));
        let mut input = &bytes[..];
        let read = read_roster(&mut input, 2);
        assert!(read.is_ok() == rising, "exactly a whole roster is taken");
        let Ok(ids) = read else {
            return false;
        };
        assert!(input.len() == LENGTH - 4 - 4 * count, "no byte after it is touched");
        let same = match &ids {
            None => count == 0,
            Some(ids) => {
                ids.len() == count && ids[0] == number(4) && (count < 2 || ids[1] == number(8))
            }
        };
        assert!(same, "the numbers are the ones sent");
        true
    }

    /// Lists of none, one and two numbers, with a byte more or cut short, and three that say more
    /// than is allowed, which are refused by their count alone.
    #[kani::proof]
    #[kani::unwind(10)]
    fn a_roster_ends_where_its_count_says() {
        let whole = (as_counted::<5>(0), as_counted::<9>(1), as_counted::<13>(2));
        kani::cover!(whole.0 && whole.1 && whole.2, "every count");
        kani::cover!(!whole.1 && !whole.2, "numbers that do not rise");
        assert!(!as_counted::<7>(1) && !as_counted::<11>(2), "a list cut short is refused");
        for (count, most) in [(3_u32, 2), (65_537, usize::MAX), (u32::MAX, usize::MAX)] {
            let read = read_roster(&mut &count.to_le_bytes()[..], most);
            assert!(
                matches!(&read, Err(error) if error.kind() == std::io::ErrorKind::InvalidData),
                "a list longer than allowed is refused by its count"
            );
        }
    }
}
