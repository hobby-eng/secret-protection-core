// The order here comes from the documented behavior. Do not import the implementation's list.
fn main() {
    use Guarantee::{Locked, OutOfChildren, OutOfDumps};
    // Indexed by the set of requested properties that are missing.
    let first = [
        None,
        Some(Locked),
        Some(OutOfDumps),
        Some(Locked),
        Some(OutOfChildren),
        Some(Locked),
        Some(OutOfDumps),
        Some(Locked),
    ];
    for wanted in 0_u8..8 {
        for present in 0_u8..8 {
            let actual = lacking(wanted, present & 1 != 0, present & 2 != 0, present & 4 != 0);
            let expected = first[usize::from(wanted & !present)];
            assert_eq!(actual, expected, "{wanted} required and {present} present");
        }
    }
    println!("64 combinations of requested and reported properties agreed.");

    for kind in [
        "LUKS1", "LUKS2", "PLAIN", "LOOPAES", "TCRYPT", "BITLK", "FVAULT2",
    ] {
        assert!(encrypts(&format!("CRYPT-{kind}-example")), "{kind}");
    }
    for kind in ["INTEGRITY", "SUBDEV", "VERITY"] {
        assert!(!encrypts(&format!("CRYPT-{kind}-example")), "{kind}");
    }
    println!("Seven documented names and three exclusions agreed.");
}
