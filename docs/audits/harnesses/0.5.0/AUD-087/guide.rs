// Append this entry point to the API test helpers in memory. Nothing in the test file changes.
fn main() {
    use secret_protection_core::{StandardInput, forget_cancel, record_cancel};
    use std::io::{ErrorKind, Read};

    let field = Item {
        variant: Some("Late".to_owned()),
        ..item(Some("Failed"), "at", "field", "x.rs")
    };
    let push = item(Some("Secret"), "push", "fn", "src/protect.rs");
    let mut mismatches = 0;
    for (example, member, expected) in [
        ("`Secret`: `Secret::push(key)`", &push, true),
        ("`Secret`: `Line::push(key)`", &push, false),
        ("`Secret`: `Line:: push(key)`", &push, false),
        ("`Failed`: `Failed::Late { at }`", &field, true),
        ("`Failed`: `Other::Late { at }`", &field, false),
        ("`Failed`: `Other:: Late { at }`", &field, false),
    ] {
        let found = Description::of(example).names(member);
        println!("{example} => {found}, expected {expected}");
        mismatches += usize::from(found != expected);
    }

    let mut input = StandardInput::open().unwrap();
    record_cancel();
    let empty = input.read(&mut []).map_err(|error| error.kind());
    let pending = input.read(&mut [0u8; 1]).map_err(|error| error.kind());
    forget_cancel();
    let mut byte = [0; 1];
    let resumed = input.read(&mut byte).map_err(|error| error.kind());
    println!("empty {empty:?}, pending {pending:?}, resumed {resumed:?}");
    assert_eq!(empty, Ok(0));
    assert_eq!(pending, Err(ErrorKind::Other));
    assert_eq!(resumed, Ok(1));
    assert_eq!(byte, *b"x");
    assert_eq!(mismatches, 0, "wrong-owner matches");
}
