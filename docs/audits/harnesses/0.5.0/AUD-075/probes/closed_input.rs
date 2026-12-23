//! What `StandardInput::open` says of a program started with its standard input closed, which the
//! rustdoc calls an error. Run it as `./closed_input <&-` and, as a control, `./closed_input </dev/null`.
use secret_protection_core::{Secret, StandardInput};

fn main() {
    match StandardInput::open() {
        Err(error) => println!("open: {error}"),
        Ok(input) => println!(
            "open: Ok; read: {:?}",
            Secret::read_from(input, 64, &[]).map(|secret| secret.as_bytes().len())
        ),
    }
}
