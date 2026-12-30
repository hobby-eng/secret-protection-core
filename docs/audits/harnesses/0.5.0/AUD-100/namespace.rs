//! What the isolation says of root, for `namespace.sh`.
use secret_protection_core::{Isolation, Protection};

fn main() {
    println!("{:?}", Isolation::enter().outcome(Protection::NotAdministrator));
}
