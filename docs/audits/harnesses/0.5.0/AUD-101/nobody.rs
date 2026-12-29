//! What the isolation says of root for `nobody.sh`, and what the next one says, once its own namespace is entered.
use secret_protection_core::{Isolation, Options, Protection};

fn main() {
    let first = Isolation::enter_with(Options::new());
    let again = Isolation::enter_with(Options::new());
    for told in [first, again] {
        println!("{:?}", told.outcome(Protection::NotAdministrator));
    }
}
