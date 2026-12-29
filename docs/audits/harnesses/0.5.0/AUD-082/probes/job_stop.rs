//! Calls `suspend_now`, with the argument `isolated` after `Isolation::enter`. job_stop.py starts it beside
//! another program of the same job and says which of the two stopped.
use secret_protection_core::{Isolation, Protection, suspend_now};

fn main() {
    if std::env::args().nth(1).as_deref() == Some("isolated") {
        println!("SignalsWithinLayer: {:?}", Isolation::enter().outcome(Protection::SignalsWithinLayer));
    }
    suspend_now();
    println!("the program goes on");
}
