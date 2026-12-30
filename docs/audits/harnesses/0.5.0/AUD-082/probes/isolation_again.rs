//! FUN005: isolates itself with one thread, starts another and asks again. What does the second report say of
//! the empty network, which every thread is in?
use secret_protection_core::{Isolation, Options, Outcome, Protection};
fn show(when: &str, isolation: &Isolation) {
    for measure in isolation.measures() {
        if matches!(measure.protection, Protection::EmptyNetwork | Protection::WholeProcess | Protection::NoNewSockets | Protection::SignalsWithinLayer) {
            println!("{when}: {measure:?}");
        }
    }
}
fn main() {
    let first = Isolation::enter_with(Options::new());
    show("first, one thread", &first);
    let (_park, parked) = std::sync::mpsc::channel::<()>();
    let _sibling = std::thread::spawn(move || { let _ = parked.recv(); });
    println!("interfaces now: {:?}", std::fs::read_to_string("/proc/thread-self/net/dev").map(|t| t.lines().skip(2).map(|l| l.split(':').next().unwrap_or("").trim().to_owned()).collect::<Vec<_>>()));
    let second = Isolation::enter_with(Options::new());
    show("second, two threads", &second);
    println!("second call requiring the empty network: {:?}", Isolation::enter_requiring(Options::new(), &[Protection::EmptyNetwork]).err().map(|m| m.to_string()));
    assert_eq!(first.outcome(Protection::EmptyNetwork), Outcome::Confirmed, "no namespace here, nothing to compare");
}
