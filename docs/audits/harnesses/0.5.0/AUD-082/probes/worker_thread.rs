//! Starts a worker in a process of one thread, then isolates that process: what the report says of
//! the whole process, and how many threads /proc shows. The child is this program again.
use secret_protection_core::{Isolation, Options, Outcome, Protection, Secret, Worker, serve};
fn threads() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    status.lines().find(|l| l.starts_with("Threads:")).unwrap().to_owned()
}
fn main() {
    if serve(64, |_| Secret::zeroed(1)) {
        return;
    }
    println!("before the worker: {}", threads());
    let worker = Worker::start(Options::new(), &[]).expect("a worker");
    println!("with the worker: {}", threads());
    let isolation = match std::env::args().nth(1).as_deref() {
        Some("all") => Isolation::enter_with(Options::new().all_threads()),
        _ => Isolation::enter(),
    };
    for p in [Protection::WholeProcess, Protection::NoNewSockets, Protection::EmptyNetwork, Protection::NoMemoryReading] {
        println!("{p:?}: {:?} (confirmed: {})", isolation.outcome(p), isolation.outcome(p) == Outcome::Confirmed);
    }
    drop(worker);
}
