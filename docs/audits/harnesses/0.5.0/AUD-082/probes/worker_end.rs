//! FUN008: can a program still end a worker that hangs once it has isolated itself? Linux 6.12 or later with
//! Landlock, glibc 2.39 or later. The argument is `plain` or `isolated`. The worker ends by itself after 15 seconds.
use secret_protection_core::{Isolation, Options, Protection, Secret, Worker, serve};
use std::time::{Duration, Instant};

fn main() {
    if serve(16, |request| {
        if request == b"pid" {
            let mut answer = Secret::with_capacity(16);
            let _ = answer.push(std::process::id().to_string().as_bytes());
            return answer;
        }
        // A worker that does not look at its channels.
        std::thread::sleep(Duration::from_secs(15));
        std::process::exit(0)
    }) {
        return;
    }
    let isolated = std::env::args().nth(1).as_deref() == Some("isolated");
    let mut worker = Worker::start(Options::new(), &[]).expect("a worker starts");
    let id = worker.call(b"pid", 16).expect("the worker answers");
    let path = format!("/proc/{}", std::str::from_utf8(id.as_bytes()).expect("digits"));
    println!("pidfd: {}", worker.channels().len() == 3);
    if isolated {
        let report = Isolation::enter();
        println!("SignalsWithinLayer: {:?}", report.outcome(Protection::SignalsWithinLayer));
        println!("SignalsToSelfOnly: {:?}", report.outcome(Protection::SignalsToSelfOnly));
    }
    let start = Instant::now();
    let kind = worker
        .call_within(b"hang", 16, Duration::from_millis(500))
        .map(|_| ())
        .map_err(|error| error.kind());
    println!("call: {kind:?} after {:?}", start.elapsed());
    println!("end(): {}", worker.end());
    println!("worker there: {}", std::path::Path::new(&path).exists());
}
