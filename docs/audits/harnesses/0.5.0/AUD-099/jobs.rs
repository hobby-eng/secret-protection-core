//! What `jobs.py` types a key at, for AUD-099-FUN001, FUN003 and FUN005.
//! `jobs starts MODE`: starts workers one after another. `jobs commands MODE`: runs `/bin/true` so.
//! `jobs behind MODE COMMAND...`: runs one command in a process group of its own.
//! MODE is what Ctrl+Z does: `request`, `interrupt`, `unhandled`, or `none` without any handling.
use secret_protection_core::{
    Options, Secret, StopHandling, Suspend, Worker, run_passing_stop_signals, serve, stop_signal,
    suspend_requested,
};
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::process::Command;

/// A line, and whether a key was seen by now.
fn told(line: String) -> bool {
    println!("{line}");
    std::io::stdout().flush().unwrap();
    suspend_requested() || stop_signal().is_some()
}

fn main() {
    let echo = |request: &[u8]| {
        let mut answer = Secret::with_capacity(request.len());
        answer.push(request).unwrap();
        answer
    };
    if serve(64, echo) {
        return;
    }
    let words: Vec<String> = std::env::args().skip(1).collect();
    let suspend = match words[1].as_str() {
        "request" => Some(Suspend::Request),
        "interrupt" => Some(Suspend::AsInterrupt),
        "unhandled" => Some(Suspend::Unhandled),
        _ => None,
    };
    if let Some(suspend) = suspend {
        StopHandling::new().suspend(suspend).install().unwrap();
    }
    match words[0].as_str() {
        "starts" => (0..100_000).any(|round| {
            told(match Worker::start(Options::new(), &[]) {
                Ok(worker) => {
                    worker.end();
                    format!("round {round} ok")
                }
                Err(error) => format!("round {round} refused {error}"),
            })
        }),
        "commands" => (0..4_000).any(|round| {
            let end = run_passing_stop_signals(&mut Command::new("/bin/true"));
            told(format!("round {round} ok {:?}", end.map(|end| end.code())))
        }),
        _ => {
            let mut command = Command::new(&words[2]);
            command.args(&words[3..]).process_group(0);
            told(format!("{:?}", run_passing_stop_signals(&mut command)))
        }
    };
}
