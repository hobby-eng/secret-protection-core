//! What the end of a command is called, what 200 commands leave behind, and the hold against sleep.

use crate::support::{children, holds, within};
use secret_protection_core::{KeepAwake, StopHandling, run_passing_stop_signals};
use std::process::Command;
use std::time::{Duration, Instant};

pub fn commands() {
    StopHandling::new().install().unwrap();
    let run = |script: &str| run_passing_stop_signals(Command::new("/bin/sh").args(["-c", script]));
    for script in [
        "exit 0",
        "exit 3",
        "exit 130",
        "exit 255",
        "kill -INT $$",
        "kill -TERM $$",
        "kill -HUP $$",
        "kill -KILL $$",
        "kill -SEGV $$",
    ] {
        match run(script) {
            Ok(end) => println!(
                "{script}: code {}, signal {:?}, killed {}, stop signal {:?}, refused {}",
                end.code(),
                end.signal(),
                end.killed(),
                end.stop_signal(),
                end.signal_refused()
            ),
            Err(error) => println!("{script}: {error}"),
        }
    }
    let missing = run_passing_stop_signals(&mut Command::new("/nowhere/program"));
    println!("a program that is not there: {:?}", missing.err().map(|error| error.kind()));
    let one = || assert_eq!(run("exit 0").unwrap().code(), 0);
    one();
    within(Duration::from_secs(2), || children().is_empty());
    let (before, start) = (holds(), Instant::now());
    for _ in 0..200 {
        one();
    }
    let took = start.elapsed();
    println!(
        "200 commands, {:.2} ms each; descriptors, threads, mappings, KiB before {before:?}, after {:?}; children {:?}",
        took.as_secs_f64() * 5.0,
        holds(),
        children()
    );
}

pub fn awake() {
    let listed = |word: &str| {
        let list = Command::new("/usr/bin/systemd-inhibit")
            .args(["--list", "--no-pager"])
            .env("COLUMNS", "500")
            .output()
            .unwrap();
        String::from_utf8_lossy(&list.stdout).matches(word).count()
    };
    let before = holds();
    let start = Instant::now();
    let first = match KeepAwake::new("probe of AUD-106, first") {
        Ok(first) => first,
        Err(error) => {
            let gone = within(Duration::from_secs(3), || children().is_empty());
            println!("no hold here after {:?}: {error}; children gone {gone}", start.elapsed());
            return;
        }
    };
    println!(
        "a hold after {:?}; listed {}; children {:?}; holds before {before:?}, now {:?}",
        start.elapsed(),
        listed("AUD-106, first"),
        children(),
        holds()
    );
    let second = KeepAwake::new("probe of AUD-106, second");
    println!("a second one beside it: {}; listed {}", second.is_ok(), listed("AUD-106, second"));
    let start = Instant::now();
    drop(first);
    println!(
        "the first one dropped in {:?}; listed {} and {}",
        start.elapsed(),
        listed("AUD-106, first"),
        listed("AUD-106, second")
    );
    drop(second);
    let gone = within(Duration::from_secs(3), || children().is_empty());
    println!(
        "both dropped: listed {}; children gone {gone}; holds {:?}",
        listed("AUD-106"),
        holds()
    );
}
