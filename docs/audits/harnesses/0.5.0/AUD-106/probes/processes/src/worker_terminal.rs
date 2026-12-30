//! A worker that reads a hidden line on the program's terminal, when the program ends first or
//! gives the worker up.

use crate::support::{self, terminal, within};
use crate::worker_life::process_of;
use secret_protection_core::{
    Options, Secret, SecretLine, StopHandling, TerminalState, Worker, read_hidden_line,
};
use std::time::Duration;

/// In the worker: reads one hidden line and answers how many bytes it had.
pub fn reads_hidden() -> Secret {
    let mut line = SecretLine::with_capacity(64);
    let ended = read_hidden_line("Passphrase: ", &mut line);
    crate::secret_of(format!("{ended:?} {}", line.as_str().len()).as_bytes())
}

/// The program on the terminal: it has its worker read the line.
pub fn program(rest: &[&str]) {
    let way = rest[0];
    // Whoever started the probe may have had these ignored, as a job in the background of a script.
    for signal in [libc::SIGINT, libc::SIGHUP, libc::SIGTERM] {
        unsafe { libc::signal(signal, libc::SIG_DFL) };
    }
    if way == "computes" {
        // A long computation in a worker without the terminal: 20 s.
        let mut worker = Worker::start(Options::new(), &[]).unwrap();
        println!("worker {} computes", process_of(&mut worker));
        let _ = worker.call(&crate::worker_life::request(b'w', 20_000), 64);
        println!("[computed told]");
        return;
    }
    if way == "handlers" {
        StopHandling::new().install().unwrap();
    }
    let saved = (way == "saved").then(|| TerminalState::save().unwrap());
    let mut worker = Worker::start_on_terminal(Options::new(), &[]).unwrap();
    println!("worker {} of {} ready", process_of(&mut worker), std::process::id());
    let answer = if way == "within" || way == "saved" {
        worker.call_within(b"h", 64, Duration::from_millis(700))
    } else {
        worker.call(b"h", 64)
    };
    let told = answer
        .map(|answer| String::from_utf8_lossy(answer.as_bytes()).into_owned())
        .map_err(|error| error.kind());
    if let Some(saved) = saved {
        saved.restore().unwrap();
    }
    println!("[{told:?} told]");
}

/// The program is ended while its worker waits for the hidden line.
pub fn orphan() {
    for (way, signal, name) in [
        ("plain", libc::SIGKILL, "SIGKILL"),
        ("plain", libc::SIGTERM, "SIGTERM, no handler"),
        ("plain", libc::SIGINT, "SIGINT, no handler"),
        ("handlers", libc::SIGTERM, "SIGTERM, StopHandling installed"),
    ] {
        let terminal = terminal();
        assert!(terminal.echoes());
        let mut program = terminal.start("terminal-program", &[way]);
        let begun = terminal.shown("Passphrase: ", Duration::from_secs(20));
        let worker: i32 = begun
            .split_once("worker ")
            .and_then(|(_, rest)| rest.split(' ').next()?.parse().ok())
            .unwrap_or_else(|| panic!("{begun:?}"));
        assert!(within(Duration::from_secs(5), || !terminal.echoes()));
        unsafe { libc::kill(program.id() as i32, signal) };
        let ended = within(Duration::from_secs(3), || {
            program.try_wait().unwrap().is_some()
        });
        std::thread::sleep(Duration::from_secs(3));
        let there = support::state(worker);
        let echo = terminal.echoes();
        terminal.type_text("typed after\r");
        std::thread::sleep(Duration::from_millis(300));
        println!(
            "{name}: program ended {ended}; 3 s later its worker is {there:?}, echo {echo}; after one more line was typed the worker is {:?}, echo {}",
            support::state(worker),
            terminal.echoes()
        );
        if !ended {
            program.kill().unwrap();
        }
        let _ = program.wait();
        if support::state(worker).is_some() {
            unsafe { libc::kill(worker, libc::SIGKILL) };
        }
    }
}

/// The terminal is closed, or the program ended, while its worker computes for 20 s.
pub fn parent_first() {
    for (what, signal) in [
        ("the terminal closed (SIGHUP by the system)", 0),
        ("Ctrl+C, no handler", libc::SIGINT),
        ("SIGKILL", libc::SIGKILL),
    ] {
        let terminal = terminal();
        let mut program = terminal.start("terminal-program", &["computes"]);
        let begun = terminal.shown("computes", Duration::from_secs(20));
        let worker: i32 = begun
            .split_once("worker ")
            .and_then(|(_, rest)| rest.split(' ').next()?.parse().ok())
            .unwrap_or_else(|| panic!("{begun:?}"));
        std::thread::sleep(Duration::from_millis(300));
        let start = std::time::Instant::now();
        match signal {
            0 => drop(terminal),
            libc::SIGINT => terminal.type_text("\x03"),
            _ => {
                unsafe { libc::kill(program.id() as i32, signal) };
            }
        }
        let status = program.wait().unwrap();
        let ended = start.elapsed();
        std::thread::sleep(Duration::from_secs(3));
        let there = support::state(worker);
        let gone = within(Duration::from_secs(25), || support::state(worker).is_none());
        println!(
            "{what}: the program ended by {status} after {ended:.0?}; 3 s later its worker is {there:?}; the worker was gone {gone} after {:.1?}",
            start.elapsed()
        );
    }
}

/// The program gives its worker up while it reads the hidden line, and goes on or ends.
pub fn given_up() {
    for way in ["within", "saved"] {
        let terminal = terminal();
        let mut program = terminal.start("terminal-program", &[way]);
        let said = terminal.shown("told]", Duration::from_secs(20));
        program.wait().unwrap();
        println!(
            "{way}: {:?}; the program has ended, echo {}",
            said.split_once('[').map_or("", |(_, rest)| rest),
            terminal.echoes()
        );
    }
}
