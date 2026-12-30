//! How often one key reaches a program's command, and signals at odd moments.

use crate::support::{self, Terminal, raise, terminal, within};
use secret_protection_core::{
    CallEnd, Options, StopHandling, Worker, forget_cancel, on_stop_signal, own_program,
    repeated_stop_signal, run_passing_stop_signals, stop_signal,
};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

static CAME: AtomicU32 = AtomicU32::new(0);

/// A program with the handlers runs a step of itself as a command on the same terminal, and the
/// person presses Ctrl+C once.
pub fn one_key() {
    for (way, runs) in [("own-step", 20), ("step-alone", 5), ("own-step-worker", 5), ("step-alone-worker", 5)] {
        let mut told = std::collections::BTreeMap::new();
        for _ in 0..runs {
            let terminal: Terminal = terminal();
            let mut program = terminal.start("one-key-program", &[way]);
            let begun = terminal.shown("ready", Duration::from_secs(20));
            assert!(begun.contains("ready"), "{begun:?}");
            // The person's one key.
            terminal.type_text("\x03");
            let said = terminal.shown("told]", Duration::from_secs(20));
            let line = said
                .split_once("[saw ")
                .and_then(|(_, rest)| rest.split_once(" told]"))
                .map_or_else(|| format!("nothing: {said:?}"), |(line, _)| line.to_owned());
            *told.entry(line).or_insert(0) += 1;
            let _ = terminal.shown("", Duration::from_millis(100));
            program.wait().unwrap();
        }
        println!("{way}, one Ctrl+C each:");
        for (line, times) in told {
            println!("  {times:3} x {line}");
        }
    }
}

/// The program on the terminal: with `own-step` it installs the handlers and runs the step by the
/// library; with `step-alone` the step runs by itself, as a control.
pub fn program(rest: &[&str]) {
    let way = rest[0];
    let worker = if way.ends_with("worker") { "worker" } else { "plain" };
    if way.starts_with("own-step") {
        StopHandling::new().install().unwrap();
        let mut command = Command::new(own_program().unwrap());
        command.args(["one-key-command", worker]);
        let end = run_passing_stop_signals(&mut command).unwrap();
        std::process::exit(end.code());
    }
    command(&[worker]);
}

/// The step: it counts what it is told.
pub fn command(rest: &[&str]) {
    StopHandling::new().install().unwrap();
    on_stop_signal(|_| {
        CAME.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
    let mut call = "no call".to_owned();
    if rest[0] == "worker" {
        // As the guide has it: the first Ctrl+C asks the worker to finish, the second gives it up.
        let mut worker = Worker::start(Options::new(), &[]).unwrap();
        let mut request = vec![b's'];
        request.extend(1_500_u32.to_le_bytes());
        println!("ready");
        let end = worker.call_cancellable_by_repeat(&request, 64, &AtomicBool::new(false), None);
        call = match end {
            Ok(CallEnd::Answered(_)) => "the worker's answer".to_owned(),
            Ok(CallEnd::Cancelled) => "the call CANCELLED".to_owned(),
            Err(error) => format!("{error:?}"),
        };
    } else {
        println!("ready");
        assert!(within(Duration::from_secs(20), || stop_signal().is_some()));
        std::thread::sleep(Duration::from_millis(500));
    }
    println!(
        "[saw first {:?}, repeated {:?}, work ran {}, {call} told]",
        stop_signal(),
        repeated_stop_signal(),
        CAME.load(Ordering::SeqCst)
    );
}

/// A signal that comes after `install` and before `on_stop_signal`.
pub fn early_signal() {
    StopHandling::new().install().unwrap();
    raise(libc::SIGTERM);
    println!("recorded before the work was set: {:?}", stop_signal());
    on_stop_signal(|signal| {
        println!("  the work runs with {signal:?}");
        CAME.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
    let ran = within(Duration::from_secs(2), || CAME.load(Ordering::SeqCst) > 0);
    println!("the work ran for it within 2 s: {ran}");
    raise(libc::SIGTERM);
    let ran = within(Duration::from_secs(2), || CAME.load(Ordering::SeqCst) > 0);
    println!("the work ran for the next one: {ran}");
    forget_cancel();
}

extern "C" fn own(_: libc::c_int) {
    CAME.fetch_add(1, Ordering::SeqCst);
}

/// A program that sets a handler of its own after the library's: what still works, and that a
/// second install takes the signals back.
pub fn own_handler() {
    StopHandling::new().install().unwrap();
    let handler = own as extern "C" fn(libc::c_int) as libc::sighandler_t;
    unsafe { libc::signal(libc::SIGINT, handler) };
    raise(libc::SIGINT);
    println!(
        "own handler ran {}, recorded {:?}",
        CAME.load(Ordering::SeqCst),
        stop_signal()
    );
    StopHandling::new().install().unwrap();
    raise(libc::SIGINT);
    println!(
        "after a second install: own handler ran {}, recorded {:?}",
        CAME.load(Ordering::SeqCst),
        stop_signal()
    );
    let _ = support::holds();
}
