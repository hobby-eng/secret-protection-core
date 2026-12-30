//! The programs that keys.py starts on a pseudo-terminal: one that runs a command by
//! `run_passing_stop_signals`, the command, and a command that knows nothing of the library.
//!
//!   keys parent HOW FOLDER COMMAND...   runs COMMAND, another role of this program, as HOW says
//!   keys step WHAT FOLDER MS HOW        the command: WHAT is `call` (a worker's call) or `wait`
//!   keys foreign FOLDER MS              a command with plain handlers of its own that count
//!
//! HOW is a list with commas: front (nothing changed), own-group, own-session, null-streams,
//! no-handlers, as-interrupt. Each says what it saw in a file of FOLDER. Made-up bytes only.
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use secret_protection_core::{
    CallEnd, Options, Secret, StopHandling, StopSignal, Suspend, Worker, on_stop_signal, own_program,
    repeated_stop_signal, run_passing_stop_signals, serve, stop_signal,
};

/// The clock that Python's `time.monotonic` reads, in seconds.
fn now() -> f64 {
    let mut at: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut at) };
    at.tv_sec as f64 + at.tv_nsec as f64 / 1e9
}

/// Writes `text` to `name` in one step, so that the driver never reads half of it.
fn say(folder: &Path, name: &str, text: &str) {
    let (draft, whole) = (folder.join(format!("{name}.draft")), folder.join(name));
    std::fs::write(&draft, text).unwrap();
    std::fs::rename(draft, whole).unwrap();
}

fn handling(how: &str) -> StopHandling {
    if how.contains("as-interrupt") {
        StopHandling::new().suspend(Suspend::AsInterrupt)
    } else {
        StopHandling::new()
    }
}

fn parent(how: &str, folder: &Path, command: &[String]) {
    if !how.contains("no-handlers") {
        handling(how).install().unwrap();
    }
    let mut step = Command::new(own_program().unwrap());
    step.args(command);
    if how.contains("own-group") {
        step.process_group(0);
    }
    if how.contains("own-session") {
        unsafe {
            step.pre_exec(|| {
                libc::setsid();
                Ok(())
            })
        };
    }
    if how.contains("null-streams") {
        step.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    }
    say(folder, "parent", &std::process::id().to_string());
    let end = run_passing_stop_signals(&mut step).unwrap();
    say(folder, "end", &format!("code {} by {:?}, the program itself saw {:?} then {:?}", end.code(),
        end.stop_signal(), stop_signal(), repeated_stop_signal()));
}

static SEEN: Mutex<Vec<(StopSignal, f64)>> = Mutex::new(Vec::new());

fn step(what: &str, folder: &Path, ms: u32, how: &str) {
    handling(how).install().unwrap();
    on_stop_signal(|signal| SEEN.lock().unwrap().push((signal, now()))).unwrap();
    let (outcome, ended) = if what == "call" {
        // As the guide has it: the first Ctrl+C asks the worker to finish, the second gives it up.
        let mut worker = Worker::start(Options::new(), &[]).unwrap();
        say(folder, "ready", &std::process::id().to_string());
        let end = worker.call_cancellable_by_repeat(&ms.to_le_bytes(), 8, &AtomicBool::new(false), None);
        let ended = now();
        (match end {
            Ok(CallEnd::Answered(_)) => "answered".to_owned(),
            Ok(CallEnd::Cancelled) => "cancelled".to_owned(),
            Err(error) => format!("error {error}"),
        }, ended)
    } else {
        say(folder, "ready", &std::process::id().to_string());
        let late = now() + f64::from(ms) / 1e3;
        while now() < late {
            std::thread::sleep(Duration::from_millis(5));
        }
        ("waited".to_owned(), now())
    };
    std::thread::sleep(Duration::from_millis(60));
    let seen = SEEN.lock().unwrap().iter().map(|(signal, at)| format!("{signal:?}@{at:.6}")).collect::<Vec<_>>();
    say(folder, "told", &format!("{outcome}|{ended:.6}|{:?}|{:?}|{}", stop_signal(), repeated_stop_signal(), seen.join(" ")));
}

static COUNTED: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];
const NUMBERS: [(libc::c_int, &str); 4] =
    [(libc::SIGINT, "Interrupt"), (libc::SIGQUIT, "Quit"), (libc::SIGTERM, "Terminate"), (libc::SIGHUP, "Hangup")];

extern "C" fn count(number: libc::c_int) {
    if let Some(at) = NUMBERS.iter().position(|(one, _)| *one == number) {
        COUNTED[at].fetch_add(1, Ordering::SeqCst);
    }
}

/// A command that uses nothing of the library.
fn foreign(folder: &Path, ms: u32) {
    for (number, _) in NUMBERS {
        unsafe { libc::signal(number, count as extern "C" fn(libc::c_int) as libc::sighandler_t) };
    }
    say(folder, "ready", &std::process::id().to_string());
    let late = now() + f64::from(ms) / 1e3;
    while now() < late {
        std::thread::sleep(Duration::from_millis(5));
    }
    let seen: Vec<String> = NUMBERS.iter().zip(&COUNTED)
        .flat_map(|((_, name), count)| std::iter::repeat_n(format!("{name}@0"), count.load(Ordering::SeqCst) as usize))
        .collect();
    say(folder, "told", &format!("waited|{:.6}|None|None|{}", now(), seen.join(" ")));
}

fn main() {
    // The worker is this program once more: it answers after as many milliseconds as it is asked.
    if serve(8, |request| {
        let ms = u32::from_le_bytes(request.try_into().unwrap());
        std::thread::sleep(Duration::from_millis(u64::from(ms)));
        Secret::zeroed(1)
    }) {
        return;
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let folder = |at: usize| PathBuf::from(&args[at]);
    match args[0].as_str() {
        "parent" => parent(&args[1], &folder(2), &args[3..]),
        "step" => step(&args[1], &folder(2), args[3].parse().unwrap(), args.get(4).map_or("", String::as_str)),
        "foreign" => foreign(&folder(1), args[2].parse().unwrap()),
        other => panic!("{other}"),
    }
}
