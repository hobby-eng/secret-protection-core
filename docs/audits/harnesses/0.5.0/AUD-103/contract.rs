//! Linux checks of the published wait and of the result of an interrupted save.
use std::io::{Error, ErrorKind, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use secret_protection_core::{
    PublishError, SaveOptions, StopHandling, Suspend, publish_new_file, remove_left,
    run_passing_stop_signals,
};

const TICK: Duration = Duration::from_millis(2);

static TICKS: AtomicUsize = AtomicUsize::new(0);

extern "C" fn tick(_: libc::c_int) {
    TICKS.fetch_add(1, Ordering::Relaxed);
}

// Lets the tick through on the calling thread, whatever a launcher left blocked. The calling thread.
fn takes_ticks() -> libc::pthread_t {
    mask(libc::SIG_UNBLOCK, libc::SIGUSR1);
    // SAFETY: a process-local handler that only counts, plus this thread's own ID.
    unsafe {
        assert_ne!(
            libc::signal(libc::SIGUSR1, tick as *const () as libc::sighandler_t),
            libc::SIG_ERR
        );
        libc::pthread_self()
    }
}

// What the wait on this thread gives, and how many ticks came to it meanwhile. They are counted as it
// returns: one that comes while the sending thread ends interrupted nothing.
fn waited<T>(wait: impl FnOnce() -> T) -> (T, usize) {
    let before = TICKS.load(Ordering::Relaxed);
    let result = wait();
    (result, TICKS.load(Ordering::Relaxed) - before)
}

// Each program is in its own job so that the shell which runs this test never stops.
fn program(ticks: bool) {
    // SAFETY: the supervisor made this child the leader of a new process group.
    assert_eq!(unsafe { libc::getpgrp() }, std::process::id().cast_signed());
    StopHandling::new()
        .suspend(Suspend::AsInterrupt)
        .install()
        .unwrap();
    let waiting = takes_ticks();
    let done = AtomicBool::new(false);
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "kill -STOP $$; exit 0"]);
    let (end, came) = std::thread::scope(|scope| {
        if ticks {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    std::thread::sleep(TICK);
                    // SAFETY: the scoped thread ends before the waiting thread can exit.
                    assert_eq!(unsafe { libc::pthread_kill(waiting, libc::SIGUSR1) }, 0);
                }
            });
        }
        let waited = waited(|| run_passing_stop_signals(&mut command));
        done.store(true, Ordering::Relaxed);
        waited
    });
    assert_eq!(end.unwrap().code(), 0);
    assert_eq!(came > 0, ticks, "{came} ticks came");
}

fn when_stopped(mode: &str) -> Duration {
    let mut job = Command::new(std::env::current_exe().unwrap());
    job.arg(mode).process_group(0);
    let start = Instant::now();
    let mut child = job.spawn().unwrap();
    let pid = child.id().cast_signed();
    let mut status = 0;
    // SAFETY: the child belongs to this process. The status word is writable.
    assert_eq!(
        unsafe { libc::waitpid(pid, &raw mut status, libc::WUNTRACED) },
        pid
    );
    let elapsed = start.elapsed();
    if mode.starts_with("late") && libc::WIFEXITED(status) {
        assert_eq!(libc::WEXITSTATUS(status), 0);
        println!("{mode}: no job stop");
        return elapsed;
    }
    assert!(libc::WIFSTOPPED(status), "{status}");
    // SAFETY: the stopped child still leads its own process group.
    assert_eq!(unsafe { libc::kill(-pid, libc::SIGCONT) }, 0);
    assert!(child.wait().unwrap().success());
    println!("{mode}: {} ms until the job stopped", elapsed.as_millis());
    elapsed
}

fn block_key(how: libc::c_int) {
    mask(how, libc::SIGTSTP);
}

fn mask(how: libc::c_int, signal: libc::c_int) {
    // SAFETY: the set is initialized before use. Only the calling thread's mask changes.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, signal);
        assert_eq!(
            libc::pthread_sigmask(how, &raw const set, std::ptr::null_mut()),
            0
        );
    }
}

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn interrupt(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

fn command() {
    block_key(libc::SIG_UNBLOCK);
    // SAFETY: the handler only sets an atomic flag in this child.
    unsafe {
        libc::signal(libc::SIGINT, interrupt as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTSTP, libc::SIG_DFL);
    }
    std::io::stdout().write_all(b".").unwrap();
    std::io::stdout().flush().unwrap();
    let start = Instant::now();
    while !INTERRUPTED.load(Ordering::Relaxed) && start.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(TICK);
    }
    std::process::exit(if INTERRUPTED.load(Ordering::Relaxed) {
        8
    } else {
        7
    });
}

// Hold this program's copy of the key until the command has been stopped for 600 ms.
fn delayed(ticks: bool) {
    use std::io::Read;
    // SAFETY: do not send a group signal unless launched as a job of our own.
    assert_eq!(unsafe { libc::getpgrp() }, std::process::id().cast_signed());
    StopHandling::new()
        .suspend(Suspend::AsInterrupt)
        .install()
        .unwrap();
    block_key(libc::SIG_BLOCK);
    // The main thread outlives both scoped threads.
    let waiter = takes_ticks();
    let (mut reader, writer) = std::io::pipe().unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap());
    child.arg("command").stdout(writer);
    let (result, came) = std::thread::scope(|scope| {
        let key = scope.spawn(move || {
            reader.read_exact(&mut [0]).unwrap();
            // SAFETY: only this job, which has its own process group.
            assert_eq!(unsafe { libc::kill(0, libc::SIGTSTP) }, 0);
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(600) {
                std::thread::sleep(TICK);
                if ticks {
                    // SAFETY: the parent thread lives until this thread has joined.
                    assert_eq!(unsafe { libc::pthread_kill(waiter, libc::SIGUSR1) }, 0);
                }
            }
            block_key(libc::SIG_UNBLOCK);
        });
        let waited = waited(|| run_passing_stop_signals(&mut child));
        key.join().unwrap();
        waited
    });
    println!(
        "command: {:?}, notification: {:?}",
        result.unwrap(),
        secret_protection_core::stop_signal()
    );
    assert_eq!(came > 0, ticks, "{came} ticks came");
}

fn save_error() {
    let place = std::env::current_dir()
        .unwrap()
        .join(format!("save-{}", std::process::id()));
    assert!(!place.try_exists().unwrap());
    SaveOptions::new().make_folders(&place).unwrap();
    for (name, writer_fails) in [("control", false), ("writer", true)] {
        let path = place.join(name);
        let result = publish_new_file(&path, |file| {
            file.write_all(b"public")?;
            assert!(std::thread::spawn(remove_left).join().unwrap().is_empty());
            if writer_fails {
                return Err(Error::from(ErrorKind::WriteZero));
            }
            Ok(())
        });
        let Err(PublishError::Io(error)) = result else {
            panic!("{result:?}");
        };
        assert!(!path.try_exists().unwrap());
        println!("{name}: {:?}", error.kind());
    }
    std::fs::remove_dir(place).unwrap();
}

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("plain") => program(false),
        Some("ticks") => program(true),
        Some("wait") => {
            for _ in 0..3 {
                when_stopped("plain");
                when_stopped("ticks");
            }
        }
        Some("command") => command(),
        Some("late") => delayed(false),
        Some("late-ticks") => delayed(true),
        Some("delayed") => {
            for _ in 0..3 {
                when_stopped("late");
                when_stopped("late-ticks");
            }
        }
        Some("save") => save_error(),
        _ => return ExitCode::FAILURE,
    }
    ExitCode::SUCCESS
}
