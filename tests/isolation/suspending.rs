//! Ctrl+Z taken only while the terminal is switched (`Suspend::RequestWhileHidden`): a request
//! while a reading or a hidden echo has it, and the rest of the time what SIGTSTP did before, by
//! default a stop at once, which never finds the terminal hidden.
#![allow(
    unsafe_code,
    reason = "raise, signal, sigaction, waitpid and kill are foreign functions"
)]

use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use secret_protection_core::{
    CtrlC, HiddenEcho, HiddenInput, LineEnd, SecretLine, StopHandling, Suspend, read_hidden_line,
    restore_terminal_on_signal, suspend_now, suspend_requested,
};

use crate::terminal::{pseudo_terminal, settings};

/// The role that goes through every way to switch the terminal and back, and the one that goes on
/// switching it while signals come at any moment.
pub(crate) const STEPS: &str = "suspend-steps";
pub(crate) const RACE: &str = "suspend-race";
/// How often the first stops: counted by its parent, which continues it.
const STOPS: usize = 13;

/// The steps, each stop found with the terminal as it was.
pub(crate) fn ctrl_z_is_taken_only_while_the_terminal_is_switched() {
    let Some((status, stops, said)) = continued(STEPS) else {
        return crate::support::skip("no pseudo-terminal");
    };
    crate::support::role_ended(STEPS, status, said.as_bytes());
    assert_eq!(stops, STOPS);
}

/// The same with SIGTSTP sent again and again, whatever the role is at.
pub(crate) fn no_stop_finds_the_terminal_hidden() {
    let Some((status, stops, said)) = continued(RACE) else {
        return crate::support::skip("no pseudo-terminal");
    };
    crate::support::role_ended(RACE, status, said.as_bytes());
    assert!(stops > 0, "no signal came between two readings");
}

/// Runs `role` on a terminal of its own, in a process group of its own, which the system lets
/// stop, and continues it at each stop, once the terminal is seen to be as it was. Gives how it
/// ended, how often it stopped and what it said; `None` without a terminal.
#[expect(
    clippy::zombie_processes,
    reason = "waitpid reaps the child, as a stop is not told by Child::wait"
)]
fn continued(role: &str) -> Option<(ExitStatus, usize, String)> {
    let (controller, terminal) = pseudo_terminal()?;
    // PENDIN and FLUSHO are the terminal's own state, as in the check of an exit.
    let kept = || {
        let now = settings(terminal.as_raw_fd());
        let modes = now.c_lflag & !(libc::PENDIN | libc::FLUSHO);
        (now.c_iflag, modes, now.c_cc)
    };
    let before = kept();
    let start = Instant::now();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, role)
        .stdin(terminal.try_clone().unwrap())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let id = libc::pid_t::try_from(child.id()).unwrap();
    let mut stops = 0;
    let mut looks = 0_u32;
    let status = loop {
        let mut status = 0;
        // SAFETY: waits for the child just made, without blocking, writing its status.
        let waited = unsafe { libc::waitpid(id, &raw mut status, libc::WNOHANG | libc::WUNTRACED) };
        if waited == 0 {
            // First, so that the role goes on for a while after each stop; of different lengths, so
            // that the signals come at different points of its work.
            std::thread::sleep(Duration::from_micros(200 + u64::from(looks % 7) * 150));
            if start.elapsed() > Duration::from_secs(60) {
                child.kill().unwrap();
            } else if role == RACE {
                // SAFETY: sends a signal to the child, which is not reaped yet.
                unsafe { libc::kill(id, libc::SIGTSTP) };
            } else if looks.is_multiple_of(20) {
                // Enter, for the step that reads a line.
                // SAFETY: writes one byte of this frame to the controller.
                unsafe { libc::write(controller.as_raw_fd(), c"\n".as_ptr().cast(), 1) };
            }
            looks += 1;
            continue;
        }
        assert_eq!(waited, id, "{}", std::io::Error::last_os_error());
        if !libc::WIFSTOPPED(status) {
            break ExitStatus::from_raw(status);
        }
        let found = (libc::WSTOPSIG(status), kept());
        // SAFETY: continues the child, which is not reaped yet.
        unsafe { libc::kill(id, libc::SIGCONT) };
        if found != (libc::SIGTSTP, before) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("{role}, stop {stops}: {found:?}, before {before:?}");
        }
        stops += 1;
    };
    let mut said = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut said)
        .unwrap();
    Some((status, stops, said))
}

/// The roles of this file.
pub(crate) fn role(role: &str) {
    if role == RACE { race() } else { steps() }
}

fn raise() {
    // SAFETY: raise takes a signal number.
    assert_eq!(unsafe { libc::raise(libc::SIGTSTP) }, 0);
}

/// What SIGTSTP does now.
fn action() -> libc::sighandler_t {
    // SAFETY: a zeroed sigaction is valid to write into; sigaction writes it during the call.
    unsafe {
        let mut now: libc::sigaction = std::mem::zeroed();
        assert_eq!(
            libc::sigaction(libc::SIGTSTP, std::ptr::null(), &raw mut now),
            0
        );
        now.sa_sigaction
    }
}

/// SIGTSTP does what it does by default, and stops this process, which leaves no request.
fn stops() {
    assert_eq!(action(), libc::SIG_DFL);
    raise();
    assert!(!suspend_requested());
}

/// SIGTSTP is taken: it asks the program to stop.
fn asks() {
    assert_ne!(action(), libc::SIG_DFL);
    raise();
    assert!(suspend_requested());
}

/// The program answers the request, which stops it, and SIGTSTP stops it by itself again.
fn stops_as_asked() {
    suspend_now();
    stops();
}

/// How often [`own`] ran.
static OWN: AtomicUsize = AtomicUsize::new(0);

extern "C" fn own(_: libc::c_int) {
    OWN.fetch_add(1, Ordering::SeqCst);
}

fn set(action: libc::sighandler_t) {
    // SAFETY: signal takes a number and a disposition, here the default or a handler that only
    // counts.
    let before = unsafe { libc::signal(libc::SIGTSTP, action) };
    assert_ne!(before, libc::SIG_ERR);
}

fn install(suspend: Suspend) {
    StopHandling::new().suspend(suspend).install().unwrap();
}

fn steps() {
    install(Suspend::RequestWhileHidden);
    stops();
    // A reading, given back by its drop and by its restore; what it refuses meanwhile leaves
    // SIGTSTP taken.
    let mut input = HiddenInput::open(CtrlC::Key).unwrap();
    end_waits(&mut input);
    asks();
    assert!(HiddenInput::open(CtrlC::Key).is_err());
    assert!(HiddenEcho::hide().is_err());
    assert_ne!(action(), libc::SIG_DFL);
    drop(input);
    stops_as_asked();
    let input = HiddenInput::open(CtrlC::Signal).unwrap();
    asks();
    input.restore().unwrap();
    stops_as_asked();
    // A hidden echo.
    let echo = HiddenEcho::hide().unwrap();
    asks();
    echo.restore().unwrap();
    stops_as_asked();
    a_line();
    stops();
    a_failed_open();
    stops();
    // The program's own handler comes back, and one it sets meanwhile stays.
    let handler = own as extern "C" fn(libc::c_int) as libc::sighandler_t;
    set(handler);
    let input = HiddenInput::open(CtrlC::Key).unwrap();
    assert_ne!(action(), handler);
    drop(input);
    raise();
    assert_eq!((action(), OWN.load(Ordering::SeqCst)), (handler, 1));
    set(libc::SIG_DFL);
    let input = HiddenInput::open(CtrlC::Key).unwrap();
    set(handler);
    drop(input);
    assert_eq!(action(), handler);
    set(libc::SIG_DFL);
    // An install while the terminal is switched takes SIGTSTP for it at once; the modes that take
    // it for good and this one follow each other either way.
    install(Suspend::AsInterrupt);
    let input = HiddenInput::open(CtrlC::Key).unwrap();
    install(Suspend::RequestWhileHidden);
    asks();
    drop(input);
    stops_as_asked();
    install(Suspend::Request);
    drop(HiddenInput::open(CtrlC::Key).unwrap());
    asks();
    install(Suspend::RequestWhileHidden);
    stops_as_asked();
    // An install that leaves Ctrl+Z alone keeps this too.
    install(Suspend::Unhandled);
    let input = HiddenInput::open(CtrlC::Key).unwrap();
    assert_ne!(action(), libc::SIG_DFL);
    drop(input);
    assert_eq!(action(), libc::SIG_DFL);
}

/// Each request ends one wait for a key, and the next reads one that this role's parent types: a
/// request that came before the wait, one that another thread took and one that the waiting thread
/// took.
fn end_waits(input: &mut HiddenInput) {
    let interrupted = std::io::ErrorKind::Interrupted;
    let long = Duration::from_secs(20);
    asks();
    let ended = input.key_within(long).map_err(|error| error.kind());
    assert_eq!(ended, Err(interrupted));
    assert!(input.key_within(long).unwrap());
    asks();
    let ended = input.next_char().map_err(|error| error.kind());
    assert_eq!(ended, Err(interrupted));
    assert!(input.next_char().unwrap().is_some());
    // SAFETY: names the calling thread.
    let waiting = unsafe { libc::pthread_self() };
    for on_the_waiting_thread in [false, true] {
        let start = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                if on_the_waiting_thread {
                    // SAFETY: the thread waits for this one, so it is there.
                    assert_eq!(unsafe { libc::pthread_kill(waiting, libc::SIGTSTP) }, 0);
                } else {
                    raise();
                }
            });
            while input.next_char().map_err(|error| error.kind()) != Err(interrupted) {
                assert!(start.elapsed() < long, "{on_the_waiting_thread}");
            }
        });
        assert!(input.next_char().unwrap().is_some());
    }
}

/// SIGTSTP is taken while a line is read: another thread looks, until it has seen it.
fn a_line() {
    let seen = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while action() == libc::SIG_DFL {
                std::thread::yield_now();
            }
            seen.store(true, Ordering::SeqCst);
        });
        while !seen.load(Ordering::SeqCst) {
            let mut line = SecretLine::with_capacity(8);
            assert_eq!(read_hidden_line("", &mut line).unwrap(), LineEnd::Entered);
        }
    });
}

/// An open that a handler's restore breaks off gives SIGTSTP back too.
fn a_failed_open() {
    let done = AtomicBool::new(false);
    let start = Instant::now();
    let failed = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::SeqCst) {
                restore_terminal_on_signal();
            }
        });
        let failed = loop {
            match HiddenInput::open(CtrlC::Key) {
                Err(error) => break Some(error.kind()),
                Ok(_) if start.elapsed() > Duration::from_secs(20) => break None,
                Ok(_) => {}
            }
        };
        done.store(true, Ordering::SeqCst);
        failed
    });
    assert_eq!(failed, Some(std::io::ErrorKind::Interrupted));
}

/// Switches the terminal and back for three seconds, some thousands of signals, until one has
/// come while it was switched too. A signal may break an open off.
fn race() {
    install(Suspend::RequestWhileHidden);
    let start = Instant::now();
    let mut rounds = 0;
    while rounds < 100 || start.elapsed() < Duration::from_secs(3) || !suspend_requested() {
        assert!(start.elapsed() < Duration::from_secs(40), "{rounds} rounds");
        let switched = if rounds % 2 == 0 {
            HiddenInput::open(CtrlC::Key).map(drop)
        } else {
            HiddenEcho::hide().map(drop)
        };
        if let Err(error) = switched {
            assert_eq!(error.kind(), std::io::ErrorKind::Interrupted, "{error}");
        }
        rounds += 1;
    }
}
