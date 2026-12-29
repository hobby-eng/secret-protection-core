//! The programs that the shell of the check starts on its terminal.

use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use secret_protection_core::{
    CtrlC, HiddenEcho, HiddenInput, LineEnd, PrivateScreen, SecretLine, StopHandling,
    TerminalState, on_stop_signal, read_hidden_line, restore_terminal_before_exit, stop_signal,
};

use super::{ANYONES, PROGRAMS, WITHIN, until};
#[cfg(target_os = "linux")]
use super::{FIRST_UNNUMBERED, UNNUMBERED, UNTOLD};
use crate::pty::{set, settings};
use crate::support::refusal;

/// Whether this program's group is in front on its standard input. In a PID namespace of its own
/// both show as 0, whichever is there: a read of nothing tells it, which is refused from behind.
fn in_front() -> bool {
    // SAFETY: both only answer.
    let (front, own) = unsafe { (libc::tcgetpgrp(0), libc::getpgrp()) };
    if (front, own) != (0, 0) {
        return front == own;
    }
    crate::support::set_mask(libc::SIG_BLOCK, &[libc::SIGTTIN]);
    // SAFETY: reads no byte, so that no place for one is needed.
    let read = unsafe { libc::read(0, std::ptr::dangling_mut(), 0) };
    let error = io::Error::last_os_error().raw_os_error();
    crate::support::set_mask(libc::SIG_UNBLOCK, &[libc::SIGTTIN]);
    read == 0 || error != Some(libc::EIO)
}

/// Tells the shell that this program's switch of the terminal is made and read back.
fn say_switched() {
    io::stdout().write_all(b".").unwrap();
    io::stdout().flush().unwrap();
}

/// Handles the stop signals and has their thread put the terminal back and end the program.
fn handle(stops: StopHandling, isolated: bool) {
    stops.install().unwrap();
    if isolated {
        let _isolation = secret_protection_core::Isolation::enter();
    }
    on_stop_signal(|signal| {
        let _ = restore_terminal_before_exit();
        std::process::exit(signal.exit_status().into());
    })
    .unwrap();
}

/// How long the `slow` program is about its signal: more than a machine under load has taken to
/// give the thread that takes it a turn.
const SLOW: Duration = Duration::from_millis(400);

/// Reads on a second thread, and takes SIGTERM on this one only [`SLOW`] after the program was
/// first continued, as on a machine that has no turn for the thread earlier. Where a `bg` came
/// before the signal, that time is over by then and the signal is taken at once.
fn read_and_take_the_signal_late(line: &mut SecretLine) {
    static CONTINUED: AtomicBool = AtomicBool::new(false);
    extern "C" fn continued(_: libc::c_int) {
        CONTINUED.store(true, Ordering::SeqCst);
    }
    crate::support::set_mask(libc::SIG_BLOCK, &[libc::SIGTERM]);
    handle_masking();
    let note = continued as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: signal takes a number and a handler that only stores a flag.
    assert_ne!(unsafe { libc::signal(libc::SIGCONT, note) }, libc::SIG_ERR);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let read = read_hidden_line("", line).map_err(|error| error.kind());
            assert_eq!(read.unwrap_err(), io::ErrorKind::Interrupted);
        });
        until("the program continued", || CONTINUED.load(Ordering::SeqCst));
        std::thread::sleep(SLOW);
        crate::support::set_mask(libc::SIG_UNBLOCK, &[libc::SIGTERM]);
        std::thread::sleep(WITHIN);
    });
}

/// Handles SIGTERM as a program may by itself: every signal waits while its handler runs.
fn handle_masking() {
    extern "C" fn put_back_and_end(_: libc::c_int) {
        secret_protection_core::restore_terminal_on_signal();
        // SAFETY: _exit takes an integer.
        unsafe { libc::_exit(143) };
    }
    // SAFETY: a zeroed sigaction is valid; the calls fill its mask and read it, and it lives for
    // them.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = put_back_and_end as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::sigfillset(&raw mut action.sa_mask);
        let set = libc::sigaction(libc::SIGTERM, &raw const action, std::ptr::null_mut());
        assert_eq!(set, 0);
    }
}

/// What the program `role` does about the stop signals, and its isolation.
fn prepare(role: &str, restarting: bool, isolated: bool) {
    match role {
        "handled" | "key" | "ignoring-echo" | "screen-handled" | "shown-handled" => {
            handle(StopHandling::new(), isolated)
        }
        // Its thread of the stop signals was there before, and stays as it is.
        "isolating-echo" => {
            handle(StopHandling::new(), false);
            let _isolation = secret_protection_core::Isolation::enter();
        }
        "masking-key" => handle_masking(),
        // Its own code looks for the signal and ends the program.
        "late-echo" | "late-state" => StopHandling::new().install().unwrap(),
        _ if restarting => handle(StopHandling::new().restart_calls(), isolated),
        "on-another-thread" => {
            handle(StopHandling::new(), isolated);
            crate::support::set_mask(libc::SIG_BLOCK, &[libc::SIGTERM]);
        }
        _ if isolated => {
            let _isolation = secret_protection_core::Isolation::enter();
        }
        _ => {}
    }
}

/// Reads a line whose middle is a stop and `fg`, or before it `bg`, where a program that ignores
/// the stop of a change from behind could make one.
fn read_on_once_continued(role: &str) {
    if role == "ignoring-continued" {
        // SAFETY: signal takes integers.
        unsafe { libc::signal(libc::SIGTTOU, libc::SIG_IGN) };
    }
    let mut input = HiddenInput::open(CtrlC::Signal).unwrap();
    for key in ['t', 'y'] {
        assert_eq!(input.next_char().unwrap(), Some(key));
    }
    say_switched();
    for key in ['p', 'e', 'd', '\n'] {
        // From behind it finds no key either: what waits there is the shell's.
        if role == "looking-continued" {
            while !input.key_within(Duration::from_millis(50)).unwrap() {}
            assert!(in_front(), "a key of another program's");
        }
        let typed = loop {
            let typed = input.next_char().unwrap();
            if typed != Some(ANYONES) {
                break typed;
            }
        };
        assert_eq!(typed, Some(key));
    }
    input.restore().unwrap();
}

/// Reads without a terminal of its own, and tells what the shell's settings made of it.
fn read_until_the_shell_comes() {
    let options = secret_protection_core::Options::new().leave_terminal();
    let _isolation = secret_protection_core::Isolation::enter_with(options);
    let mut input = HiddenInput::open(CtrlC::Signal).unwrap();
    say_switched();
    let theirs = "another program set the terminal";
    for _ in 0..2 {
        let read = refusal(input.next_char()).unwrap();
        assert!(read.starts_with(theirs), "{read}");
    }
    let left = refusal(input.restore()).unwrap();
    assert!(left.starts_with(theirs), "{left}");
}

/// Changes the terminal in front, and puts it back once the shell has it.
fn put_back_from_behind(role: &str) {
    until("the front", in_front);
    let state = TerminalState::save().unwrap();
    let late = role.starts_with("late-");
    let shell_in_front = || {
        until("the shell in front", || !in_front());
        if late {
            until("the signal", || stop_signal().is_some());
        }
    };
    match role {
        "echo" | "late-echo" => {
            let echo = HiddenEcho::hide().unwrap();
            say_switched();
            shell_in_front();
            let _ = echo.restore();
        }
        "input" => {
            let input = HiddenInput::open(CtrlC::Signal).unwrap();
            shell_in_front();
            drop(input);
        }
        _ => {
            // As a command would that turned the echo off and ended.
            let own = io::stdin().as_fd().try_clone_to_owned().unwrap();
            let mut now = settings(0);
            now.c_lflag &= !libc::ECHO;
            set(own.as_raw_fd(), &now);
            say_switched();
            shell_in_front();
            let _ = state.restore();
        }
    }
    if late {
        std::process::exit(143);
    }
    std::thread::sleep(WITHIN);
}

/// Runs the program `role` as a child of this one, which ends as it does. A signal meant for that
/// one alone does not end this one.
fn run_beneath(role: &str) {
    for signal in [libc::SIGUSR1, libc::SIGTERM] {
        // SAFETY: signal takes integers.
        unsafe { libc::signal(signal, libc::SIG_IGN) };
    }
    let mut child = Command::new(std::env::current_exe().unwrap());
    let ended = child.env(crate::ROLE, format!("{PROGRAMS}{role}")).status();
    std::process::exit(ended.unwrap().code().unwrap_or(1));
}

/// Takes `signal` from now on, and says whether it came.
fn told_by(signal: libc::c_int) -> impl Fn() -> bool {
    static TOLD: AtomicBool = AtomicBool::new(false);
    extern "C" fn told(_: libc::c_int) {
        TOLD.store(true, Ordering::SeqCst);
    }
    let note = told as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: signal takes a number and a handler that only stores a flag.
    assert_ne!(unsafe { libc::signal(signal, note) }, libc::SIG_ERR);
    || TOLD.load(Ordering::SeqCst)
}

/// Turns the echo off, and on again once it is told to by SIGUSR1: a wait for `fg` until then
/// sleeps, however slow the system is to start a program.
fn put_back_once_told() {
    let told = told_by(libc::SIGUSR1);
    let echo = HiddenEcho::hide().unwrap();
    say_switched();
    until("the word", told);
    let before = worked();
    echo.restore().unwrap();
    let waiting = worked() - before;
    assert!(waiting < Duration::from_millis(250), "{waiting:?}");
}

/// How long this program has run on a processor.
fn worked() -> Duration {
    // SAFETY: a zeroed rusage is valid; the call writes it, which lives for it.
    let used = unsafe {
        let mut used: libc::rusage = std::mem::zeroed();
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, &raw mut used), 0);
        used
    };
    let time = |part: libc::timeval| {
        Duration::from_secs(part.tv_sec.try_into().unwrap())
            + Duration::from_micros(part.tv_usec.try_into().unwrap())
    };
    time(used.ru_utime) + time(used.ru_stime)
}

/// A program whose parent, or the script above it, leaves it without a shell.
#[allow(clippy::print_stdout, reason = "the program left behind answers there")]
fn without_a_shell(role: &str) {
    match role {
        "parent" => {
            let mut child = Command::new(std::env::current_exe().unwrap());
            child.env(crate::ROLE, format!("{PROGRAMS}orphan"));
            drop(child.spawn().unwrap());
        }
        "leaving-parent" | "leaving-script" => {
            let beneath = if role == "leaving-script" {
                "script"
            } else {
                "left-behind"
            };
            let told = told_by(libc::SIGUSR1);
            let mut child = Command::new(std::env::current_exe().unwrap());
            child.env(crate::ROLE, format!("{PROGRAMS}{beneath}"));
            drop(child.spawn().unwrap());
            // Until the shell has heard that the reading has the terminal: it sets its own next.
            until("the word", told);
        }
        "script" => {
            let mut child = Command::new(std::env::current_exe().unwrap());
            child.env(crate::ROLE, format!("{PROGRAMS}left-behind"));
            assert!(child.status().unwrap().success());
        }
        "left-behind" => {
            let mut input = HiddenInput::open(CtrlC::Signal).unwrap();
            say_switched();
            until("the shell in front", || !in_front());
            // One that waits on ends by it, and the check that reads its answer goes on.
            // SAFETY: alarm takes a number.
            unsafe { libc::alarm(10) };
            let start = Instant::now();
            while !input.key_within(Duration::from_millis(50)).unwrap() {
                assert!(start.elapsed() < WITHIN, "nothing to read");
            }
            let refused = input.next_char().map_err(|error| error.raw_os_error());
            print!("{:?}", refused.unwrap_err());
        }
        _ => {
            // SAFETY: getppid only answers.
            let parent = || unsafe { libc::getppid() };
            let first = parent();
            // The parent may be gone already.
            let start = Instant::now();
            while parent() == first && start.elapsed() < Duration::from_secs(1) {
                std::thread::sleep(Duration::from_millis(1));
            }
            let refused = read_hidden_line("", &mut SecretLine::with_capacity(64))
                .map_err(|error| error.raw_os_error());
            print!("{:?}", refused.unwrap_err());
        }
    }
}

/// A program of the shell.
pub(super) fn program_role(role: &str) {
    // Whatever goes wrong, no program is left behind.
    // SAFETY: alarm takes an integer.
    unsafe { libc::alarm(120) };
    #[cfg(target_os = "linux")]
    for (within, first) in [(UNNUMBERED, "beneath-"), (FIRST_UNNUMBERED, "")] {
        if let Some(role) = role.strip_prefix(within) {
            crate::linux::enter_pid_namespace();
            return run_beneath(&format!("{first}{role}"));
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(role) = role.strip_prefix(UNTOLD) {
        let own = crate::linux::enter_pid_namespace();
        // As root of the namespace the next program may mount in it.
        std::fs::write("/proc/self/uid_map", format!("0 {own} 1")).unwrap();
        return run_beneath(&format!("covering-{role}"));
    }
    #[cfg(target_os = "linux")]
    let role = role.strip_prefix("covering-").map_or(role, |role| {
        crate::linux::cover_proc();
        role
    });
    if let Some(role) = role.strip_prefix("beneath-") {
        return run_beneath(role);
    }
    let (isolated, role) = match role.strip_prefix("isolated-") {
        Some(role) => (true, role),
        None => (false, role),
    };
    // What the program does on a thread beside its main one, which waits for it.
    let (second, role) = match role.strip_prefix("second-") {
        Some(role) => (true, role),
        None => (false, role),
    };
    let (restarting, role) = match role.strip_prefix("restarting-") {
        Some(role) => (true, role),
        None => (role == "restarting", role),
    };
    if matches!(
        role,
        "key"
            | "masking-key"
            | "continued"
            | "looking-continued"
            | "ignoring-continued"
            | "left-behind"
            | "without-a-terminal"
    ) {
        // Before the isolation, after which the system no longer says who is in front.
        until("the front", in_front);
    }
    prepare(role, restarting, isolated);
    let mut line = SecretLine::with_capacity(64);
    match role {
        _ if second => {
            let reading = || read_hidden_line("", &mut line).map_err(|error| error.kind());
            let read = std::thread::scope(|scope| scope.spawn(reading).join().unwrap());
            assert_eq!(read.unwrap_err(), io::ErrorKind::Interrupted);
            std::thread::sleep(WITHIN);
        }
        "slow" => read_and_take_the_signal_late(&mut line),
        "screen-plain" | "screen-handled" => {
            let _screen = PrivateScreen::enter();
            std::thread::sleep(WITHIN);
        }
        "shown-handled" => {
            let screen = PrivateScreen::enter().unwrap();
            screen.write("shown").unwrap();
            std::thread::sleep(WITHIN);
        }
        "parent" | "leaving-parent" | "leaving-script" | "script" | "left-behind" | "orphan" => {
            without_a_shell(role);
        }
        "without-a-terminal" => read_until_the_shell_comes(),
        "reading" => {
            assert_eq!(read_hidden_line("", &mut line).unwrap(), LineEnd::Entered);
            assert_eq!(line.as_str(), "typed");
        }
        "continued" | "looking-continued" | "ignoring-continued" => read_on_once_continued(role),
        "hiding" => {
            let echo = match HiddenEcho::hide() {
                Ok(echo) => echo,
                // The thread of the stop signals ends the program.
                Err(error) => {
                    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                    return std::thread::sleep(WITHIN);
                }
            };
            let mut typed = String::new();
            io::stdin().read_line(&mut typed).unwrap();
            assert_eq!(typed, "typed\n");
            echo.restore().unwrap();
        }
        "told" => put_back_once_told(),
        "idle" => std::thread::sleep(6 * WITHIN),
        "echo" | "input" | "state" | "late-echo" | "late-state" => put_back_from_behind(role),
        "ending" => {
            until("the front", in_front);
            let echo = HiddenEcho::hide().unwrap();
            say_switched();
            until("the shell in front", || !in_front());
            // The shell sets its own meanwhile.
            until("the shell's settings", || {
                settings(0).c_lflag & libc::ECHO != 0
            });
            let kept = "the terminal did not take its settings back";
            assert_eq!(
                refusal(restore_terminal_before_exit()).as_deref(),
                Some(kept)
            );
            let behind = "another program has the terminal in front; its settings were left as \
                          they are";
            assert_eq!(refusal(echo.restore()).as_deref(), Some(behind));
            let saved = TerminalState::save().unwrap();
            assert_eq!(refusal(saved.restore()).as_deref(), Some(behind));
            let ending = Some(crate::support::ENDING);
            assert_eq!(refusal(HiddenEcho::hide()).as_deref(), ending);
            let opened = HiddenInput::open(CtrlC::Signal);
            assert_eq!(refusal(opened).as_deref(), ending);
        }
        "ignoring-echo" | "isolating-echo" | "late-isolated-echo" => {
            // SAFETY: signal takes integers.
            unsafe { libc::signal(libc::SIGTTOU, libc::SIG_IGN) };
            let _echo = HiddenEcho::hide().unwrap();
            if role == "late-isolated-echo" {
                // Isolated by then, the thread that puts the terminal back.
                let _isolation = secret_protection_core::Isolation::enter();
                let told = told_by(libc::SIGTERM);
                say_switched();
                until("the word", told);
                // Refused where another program is in front.
                let _ = restore_terminal_before_exit();
                std::process::exit(143);
            }
            say_switched();
            std::thread::sleep(WITHIN);
        }
        "key" | "masking-key" => {
            let mut input = HiddenInput::open(CtrlC::Signal).unwrap();
            say_switched();
            let waited = input.next_char().map_err(|error| error.kind());
            assert_eq!(waited, Err(io::ErrorKind::Interrupted));
            drop(input);
            std::thread::sleep(WITHIN);
        }
        _ => {
            let read = read_hidden_line("", &mut line).map_err(|error| error.kind());
            assert_eq!(read.unwrap_err(), io::ErrorKind::Interrupted);
            // The thread of the stop signals ends the program.
            std::thread::sleep(WITHIN);
        }
    }
}
