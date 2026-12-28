//! An abort that is no panic, in a program that takes the stop signals, while a private screen is
//! up: the handler of SIGABRT leaves the screen before the process ends. And an exit from one
//! thread while others use the terminal, which `restore_terminal_before_exit` puts back.
#![allow(
    unsafe_code,
    reason = "tcflow, fork, waitpid and _exit are foreign functions"
)]

use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

use secret_protection_core::{
    CtrlC, HiddenEcho, HiddenInput, PrivateScreen, SecretLine, StopHandling, read_hidden_line,
    restore_terminal_before_exit,
};

use crate::terminal::{pseudo_terminal, settings, shown};

/// What the name of each role starts with; a case follows.
pub(crate) const ROLES: &str = "screen-abort-";
pub(crate) const EXITS: &str = "screen-exit-";

/// How a screen is left, whole.
const LEAVE: &str = "\x1b[2J\x1b[H\x1b[?1049l";

/// The process ends by SIGABRT with the terminal's modes back and the screen left once, nothing
/// written after it: with nothing else at work, while another thread writes, beside another
/// thread's leave, after the screen was left, after a child of `fork` aborted, which leaves its
/// parent's screen up, and after isolation. On a terminal whose output is stopped the handler gives
/// up, and the process still ends.
pub(crate) fn an_abort_leaves_the_private_screen() {
    let mut cases = vec!["plain", "left", "forked"];
    // Each run meets the other thread at another point of its write or leave.
    cases.extend(["writing", "leaving"].iter().flat_map(|case| [*case; 10]));
    // Only Linux's pseudo-terminals are known to take no output once stopped; there too a filter
    // is in force after isolation.
    if cfg!(target_os = "linux") {
        cases.extend(["stopped", "isolated"]);
    }
    for case in cases {
        #[cfg(target_os = "linux")]
        if case == "stopped" && !crate::screen::waits_are_told() {
            crate::support::not_checked(
                "an abort beside a write that waits: the kernel tells none",
            );
            continue;
        }
        let Some((status, seen)) = ended_on_a_terminal(&format!("{ROLES}{case}")) else {
            return crate::support::skip("no pseudo-terminal");
        };
        assert_eq!(status.signal(), Some(libc::SIGABRT), "{case} {seen:?}");
        assert!(seen.contains("abort words"), "{case} {seen:?}");
        let left = seen.matches("\x1b[?1049l").count();
        if case == "stopped" {
            assert_eq!(left, 0, "{seen:?}");
            assert!(!seen.contains("waiting words"), "{seen:?}");
        } else {
            assert_eq!(left, 1, "{case} {seen:?}");
            assert!(seen.ends_with(LEAVE), "{case} {seen:?}");
        }
        assert_eq!(seen.contains("parent words"), case == "forked", "{seen:?}");
    }
}

/// Runs `role` on a terminal of its own until it ends, checks that the terminal's modes are back
/// as they were, and gives how it ended and what the terminal was sent; `None` without a terminal.
fn ended_on_a_terminal(role: &str) -> Option<(ExitStatus, String)> {
    let (controller, terminal) = pseudo_terminal()?;
    let original = settings(terminal.as_raw_fd());
    let start = Instant::now();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, role)
        .env("TERM", "xterm")
        .stdin(terminal.try_clone().unwrap())
        .stdout(terminal.try_clone().unwrap())
        .stderr(terminal.try_clone().unwrap())
        .spawn()
        .unwrap();
    // Read meanwhile, so that a full terminal holds up no write.
    let mut seen = String::new();
    let status = loop {
        seen.push_str(&shown(&controller));
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > Duration::from_secs(20) {
            child.kill().unwrap();
            break child.wait().unwrap();
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    let after = settings(terminal.as_raw_fd());
    // SAFETY: tcflow takes integers; output goes on for the controller to read.
    unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOON) };
    seen.push_str(&shown(&controller));
    // PENDIN and FLUSHO are the terminal's own state: macOS sets PENDIN when line editing comes
    // back on.
    let settings_only = !(libc::PENDIN | libc::FLUSHO);
    assert_eq!(
        (after.c_lflag & settings_only, after.c_iflag),
        (original.c_lflag & settings_only, original.c_iflag),
        "{role} {seen:?}"
    );
    Some((status, seen))
}

/// A thread ends the process with `std::process::exit` after `restore_terminal_before_exit`, while
/// others are at a reading, a private screen or a hidden echo, whose drops never run: the
/// terminal's modes are back, a screen that was up is left once, with nothing written after, and
/// nothing switches the terminal again in between.
pub(crate) fn an_exit_puts_the_terminal_back() {
    let mut cases = vec!["reading", "echo", "left"];
    // Each run meets the other thread at another point of its write, leave or reading.
    cases.extend(
        ["writing", "leaving", "opening"]
            .iter()
            .flat_map(|case| [*case; 10]),
    );
    for case in cases {
        let Some((status, seen)) = ended_on_a_terminal(&format!("{EXITS}{case}")) else {
            return crate::support::skip("no pseudo-terminal");
        };
        assert_eq!(status.code(), Some(7), "{case} {seen:?}");
        let screens = usize::from(!matches!(case, "echo" | "opening"));
        assert_eq!(
            seen.matches("\x1b[?1049l").count(),
            screens,
            "{case} {seen:?}"
        );
        assert_eq!(seen.ends_with(LEAVE), screens == 1, "{case} {seen:?}");
    }
}

/// The roles that exit: the case, on other threads than the one that ends the process.
pub(crate) fn screen_exit_role(role: &str) {
    let up = || {
        let screen = PrivateScreen::enter().unwrap();
        screen.write("exit words").unwrap();
        screen
    };
    let (ready, started) = std::sync::mpsc::channel();
    let case = role.strip_prefix(EXITS).unwrap().to_owned();
    std::thread::spawn(move || match case.as_str() {
        "echo" => {
            let _echo = HiddenEcho::hide().unwrap();
            ready.send(()).unwrap();
            std::thread::park();
        }
        "opening" => {
            drop(HiddenInput::open(CtrlC::Key).unwrap());
            ready.send(()).unwrap();
            // Until the exit refuses the next one.
            while HiddenInput::open(CtrlC::Key).is_ok() {}
        }
        "writing" => {
            let screen = up();
            ready.send(()).unwrap();
            while screen.write("waiting words ").is_ok() {}
        }
        "left" | "leaving" => {
            let screen = up();
            if case == "leaving" {
                ready.send(()).unwrap();
            }
            screen.leave().unwrap();
            let _ = ready.send(());
        }
        _ => {
            let _screen = up();
            // The reading waits by the time the exit begins: it has switched the terminal. One that
            // is refused never does, and the check fails.
            let before = settings(0).c_lflag;
            std::thread::spawn(move || {
                let late = Instant::now() + Duration::from_secs(10);
                while settings(0).c_lflag == before {
                    assert!(
                        Instant::now() < late,
                        "no hidden reading within ten seconds"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
                ready.send(()).unwrap();
            });
            let mut line = SecretLine::with_capacity(16);
            // No one types: the reading waits, or the exit's restore ends it.
            let _ = read_hidden_line("", &mut line);
            std::thread::park();
        }
    });
    started.recv().unwrap();
    std::thread::sleep(Duration::from_millis(5));
    restore_terminal_before_exit().unwrap();
    // Closed from here on: nothing switches the terminal for a drop that never comes.
    assert!(HiddenInput::open(CtrlC::Key).is_err());
    assert!(HiddenEcho::hide().is_err());
    assert!(PrivateScreen::enter().is_err());
    std::process::exit(7);
}

/// The roles: a hidden reading open and a private screen up, then the case, then an abort.
pub(crate) fn screen_abort_role(role: &str) {
    let case = role.strip_prefix(ROLES).unwrap();
    StopHandling::new().install().unwrap();
    #[cfg(target_os = "linux")]
    let _isolation = (case == "isolated").then(|| {
        PrivateScreen::prepare().unwrap();
        secret_protection_core::Isolation::enter()
    });
    let _input = HiddenInput::open(CtrlC::Key).unwrap();
    let screen = PrivateScreen::enter().unwrap();
    screen.write("abort words").unwrap();
    match case {
        "left" => screen.leave().unwrap(),
        "leaving" => {
            std::thread::spawn(move || screen.leave());
        }
        "forked" => {
            a_child_aborts();
            screen.write("parent words").unwrap();
            std::mem::forget(screen);
        }
        "writing" => {
            std::thread::spawn(move || while screen.write("waiting words ").is_ok() {});
            std::thread::sleep(Duration::from_millis(20));
        }
        #[cfg(target_os = "linux")]
        "stopped" => {
            let at_rest = crate::screen::screen_at_rest();
            // SAFETY: tcflow takes integers.
            assert_eq!(unsafe { libc::tcflow(2, libc::TCOOFF) }, 0);
            std::thread::spawn(move || screen.write("waiting words "));
            // The parent reads this terminal.
            let waits = crate::screen::a_write_waits(&at_rest);
            assert!(waits, "no write waits within ten seconds");
        }
        // Up until the abort.
        _ => std::mem::forget(screen),
    }
    std::process::abort();
}

/// A child of `fork` that aborts at once, as its handler finds its parent's screen up.
fn a_child_aborts() {
    // SAFETY: the child calls `abort` alone, whose handler makes only calls a handler may make.
    let child = unsafe { libc::fork() };
    if child == 0 {
        std::process::abort();
    }
    let mut status = 0;
    // SAFETY: waits for the child just made, writing its status.
    assert_eq!(unsafe { libc::waitpid(child, &raw mut status, 0) }, child);
    assert!(libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGABRT);
}
