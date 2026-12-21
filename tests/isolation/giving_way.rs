//! A private screen up while the process isolates itself: its thread gives way, so that the
//! isolation finds one thread and reaches the whole process, and a new one takes it after.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::{Command, Stdio};

use secret_protection_core::{self as protect, PrivateScreen};

use crate::screen::{restrictions, threads};
use crate::terminal::{pseudo_terminal, shown};

/// Starts the `screen-up` role and expects it to end well.
pub(crate) fn a_screen_up_gives_way_to_isolation() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "screen-up")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    crate::support::role_ended("screen-up", output.status, &output.stderr);
}

/// The `screen-up` role: a screen entered without `prepare` and up when the process isolates
/// itself. The isolation reaches the whole process; after it a new thread of the session, as
/// restricted as the main one, writes through the descriptor the first one opened, which the
/// isolation would refuse to open again, and the leave clears the screen.
pub(crate) fn screen_up_role() {
    let Some((controller, terminal)) = pseudo_terminal() else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    // SAFETY: dup and dup2 take integers; the descriptors are this process's.
    let saved_error = unsafe {
        let saved = libc::dup(2);
        assert!(saved >= 0);
        assert_eq!(libc::dup2(terminal.as_raw_fd(), 2), 2);
        OwnedFd::from_raw_fd(saved)
    };
    let screen = PrivateScreen::enter().map_err(|error| error.to_string());
    let before = screen.as_ref().map_err(Clone::clone).and_then(|screen| {
        screen
            .write("before words")
            .map_err(|error| error.to_string())
    });
    let threads_up = threads().len();
    let isolation = protect::Isolation::enter();
    let words = "after words ".repeat(20);
    let after = screen
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|screen| screen.write(&words).map_err(|error| error.to_string()));
    let screen_thread = threads().into_iter().find(|thread| {
        crate::support::proc_text(format!("/proc/self/task/{thread}/comm"))
            .is_ok_and(|name| name.trim() == "private-screen")
    });
    // SAFETY: getpid only reads; the main thread's number is the process's.
    let main_thread = unsafe { libc::getpid() }.to_string();
    let restricted = screen_thread
        .as_deref()
        .map(|thread| (restrictions(thread), restrictions(&main_thread)));
    let left = screen.map(|screen| screen.leave().map_err(|error| error.to_string()));
    let threads_left = threads().len();
    // SAFETY: dup2 takes integers; standard error comes back for the checks below.
    unsafe { libc::dup2(saved_error.as_raw_fd(), 2) };
    let shown = shown(&controller);
    assert_eq!(before, Ok(()), "{shown:?}");
    assert_eq!(threads_up, 2);
    assert!(isolation.whole_process, "{isolation:?}");
    assert_eq!(after, Ok(()), "{shown:?}");
    let (screen_restrictions, main_restrictions) = restricted.unwrap();
    assert_eq!(screen_restrictions.len(), 3, "{screen_restrictions:?}");
    assert_eq!(screen_restrictions, main_restrictions);
    assert_eq!(left, Ok(Ok(())));
    assert_eq!(threads_left, 1);
    assert!(shown.starts_with("\x1b[?1049h"), "{shown:?}");
    let first = shown.find("before words").unwrap();
    assert!(shown[first..].contains(&words), "{shown:?}");
    assert!(shown.ends_with("\x1b[2J\x1b[H\x1b[?1049l"), "{shown:?}");
}
