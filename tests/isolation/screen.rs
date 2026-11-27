//! A secret line read from a script's standard input, and the way out of a signal handler: the
//! roles run in a process of one thread, the second on a pseudo-terminal of its own that it makes
//! its controlling terminal, so that Ctrl+C typed there is a real SIGINT.

use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use secret_protection_core::{self as protect, CtrlC, HiddenInput, PrivateScreen};

/// Starts the `secret-line` role with two lines and a last one without its break on its
/// standard input, and expects it to end well.
pub(crate) fn secret_lines_come_from_standard_input_one_at_a_time() {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "secret-line")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(b"first secret\nsecond\r\n").unwrap();
    input.write_all(&[b'x'; 80]).unwrap();
    input.write_all(b"\nlast").unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    crate::support::role_ended("secret-line", output.status, &output.stderr);
}

/// The `secret-line` role: each line in turn, nothing read past it, then the end.
pub(crate) fn secret_line_role() {
    let line = |capacity| {
        let line = protect::read_secret_line(capacity).unwrap();
        line.map(|line| line.as_str().unwrap().to_owned())
    };
    assert_eq!(line(64).as_deref(), Some("first secret"));
    // What follows the first line is still in the pipe, as read(2) sees it.
    let mut byte = [0_u8; 1];
    // SAFETY: read writes at most one byte, into the array, which lives for the call.
    let read = unsafe { libc::read(0, byte.as_mut_ptr().cast(), 1) };
    assert_eq!((read, &byte), (1, b"s"));
    assert_eq!(line(64).as_deref(), Some("econd"));
    // A line longer than allowed is refused and dropped whole, so the next comes as itself.
    let refused = protect::read_secret_line(64)
        .map(|_| ())
        .map_err(|error| error.kind());
    assert_eq!(refused, Err(io::ErrorKind::InvalidInput));
    assert_eq!(line(64).as_deref(), Some("last"));
    assert_eq!(line(64), None);
}

/// Starts the `terminal-signal` role and expects it to end well.
pub(crate) fn a_signal_handler_puts_the_terminal_and_the_screen_back() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "terminal-signal")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    crate::support::role_ended("terminal-signal", output.status, &output.stderr);
}

/// Set by the handler of SIGINT once it has put the terminal back.
static SIGNALLED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_interrupt(_: libc::c_int) {
    protect::restore_terminal_on_signal();
    SIGNALLED.store(true, Ordering::SeqCst);
}

/// The `terminal-signal` role: on its own controlling terminal, with the private screen up and
/// the keys hidden but Ctrl+C a signal, a Ctrl+C typed while it waits for a key ends the wait;
/// its handler has put the settings back and stopped the screen's writes, and the screen's drop,
/// in the ordinary code after it, clears the screen.
pub(crate) fn terminal_signal_role() {
    let Some((controller, terminal)) = pseudo_terminal() else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    // SAFETY: dup, dup2, setsid, signal and ioctl take integers; the descriptors are this
    // process's.
    let saved_error = unsafe {
        let saved = libc::dup(2);
        assert!(saved >= 0);
        assert!(libc::setsid() > 0);
        // The session ends with a hangup once the controller closes, at the end of the role.
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        // libc declares TIOCSCTTY narrower than ioctl takes it on Apple systems.
        #[cfg(target_vendor = "apple")]
        let take = libc::c_ulong::from(libc::TIOCSCTTY);
        #[cfg(not(target_vendor = "apple"))]
        let take = libc::TIOCSCTTY;
        assert_eq!(libc::ioctl(terminal.as_raw_fd(), take, 0), 0);
        assert_eq!(libc::dup2(terminal.as_raw_fd(), 0), 0);
        assert_eq!(libc::dup2(terminal.as_raw_fd(), 2), 2);
        OwnedFd::from_raw_fd(saved)
    };
    let before = settings(0);
    handle_interrupt();
    let screen = PrivateScreen::enter();
    let input = HiddenInput::open(CtrlC::Signal);
    let switched = settings(0);
    // Nothing is read off the terminal before the Ctrl+C, whose flush without NOFLSH would drop
    // the switch to the screen where the controller reads the output queue, as on macOS. On
    // Linux it drops only what the controller has not taken in yet: there the unit test's
    // read-back of NOFLSH is the check.
    // Ctrl+C from another thread, which blocks SIGINT so that this one, waiting, takes it.
    let typist = controller.try_clone().unwrap();
    let typing = std::thread::spawn(move || {
        block_interrupt();
        std::thread::sleep(Duration::from_millis(200));
        // SAFETY: write reads one byte, which lives for the call.
        unsafe { libc::write(typist.as_raw_fd(), b"\x03".as_ptr().cast(), 1) };
    });
    let mut input = input.unwrap();
    let waited = input.next_char().map_err(|error| error.kind());
    typing.join().unwrap();
    let after = settings(0);
    let up = PrivateScreen::is_up();
    let refused = screen
        .as_ref()
        .is_ok_and(|screen| screen.write("after the signal").is_err());
    let restored = input.restore().map_err(|error| error.to_string());
    drop(screen);
    // SAFETY: dup2 takes integers; standard error comes back for the checks below.
    unsafe { libc::dup2(saved_error.as_raw_fd(), 2) };
    let left = shown(&controller);
    assert_eq!(switched.c_lflag & (libc::ECHO | libc::ICANON), 0);
    assert_ne!(switched.c_lflag & libc::ISIG, 0);
    assert_eq!(waited, Err(io::ErrorKind::Interrupted));
    assert!(SIGNALLED.load(Ordering::SeqCst));
    assert!(up, "the handler leaves the clearing to the program");
    assert!(refused, "the screen took a write after the handler");
    assert_eq!(
        (after.c_lflag & libc::ECHO, after.c_iflag, after.c_cc),
        (before.c_lflag & libc::ECHO, before.c_iflag, before.c_cc)
    );
    assert_eq!(restored, Ok(()));
    assert!(left.starts_with("\x1b[?1049h"), "{left:?}");
    assert!(left.ends_with("\x1b[2J\x1b[H\x1b[?1049l"), "{left:?}");
}

/// Starts the `fork-guards` role and expects it to end well.
pub(crate) fn a_child_of_fork_leaves_its_parents_terminal_alone() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "fork-guards")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    crate::support::role_ended("fork-guards", output.status, &output.stderr);
}

/// The `fork-guards` role: with the private screen up and the keys hidden on a pseudo-terminal, a
/// child of `fork` takes the way out of a signal handler and drops its copies of both; the
/// parent's screen stays up and its terminal switched, until the parent leaves and restores.
pub(crate) fn fork_guards_role() {
    let Some((controller, terminal)) = pseudo_terminal() else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    // SAFETY: dup and dup2 take integers; the descriptors are this process's.
    let saved_error = unsafe {
        let saved = libc::dup(2);
        assert!(saved >= 0);
        assert_eq!(libc::dup2(terminal.as_raw_fd(), 0), 0);
        assert_eq!(libc::dup2(terminal.as_raw_fd(), 2), 2);
        OwnedFd::from_raw_fd(saved)
    };
    let screen = PrivateScreen::enter().unwrap();
    let input = HiddenInput::open(CtrlC::Signal).unwrap();
    let switched = settings(0);
    // SAFETY: fork copies this process of one thread; the child ends with _exit, running nothing
    // of the parent's on its way out.
    let child = unsafe { libc::fork() };
    if child == 0 {
        protect::restore_terminal_on_signal();
        drop(screen);
        drop(input);
        // SAFETY: _exit ends the child at once.
        unsafe { libc::_exit(0) };
    }
    assert!(child > 0);
    let mut status = 0;
    // SAFETY: waitpid writes the child's status into the int, which lives for the call.
    let waited = unsafe { libc::waitpid(child, &mut status, 0) };
    let after_child = settings(0);
    let shown_after_child = shown(&controller);
    let restored = input.restore().map_err(|error| error.to_string());
    let left = screen.leave().map_err(|error| error.to_string());
    // SAFETY: dup2 takes integers; standard error comes back for the checks below.
    unsafe { libc::dup2(saved_error.as_raw_fd(), 2) };
    let left_shown = shown(&controller);
    assert_eq!(waited, child);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    assert_eq!(
        (after_child.c_lflag, after_child.c_iflag, after_child.c_cc),
        (switched.c_lflag, switched.c_iflag, switched.c_cc),
        "the child left the parent's terminal switched"
    );
    assert!(
        shown_after_child.starts_with("\x1b[?1049h"),
        "{shown_after_child:?}"
    );
    assert!(
        !shown_after_child.contains("\x1b[?1049l"),
        "{shown_after_child:?}"
    );
    assert_eq!((restored, left), (Ok(()), Ok(())));
    assert!(
        left_shown.ends_with("\x1b[2J\x1b[H\x1b[?1049l"),
        "{left_shown:?}"
    );
}

/// Starts the `screen-session` role and expects it to end well.
pub(crate) fn a_private_screen_writes_to_its_own_session_only() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "screen-session")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    crate::support::role_ended("screen-session", output.status, &output.stderr);
}

/// The `screen-session` role: a private screen writes to the terminal it was entered on after
/// standard error goes elsewhere; once a handler stopped it, it writes nothing more and no other
/// screen is entered until its guard leaves it, which clears it; the next one is a session of its
/// own on the terminal standard error is then.
pub(crate) fn screen_session_role() {
    let (Some((first_controller, first)), Some((second_controller, second))) =
        (pseudo_terminal(), pseudo_terminal())
    else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    // SAFETY: dup and dup2 take integers; the descriptors are this process's.
    let saved_error = unsafe {
        let saved = libc::dup(2);
        assert!(saved >= 0);
        assert_eq!(libc::dup2(first.as_raw_fd(), 2), 2);
        OwnedFd::from_raw_fd(saved)
    };
    let screen = PrivateScreen::enter().unwrap();
    // SAFETY: as above.
    assert_eq!(unsafe { libc::dup2(second.as_raw_fd(), 2) }, 2);
    screen.write("first words").unwrap();
    protect::restore_terminal_on_signal();
    let after = screen
        .write("after the way out")
        .map_err(|error| error.kind());
    let stopped_up = PrivateScreen::is_up();
    let entered_meanwhile = PrivateScreen::enter().is_ok();
    drop(screen);
    let next = PrivateScreen::enter().unwrap();
    let still_up = PrivateScreen::is_up();
    next.write("second words").unwrap();
    let left = next.leave().map_err(|error| error.to_string());
    // SAFETY: dup2 takes integers; standard error comes back for the checks below.
    unsafe { libc::dup2(saved_error.as_raw_fd(), 2) };
    let first_shown = shown(&first_controller);
    let second_shown = shown(&second_controller);
    assert!(first_shown.contains("first words"), "{first_shown:?}");
    assert!(
        first_shown.ends_with("\x1b[2J\x1b[H\x1b[?1049l"),
        "{first_shown:?}"
    );
    assert!(after.is_err());
    assert!(
        !first_shown.contains("after the way out"),
        "{first_shown:?}"
    );
    assert!(!second_shown.contains("first words"), "{second_shown:?}");
    assert!(stopped_up && !entered_meanwhile);
    assert!(still_up);
    assert_eq!(left, Ok(()));
    assert!(second_shown.starts_with("\x1b[?1049h"), "{second_shown:?}");
    assert!(second_shown.contains("second words"), "{second_shown:?}");
    assert_eq!(
        second_shown.matches("\x1b[?1049l").count(),
        1,
        "{second_shown:?}"
    );
}

/// Starts the `screen-ctrl-c` role and expects it to end well.
#[cfg(target_os = "linux")]
pub(crate) fn ctrl_c_on_a_stopped_terminal_is_handled_by_another_thread() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "screen-ctrl-c")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    crate::support::role_ended("screen-ctrl-c", output.status, &output.stderr);
}

/// The `screen-ctrl-c` role: on its controlling terminal, output stopped and a hidden reading open,
/// the main thread waits in a screen write; Ctrl+C reaches a `sigwait` thread, which puts the
/// keyboard back and leaves the screen without the main thread, whose write is refused, and
/// nothing goes out after the clearing. Output is stopped as the terminal stops it, as the hidden
/// reading makes Ctrl+S a key. An alarm ends the role where a step would wait on.
#[cfg(target_os = "linux")]
pub(crate) fn screen_ctrl_c_role() {
    use std::sync::Mutex;
    let Some((controller, terminal)) = pseudo_terminal() else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    // SAFETY: setsid and ioctl take integers; sigemptyset, sigaddset and pthread_sigmask write and
    // read a set that lives for the calls; dup and dup2 take this process's descriptors.
    let saved_error = unsafe {
        if libc::setsid() < 0 || libc::ioctl(terminal.as_raw_fd(), libc::TIOCSCTTY, 0) != 0 {
            crate::support::skip_role("no controlling terminal for the role");
        }
        // The controller closes as the role ends, which hangs its own terminal up.
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        // SIGINT goes to the stop thread alone: blocked here before any thread starts.
        let mut interrupt: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut interrupt);
        libc::sigaddset(&raw mut interrupt, libc::SIGINT);
        assert_eq!(
            libc::pthread_sigmask(libc::SIG_BLOCK, &raw const interrupt, std::ptr::null_mut()),
            0
        );
        libc::alarm(20);
        let saved = libc::dup(2);
        assert!(saved >= 0);
        assert_eq!(libc::dup2(terminal.as_raw_fd(), 2), 2);
        assert_eq!(libc::dup2(terminal.as_raw_fd(), 0), 0);
        OwnedFd::from_raw_fd(saved)
    };
    let original = local_modes(&terminal);
    let input = HiddenInput::open(CtrlC::Signal).map_err(|error| error.to_string());
    let hidden = local_modes(&terminal);
    let screen = Mutex::new(PrivateScreen::enter().ok());
    let shown_first = screen
        .lock()
        .unwrap()
        .as_ref()
        .map(|screen| screen.write("first words").is_ok());
    let typed = |keys: &[u8]| {
        let mut controller = std::fs::File::from(controller.try_clone().unwrap());
        controller.write_all(keys).unwrap();
    };
    let done = AtomicBool::new(false);
    let (stopped_by, waited, put_back) = std::thread::scope(|scope| {
        let stop = scope.spawn(|| {
            // SAFETY: the set lives for the calls, and sigwait writes the signal taken.
            let signal = unsafe {
                let mut interrupt: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&raw mut interrupt);
                libc::sigaddset(&raw mut interrupt, libc::SIGINT);
                let mut signal = 0;
                assert_eq!(libc::sigwait(&raw const interrupt, &raw mut signal), 0);
                signal
            };
            protect::restore_terminal_on_signal();
            let put_back = local_modes(&terminal);
            let left = screen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
                .map(|screen| screen.leave().is_ok());
            done.store(true, Ordering::SeqCst);
            (signal, left, put_back)
        });
        // The user: Ctrl+C while the main thread waits; output resumes only where it stays
        // stopped after the stop thread began its leave.
        let user = scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            typed(b"\x03");
            std::thread::sleep(Duration::from_millis(700));
            if !done.load(Ordering::SeqCst) {
                // SAFETY: tcflow takes integers.
                unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOON) };
            }
        });
        // SAFETY: tcflow takes integers.
        let stopped = unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOOFF) };
        assert_eq!(stopped, 0);
        let waited = screen
            .lock()
            .unwrap()
            .as_ref()
            .map(|screen| screen.write(&"waiting words ".repeat(2000)).is_err());
        user.join().unwrap();
        let (signal, left, put_back) = stop.join().unwrap();
        ((signal, left), waited, put_back)
    });
    let up_after = PrivateScreen::is_up();
    drop(input);
    // SAFETY: alarm takes an integer; dup2 takes integers, and standard error comes back.
    unsafe {
        libc::alarm(0);
        libc::dup2(saved_error.as_raw_fd(), 2);
    }
    let shown = shown(&controller);
    assert_ne!(hidden, original);
    assert_eq!(shown_first, Some(true), "{shown:?}");
    assert_eq!(stopped_by, (libc::SIGINT, Some(true)), "{shown:?}");
    assert_eq!(waited, Some(true), "{shown:?}");
    assert_eq!(put_back, original);
    assert!(!up_after);
    assert!(shown.contains("first words"), "{shown:?}");
    // The clearing comes last, once.
    assert_eq!(shown.matches("\x1b[?1049l").count(), 1, "{shown:?}");
    assert!(shown.ends_with("\x1b[2J\x1b[H\x1b[?1049l"), "{shown:?}");
}

/// Where the tests find `examples/abort_on_panic` built in the release profile, which aborts on
/// a panic.
#[cfg(target_os = "linux")]
const ABORT_EXAMPLE: &str = "SECRET_PROTECTION_CORE_ABORT_EXAMPLE";

/// A build that aborts on a panic, on a terminal: the crate's hook puts the keyboard back and
/// leaves the screen before the abort and the panic's message; on stopped output, a writer
/// waiting, it gives up by its deadline and the process still ends; a screen's owner that leaves
/// it while the program's own hook runs, then tries a new one, is refused. Ignored where the
/// example was not built (`ABORT_EXAMPLE`).
#[cfg(target_os = "linux")]
pub(crate) fn a_build_that_aborts_on_a_panic_puts_the_terminal_back() {
    use std::os::unix::process::ExitStatusExt;
    let Some(example) = std::env::var_os(ABORT_EXAMPLE) else {
        return crate::support::skip(&format!(
            "no example built with panic = \"abort\" in {ABORT_EXAMPLE}"
        ));
    };
    for mode in ["plain", "stopped", "reenter"] {
        let (controller, terminal) = pseudo_terminal().unwrap();
        let original = settings(terminal.as_raw_fd());
        let start = std::time::Instant::now();
        let report = std::env::temp_dir().join(format!("spc-abort-{}", std::process::id()));
        let _ = std::fs::remove_file(&report);
        let mut child = Command::new(&example)
            .arg(mode)
            .env("TERM", "xterm")
            .env("SECRET_PROTECTION_CORE_ABORT_REPORT", &report)
            .stdin(terminal.try_clone().unwrap())
            .stdout(terminal.try_clone().unwrap())
            .stderr(terminal.try_clone().unwrap())
            .spawn()
            .unwrap();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > Duration::from_secs(10) {
                child.kill().unwrap();
                break child.wait().unwrap();
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let took = start.elapsed();
        let after = settings(terminal.as_raw_fd());
        // SAFETY: tcflow takes integers; output goes on for the controller to read.
        unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOON) };
        let shown = shown(&controller);
        assert_eq!(status.signal(), Some(libc::SIGABRT), "{status:?} {shown:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        assert_eq!(
            (after.c_lflag, after.c_iflag),
            (original.c_lflag, original.c_iflag),
            "{mode}"
        );
        assert!(!shown.contains("waiting words"), "{shown:?}");
        let leave = shown.find("\x1b[2J\x1b[H\x1b[?1049l");
        match mode {
            "stopped" => {
                assert!(shown.contains("abort words"), "{shown:?}");
                assert_eq!(leave, None, "{shown:?}");
            }
            "reenter" => {
                // The owner's ordinary leave went through, its new screen was refused, and the
                // program's hook saw both before the abort.
                let said = std::fs::read_to_string(&report);
                let _ = std::fs::remove_file(&report);
                assert_eq!(said.ok().as_deref(), Some("left true, entered false"));
                // One screen entered and left; none after the hook began.
                assert!(shown.contains("owner words"), "{shown:?}");
                assert!(!shown.contains("late screen words"), "{shown:?}");
                assert_eq!(shown.matches("\x1b[?1049h").count(), 1, "{shown:?}");
                assert!(shown.ends_with("\x1b[2J\x1b[H\x1b[?1049l"), "{shown:?}");
            }
            _ => {
                assert!(shown.contains("abort words"), "{shown:?}");
                let message = shown.find("on purpose");
                assert!(leave.is_some() && leave < message, "{shown:?}");
                assert_eq!(shown.matches("\x1b[?1049l").count(), 1, "{shown:?}");
            }
        }
    }
}

/// Starts the `screen-lent` role and expects it to end well.
#[cfg(target_os = "linux")]
pub(crate) fn a_prepared_copy_is_used_only_as_it_was_opened() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "screen-lent")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    crate::support::role_ended("screen-lent", output.status, &output.stderr);
}

/// The `screen-lent` role: the prepared descriptor's copy is used only where it is standard
/// error's terminal open for writing alone without waiting. With standard error moved to another
/// terminal the screen goes there; with the prepared descriptor set to wait the terminal is opened
/// anew, so that a write on stopped output still gives up. An alarm ends the role where a write
/// would wait on.
#[cfg(target_os = "linux")]
pub(crate) fn screen_lent_role() {
    let (Some((controller, terminal)), Some((other_controller, other))) =
        (pseudo_terminal(), pseudo_terminal())
    else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    // SAFETY: alarm, dup and dup2 take integers; the descriptors are this process's.
    let saved_error = unsafe {
        libc::alarm(20);
        let saved = libc::dup(2);
        assert!(saved >= 0);
        assert_eq!(libc::dup2(terminal.as_raw_fd(), 2), 2);
        OwnedFd::from_raw_fd(saved)
    };
    let prepared = PrivateScreen::prepare().unwrap().unwrap();
    let shown_in = |words: &str| -> io::Result<()> {
        let screen = PrivateScreen::enter()?;
        screen.write(words)?;
        screen.leave()
    };
    // SAFETY: dup2 takes integers.
    unsafe { libc::dup2(other.as_raw_fd(), 2) };
    let moved = shown_in("moved words").map_err(|error| error.to_string());
    // SAFETY: dup2, fcntl and tcflow take integers; the prepared descriptor lives for the process.
    unsafe {
        libc::dup2(terminal.as_raw_fd(), 2);
        let flags = libc::fcntl(prepared, libc::F_GETFL);
        libc::fcntl(prepared, libc::F_SETFL, flags & !libc::O_NONBLOCK);
    }
    let screen = PrivateScreen::enter().unwrap();
    // SAFETY: tcflow takes integers.
    unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOOFF) };
    let refused = std::thread::scope(|scope| {
        let writer = scope.spawn(|| screen.write(&"blocked words ".repeat(2000)).is_err());
        std::thread::sleep(Duration::from_millis(200));
        protect::restore_terminal_on_signal();
        writer.join().unwrap()
    });
    // SAFETY: tcflow takes integers.
    unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOON) };
    let left = screen.leave().map_err(|error| error.to_string());
    // SAFETY: alarm and dup2 take integers; standard error comes back for the checks below.
    unsafe {
        libc::alarm(0);
        libc::dup2(saved_error.as_raw_fd(), 2);
    }
    let (shown, shown_other) = (shown(&controller), shown(&other_controller));
    assert_eq!(moved, Ok(()), "{shown_other:?}");
    assert!(shown_other.contains("moved words"), "{shown_other:?}");
    assert!(!shown.contains("moved words"), "{shown:?}");
    assert!(refused && left.is_ok(), "{left:?} {shown:?}");
    assert!(!shown.contains("blocked words"), "{shown:?}");
}

/// Starts the `screen-prepared` role and expects it to end well.
#[cfg(target_os = "linux")]
pub(crate) fn a_screen_prepared_before_isolation_writes_without_waiting() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "screen-prepared")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    crate::support::role_ended("screen-prepared", output.status, &output.stderr);
}

/// The `screen-prepared` role: a screen entered and left before isolation leaves no thread, so
/// that isolation finds one; a screen prepared before isolation gets a descriptor of its own that
/// does not wait, the same one again on a second call, and a screen entered after isolation, its
/// thread as restricted as the one that entered, writes through it a text longer than one write,
/// whole; a handler's way out refuses what comes after, and the leave clears the screen.
#[cfg(target_os = "linux")]
pub(crate) fn screen_prepared_role() {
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
    let early = || -> io::Result<()> {
        let screen = PrivateScreen::enter()?;
        screen.write("early words")?;
        screen.leave()
    };
    let early = early().map_err(|error| error.to_string());
    let threads_before = threads().len();
    let prepared = PrivateScreen::prepare().map_err(|error| error.to_string());
    let again = PrivateScreen::prepare().map_err(|error| error.to_string());
    let isolation = protect::Isolation::enter();
    let words = "prepared words ".repeat(20);
    // SIGTTOU blocked where the screen is entered: its thread opens it all the same.
    // SAFETY: sigemptyset, sigaddset and pthread_sigmask write and read a set that lives for them.
    unsafe {
        let mut stop: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut stop);
        libc::sigaddset(&raw mut stop, libc::SIGTTOU);
        libc::pthread_sigmask(libc::SIG_BLOCK, &raw const stop, std::ptr::null_mut());
    }
    let screen = PrivateScreen::enter().map_err(|error| error.to_string());
    let written = match &screen {
        Ok(screen) => screen.write(&words).map_err(|error| error.to_string()),
        Err(error) => Err(error.clone()),
    };
    // The session's thread, by its name, against the one that entered.
    let screen_thread = threads().into_iter().find(|thread| {
        std::fs::read_to_string(format!("/proc/self/task/{thread}/comm"))
            .is_ok_and(|name| name.trim() == "private-screen")
    });
    // SAFETY: getpid only reads; the main thread's number is the process's.
    let main_thread = unsafe { libc::getpid() }.to_string();
    let restricted = screen_thread
        .as_deref()
        .map(|thread| (restrictions(thread), restrictions(&main_thread)));
    let screen_mask = screen_thread.as_deref().map(blocked_mask);
    protect::restore_terminal_on_signal();
    let refused_after = screen
        .as_ref()
        .is_ok_and(|screen| screen.write("after the way out").is_err());
    let left = screen.map(|screen| screen.leave().map_err(|error| error.to_string()));
    // SAFETY: dup2 takes integers; standard error comes back for the checks below.
    unsafe { libc::dup2(saved_error.as_raw_fd(), 2) };
    let shown = shown(&controller);
    let descriptor = prepared.clone().unwrap().unwrap();
    // SAFETY: fcntl takes a descriptor and a command.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
    assert_eq!(early, Ok(()), "{shown:?}");
    assert_eq!(threads_before, 1);
    assert!(isolation.whole_process, "{isolation:?}");
    let (screen_restrictions, main_restrictions) = restricted.unwrap();
    assert_eq!(screen_restrictions.len(), 3, "{screen_restrictions:?}");
    assert_eq!(screen_restrictions, main_restrictions);
    assert!(
        screen_restrictions.contains(&"NoNewPrivs:\t1".to_owned()),
        "{screen_restrictions:?}"
    );
    // Every signal blocked there but SIGTTOU, this thread blocking SIGTTOU alone.
    let bit = |signal: libc::c_int| 1_u64 << (signal - 1);
    let screen_mask = screen_mask.unwrap();
    assert_eq!(blocked_mask(&main_thread), bit(libc::SIGTTOU));
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGWINCH] {
        assert_ne!(screen_mask & bit(signal), 0, "{screen_mask:x}");
    }
    assert_eq!(screen_mask & bit(libc::SIGTTOU), 0, "{screen_mask:x}");
    assert_eq!(prepared, again);
    assert!(descriptor > 2);
    assert_ne!(flags & libc::O_NONBLOCK, 0);
    assert_eq!(written, Ok(()), "{shown:?}");
    assert_eq!(left, Ok(Ok(())));
    assert!(refused_after);
    assert!(shown.starts_with("\x1b[?1049h"), "{shown:?}");
    assert!(shown.contains(&words), "{shown:?}");
    assert!(shown.ends_with("\x1b[2J\x1b[H\x1b[?1049l"), "{shown:?}");
    assert!(!shown.contains("after the way out"), "{shown:?}");
}

/// The numbers of this process's threads.
#[cfg(target_os = "linux")]
fn threads() -> Vec<String> {
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

/// What the kernel says restricts the thread `thread`: its seccomp mode, its filter count and
/// `no_new_privs`.
#[cfg(target_os = "linux")]
fn restrictions(thread: &str) -> Vec<String> {
    let status = std::fs::read_to_string(format!("/proc/self/task/{thread}/status")).unwrap();
    status
        .lines()
        .filter(|line| {
            ["Seccomp:", "Seccomp_filters:", "NoNewPrivs:"]
                .iter()
                .any(|key| line.starts_with(key))
        })
        .map(str::to_owned)
        .collect()
}

/// The signals the thread `thread` blocks, as the kernel's `SigBlk` gives them.
#[cfg(target_os = "linux")]
fn blocked_mask(thread: &str) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/self/task/{thread}/status")).unwrap();
    let line = status.lines().find_map(|line| line.strip_prefix("SigBlk:"));
    u64::from_str_radix(line.unwrap().trim(), 16).unwrap()
}

/// Starts the `screen-namespace` role and expects it to end well.
#[cfg(target_os = "linux")]
pub(crate) fn a_left_screen_leaves_one_thread_in_a_pid_namespace_of_its_own() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "screen-namespace")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    crate::support::role_ended("screen-namespace", output.status, &output.stderr);
}

/// The `screen-namespace` role: in a PID namespace of its own whose `/proc` is still its
/// parent's, as in a container that mounted none, a thread's number from `gettid` is not the one
/// `/proc` shows. A screen entered and left fifty times there leaves one thread each time, as the
/// kernel counts them, so that an isolation right after it covers the whole process.
#[cfg(target_os = "linux")]
pub(crate) fn screen_namespace_role() {
    let Some((_controller, terminal)) = pseudo_terminal() else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    // SAFETY: unshare takes flags only.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWPID) } != 0 {
        crate::support::skip_role(
            "this system allows no user namespace: the PID namespace is not checked",
        );
    }
    // SAFETY: the process has one thread, so the child may go on as any process.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork: {}", io::Error::last_os_error());
    if child == 0 {
        // SAFETY: dup2 takes integers; standard error becomes the terminal the screen uses.
        unsafe { libc::dup2(terminal.as_raw_fd(), 2) };
        let code = (|| {
            // SAFETY: getpid only reads; the child is the first process of its namespace.
            if unsafe { libc::getpid() } != 1 {
                return 4;
            }
            for _ in 0..50 {
                let Ok(screen) = PrivateScreen::enter() else {
                    return 2;
                };
                if screen.leave().is_err() {
                    return 3;
                }
                if threads_counted() != Some(1) {
                    return 1;
                }
            }
            0
        })();
        // SAFETY: ends the child at once, without the parent's exit handlers.
        unsafe { libc::_exit(code) };
    }
    let mut status = 0;
    // SAFETY: waits for the child it made and writes its status.
    assert_eq!(unsafe { libc::waitpid(child, &raw mut status, 0) }, child);
    assert!(libc::WIFEXITED(status), "{status:#x}");
    assert_eq!(libc::WEXITSTATUS(status), 0, "1: two threads after a leave");
}

/// How many threads the kernel counts in this process ("Threads:" of `/proc/self/status`).
#[cfg(target_os = "linux")]
fn threads_counted() -> Option<usize> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))?
        .trim()
        .parse()
        .ok()
}

/// Starts the `screen-isolated` role and expects it to end well.
#[cfg(target_os = "linux")]
pub(crate) fn a_private_screen_not_prepared_is_refused_after_isolation() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "screen-isolated")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    crate::support::role_ended("screen-isolated", output.status, &output.stderr);
}

/// The `screen-isolated` role: after isolation, where Linux refuses to open the terminal again, a
/// screen that was not prepared is refused, and nothing reaches the terminal; its thread has
/// ended, and the signal mask and the terminal's settings are as they were.
#[cfg(target_os = "linux")]
pub(crate) fn screen_isolated_role() {
    let Some((controller, terminal)) = pseudo_terminal() else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    let mut name = [0 as libc::c_char; 256];
    // SAFETY: ttyname_r writes a NUL-terminated name of at most the buffer's length into it.
    let named = unsafe { libc::ttyname_r(terminal.as_raw_fd(), name.as_mut_ptr(), name.len()) };
    assert_eq!(named, 0);
    // SAFETY: dup and dup2 take integers; the descriptors are this process's.
    let saved_error = unsafe {
        let saved = libc::dup(2);
        assert!(saved >= 0);
        assert_eq!(libc::dup2(terminal.as_raw_fd(), 2), 2);
        OwnedFd::from_raw_fd(saved)
    };
    let _isolation = protect::Isolation::enter();
    // SAFETY: the name is NUL-terminated (above), and open only reads it.
    let reopened = unsafe { libc::open(name.as_ptr(), libc::O_WRONLY | libc::O_NOCTTY) };
    if reopened >= 0 {
        // SAFETY: dup2 takes integers; standard error comes back for the message.
        unsafe { libc::dup2(saved_error.as_raw_fd(), 2) };
        crate::support::skip_role("isolation here does not refuse opening the terminal again");
    }
    let (mask_before, settings_before) = (blocked_signals(), settings(terminal.as_raw_fd()));
    let entered = PrivateScreen::enter()
        .map(drop)
        .map_err(|error| error.kind());
    let up = PrivateScreen::is_up();
    let (mask_after, settings_after) = (blocked_signals(), settings(terminal.as_raw_fd()));
    let threads_after = threads().len();
    // SAFETY: dup2 takes integers; standard error comes back for the checks below.
    unsafe { libc::dup2(saved_error.as_raw_fd(), 2) };
    let shown = shown(&controller);
    assert_eq!(entered, Err(io::ErrorKind::Unsupported));
    assert!(!up);
    assert!(shown.is_empty(), "{shown:?}");
    assert_eq!(mask_before, mask_after);
    assert_eq!(threads_after, 1);
    assert_eq!(
        (settings_before.c_lflag, settings_before.c_iflag),
        (settings_after.c_lflag, settings_after.c_iflag)
    );
}

/// The signals blocked on this thread.
#[cfg(target_os = "linux")]
fn blocked_signals() -> Vec<libc::c_int> {
    // SAFETY: an all-zero set is valid; pthread_sigmask with no new set only writes the mask into
    // it; sigismember reads it.
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        assert_eq!(
            libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &raw mut mask),
            0
        );
        (1..=64)
            .filter(|&signal| libc::sigismember(&raw const mask, signal) == 1)
            .collect()
    }
}

/// Starts the `screen-held` role and expects it to end well.
#[cfg(target_os = "linux")]
pub(crate) fn a_clearing_the_handler_could_not_write_is_written_by_the_leave() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "screen-held")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    crate::support::role_ended("screen-held", output.status, &output.stderr);
}

/// The `screen-held` role: on a terminal whose output is stopped, a writer of another thread waits
/// for room until a handler stops the screen, then returns refused at once, as does every write
/// after it, before output resumes; the screen stays up, and its leave, once output resumes,
/// writes the clearing once. An alarm ends the role where a refused writer would wait on.
#[cfg(target_os = "linux")]
pub(crate) fn screen_held_role() {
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
    let written = match &screen {
        Ok(screen) => screen
            .write("held words")
            .map_err(|error| error.to_string()),
        Err(error) => Err(error.clone()),
    };
    // SAFETY: alarm and tcflow take integers.
    let stopped = unsafe {
        libc::alarm(10);
        libc::tcflow(terminal.as_raw_fd(), libc::TCOOFF)
    };
    let waiting = std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let screen = screen.as_ref().ok()?;
            Some(screen.write(&"waiting words ".repeat(100)).is_err())
        });
        std::thread::sleep(Duration::from_millis(300));
        protect::restore_terminal_on_signal();
        writer.join().unwrap()
    });
    let up = PrivateScreen::is_up();
    let refused = screen
        .as_ref()
        .is_ok_and(|screen| screen.write("refused words").is_err() && screen.clear().is_err());
    // SAFETY: as above.
    let resumed = unsafe {
        let resumed = libc::tcflow(terminal.as_raw_fd(), libc::TCOON);
        libc::alarm(0);
        resumed
    };
    let left = screen.map(|screen| screen.leave().map_err(|error| error.to_string()));
    let up_after = PrivateScreen::is_up();
    // SAFETY: dup2 takes integers; standard error comes back for the checks below.
    unsafe { libc::dup2(saved_error.as_raw_fd(), 2) };
    let shown = shown(&controller);
    assert_eq!(written, Ok(()), "{shown:?}");
    assert_eq!((stopped, resumed), (0, 0));
    assert!(
        up,
        "a clearing that did not go out counted the screen as left"
    );
    assert_eq!(waiting, Some(true));
    assert!(refused);
    assert_eq!(left, Ok(Ok(())));
    assert!(!up_after);
    assert!(!shown.contains("waiting words"), "{shown:?}");
    assert!(shown.contains("held words"), "{shown:?}");
    assert!(!shown.contains("refused words"), "{shown:?}");
    assert_eq!(
        shown.matches("\x1b[2J\x1b[H\x1b[?1049l").count(),
        1,
        "{shown:?}"
    );
    assert!(shown.ends_with("\x1b[2J\x1b[H\x1b[?1049l"), "{shown:?}");
}

/// Starts the `screen-tables` role and expects it to end well.
#[cfg(target_os = "linux")]
pub(crate) fn another_descriptor_table_moves_no_write() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "screen-tables")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    crate::support::role_ended("screen-tables", output.status, &output.stderr);
}

/// In a thread with a descriptor table of its own, every number from 3 on names the file `fill`
/// names; `work` runs there. `None` where the system refuses the table.
#[cfg(target_os = "linux")]
fn in_another_table<T>(fill: &OwnedFd, work: impl FnOnce() -> T) -> Option<T> {
    // SAFETY: unshare takes a flag and gives this thread a copy of the table; fcntl and dup2 take
    // the numbers of that copy alone; `fill` lives for the call.
    unsafe {
        if libc::unshare(libc::CLONE_FILES) != 0 {
            return None;
        }
        let source = libc::fcntl(fill.as_raw_fd(), libc::F_DUPFD, 256);
        assert!(source >= 256);
        for number in 3..256 {
            assert_eq!(libc::dup2(source, number), number);
        }
    }
    let done = work();
    Some(done)
}

/// A screen entered in a thread whose table names the same terminal by every number, open
/// without waiting by another holder, who then sets it to wait with the output stopped: whether a
/// write gave up once the screen was stopped, as it never goes through that description, and how
/// the leave went: `Ok` where both did. `None` where the system refuses the table.
#[cfg(target_os = "linux")]
fn held_in_another_table(independent: &OwnedFd, terminal: &OwnedFd) -> Option<Result<(), String>> {
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                in_another_table(independent, || {
                    let screen = PrivateScreen::enter().map_err(|error| error.to_string())?;
                    screen
                        .write("fourth words")
                        .map_err(|error| error.to_string())?;
                    // SAFETY: fcntl and tcflow take integers; the descriptors live for the calls.
                    unsafe {
                        let fd = independent.as_raw_fd();
                        let flags = libc::fcntl(fd, libc::F_GETFL);
                        libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
                        libc::tcflow(terminal.as_raw_fd(), libc::TCOOFF);
                    }
                    let refused = std::thread::scope(|inner| {
                        let writer =
                            inner.spawn(|| screen.write(&"blocked words ".repeat(2000)).is_err());
                        std::thread::sleep(Duration::from_millis(200));
                        protect::restore_terminal_on_signal();
                        writer.join().unwrap()
                    });
                    // SAFETY: tcflow takes integers.
                    unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOON) };
                    screen.leave().map_err(|error| error.to_string())?;
                    refused
                        .then_some(())
                        .ok_or_else(|| "a write went on".to_owned())
                })
            })
            .join()
            .unwrap()
    })
}

/// A hidden reading of `terminal`, and a signal handler in a thread whose table names `other` by
/// every number: whether the handler there left `other` and `terminal` as they were, and whether
/// the owner's then put `terminal` back. `None` where the system refuses the table.
#[cfg(target_os = "linux")]
fn handler_in_another_table(terminal: &OwnedFd, other: &OwnedFd) -> Option<(bool, bool, bool)> {
    let input = HiddenInput::open(CtrlC::Key).unwrap();
    let (hidden, other_before) = (local_modes(terminal), local_modes(other));
    std::thread::scope(|scope| {
        scope
            .spawn(|| in_another_table(other, protect::restore_terminal_on_signal))
            .join()
            .unwrap()
    })?;
    let untouched = (
        local_modes(other) == other_before,
        local_modes(terminal) == hidden,
    );
    protect::restore_terminal_on_signal();
    let put_back = local_modes(terminal) != hidden;
    drop(input);
    Some((untouched.0, untouched.1, put_back))
}

/// Ends the `screen-tables` role as skipped where a thread can have no descriptor table of its own,
/// as a sandbox may refuse; CI must run it, and fails instead.
#[cfg(target_os = "linux")]
fn no_table_of_its_own() -> ! {
    assert!(
        std::env::var_os("CI").is_none(),
        "unshare(CLONE_FILES) refused on CI: the case did not run"
    );
    crate::support::skip_role("no descriptor table of its own for a thread here");
}

/// Whether every number from 3 to 255 is open in this thread's table.
#[cfg(target_os = "linux")]
fn all_open() -> bool {
    // SAFETY: fcntl takes integers and only asks.
    (3..256).all(|number| unsafe { libc::fcntl(number, libc::F_GETFD) } != -1)
}

/// The local modes of the terminal on `descriptor`.
#[cfg(target_os = "linux")]
fn local_modes(descriptor: &OwnedFd) -> libc::tcflag_t {
    settings(descriptor.as_raw_fd()).c_lflag
}

/// The `screen-tables` role: in a thread whose table names by every number from 3 on the same
/// terminal open to wait, another terminal, or the same terminal open without waiting by a holder
/// who then sets it to wait, screens are written, left and entered on their own terminal alone,
/// nothing there is closed, `prepare` is refused and a handler touches neither terminal. An alarm
/// ends the role where a write would wait on.
#[cfg(target_os = "linux")]
pub(crate) fn screen_tables_role() {
    let (Some((controller, terminal)), Some((other_controller, other))) =
        (pseudo_terminal(), pseudo_terminal())
    else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    let mut name = [0 as libc::c_char; 256];
    // SAFETY: ttyname_r writes a NUL-terminated name of at most the buffer's length into it; open
    // reads it; alarm, dup and dup2 take integers, and the descriptors are this process's.
    let (waiting, independent, other, saved_error) = unsafe {
        libc::alarm(30);
        assert_eq!(
            libc::ttyname_r(terminal.as_raw_fd(), name.as_mut_ptr(), name.len()),
            0
        );
        let waiting = libc::open(name.as_ptr(), libc::O_WRONLY | libc::O_NOCTTY);
        assert!(waiting >= 0);
        let independent = libc::open(
            name.as_ptr(),
            libc::O_WRONLY | libc::O_NOCTTY | libc::O_NONBLOCK,
        );
        assert!(independent >= 0);
        let flags = libc::fcntl(other.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(other.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        // The other terminal without echo, so that a restore meant for the first one shows there.
        let mut quiet = settings(other.as_raw_fd());
        quiet.c_lflag &= !libc::ECHO;
        assert_eq!(libc::tcsetattr(other.as_raw_fd(), libc::TCSANOW, &quiet), 0);
        let saved = libc::dup(2);
        assert!(saved >= 0);
        assert_eq!(libc::dup2(terminal.as_raw_fd(), 2), 2);
        assert_eq!(libc::dup2(terminal.as_raw_fd(), 0), 0);
        (
            OwnedFd::from_raw_fd(waiting),
            OwnedFd::from_raw_fd(independent),
            other,
            OwnedFd::from_raw_fd(saved),
        )
    };
    // References the threads below take, so that the files stay with this function.
    let (other_file, waiting_file) = (&other, &waiting);
    let screen = PrivateScreen::enter().map_err(|error| error.to_string());
    let foreign = |fill: &OwnedFd, words: &'static str| {
        let screen = screen.as_ref().ok();
        std::thread::scope(|scope| {
            scope
                .spawn(move || in_another_table(fill, || screen.map(|screen| screen.write(words))))
                .join()
                .unwrap()
        })
    };
    let same_waiting = foreign(&waiting, "waiting words");
    let elsewhere = foreign(&other, "elsewhere words");
    let written = match &screen {
        Ok(screen) => screen.write("own words").map_err(|error| error.to_string()),
        Err(error) => Err(error.clone()),
    };
    // A screen dropped there is cleared and closed by its thread, the files there left alone.
    let dropped_open = std::thread::scope(|scope| {
        scope
            .spawn(move || {
                in_another_table(other_file, || {
                    drop(screen);
                    all_open()
                })
            })
            .join()
            .unwrap()
    });
    // Screens entered there, where the prepared descriptor's number names another terminal, or
    // the same one open to wait: their threads use descriptors of their own.
    let prepared = PrivateScreen::prepare().map_err(|error| error.to_string());
    // The number goes only to the thread that prepared it, whose table holds it.
    let prepared_elsewhere =
        std::thread::scope(|scope| scope.spawn(PrivateScreen::prepare).join().unwrap());
    let enter_there = |fill: &OwnedFd, words: &'static str| {
        std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    in_another_table(fill, || {
                        let entered = || -> std::io::Result<()> {
                            let screen = PrivateScreen::enter()?;
                            screen.write(words)?;
                            screen.leave()
                        };
                        entered().map_err(|error| error.to_string())
                    })
                })
                .join()
                .unwrap()
        })
    };
    let entered = enter_there(other_file, "second words");
    let entered_waiting = enter_there(waiting_file, "third words");
    let held_there = held_in_another_table(&independent, &terminal);
    let handler_there = handler_in_another_table(&terminal, &other);
    // SAFETY: alarm and dup2 take integers; standard error comes back for the checks below.
    unsafe {
        libc::alarm(0);
        libc::dup2(saved_error.as_raw_fd(), 2);
    }
    let shown_elsewhere = shown(&other_controller);
    let shown = shown(&controller);
    let found = (
        same_waiting,
        elsewhere,
        dropped_open,
        entered,
        entered_waiting,
    );
    let (
        Some(same_waiting),
        Some(elsewhere),
        Some(dropped_open),
        Some(entered),
        Some(entered_waiting),
    ) = found
    else {
        no_table_of_its_own();
    };
    let (Some(handler_there), Some(held_there)) = (handler_there, held_there) else {
        no_table_of_its_own();
    };
    assert_eq!(held_there, Ok(()), "{shown:?}");
    assert!(
        same_waiting.is_some_and(|written| written.is_ok()),
        "{shown:?}"
    );
    assert!(
        elsewhere.is_some_and(|written| written.is_ok()),
        "{shown:?}"
    );
    assert_eq!(written, Ok(()), "{shown:?}");
    assert!(dropped_open);
    assert!(prepared.is_ok(), "{prepared:?}");
    assert!(prepared_elsewhere.is_err(), "{prepared_elsewhere:?}");
    assert_eq!(entered, Ok(()), "{shown:?}");
    assert_eq!(entered_waiting, Ok(()), "{shown:?}");
    assert_eq!(handler_there, (true, true, true));
    for words in [
        "waiting words",
        "elsewhere words",
        "own words",
        "second words",
        "third words",
        "fourth words",
    ] {
        assert!(shown.contains(words), "{words}: {shown:?}");
    }
    // Each screen left once, the last thing shown its clearing.
    assert_eq!(shown.matches("\x1b[?1049l").count(), 4, "{shown:?}");
    assert!(!shown.contains("blocked words"), "{shown:?}");
    assert!(shown.ends_with("\x1b[2J\x1b[H\x1b[?1049l"), "{shown:?}");
    assert!(shown_elsewhere.is_empty(), "{shown_elsewhere:?}");
}

/// Starts the `hidden-reach` role and expects it to end well.
#[cfg(unix)]
pub(crate) fn a_reading_pselect_cannot_wait_on_is_refused() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "hidden-reach")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    crate::support::role_ended("hidden-reach", output.status, &output.stderr);
}

/// The `hidden-reach` role: with every number below `FD_SETSIZE` taken, a copy of its terminal
/// input would lie beyond `pselect`'s reach, and a hidden reading is refused, the terminal left as
/// it was, never read through standard input itself; with the numbers free again it opens.
#[cfg(unix)]
pub(crate) fn hidden_reach_role() {
    let Some((_controller, terminal)) = pseudo_terminal() else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    let wanted = libc::rlim_t::try_from(libc::FD_SETSIZE + 16).unwrap();
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit and setrlimit read or write the struct, which lives for the calls.
    let raised = unsafe {
        libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 && limit.rlim_max >= wanted && {
            limit.rlim_cur = limit.rlim_cur.max(wanted);
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit) == 0
        }
    };
    if !raised {
        crate::support::skip_role("the limit of descriptors stays below FD_SETSIZE");
    }
    // SAFETY: dup2 takes integers; standard input becomes the terminal.
    assert_eq!(unsafe { libc::dup2(terminal.as_raw_fd(), 0) }, 0);
    let kept = |settings: libc::termios| (settings.c_iflag, settings.c_lflag, settings.c_cc);
    let before = kept(settings(0));
    let mut taken = Vec::new();
    for number in 3..libc::c_int::try_from(libc::FD_SETSIZE).unwrap() {
        // SAFETY: fcntl and dup2 take integers; each number taken is closed below.
        unsafe {
            if libc::fcntl(number, libc::F_GETFD) == -1 {
                assert_eq!(libc::dup2(terminal.as_raw_fd(), number), number);
                taken.push(number);
            }
        }
    }
    let refused = HiddenInput::open(CtrlC::Key)
        .map(drop)
        .map_err(|error| error.kind());
    let after = kept(settings(0));
    for number in taken {
        // SAFETY: a number this role took, closed once.
        unsafe { libc::close(number) };
    }
    let opened = HiddenInput::open(CtrlC::Key)
        .map(drop)
        .map_err(|error| error.kind());
    assert_eq!(refused, Err(io::ErrorKind::Unsupported));
    assert_eq!(before, after);
    assert_eq!(opened, Ok(()));
}

/// A new pseudo-terminal: its controller, and the terminal end; `None` where the system has
/// none to give.
pub(crate) fn pseudo_terminal() -> Option<(OwnedFd, OwnedFd)> {
    // SAFETY: posix_openpt opens a new controller, owned once here; grantpt and unlockpt take its
    // descriptor; ptsname gives a NUL-terminated name that open reads at once.
    unsafe {
        let controller = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        if controller < 0 {
            return None;
        }
        let controller = OwnedFd::from_raw_fd(controller);
        assert_eq!(libc::grantpt(controller.as_raw_fd()), 0);
        assert_eq!(libc::unlockpt(controller.as_raw_fd()), 0);
        let name = libc::ptsname(controller.as_raw_fd());
        assert!(!name.is_null());
        let terminal = libc::open(name, libc::O_RDWR | libc::O_NOCTTY);
        assert!(terminal >= 0);
        Some((controller, OwnedFd::from_raw_fd(terminal)))
    }
}

/// The settings of the terminal on `descriptor`.
fn settings(descriptor: libc::c_int) -> libc::termios {
    // SAFETY: an all-zero termios is valid, and tcgetattr fills it.
    unsafe {
        let mut settings: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(descriptor, &mut settings), 0);
        settings
    }
}

/// Handles SIGINT with [`on_interrupt`], without SA_RESTART, so that a read it cuts short ends.
fn handle_interrupt() {
    // SAFETY: a zeroed sigaction is a valid empty one; sigaction reads it during the call only.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = on_interrupt as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::sigemptyset(&mut action.sa_mask);
        assert_eq!(
            libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut()),
            0
        );
    }
}

/// Blocks SIGINT on the calling thread.
fn block_interrupt() {
    // SAFETY: a set on the stack, filled by sigemptyset and sigaddset, read by pthread_sigmask.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
}

/// What the terminal showed: all the controller can read now.
fn shown(controller: &OwnedFd) -> String {
    let descriptor = controller.as_raw_fd();
    // SAFETY: fcntl takes a descriptor and integers.
    unsafe {
        let flags = libc::fcntl(descriptor, libc::F_GETFL);
        libc::fcntl(descriptor, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    let mut shown = Vec::new();
    let mut buffer = [0_u8; 256];
    loop {
        // SAFETY: read writes at most the buffer's length into it.
        let read = unsafe { libc::read(descriptor, buffer.as_mut_ptr().cast(), buffer.len()) };
        match usize::try_from(read) {
            Ok(read) if read > 0 => shown.extend_from_slice(&buffer[..read]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&shown).into_owned()
}
