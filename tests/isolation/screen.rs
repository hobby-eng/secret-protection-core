// long: the private screen's roles, which share one pseudo-terminal harness.
//! The private screen: its session, its prepared descriptor and the descriptor tables it writes
//! from, a build that aborts on a panic, and the screen after isolation and in a PID namespace
//! of its own.

#[cfg(target_os = "linux")]
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::{Command, Stdio};
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use secret_protection_core::{self as protect, PrivateScreen};
#[cfg(target_os = "linux")]
use secret_protection_core::{CtrlC, HiddenInput};

#[cfg(target_os = "linux")]
use crate::patience::{ALARM, COMING, unpaused};
#[cfg(target_os = "linux")]
use crate::pty::{as_set, open_flags, set, set_waiting, settings};
use crate::pty::{pseudo_terminal, shown};
use crate::screens::one_screen;
#[cfg(target_os = "linux")]
use crate::screens::{LEAVE, screens};
use crate::support::{STOPPED, refusal, refusal_in_full};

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

/// Starts the `screen-dumb` role, where `TERM` names a terminal without an alternate screen.
pub(crate) fn a_dumb_terminal_shows_no_private_screen() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "screen-dumb")
        .env("TERM", "dumb")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    crate::support::role_ended("screen-dumb", output.status, &output.stderr);
}

/// The `screen-dumb` role: standard error is a terminal like any other, and is refused by its name
/// alone, with nothing written.
pub(crate) fn screen_dumb_role() {
    let Some((controller, terminal)) = pseudo_terminal() else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    // SAFETY: dup and dup2 take integers; the copy is owned once, here.
    let saved = unsafe {
        let saved = libc::dup(2);
        assert!(saved >= 0);
        assert_eq!(libc::dup2(terminal.as_raw_fd(), 2), 2);
        OwnedFd::from_raw_fd(saved)
    };
    let refused = PrivateScreen::enter()
        .map(drop)
        .map_err(|error| error.kind());
    // SAFETY: as above.
    assert_eq!(unsafe { libc::dup2(saved.as_raw_fd(), 2) }, 2);
    assert_eq!(refused, Err(std::io::ErrorKind::Unsupported));
    assert_eq!(shown(&controller), "");
}

/// The `screen-session` role: a private screen writes to the terminal it was entered on after
/// standard error goes elsewhere; once a handler stopped it, it writes nothing more and no other
/// screen is entered until its guard leaves it, which clears it; the next one is a session of its
/// own on the terminal standard error is then. `shows_output` meanwhile compares the streams as
/// they are, whatever terminal the screen is on; and with no terminal on standard error none is
/// entered.
pub(crate) fn screen_session_role() {
    let (Some((first_controller, first)), Some((second_controller, second))) =
        (pseudo_terminal(), pseudo_terminal())
    else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    // Both streams are the parent's pipes.
    let nowhere = PrivateScreen::enter()
        .map(drop)
        .map_err(|error| error.kind());
    assert_eq!(nowhere, Err(std::io::ErrorKind::NotFound));
    assert!(!PrivateScreen::shows_output());
    // SAFETY: dup and dup2 take integers; the descriptors are this process's.
    let [saved_output, saved_error] = [1, 2].map(|stream| unsafe {
        let saved = libc::dup(stream);
        assert!(saved >= 0);
        assert_eq!(libc::dup2(first.as_raw_fd(), stream), stream);
        OwnedFd::from_raw_fd(saved)
    });
    let together = PrivateScreen::shows_output();
    let screen = PrivateScreen::enter().unwrap();
    // SAFETY: as above.
    assert_eq!(unsafe { libc::dup2(second.as_raw_fd(), 2) }, 2);
    let apart = PrivateScreen::shows_output();
    // SAFETY: as above.
    assert_eq!(unsafe { libc::dup2(second.as_raw_fd(), 1) }, 1);
    let together_elsewhere = PrivateScreen::shows_output();
    screen.write("first words").unwrap();
    protect::restore_terminal_on_signal();
    let after = refusal_in_full(screen.write("after the way out"));
    let stopped_up = PrivateScreen::is_up();
    let entered_meanwhile = refusal(PrivateScreen::enter());
    drop(screen);
    let next = PrivateScreen::enter().unwrap();
    let still_up = PrivateScreen::is_up();
    next.write("second words").unwrap();
    let left = next.leave().map_err(|error| error.to_string());
    // SAFETY: dup2 takes integers; the streams come back for the checks below.
    unsafe {
        libc::dup2(saved_output.as_raw_fd(), 1);
        libc::dup2(saved_error.as_raw_fd(), 2);
    }
    assert!(together && !apart && together_elsewhere);
    let first_shown = shown(&first_controller);
    let second_shown = shown(&second_controller);
    assert!(one_screen(&first_shown).contains("first words"));
    assert_eq!(after.as_deref(), Some(STOPPED));
    assert!(
        !first_shown.contains("after the way out"),
        "{first_shown:?}"
    );
    assert!(!second_shown.contains("first words"), "{second_shown:?}");
    assert!(stopped_up);
    let up_already = "a private screen is up already";
    assert_eq!(entered_meanwhile.as_deref(), Some(up_already));
    assert!(still_up);
    assert_eq!(left, Ok(()));
    assert!(second_shown.starts_with("\x1b[?1049h"), "{second_shown:?}");
    assert!(one_screen(&second_shown).contains("second words"));
}

/// Where the tests find `examples/abort_on_panic` built in the release profile, which aborts on
/// a panic.
#[cfg(target_os = "linux")]
const ABORT_EXAMPLE: &str = "SECRET_PROTECTION_CORE_ABORT_EXAMPLE";

/// A build that aborts on a panic, on a terminal: the crate's hook puts the keyboard back and
/// leaves the screen before the abort and the panic's message; on stopped output, a writer
/// waiting, it gives up by its deadline and the process still ends; a screen's owner that leaves
/// it while the program's own hook runs, then tries a new one, is refused. That the example came to
/// its panic on purpose, with all that it was to set up, is told by its report: any other panic
/// ends it the same way. Ignored where the example was not built (`ABORT_EXAMPLE`).
#[cfg(target_os = "linux")]
pub(crate) fn a_build_that_aborts_on_a_panic_puts_the_terminal_back() {
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::process::ExitStatusExt;
    let Some(example) = std::env::var_os(ABORT_EXAMPLE) else {
        return crate::support::skip(&format!(
            "no example built with panic = \"abort\" in {ABORT_EXAMPLE}"
        ));
    };
    for mode in ["plain", "stopped", "reenter"] {
        if mode == "stopped" && !waits_are_told() {
            crate::support::not_checked_off_ci(
                "a panic beside a write that waits: the kernel tells none",
            );
            continue;
        }
        let (controller, terminal) = pseudo_terminal().unwrap();
        let original = settings(terminal.as_raw_fd());
        let root = std::env::temp_dir().join(format!("spc-abort-{}", std::process::id()));
        let report = root.join("report");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let uncollected = crate::support::keep_collectors_out();
        let mut command = Command::new(&example);
        command
            .arg(mode)
            .env("TERM", "xterm")
            .env("SECRET_PROTECTION_CORE_ABORT_REPORT", &report)
            .stdin(terminal.try_clone().unwrap())
            .stdout(terminal.try_clone().unwrap())
            .stderr(terminal.try_clone().unwrap());
        let (status, took) = unpaused(|_| {
            let start = Instant::now();
            let mut child = command.spawn().unwrap();
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    break status;
                }
                if start.elapsed() > crate::support::for_an_abort(COMING) {
                    child.kill().unwrap();
                    break child.wait().unwrap();
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        drop(command);
        let after = settings(terminal.as_raw_fd());
        // SAFETY: tcflow takes integers; output goes on for the controller to read.
        unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOON) };
        let shown = shown(&controller);
        let said = std::fs::read_to_string(&report);
        std::fs::remove_dir_all(&root).unwrap();
        // In `reenter` the owner's ordinary leave went through, its new screen was refused, and the
        // program's hook saw both before the abort.
        let then = match mode {
            "reenter" => format!("left true, then: {}\n", crate::support::ENDING),
            _ => String::new(),
        };
        let expected = format!("ready\n{then}");
        assert_eq!(said.ok(), Some(expected), "{mode}: {status:?} {shown:?}");
        assert_eq!(status.signal(), Some(libc::SIGABRT), "{status:?} {shown:?}");
        if uncollected {
            assert!(took < Duration::from_secs(5), "{took:?}");
        } else {
            crate::support::not_checked_off_ci(
                "the time an abort takes: the hard limit of core dumps keeps none of the system's \
                 collector out of it",
            );
        }
        assert_eq!(as_set(&after), as_set(&original), "{mode}");
        assert!(!shown.contains("waiting words"), "{shown:?}");
        let leave = shown.find(LEAVE);
        match mode {
            "stopped" => {
                assert!(shown.contains("abort words"), "{shown:?}");
                assert!(!shown.contains("\x1b[?1049l"), "{shown:?}");
            }
            "reenter" => {
                // One screen entered and left; none after the hook began.
                assert!(one_screen(&shown).contains("owner words"));
                assert!(!shown.contains("late screen words"), "{shown:?}");
            }
            _ => {
                assert!(shown.contains("abort words"), "{shown:?}");
                let message = shown.find("on purpose");
                assert!(leave.is_some() && leave < message, "{shown:?}");
                assert_eq!(screens(&shown).len(), 1, "{shown:?}");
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

/// Where in the kernel the thread `thread` of this process waits; `None` while it runs. The kernel
/// tells it of a process's own threads, also where it lets nobody trace the process.
#[cfg(target_os = "linux")]
fn waits_in(thread: &str) -> Option<String> {
    let place = crate::support::proc_text(format!("/proc/self/task/{thread}/wchan")).ok()?;
    (!["", "0"].contains(&place.trim())).then_some(place)
}

/// Whether this kernel tells it at all: one built without the names of its functions does not.
#[cfg(target_os = "linux")]
pub(crate) fn waits_are_told() -> bool {
    let (say, thread) = std::sync::mpsc::channel();
    let (end, ended) = std::sync::mpsc::channel::<()>();
    let waiting = std::thread::spawn(move || {
        let this = crate::waiting::Waiter::this();
        say.send((crate::support::own_thread(), this.clone()))
            .unwrap();
        this.through(|| ended.recv())
    });
    let (thread, known) = thread.recv().unwrap();
    // Asleep there by its state: a place that is not told now is never told.
    let waits = known.waits();
    let told = waits_in(&thread).is_some();
    drop(end);
    assert!(waiting.join().unwrap().is_err());
    assert!(waits, "a thread that waits was not seen to");
    told
}

/// Ends the role as skipped where a write that waits cannot be told, see [`a_write_waits`];
/// CI must have it.
#[cfg(target_os = "linux")]
pub(crate) fn needs_the_waits_of_threads() {
    if !waits_are_told() {
        crate::support::skip_role_off_ci("the kernel does not tell what a thread waits in");
    }
}

/// What `look` finds, looked for every millisecond as long as it can be [`COMING`].
#[cfg(target_os = "linux")]
fn found<T>(look: impl Fn() -> Option<T>) -> Option<T> {
    let late = Instant::now() + COMING;
    loop {
        let found = look();
        if found.is_some() || Instant::now() >= late {
            return found;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Where the thread of the private screen waits; `None` while it runs.
#[cfg(target_os = "linux")]
fn screen_waits_in() -> Option<String> {
    let of_the_screen = |thread: &String| {
        crate::support::proc_text(format!("/proc/self/task/{thread}/comm"))
            .is_ok_and(|name| name.trim() == "private-screen")
    };
    waits_in(&threads().into_iter().find(of_the_screen)?)
}

/// Where the screen's thread waits for the next write, with none asked of it.
#[cfg(target_os = "linux")]
pub(crate) fn screen_at_rest() -> String {
    found(screen_waits_in).expect("the screen's thread never rests")
}

/// Returns once the screen's thread waits elsewhere than `at_rest`: a write of another thread is
/// at the stopped terminal then. One that comes only after the screen was stopped is refused
/// before it is asked for, and no check of a write that waits may count that. `false` where none
/// comes within ten seconds, with the output of standard error's terminal let go again. The caller
/// says so once standard error leads to its parent: in a panic here the words would be lost.
#[cfg(target_os = "linux")]
#[must_use]
pub(crate) fn a_write_waits(at_rest: &str) -> bool {
    let elsewhere = || screen_waits_in().filter(|place| place != at_rest);
    let found = found(elsewhere).is_some();
    if !found {
        // SAFETY: tcflow takes integers.
        unsafe { libc::tcflow(2, libc::TCOON) };
    }
    found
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
    needs_the_waits_of_threads();
    // SAFETY: alarm, dup and dup2 take integers; the descriptors are this process's.
    let saved_error = unsafe {
        libc::alarm(ALARM);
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
    // SAFETY: dup2 takes integers.
    unsafe { libc::dup2(terminal.as_raw_fd(), 2) };
    set_waiting(prepared, true);
    let screen = PrivateScreen::enter().unwrap();
    let at_rest = screen_at_rest();
    // SAFETY: tcflow takes integers.
    unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOOFF) };
    let (waited, stopped) = std::thread::scope(|scope| {
        let writer = scope.spawn(|| refusal_in_full(screen.write(&"blocked words ".repeat(2000))));
        let waited = a_write_waits(&at_rest);
        protect::restore_terminal_on_signal();
        (waited, writer.join().unwrap())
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
    assert!(waited, "no write waits within ten seconds: {shown:?}");
    assert_eq!(
        (stopped.as_deref(), left),
        (Some(STOPPED), Ok(())),
        "{shown:?}"
    );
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
        crate::support::proc_text(format!("/proc/self/task/{thread}/comm"))
            .is_ok_and(|name| name.trim() == "private-screen")
    });
    // The one this runs on.
    let main_thread = crate::support::own_thread();
    let restricted = screen_thread
        .as_deref()
        .map(|thread| (restrictions(thread), restrictions(&main_thread)));
    let screen_mask = screen_thread.as_deref().map(blocked_mask);
    protect::restore_terminal_on_signal();
    let refused_after = match &screen {
        Ok(screen) => refusal_in_full(screen.write("after the way out")),
        Err(error) => Some(error.clone()),
    };
    let left = screen.map(|screen| screen.leave().map_err(|error| error.to_string()));
    // SAFETY: dup2 takes integers; standard error comes back for the checks below.
    unsafe { libc::dup2(saved_error.as_raw_fd(), 2) };
    let shown = shown(&controller);
    let descriptor = prepared.clone().unwrap().unwrap();
    let flags = open_flags(descriptor);
    assert_eq!(early, Ok(()), "{shown:?}");
    assert_eq!(threads_before, 1);
    assert!(isolation.whole_process, "{isolation:?}");
    let (screen_restrictions, main_restrictions) = restricted.unwrap();
    held_alike(&screen_restrictions, &main_restrictions);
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
    assert_eq!(refused_after.as_deref(), Some(STOPPED));
    assert!(shown.starts_with("\x1b[?1049h"), "{shown:?}");
    // The early screen and this one, each entered and left once.
    let [_, later] = screens(&shown)[..] else {
        panic!("{shown:?}");
    };
    assert!(later.contains(&words), "{shown:?}");
    assert!(shown.ends_with(LEAVE), "{shown:?}");
    assert!(!shown.contains("after the way out"), "{shown:?}");
}

/// The roles of [`a_screen_up_tells_its_channel`]: a screen on a copy of the prepared descriptor,
/// and one that opens the terminal itself.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) const CHANNELS: [&str; 2] = ["screen-channel-prepared", "screen-channel-opened"];

/// Starts each of [`CHANNELS`] and expects it to end well.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn a_screen_up_tells_its_channel() {
    for role in CHANNELS {
        let output = Command::new(std::env::current_exe().unwrap())
            .env(crate::ROLE, role)
            .env("TERM", "xterm")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        crate::support::role_ended(role, output.status, &output.stderr);
    }
}

/// A screen up as the process isolates itself is in the inventory under the number it tells, the
/// same before and after, and nothing else is new there; without that number it is what the check
/// names. The screen still writes, and once left it is in the inventory no more.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn screen_channel_role(role: &str) {
    use secret_protection_core::{ChannelKind, OpenChannels, open_channels};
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
    let look = || {
        let mut open = open_channels().unwrap();
        // A build measured for coverage maps its profile file shared.
        (open.shared_mappings).retain(|map| !cfg!(coverage) || !map.name.ends_with(".profraw"));
        open
    };
    let numbers = |open: &OpenChannels| -> Vec<i32> {
        (open.channels.iter()).map(|c| c.descriptor).collect()
    };
    let mut own = numbers(&look());
    let steps = || -> std::io::Result<_> {
        if role == CHANNELS[0] {
            own.extend(PrivateScreen::prepare()?);
        }
        let screen = PrivateScreen::enter()?;
        let before = screen.channel();
        let isolation = protect::Isolation::enter();
        let after = screen.channel();
        screen.write("words after")?;
        let up = look();
        screen.leave()?;
        Ok((before, isolation, after, up, look(), own))
    };
    let done = steps().map_err(|error| error.to_string());
    // SAFETY: dup2 takes integers; standard error comes back for the checks below.
    unsafe { libc::dup2(saved_error.as_raw_fd(), 2) };
    let shown = shown(&controller);
    let (before, isolation, after, up, left, own) = done.unwrap();
    assert!(isolation.whole_process, "{isolation:?}");
    let number = before.unwrap();
    assert_eq!(after, before);
    assert!(!own.contains(&number), "{number} of {own:?}");
    let unnamed = up.clone().only(&own).unwrap_err();
    assert_eq!(numbers(&unnamed), [number], "{up:?}");
    assert_eq!(unnamed.channels[0].writable, Some(true));
    assert!(
        matches!(
            unnamed.channels[0].kind,
            ChannelKind::Terminal | ChannelKind::Device
        ),
        "{unnamed:?}"
    );
    assert_eq!(up.only(&[&own[..], &[number]].concat()), Ok(()));
    assert_eq!(left.only(&own), Ok(()));
    assert!(shown.contains("words after"), "{shown:?}");
}

/// The numbers of this process's threads.
#[cfg(target_os = "linux")]
pub(crate) fn threads() -> Vec<String> {
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

/// What the kernel says restricts the thread `thread`: its seccomp mode, its filter count and
/// `no_new_privs`.
#[cfg(target_os = "linux")]
pub(crate) fn restrictions(thread: &str) -> Vec<String> {
    let status = crate::support::proc_text(format!("/proc/self/task/{thread}/status")).unwrap();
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

/// Asserts that the screen's thread is restricted as the main one, by the [`restrictions`] of each;
/// where the kernel counts no filters (before Linux 5.9) that part is said not to be checked.
#[cfg(target_os = "linux")]
pub(crate) fn held_alike(screen: &[String], main: &[String]) {
    assert_eq!(screen, main);
    let counted = (screen.iter()).any(|line| line.starts_with("Seccomp_filters:"));
    assert_eq!(screen.len(), 2 + usize::from(counted), "{screen:?}");
    if !counted {
        crate::filters_not_counted();
    }
}

/// The signals the thread `thread` blocks, as the kernel's `SigBlk` gives them.
#[cfg(target_os = "linux")]
fn blocked_mask(thread: &str) -> u64 {
    let status = crate::support::proc_text(format!("/proc/self/task/{thread}/status")).unwrap();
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
/// kernel counts them, so that an isolation right after it covers the whole process. The checks'
/// own looks into `/proc` work there too, and a process's number is not taken there.
#[cfg(target_os = "linux")]
pub(crate) fn screen_namespace_role() {
    let Some((_controller, terminal)) = pseudo_terminal() else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    let told_outside = waits_are_told();
    // A process with another thread, counted a moment after its join too, gets no user namespace.
    found(|| threads_counted().filter(|&count| count == 1))
        .expect("a thread that was joined is still counted");
    let named_outside = crate::support::proc_of(std::process::id()).is_some();
    crate::linux::enter_pid_namespace();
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
            if waits_are_told() != told_outside {
                return 5;
            }
            i32::from(crate::support::proc_of(std::process::id()).is_some()) * 6
        })();
        // SAFETY: ends the child at once, without the parent's exit handlers.
        unsafe { libc::_exit(code) };
    }
    let code = crate::support::code_of_child(child);
    assert_eq!(
        code, 0,
        "1: two threads after a leave; 5: a thread not found in /proc, found outside: \
         {told_outside}; 6: a number taken to the /proc of another namespace"
    );
    if !named_outside {
        crate::support::not_checked("a number taken to the /proc of its own namespace");
    }
}

/// How many threads the kernel counts in this process ("Threads:" of `/proc/self/status`).
#[cfg(target_os = "linux")]
fn threads_counted() -> Option<usize> {
    crate::support::proc_text("/proc/self/status")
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
    let isolation = protect::Isolation::enter();
    // SAFETY: the name is NUL-terminated (above), and open only reads it.
    let reopened = unsafe { libc::open(name.as_ptr(), libc::O_WRONLY | libc::O_NOCTTY) };
    if reopened >= 0 {
        // SAFETY: dup2 takes integers; standard error comes back for the message.
        unsafe { libc::dup2(saved_error.as_raw_fd(), 2) };
        assert!(!isolation.no_file_changes, "{isolation:?}");
        crate::support::skip_role_off_ci(
            "isolation here does not refuse opening the terminal again, and says so",
        );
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
    assert_eq!(as_set(&settings_before), as_set(&settings_after));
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
    needs_the_waits_of_threads();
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
    let at_rest = written.is_ok().then(screen_at_rest);
    // SAFETY: alarm and tcflow take integers.
    let stopped = unsafe {
        libc::alarm(ALARM);
        libc::tcflow(terminal.as_raw_fd(), libc::TCOOFF)
    };
    let (waited, waiting) = std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let screen = screen.as_ref().ok()?;
            refusal_in_full(screen.write(&"waiting words ".repeat(100)))
        });
        let waited = at_rest.as_deref().is_some_and(a_write_waits);
        protect::restore_terminal_on_signal();
        (waited, writer.join().unwrap())
    });
    let up = PrivateScreen::is_up();
    let after = match &screen {
        Ok(screen) => [
            refusal_in_full(screen.write("refused words")),
            refusal_in_full(screen.clear()),
        ],
        Err(error) => [Some(error.clone()), None],
    };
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
    assert!(waited, "no write waits within ten seconds: {shown:?}");
    assert!(
        up,
        "a clearing that did not go out counted the screen as left"
    );
    assert_eq!(waiting.as_deref(), Some(STOPPED));
    assert_eq!(after, [Some(STOPPED.to_owned()), Some(STOPPED.to_owned())]);
    assert_eq!(left, Ok(Ok(())));
    assert!(!up_after);
    assert!(!shown.contains("waiting words"), "{shown:?}");
    assert!(one_screen(&shown).contains("held words"));
    assert!(!shown.contains("refused words"), "{shown:?}");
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
                    let at_rest = screen_at_rest();
                    set_waiting(independent.as_raw_fd(), true);
                    // SAFETY: tcflow takes integers; the descriptor lives for the call.
                    unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOOFF) };
                    let (waited, stopped) = std::thread::scope(|inner| {
                        let writer = inner.spawn(|| {
                            refusal_in_full(screen.write(&"blocked words ".repeat(2000)))
                        });
                        let waited = a_write_waits(&at_rest);
                        protect::restore_terminal_on_signal();
                        (waited, writer.join().unwrap())
                    });
                    // SAFETY: tcflow takes integers.
                    unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOON) };
                    screen.leave().map_err(|error| error.to_string())?;
                    if !waited {
                        return Err("no write waits within ten seconds".to_owned());
                    }
                    if stopped.as_deref() != Some(STOPPED) {
                        return Err(format!("the write that waited: {stopped:?}"));
                    }
                    Ok(())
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
    let now = |terminal: &OwnedFd| as_set(&settings(terminal.as_raw_fd()));
    let (before, other_before) = (now(terminal), now(other));
    let input = HiddenInput::open(CtrlC::Key).unwrap();
    let hidden = now(terminal);
    assert_ne!(hidden, before);
    std::thread::scope(|scope| {
        scope
            .spawn(|| in_another_table(other, protect::restore_terminal_on_signal))
            .join()
            .unwrap()
    })?;
    let untouched = (now(other) == other_before, now(terminal) == hidden);
    protect::restore_terminal_on_signal();
    let put_back = now(terminal) == before;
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
    needs_the_waits_of_threads();
    let mut name = [0 as libc::c_char; 256];
    // SAFETY: ttyname_r writes a NUL-terminated name of at most the buffer's length into it; open
    // reads it; alarm, dup and dup2 take integers, and the descriptors are this process's.
    let (waiting, independent, other, saved_error) = unsafe {
        libc::alarm(ALARM);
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
        set_waiting(other.as_raw_fd(), false);
        // The other terminal without echo, so that a restore meant for the first one shows there.
        let mut quiet = settings(other.as_raw_fd());
        quiet.c_lflag &= !libc::ECHO;
        set(other.as_raw_fd(), &quiet);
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
    assert_eq!(
        refusal(prepared_elsewhere).as_deref(),
        Some("the prepared descriptor belongs to the thread that prepared it")
    );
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
    // Each screen left once before the next, the last thing shown its clearing.
    assert_eq!(screens(&shown).len(), 4, "{shown:?}");
    assert!(!shown.contains("blocked words"), "{shown:?}");
    assert!(shown.ends_with(LEAVE), "{shown:?}");
    assert!(shown_elsewhere.is_empty(), "{shown_elsewhere:?}");
}

/// Starts the `screen-controlling` role and expects it to end well.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn a_terminal_whose_name_is_refused_opens_as_the_controlling_one() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "screen-controlling")
        .env("TERM", "xterm")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    crate::support::role_ended("screen-controlling", output.status, &output.stderr);
}

/// The `screen-controlling` role: standard error's terminal refuses its own name to the process,
/// as after `su`, its mode set to none. Such a terminal that controls no session is refused; the
/// session's controlling terminal opens through `/dev/tty`, and the screen shows there, on Linux
/// entered after isolation, whose filter answers no question about the terminal.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn screen_controlling_role() {
    let (Some((controller, terminal)), Some((_other_controller, other))) =
        (pseudo_terminal(), pseudo_terminal())
    else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    // SAFETY: setsid, signal, ioctl, fchmod, dup and dup2 take integers; the descriptors are this
    // process's.
    let saved_error = unsafe {
        assert!(libc::setsid() > 0);
        // The session ends with a hangup once the controller closes, at the end of the role.
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        #[cfg(target_vendor = "apple")]
        let take = libc::c_ulong::from(libc::TIOCSCTTY);
        #[cfg(not(target_vendor = "apple"))]
        let take = libc::TIOCSCTTY;
        assert_eq!(libc::ioctl(terminal.as_raw_fd(), take, 0), 0);
        assert_eq!(libc::fchmod(terminal.as_raw_fd(), 0), 0);
        assert_eq!(libc::fchmod(other.as_raw_fd(), 0), 0);
        let saved = libc::dup(2);
        assert!(saved >= 0);
        assert_eq!(libc::dup2(other.as_raw_fd(), 2), 2);
        OwnedFd::from_raw_fd(saved)
    };
    // Root opens a name whatever its mode: there the refusal is not tried, as a preparation that
    // went through would keep the other terminal for the one below.
    // SAFETY: geteuid takes nothing and only asks.
    let root = unsafe { libc::geteuid() } == 0;
    let refused = (!root).then(|| refusal(PrivateScreen::prepare()));
    // SAFETY: dup2 takes integers.
    unsafe { libc::dup2(terminal.as_raw_fd(), 2) };
    let prepared = PrivateScreen::prepare().map_err(|error| error.to_string());
    #[cfg(target_os = "linux")]
    let isolation = protect::Isolation::enter();
    let shown_there = || -> std::io::Result<()> {
        let screen = PrivateScreen::enter()?;
        screen.write("controlling words")?;
        screen.leave()
    };
    let entered = shown_there().map_err(|error| error.to_string());
    // SAFETY: dup2 takes integers; standard error comes back for the checks below.
    unsafe { libc::dup2(saved_error.as_raw_fd(), 2) };
    let device = |descriptor: libc::c_int| {
        // SAFETY: an all-zero `stat` is valid, and fstat writes it for the descriptor or fails.
        let mut status: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        assert_eq!(unsafe { libc::fstat(descriptor, &mut status) }, 0);
        status.st_rdev
    };
    let shown = shown(&controller);
    let prepared = prepared.unwrap().unwrap();
    assert_eq!(entered, Ok(()), "{shown:?}");
    assert!(shown.contains("controlling words"), "{shown:?}");
    // Only the filter's systems refuse file changes, after which nothing could open the terminal.
    #[cfg(target_os = "linux")]
    assert_eq!(
        isolation.no_file_changes,
        crate::support::LINUX_SECCOMP,
        "{isolation:?}"
    );
    if root {
        eprintln!(
            "{}a terminal's name refused to its owner, as root opens it",
            crate::support::NOT_CHECKED
        );
    } else {
        let neither = "standard error's terminal opens neither by a name of its own nor as the \
                       controlling terminal";
        assert_eq!(refused.flatten().as_deref(), Some(neither));
        // Through `/dev/tty`, whose node is not the terminal's own.
        assert_ne!(device(prepared), device(terminal.as_raw_fd()));
    }
}
