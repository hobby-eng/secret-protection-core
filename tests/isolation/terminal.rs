//! A secret line read from a script's standard input, the way out of a signal handler and the
//! hidden reading's reach: the roles run in a process of one thread, the signal's on a
//! pseudo-terminal of its own that it makes its controlling terminal, so that Ctrl+C typed there
//! is a real SIGINT. Also the pseudo-terminal helpers the screen's roles share.

use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

use secret_protection_core::{self as protect, CtrlC, HiddenInput, PrivateScreen};

/// Starts the `secret-line` role with two lines, two too long, one of them past the least bound on
/// what a reading drops, and a last one without its break on its standard input, and expects it
/// to end well.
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
    input.write_all(b"\n").unwrap();
    input.write_all(&vec![b'y'; 65 + (128 << 10)]).unwrap();
    input.write_all(b"\nafter\nlast").unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    crate::support::role_ended("secret-line", output.status, &output.stderr);
}

/// The roles that read secret lines from their standard input.
pub(crate) fn secret_line_roles(role: &str) {
    match role {
        "secret-line" => secret_line_role(),
        "secret-line-isolated" => secret_line_isolated_role(),
        "secret-line-none" => secret_line_none_role(),
        _ => panic!("unknown role {role}"),
    }
}

/// The `secret-line` role: each line in turn, nothing read past it, then the end.
fn secret_line_role() {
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
    // A raised bound drops the whole rest of a line that the least bound gives up on.
    let reading = protect::Reading::new().dropped(256 << 10);
    let raised = protect::read_secret_line_with(64, reading)
        .map(|_| ())
        .map_err(|error| error.kind());
    assert_eq!(raised, Err(io::ErrorKind::InvalidInput));
    assert_eq!(line(64).as_deref(), Some("after"));
    assert_eq!(line(64).as_deref(), Some("last"));
    assert_eq!(line(64), None);
}

/// Starts the `secret-line-isolated` role with two lines on a socket, as Node gives its children,
/// and in a file, and the `secret-line-none` role on `/dev/null`. macOS tells that each is no
/// terminal by an error of its own.
pub(crate) fn secret_lines_come_from_a_socket_and_a_file() {
    let ends_well = |role: &str, input: Stdio| {
        let output = Command::new(std::env::current_exe().unwrap())
            .env(crate::ROLE, role)
            .stdin(input)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        crate::support::role_ended(role, output.status, &output.stderr);
    };
    let lines = b"before\nafter\n";
    let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    ours.write_all(lines).unwrap();
    drop(ours);
    ends_well("secret-line-isolated", OwnedFd::from(theirs).into());

    let path = std::env::temp_dir().join(format!("spc-secret-line-{}", std::process::id()));
    std::fs::write(&path, lines).unwrap();
    let file = std::fs::File::open(&path);
    std::fs::remove_file(&path).unwrap();
    ends_well("secret-line-isolated", file.unwrap().into());

    ends_well("secret-line-none", Stdio::null());
}

/// The `secret-line-isolated` role: a line, a line once the process is isolated, then the end.
fn secret_line_isolated_role() {
    let is = |expected: Option<&str>| {
        let line = protect::read_secret_line(64).unwrap();
        assert_eq!(line.as_ref().map(|line| line.as_str().unwrap()), expected);
    };
    is(Some("before"));
    let _isolation = protect::Isolation::enter();
    is(Some("after"));
    is(None);
}

/// The `secret-line-none` role: an input that has ended before its first byte.
fn secret_line_none_role() {
    assert!(protect::read_secret_line(64).unwrap().is_none());
}

/// Starts the `terminal-signal` role and expects it to end well.
pub(crate) fn a_signal_handler_puts_the_terminal_and_the_screen_back() {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .env(crate::ROLE, "terminal-signal")
        .env("TERM", "xterm")
        .stdin(Stdio::null());
    crate::support::Started::new("terminal-signal", &mut command)
        .ends("the Ctrl+C taken and the terminal put back");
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
    // Whatever the launcher left blocked: this thread is the one to take the Ctrl+C.
    crate::support::set_mask(libc::SIG_UNBLOCK, &[libc::SIGINT]);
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
        crate::support::set_mask(libc::SIG_BLOCK, &[libc::SIGINT]);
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
    // SAFETY: the process forks with a second thread, the screen's writer, which the child does
    // not have. Until `_exit` the child calls `restore_terminal_on_signal`, made for a signal
    // handler, and drops the two values: in a child of `fork` their drops leave the parent's
    // screen and terminal alone and take no lock of the crate's, and they free memory and close
    // descriptors, which the C library keeps usable after a fork with its own handlers (glibc,
    // Apple's libc and Bionic, where this check runs). `_exit` runs nothing of the parent's.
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
    crate::screen::needs_the_waits_of_threads();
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
    let at_rest = crate::screen::screen_at_rest();
    let (refused, done) = (AtomicBool::new(false), AtomicBool::new(false));
    let (stopped_by, waits, waited, put_back) = std::thread::scope(|scope| {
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
            refused.store(true, Ordering::SeqCst);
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
        // stopped after the stop thread refused the write and had time for its leave. Before that
        // the write would find room.
        let user = scope.spawn(|| {
            let waits = crate::screen::a_write_waits(&at_rest);
            typed(b"\x03");
            let late = Instant::now() + Duration::from_secs(10);
            while !refused.load(Ordering::SeqCst) && Instant::now() < late {
                std::thread::sleep(Duration::from_millis(1));
            }
            std::thread::sleep(Duration::from_millis(700));
            if !done.load(Ordering::SeqCst) {
                // SAFETY: tcflow takes integers.
                unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOON) };
            }
            // Where no write waited, the output went on and filled the terminal: read, it gives the
            // leave room, and the role gets to its reason before its alarm.
            while !waits && !done.load(Ordering::SeqCst) {
                shown(&controller);
                std::thread::sleep(Duration::from_millis(1));
            }
            waits
        });
        // SAFETY: tcflow takes integers.
        let stopped = unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOOFF) };
        assert_eq!(stopped, 0);
        let waited = screen
            .lock()
            .unwrap()
            .as_ref()
            .map(|screen| screen.write(&"waiting words ".repeat(2000)).is_err());
        let waits = user.join().unwrap();
        let (signal, left, put_back) = stop.join().unwrap();
        ((signal, left), waits, waited, put_back)
    });
    let up_after = PrivateScreen::is_up();
    drop(input);
    // SAFETY: alarm takes an integer; dup2 takes integers, and standard error comes back.
    unsafe {
        libc::alarm(0);
        libc::dup2(saved_error.as_raw_fd(), 2);
    }
    let shown = shown(&controller);
    assert!(waits, "no write waits within ten seconds: {shown:?}");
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
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EBADF)
                );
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
pub(crate) fn settings(descriptor: libc::c_int) -> libc::termios {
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

/// The flags `descriptor` is open with. A call that fails answers -1, which has every flag set.
pub(crate) fn open_flags(descriptor: libc::c_int) -> libc::c_int {
    // SAFETY: fcntl with F_GETFL takes integers and only asks.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
    assert!(flags >= 0, "F_GETFL: {}", io::Error::last_os_error());
    flags
}

/// Sets whether what is read or written through `descriptor` `waits`.
pub(crate) fn set_waiting(descriptor: libc::c_int, waits: bool) {
    let flags = match waits {
        true => open_flags(descriptor) & !libc::O_NONBLOCK,
        false => open_flags(descriptor) | libc::O_NONBLOCK,
    };
    // SAFETY: fcntl with F_SETFL takes integers.
    let set = unsafe { libc::fcntl(descriptor, libc::F_SETFL, flags) };
    assert_eq!(set, 0, "F_SETFL: {}", io::Error::last_os_error());
}

/// What the terminal showed: all the controller can read now.
pub(crate) fn shown(controller: &OwnedFd) -> String {
    let descriptor = controller.as_raw_fd();
    set_waiting(descriptor, false);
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

/// Set by the handler of SIGINT once it has put the terminal back.
static SIGNALLED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_interrupt(_: libc::c_int) {
    protect::restore_terminal_on_signal();
    SIGNALLED.store(true, Ordering::SeqCst);
}

/// The local modes of the terminal on `descriptor`.
#[cfg(target_os = "linux")]
pub(crate) fn local_modes(descriptor: &OwnedFd) -> libc::tcflag_t {
    settings(descriptor.as_raw_fd()).c_lflag
}
