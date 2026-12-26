//! A program behind another group of processes on its terminal, as a shell starts one with `&` and
//! `timeout` starts every one: it is stopped where it would change the terminal, a signal that
//! ends it does so once it is continued, and it goes on where it is brought to the front. The
//! `background` role plays the shell on a pseudo-terminal of its own.
#![allow(
    unsafe_code,
    reason = "setsid, ioctl, tcsetpgrp, tcsetattr, waitpid, kill and alarm are foreign functions"
)]

use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use secret_protection_core::{
    CtrlC, HiddenEcho, HiddenInput, LineEnd, PrivateScreen, SecretLine, StopHandling,
    TerminalState, on_stop_signal, read_hidden_line, restore_terminal_before_exit, stop_signal,
};

use crate::suspending::ChildSignals;
use crate::terminal::{pseudo_terminal, settings, shown};

/// The role of the shell, and the beginning of the name of each of its programs.
pub(crate) const ROLES: &str = "background";
const PROGRAMS: &str = "background-";
/// How often a program that handles the signal is asked to end: which of its threads takes the
/// signal is the system's choice.
const ROUNDS: usize = 5;
/// How long the shell waits for a program to stop, to go on or to end.
const WITHIN: Duration = Duration::from_secs(10);
/// The time a program has to read back the settings it was just seen to make, before the shell
/// makes others.
const READS_BACK: Duration = Duration::from_millis(50);

/// Starts the `background` role and expects it to end well.
pub(crate) fn a_program_behind_another_is_ended_or_brought_to_the_front() {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.env(crate::ROLE, "background").stdin(Stdio::null());
    let mut shell = crate::support::Started::new("background", &mut command);
    // Two steps, each with a limit of its own: a program continued behind the shell takes a second
    // to stop again.
    shell.reaches("the programs that a signal ends");
    shell.ends("the programs brought to the front, or behind at their end");
}

/// What a program did last, as its shell is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Did {
    Stop(libc::c_int),
    EndBy(libc::c_int),
    End(libc::c_int),
    Nothing,
}

/// A program of the shell, in a group of its own, ended and reaped with its value.
struct Program {
    child: Child,
    id: libc::pid_t,
    signals: ChildSignals,
    ended: bool,
}

impl Program {
    fn start(role: &str, terminal: &OwnedFd) -> Self {
        let signals = ChildSignals::counted();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .env(crate::ROLE, format!("{PROGRAMS}{role}"))
            .stdin(terminal.try_clone().unwrap())
            .stdout(Stdio::null())
            .process_group(0);
        // A private screen goes to the terminal on standard error.
        if role.starts_with("screen") || role.starts_with("shown") {
            command
                .env("TERM", "xterm")
                .stderr(terminal.try_clone().unwrap());
        }
        let child = command.spawn().unwrap();
        let id = libc::pid_t::try_from(child.id()).unwrap();
        Self {
            child,
            id,
            signals,
            ended: false,
        }
    }

    /// What it did, once it stopped or ended.
    fn did(&mut self) -> Did {
        let start = Instant::now();
        while start.elapsed() < WITHIN {
            let mut status = 0;
            // SAFETY: waits for the child, which is not reaped yet, and writes its status.
            let waited =
                unsafe { libc::waitpid(self.id, &mut status, libc::WNOHANG | libc::WUNTRACED) };
            assert!(waited >= 0, "{}", io::Error::last_os_error());
            if waited == 0 {
                std::thread::sleep(Duration::from_millis(1));
            } else if libc::WIFSTOPPED(status) {
                assert!(self.signals.stop_is_whole(), "no SIGCHLD for a stop");
                return Did::Stop(libc::WSTOPSIG(status));
            } else {
                self.ended = true;
                return if libc::WIFSIGNALED(status) {
                    Did::EndBy(libc::WTERMSIG(status))
                } else {
                    Did::End(libc::WEXITSTATUS(status))
                };
            }
        }
        Did::Nothing
    }

    /// Sends `signals` to its group, as a shell does. Only the first is sure to find the program:
    /// macOS can end a stopped one by a signal left at its default before the SIGCONT comes.
    fn send(&self, signals: &[libc::c_int]) {
        for (index, &signal) in signals.iter().enumerate() {
            // SAFETY: the group is led by the child, which is not reaped yet.
            let sent = unsafe { libc::kill(-self.id, signal) } == 0;
            let error = io::Error::last_os_error().raw_os_error();
            let gone = index > 0 && matches!(error, Some(libc::ESRCH | libc::EPERM));
            assert!(sent || gone, "signal {signal}: {error:?}");
        }
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        if !self.ended {
            // SAFETY: as above; the child is reaped below.
            unsafe { libc::kill(-self.id, libc::SIGKILL) };
            let _ = self.child.wait();
        }
    }
}

/// Puts `group` in front on `terminal`, as a shell does, from behind too.
fn put_in_front(terminal: &OwnedFd, group: libc::pid_t) {
    crate::support::set_mask(libc::SIG_BLOCK, &[libc::SIGTTOU]);
    // SAFETY: tcsetpgrp takes integers.
    let put = unsafe { libc::tcsetpgrp(terminal.as_raw_fd(), group) };
    let error = io::Error::last_os_error();
    crate::support::set_mask(libc::SIG_UNBLOCK, &[libc::SIGTTOU]);
    assert_eq!(put, 0, "{error}");
}

/// The settings a reading changes, without the terminal's own state.
fn kept(terminal: &OwnedFd) -> impl PartialEq + std::fmt::Debug {
    let now = settings(terminal.as_raw_fd());
    let modes = now.c_lflag & !(libc::PENDIN | libc::FLUSHO);
    (now.c_iflag, modes, now.c_cc)
}

/// Changes a setting that no reading touches, as another program would leave its own.
fn change(terminal: &OwnedFd) {
    let mut now = settings(terminal.as_raw_fd());
    now.c_lflag = (now.c_lflag | libc::ECHO | libc::ICANON | libc::ISIG) ^ libc::ECHOK;
    set(terminal, &now);
}

fn set(terminal: &OwnedFd, settings: &libc::termios) {
    // SAFETY: a termios that lives for the call.
    let set = unsafe { libc::tcsetattr(terminal.as_raw_fd(), libc::TCSANOW, settings) };
    assert_eq!(set, 0, "{}", io::Error::last_os_error());
}

/// Waits until `look` is true.
fn until(what: &str, look: impl Fn() -> bool) {
    let start = Instant::now();
    while !look() {
        assert!(start.elapsed() < WITHIN, "{what}: not within {WITHIN:?}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Plays the shell, or one of its programs.
pub(crate) fn role(role: &str) {
    match role.strip_prefix(PROGRAMS) {
        Some(program) => program_role(program),
        None => shell_role(),
    }
}

/// The `background` role: the shell.
fn shell_role() {
    let Some((controller, terminal)) = pseudo_terminal() else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    // SAFETY: setsid, signal, ioctl and getpgrp take integers.
    let shell = unsafe {
        assert!(libc::setsid() > 0);
        // The session ends with a hangup once the controller closes, at the end of the role.
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        #[cfg(target_vendor = "apple")]
        let take = libc::c_ulong::from(libc::TIOCSCTTY);
        #[cfg(not(target_vendor = "apple"))]
        let take = libc::TIOCSCTTY;
        assert_eq!(libc::ioctl(terminal.as_raw_fd(), take, 0), 0);
        libc::getpgrp()
    };
    let isolated = crate::support::LINUX_SECCOMP;

    let mut ending = vec![("plain", Did::EndBy(libc::SIGTERM))];
    // Read on the main thread or on a second one, the signal taken by the same or by another.
    let handled = [
        "handled",
        "restarting",
        "on-another-thread",
        "second-handled",
        "second-restarting",
    ];
    ending.push(("second-plain", Did::EndBy(libc::SIGTERM)));
    ending.push(("hiding", Did::EndBy(libc::SIGTERM)));
    ending.push(("restarting-hiding", Did::End(143)));
    ending.extend(handled.map(|role| (role, Did::End(143))));
    ending.push(("slow", Did::End(143)));
    if isolated {
        ending.push(("isolated-plain", Did::EndBy(libc::SIGTERM)));
        ending.push(("isolated-second-plain", Did::EndBy(libc::SIGTERM)));
        ending.push(("isolated-handled", Did::End(143)));
        ending.push(("isolated-on-another-thread", Did::End(143)));
        ending.push(("isolated-second-handled", Did::End(143)));
    }
    end_each(&terminal, &ending);

    // Where a write from behind stops a program too, a private screen waits as a reading does.
    let stops_writes = |on| {
        let mut now = settings(terminal.as_raw_fd());
        now.c_lflag = now.c_lflag & !libc::TOSTOP | if on { libc::TOSTOP } else { 0 };
        set(&terminal, &now);
    };
    stops_writes(true);
    end_each(
        &terminal,
        &[
            ("screen-plain", Did::EndBy(libc::SIGTERM)),
            ("screen-handled", Did::End(143)),
        ],
    );
    assert_eq!(
        shown(&controller),
        "",
        "nothing of a screen that never went up"
    );
    // One up already is cleared from behind all the same: what it shows is the program's.
    for (signal, end) in [
        (libc::SIGTERM, Did::End(143)),
        (libc::SIGABRT, Did::EndBy(libc::SIGABRT)),
    ] {
        stops_writes(false);
        let mut program = Program::start("shown-handled", &terminal);
        until("the private screen", || {
            shown(&controller).contains("shown")
        });
        stops_writes(true);
        program.send(&[signal]);
        assert_eq!(program.did(), end, "shown");
        let last = shown(&controller);
        let cleared = last.contains("\u{1b}[2J") && last.ends_with("\u{1b}[?1049l");
        assert!(cleared, "{last:?}");
    }
    stops_writes(false);
    io::stdout().write_all(b".").unwrap();
    io::stdout().flush().unwrap();

    in_front_again(&controller, &terminal, shell, isolated);
    behind_at_the_end(&terminal, shell, isolated);

    // A group whose shell is gone is never stopped: the reading is refused, as it always was.
    let mut parent = Command::new(std::env::current_exe().unwrap());
    let said = parent
        .env(crate::ROLE, format!("{PROGRAMS}parent"))
        .stdin(terminal.try_clone().unwrap())
        .stderr(Stdio::inherit())
        .process_group(0)
        .output()
        .unwrap();
    let refused = format!("{:?}", Some(libc::EIO));
    assert_eq!(String::from_utf8_lossy(&said.stdout), refused);
}

/// `kill %1`, and `timeout`: each program stops behind the shell, and SIGTERM and SIGCONT end it.
fn end_each(terminal: &OwnedFd, ending: &[(&str, Did)]) {
    for &(role, end) in ending {
        for round in 0..ROUNDS {
            let before = kept(terminal);
            let mut program = Program::start(role, terminal);
            assert_eq!(program.did(), Did::Stop(libc::SIGTTOU), "{role}");
            // `bg` first in every second round: it stops again, as it still lies behind.
            if round % 2 == 1 {
                program.send(&[libc::SIGCONT]);
                assert_eq!(program.did(), Did::Stop(libc::SIGTTOU), "{role}, continued");
            }
            program.send(&[libc::SIGTERM, libc::SIGCONT]);
            assert_eq!(program.did(), end, "{role}, round {round}");
            assert_eq!(kept(terminal), before, "{role}");
        }
    }
}

/// `fg`: the settings found are those that the terminal has by then.
fn in_front_again(controller: &OwnedFd, terminal: &OwnedFd, shell: libc::pid_t, isolated: bool) {
    for role in ["reading", "isolated-reading", "hiding"] {
        if role == "isolated-reading" && !isolated {
            continue;
        }
        let mut program = Program::start(role, terminal);
        assert_eq!(program.did(), Did::Stop(libc::SIGTTOU), "{role}");
        change(terminal);
        let before = kept(terminal);
        put_in_front(terminal, program.id);
        program.send(&[libc::SIGCONT]);
        until("the program in front", || {
            is_hidden(terminal, role != "hiding")
        });
        type_keys(controller, b"typed\r");
        assert_eq!(program.did(), Did::End(0), "{role}");
        put_in_front(terminal, shell);
        assert_eq!(kept(terminal), before, "{role}");
    }
}

/// A program that had the terminal in front, and lies behind when it is to put it back.
fn behind_at_the_end(terminal: &OwnedFd, shell: libc::pid_t, isolated: bool) {
    for role in ["echo", "input", "state"] {
        for (handling, end) in [
            ("", Did::EndBy(libc::SIGTERM)),
            ("restarting-", Did::End(143)),
        ] {
            for _ in 0..ROUNDS {
                let role = format!("{handling}{role}");
                let mut program = Program::start(&role, terminal);
                put_in_front(terminal, program.id);
                until("the echo off", || {
                    is_hidden(terminal, role.ends_with("input"))
                });
                put_in_front(terminal, shell);
                assert_eq!(program.did(), Did::Stop(libc::SIGTTOU), "{role}");
                program.send(&[libc::SIGTERM, libc::SIGCONT]);
                assert_eq!(program.did(), end, "{role}");
                change(terminal);
            }
        }
    }

    // One whose handler comes then, or came before it puts the terminal back itself: it stops
    // nowhere, and what another program set stays.
    for role in [
        "key",
        "masking-key",
        "late-echo",
        "late-state",
        "isolated-key",
    ] {
        if role == "isolated-key" && !isolated {
            continue;
        }
        let mut program = Program::start(role, terminal);
        put_in_front(terminal, program.id);
        until("the terminal hidden", || {
            is_hidden(terminal, role.ends_with("key"))
        });
        std::thread::sleep(READS_BACK);
        put_in_front(terminal, shell);
        change(terminal);
        let before = kept(terminal);
        program.send(&[libc::SIGTERM]);
        assert_eq!(program.did(), Did::End(143), "{role}");
        // An isolated program is not told who is in front, and puts back what it found.
        if role != "isolated-key" {
            assert_eq!(kept(terminal), before, "{role}");
        }
        assert!(echoes(terminal), "{role}");
    }

    // One that ignores the stop turns the echo off from behind, and puts back what it found there.
    let before = kept(terminal);
    let mut program = Program::start("ignoring-echo", terminal);
    until("the echo off", || !echoes(terminal));
    program.send(&[libc::SIGTERM]);
    assert_eq!(program.did(), Did::End(143), "ignoring-echo");
    assert_eq!(kept(terminal), before, "ignoring-echo");

    // Once the process is ending, nothing stops it any more: what comes then is refused.
    let mut program = Program::start("ending", terminal);
    put_in_front(terminal, program.id);
    until("the echo off", || is_hidden(terminal, false));
    std::thread::sleep(READS_BACK);
    put_in_front(terminal, shell);
    change(terminal);
    let before = kept(terminal);
    assert_eq!(program.did(), Did::End(0), "ending");
    assert_eq!(kept(terminal), before, "ending");
}

/// Whether the echo is off and, where the program reads single `keys`, all else that it switches
/// too, to the last: an echo turned off for a command leaves the rest as it is.
fn is_hidden(terminal: &OwnedFd, keys: bool) -> bool {
    let now = settings(terminal.as_raw_fd());
    let one_key = now.c_lflag & libc::ICANON == 0 && now.c_cc[libc::VMIN] == 1;
    now.c_lflag & libc::ECHO == 0 && one_key == keys
}

fn echoes(terminal: &OwnedFd) -> bool {
    settings(terminal.as_raw_fd()).c_lflag & libc::ECHO != 0
}

fn type_keys(controller: &OwnedFd, keys: &[u8]) {
    // SAFETY: write reads the keys, which live for the call.
    let wrote = unsafe { libc::write(controller.as_raw_fd(), keys.as_ptr().cast(), keys.len()) };
    assert_eq!(usize::try_from(wrote).unwrap(), keys.len());
}

/// Whether this program's group is in front on its standard input.
fn in_front() -> bool {
    // SAFETY: both only answer.
    unsafe { libc::tcgetpgrp(0) == libc::getpgrp() }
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

/// A program of the shell.
#[allow(clippy::print_stdout, reason = "the orphaned program answers there")]
fn program_role(role: &str) {
    // Whatever goes wrong, no program is left behind.
    // SAFETY: alarm takes an integer.
    unsafe { libc::alarm(120) };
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
        "parent" => {
            let mut child = Command::new(std::env::current_exe().unwrap());
            child.env(crate::ROLE, format!("{PROGRAMS}orphan"));
            drop(child.spawn().unwrap());
        }
        "orphan" => {
            // SAFETY: getppid only answers.
            let parent = || unsafe { libc::getppid() };
            let first = parent();
            // The parent may be gone already.
            let start = Instant::now();
            while parent() == first && start.elapsed() < Duration::from_secs(1) {
                std::thread::sleep(Duration::from_millis(1));
            }
            let refused = read_hidden_line("", &mut line).map_err(|error| error.raw_os_error());
            print!("{:?}", refused.unwrap_err());
        }
        "reading" => {
            assert_eq!(read_hidden_line("", &mut line).unwrap(), LineEnd::Entered);
            assert_eq!(line.as_str(), "typed");
        }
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
        "echo" | "input" | "state" | "late-echo" | "late-state" => {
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
                    set(&own, &now);
                    shell_in_front();
                    let _ = state.restore();
                }
            }
            if late {
                std::process::exit(143);
            }
            std::thread::sleep(WITHIN);
        }
        "ending" => {
            until("the front", in_front);
            let echo = HiddenEcho::hide().unwrap();
            until("the shell in front", || !in_front());
            // The shell sets its own meanwhile.
            until("the shell's settings", || {
                settings(0).c_lflag & libc::ECHO != 0
            });
            assert!(restore_terminal_before_exit().is_err());
            assert!(echo.restore().is_err());
            assert!(TerminalState::save().unwrap().restore().is_err());
            let hidden = HiddenEcho::hide().map(drop);
            let opened = HiddenInput::open(CtrlC::Signal).map(drop);
            for refused in [hidden, opened] {
                assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::Other);
            }
        }
        "ignoring-echo" => {
            // SAFETY: signal takes integers.
            unsafe { libc::signal(libc::SIGTTOU, libc::SIG_IGN) };
            // An error where the signal comes while it still reads its settings back.
            let _echo = HiddenEcho::hide();
            std::thread::sleep(WITHIN);
        }
        "key" | "masking-key" => {
            if isolated {
                // The system no longer says who is in front.
                std::thread::sleep(Duration::from_millis(300));
            } else {
                until("the front", in_front);
            }
            let mut input = HiddenInput::open(CtrlC::Signal).unwrap();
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
