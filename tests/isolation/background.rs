//! A program behind another group of processes on its terminal, as a shell starts one with `&` and
//! `timeout` starts every one: it is stopped where it would change the terminal, a signal that
//! ends it does so once it is continued, and it goes on where it is brought to the front. The
//! `background` role plays the shell on a pseudo-terminal of its own.
#![allow(
    unsafe_code,
    reason = "setsid, ioctl, tcsetpgrp, waitpid, kill and alarm are foreign functions"
)]

use std::io::{self, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod programs;

use crate::pty::{
    as_set, gives_keys, pseudo_terminal, read_now, set, set_waiting, settings, shown,
};
use crate::screens::one_screen;
use crate::suspending::ChildSignals;

/// The role of the shell, and the beginning of the name of each of its programs.
pub(crate) const ROLES: &str = "background";
const PROGRAMS: &str = "background-";
/// How often a program that handles the signal is asked to end: which of its threads takes the
/// signal is the system's choice.
const ROUNDS: usize = 5;
/// How long the shell waits for a program to stop, to go on or to end.
const WITHIN: Duration = Duration::from_secs(10);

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
    /// Whether another one of its group is above the program itself.
    #[cfg(target_os = "linux")]
    beneath: bool,
    signals: ChildSignals,
    ended: bool,
}

fn note_slow(said: &str) {
    if let Some(path) = std::env::var_os("SPC_SLOW") {
        let file = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path);
        let now = std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap()
            .as_secs_f64();
        let _ = file.and_then(|mut file| writeln!(file, "SLOW {now:.1} {said}"));
    }
}

impl Program {
    fn start(role: &str, terminal: &OwnedFd) -> Self {
        let signals = ChildSignals::counted();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .env(crate::ROLE, format!("{PROGRAMS}{role}"))
            .stdin(terminal.try_clone().unwrap())
            .stdout(Stdio::piped())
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
            #[cfg(target_os = "linux")]
            beneath: role.starts_with(UNNUMBERED),
            signals,
            ended: false,
        }
    }

    /// Waits until the program says that its switch of the terminal is through ([`say_switched`]):
    /// until then it reads its settings back, and the shell makes no others.
    fn switched(&self) {
        let said = self.child.stdout.as_ref().unwrap().as_raw_fd();
        until("the switch read back", || read_now(said).0 == b".");
    }

    /// What it did, once it stopped or ended.
    fn did(&mut self) -> Did {
        self.did_within(WITHIN)
    }

    /// Whether it stopped or ended by now.
    fn now(&mut self) -> Did {
        self.did_within(Duration::ZERO)
    }

    fn did_within(&mut self, within: Duration) -> Did {
        let start = Instant::now();
        // Temporary: a measurement of how late a stop can come.
        let within = if within == WITHIN {
            Duration::from_secs(90)
        } else {
            within
        };
        let mut slow = false;
        loop {
            if !slow && start.elapsed() > Duration::from_secs(2) {
                slow = true;
                note_slow(&format!("{}: nothing for 2 s", self.id));
            }
            let mut status = 0;
            // SAFETY: waits for the child, which is not reaped yet, and writes its status.
            let waited =
                unsafe { libc::waitpid(self.id, &mut status, libc::WNOHANG | libc::WUNTRACED) };
            if slow && (waited != 0 || start.elapsed() >= within) {
                note_slow(&format!(
                    "{}: {waited} {status:#x} after {:?}",
                    self.id,
                    start.elapsed()
                ));
            }
            assert!(waited >= 0, "{}", io::Error::last_os_error());
            if waited == 0 {
                if start.elapsed() >= within {
                    return Did::Nothing;
                }
                std::thread::sleep(Duration::from_millis(1));
            } else if libc::WIFSTOPPED(status) {
                assert!(self.signals.stop_is_whole(), "no SIGCHLD for a stop");
                #[cfg(target_os = "linux")]
                if self.beneath && crate::support::proc_of(std::process::id()).is_some() {
                    until("the program beneath stopped", || last_is_stopped(self.id));
                } else if self.beneath {
                    crate::support::not_checked(
                        "that the program beneath stopped: /proc shows the numbers of another PID \
                         namespace",
                    );
                    std::thread::sleep(Duration::from_millis(200));
                }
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

/// Whether the program of `group` that none of its others is above is stopped. The system stops
/// all of a group for one that switches the terminal from behind, but that one stops itself, a
/// moment after: a SIGCONT in between finds nothing to continue.
#[cfg(target_os = "linux")]
fn last_is_stopped(group: libc::pid_t) -> bool {
    let listed = std::fs::read_dir("/proc").unwrap().flatten();
    let stats = listed.filter_map(|entry| std::fs::read_to_string(entry.path().join("stat")).ok());
    let programs = Vec::from_iter(stats.filter_map(|stat| {
        let (before, after) = stat.rsplit_once(") ")?;
        let process = before.split(' ').next()?.to_owned();
        let after = Vec::from_iter(after.split(' ').take(3).map(str::to_owned));
        (after.get(2)? == &group.to_string()).then_some((process, after))
    }));
    let is_above = |process: &str| programs.iter().any(|(_, after)| after[1] == process);
    let last = programs.iter().find(|(process, _)| !is_above(process));
    last.is_some_and(|(_, after)| after[0] == "T")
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

/// What programs set on the terminal, as it is now.
fn kept(terminal: &OwnedFd) -> impl Copy + PartialEq + std::fmt::Debug + use<> {
    as_set(&settings(terminal.as_raw_fd()))
}

/// Changes a setting that no reading touches, as another program would leave its own.
fn change(terminal: &OwnedFd) {
    let mut now = settings(terminal.as_raw_fd());
    now.c_lflag = (now.c_lflag | libc::ECHO | libc::ICANON | libc::ISIG) ^ libc::ECHOK;
    set(terminal.as_raw_fd(), &now);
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
        Some(program) => programs::program_role(program),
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
        set(terminal.as_raw_fd(), &now);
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
        let did = program.did_within(crate::support::for_an_abort(WITHIN));
        assert_eq!(did, end, "shown");
        let last = shown(&controller);
        one_screen(&last);
    }
    stops_writes(false);
    io::stdout().write_all(b".").unwrap();
    io::stdout().flush().unwrap();

    in_front_again(&controller, &terminal, shell, isolated);
    put_back_after_fg(&controller, &terminal, shell);
    hidden_again(&controller, &terminal, shell, isolated);
    for role in ["leaving-parent", "leaving-script"] {
        if role == "leaving-script" && cfg!(target_os = "ios") {
            crate::support::not_checked(
                "a program left behind by the shell above its script: iOS tells no parent but the \
                 program's own",
            );
            continue;
        }
        for keys in [&b"\r"[..], b""] {
            abandoned_behind(role, keys, &controller, &terminal, shell);
        }
    }
    if isolated {
        left_to_the_shell(&terminal, shell);
    }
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

/// The role `role` as it is, and on Linux in a PID namespace of its own, whose first program it is
/// or lies beneath: there it reads 0 for the group in front and for its own.
fn also_without_numbers(role: &str) -> Vec<String> {
    let mut roles = vec![role.to_owned()];
    if cfg!(target_os = "linux") {
        roles.extend([UNNUMBERED, FIRST_UNNUMBERED].map(|within| format!("{within}{role}")));
    }
    roles
}

/// The first parts of such roles.
const UNNUMBERED: &str = "unnumbered-";
const FIRST_UNNUMBERED: &str = "first-unnumbered-";
/// That of a role in such a namespace where /proc tells no number either.
const UNTOLD: &str = "untold-";

/// Whether `did`, the first thing that the program `role` did, is that the system gave it no
/// namespace.
fn is_left_out(role: &str, did: Did) -> bool {
    let within = role.contains(UNNUMBERED) || role.starts_with(UNTOLD);
    let left_out = did == Did::End(crate::support::SKIPPED) && within;
    if left_out {
        crate::support::not_checked(&format!("{role}: no PID namespace of its own"));
    }
    left_out
}

/// `fg`: the settings found are those that the terminal has by then.
fn in_front_again(controller: &OwnedFd, terminal: &OwnedFd, shell: libc::pid_t, isolated: bool) {
    let mut roles = also_without_numbers("reading");
    roles.extend(also_without_numbers("hiding"));
    if isolated {
        roles.push("isolated-reading".to_owned());
    }
    for role in &roles {
        let mut program = Program::start(role, terminal);
        let did = program.did();
        if is_left_out(role, did) {
            continue;
        }
        assert_eq!(did, Did::Stop(libc::SIGTTOU), "{role}");
        change(terminal);
        let before = kept(terminal);
        put_in_front(terminal, program.id);
        program.send(&[libc::SIGCONT]);
        until("the program in front", || {
            is_hidden(terminal, !role.ends_with("hiding"))
        });
        type_keys(controller, b"typed\r");
        assert_eq!(program.did(), Did::End(0), "{role}");
        put_in_front(terminal, shell);
        assert_eq!(kept(terminal), before, "{role}");
    }
}

/// A program that puts its terminal back from behind waits for `fg`: until then the shell keeps the
/// keys typed for it and its settings. Then the program puts back what it found. It sleeps
/// meanwhile, also where nothing can stop it: the first program of a PID namespace.
fn put_back_after_fg(controller: &OwnedFd, terminal: &OwnedFd, shell: libc::pid_t) {
    for role in &also_without_numbers("told") {
        let mut program = Program::start(role, terminal);
        let did = program.did();
        if is_left_out(role, did) {
            continue;
        }
        assert_eq!(did, Did::Stop(libc::SIGTTOU), "{role}");
        let before = kept(terminal);
        put_in_front(terminal, program.id);
        program.send(&[libc::SIGCONT]);
        program.switched();
        put_in_front(terminal, shell);
        change(terminal);
        let shells = kept(terminal);
        program.send(&[libc::SIGUSR1]);
        assert_eq!(program.did(), Did::Stop(libc::SIGTTOU), "{role}, told");
        type_keys(controller, b"shells\r");
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(taken_by_the_shell(terminal), b"shells\n", "{role}");
        assert_eq!(kept(terminal), shells, "{role}");
        put_in_front(terminal, program.id);
        program.send(&[libc::SIGCONT]);
        assert_eq!(program.did(), Did::End(0), "{role}");
        put_in_front(terminal, shell);
        assert_eq!(kept(terminal), before, "{role}");
    }
}

/// Stopped in the middle of a hidden line, by SIGSTOP and by SIGTSTP from outside, and `fg`: the
/// shell set its own meanwhile, or as a plain one left what it found, and the reading hides the
/// terminal again before it takes a key. What was typed until then, also the lines that the shell
/// was to take, is no part of the line and does not end it, and what came before the stop still is.
fn hidden_again(controller: &OwnedFd, terminal: &OwnedFd, shell: libc::pid_t, isolated: bool) {
    // One that ignores the stop, which a change from behind brings, could change the terminal there.
    let roles = [
        "continued",
        "looking-continued",
        "ignoring-continued",
        "isolated-continued",
    ];
    for role in roles {
        if role == "isolated-continued" && !isolated {
            continue;
        }
        for (stop, sets_its_own) in [
            (libc::SIGSTOP, true),
            (libc::SIGTSTP, true),
            (libc::SIGSTOP, false),
        ] {
            let found = kept(terminal);
            let mut program = Program::start(role, terminal);
            put_in_front(terminal, program.id);
            until("the terminal hidden", || is_hidden(terminal, true));
            type_keys(controller, b"ty");
            program.switched();
            program.send(&[stop]);
            assert_eq!(program.did(), Did::Stop(stop), "{role}");
            put_in_front(terminal, shell);
            if sets_its_own {
                change(terminal);
            }
            type_keys(controller, b"shown\r");
            // `bg` first: from behind it leaves the shell its settings and its keys, longer than
            // one wait.
            let shells = kept(terminal);
            program.send(&[libc::SIGCONT]);
            std::thread::sleep(Duration::from_millis(300));
            assert_eq!(program.now(), Did::Nothing, "{role}");
            assert_eq!(kept(terminal), shells, "{role}");
            if !sets_its_own {
                assert_eq!(taken_by_the_shell(terminal), b"shown\n", "{role}");
            }
            if !sets_its_own {
                brought_as_a_key_comes(controller, terminal, shell, program.id);
                assert_eq!(program.now(), Did::Nothing, "{role}, brought to the front");
            }
            put_in_front(terminal, program.id);
            program.send(&[libc::SIGCONT]);
            until("the terminal hidden again", || is_hidden(terminal, true));
            shown(controller);
            type_keys(controller, b"ped\r");
            assert_eq!(program.did(), Did::End(0), "{role}");
            assert!(!shown(controller).contains("ped"), "{role}");
            put_in_front(terminal, shell);
            assert_eq!(kept(terminal), found, "{role}");
        }
    }
}

/// A key that a program brought to the front as it is typed may find or not.
const ANYONES: char = 'x';

/// Brings `program` to the front again and again, each time just after a key came for the shell: the
/// read that the key begins is refused, and the program may be in front by the time it asks why. The
/// key is [`ANYONES`], as one that comes a little later is the program's.
fn brought_as_a_key_comes(
    controller: &OwnedFd,
    terminal: &OwnedFd,
    shell: libc::pid_t,
    program: libc::pid_t,
) {
    for after in 0..4 {
        put_in_front(terminal, shell);
        // Past the wait in which a program behind looks for no key.
        std::thread::sleep(Duration::from_millis(130));
        type_keys(controller, ANYONES.encode_utf8(&mut [0]).as_bytes());
        let start = Instant::now();
        while start.elapsed() < Duration::from_micros(10 * after) {
            std::hint::spin_loop();
        }
        put_in_front(terminal, program);
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A program behind another group whose shell is gone is brought to the front by nobody, also where
/// its own parent, of the same group, is there still: its reading ends with the system's error, as
/// any read does there, whether or not `keys` are typed, and a look for a key tells that there is
/// something to read.
fn abandoned_behind(
    role: &str,
    keys: &[u8],
    controller: &OwnedFd,
    terminal: &OwnedFd,
    shell: libc::pid_t,
) {
    let mut parent = Command::new(std::env::current_exe().unwrap());
    let mut parent = parent
        .env(crate::ROLE, format!("{PROGRAMS}{role}"))
        .stdin(terminal.try_clone().unwrap())
        .stdout(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let said = std::os::fd::OwnedFd::from(parent.stdout.take().unwrap());
    let id = libc::pid_t::try_from(parent.id()).unwrap();
    put_in_front(terminal, id);
    until("the switch read back", || {
        read_now(said.as_raw_fd()).0 == b"."
    });
    set_waiting(said.as_raw_fd(), true);
    // SAFETY: the child, which is not reaped yet, takes this signal.
    assert_eq!(unsafe { libc::kill(id, libc::SIGUSR1) }, 0);
    assert!(parent.wait().unwrap().success());
    put_in_front(terminal, shell);
    // With settings of the shell's own, and with the reading's.
    if role == "leaving-script" {
        change(terminal);
    }
    let shells = kept(terminal);
    type_keys(controller, keys);
    let mut told = String::new();
    io::Read::read_to_string(&mut std::fs::File::from(said), &mut told).unwrap();
    assert_eq!(told, format!("{:?}", Some(libc::EIO)), "{role}, {keys:?}");
    // Its restore is refused from behind too.
    assert_eq!(kept(terminal), shells);
    taken_by_the_shell(terminal);
    change(terminal);
}

/// A program that gave its terminal up at the isolation, stopped and continued while the shell has
/// the terminal: nothing there tells it who is in front, so its reading ends and changes nothing.
fn left_to_the_shell(terminal: &OwnedFd, shell: libc::pid_t) {
    let mut program = Program::start("without-a-terminal", terminal);
    put_in_front(terminal, program.id);
    until("the terminal hidden", || is_hidden(terminal, true));
    program.switched();
    program.send(&[libc::SIGSTOP]);
    assert_eq!(program.did(), Did::Stop(libc::SIGSTOP));
    put_in_front(terminal, shell);
    change(terminal);
    let shells = kept(terminal);
    program.send(&[libc::SIGCONT]);
    assert_eq!(program.did(), Did::End(0));
    assert_eq!(kept(terminal), shells);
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
    let mut roles = ["key", "masking-key", "late-echo", "late-state"]
        .map(also_without_numbers)
        .concat();
    if isolated {
        roles.extend(also_without_numbers("isolated-key"));
    }
    for role in &roles {
        let mut program = Program::start(role, terminal);
        put_in_front(terminal, program.id);
        let mut did = Did::Nothing;
        while did == Did::Nothing && !is_hidden(terminal, role.ends_with("key")) {
            did = program.did_within(Duration::from_millis(1));
        }
        if is_left_out(role, did) {
            continue;
        }
        assert_eq!(did, Did::Nothing, "{role}");
        program.switched();
        put_in_front(terminal, shell);
        change(terminal);
        let before = kept(terminal);
        program.send(&[libc::SIGTERM]);
        assert_eq!(program.did(), Did::End(143), "{role}");
        assert_eq!(kept(terminal), before, "{role}");
        assert!(echoes(terminal), "{role}");
    }

    switched_from_behind(terminal, shell, isolated);

    // Once the process is ending, nothing stops it any more: what comes then is refused.
    let mut program = Program::start("ending", terminal);
    put_in_front(terminal, program.id);
    until("the echo off", || is_hidden(terminal, false));
    program.switched();
    put_in_front(terminal, shell);
    change(terminal);
    let before = kept(terminal);
    assert_eq!(program.did(), Did::End(0), "ending");
    assert_eq!(kept(terminal), before, "ending");
}

/// One that ignores the stop turns the echo off from behind, and puts back what it found there while
/// the same group is in front, also where the switch and the end are on threads of which only one
/// is isolated, and the numbers of /proc are others than those of the calls. What another one there
/// set since stays, and so does the terminal where no number tells whether it is another.
fn switched_from_behind(terminal: &OwnedFd, shell: libc::pid_t, isolated: bool) {
    let mut roles = also_without_numbers("ignoring-echo");
    if cfg!(target_os = "linux") {
        roles.push(format!("{UNTOLD}ignoring-echo"));
    }
    if isolated {
        roles.push("isolated-ignoring-echo".to_owned());
        roles.extend(
            ["isolating-echo", "late-isolated-echo"]
                .map(also_without_numbers)
                .concat(),
        );
    }
    let another = Program::start("idle", terminal);
    for role in &roles {
        for others in [false, true] {
            let before = kept(terminal);
            let mut program = Program::start(role, terminal);
            let mut did = Did::Nothing;
            while did == Did::Nothing && echoes(terminal) {
                did = program.did_within(Duration::from_millis(1));
            }
            if is_left_out(role, did) {
                break;
            }
            assert_eq!(did, Did::Nothing, "{role}");
            program.switched();
            if others {
                change(terminal);
                put_in_front(terminal, another.id);
            }
            let now = kept(terminal);
            program.send(&[libc::SIGTERM]);
            assert_eq!(program.did(), Did::End(143), "{role}");
            let stays = others || role.starts_with(UNTOLD);
            let end = if stays { now } else { before };
            assert_eq!(kept(terminal), end, "{role}, another in front: {others}");
            put_in_front(terminal, shell);
            change(terminal);
        }
    }
}

/// What the shell reads on its terminal now. The programs share the open terminal, on which a read
/// then waits again.
fn taken_by_the_shell(terminal: &OwnedFd) -> Vec<u8> {
    let taken = read_now(terminal.as_raw_fd()).0;
    set_waiting(terminal.as_raw_fd(), true);
    taken
}

/// Whether the echo is off and, where the program reads single `keys`, all else that it switches
/// too, to the last: an echo turned off for a command leaves the rest as it is.
fn is_hidden(terminal: &impl AsRawFd, keys: bool) -> bool {
    let now = settings(terminal.as_raw_fd());
    now.c_lflag & libc::ECHO == 0 && gives_keys(&now) == keys
}

fn echoes(terminal: &OwnedFd) -> bool {
    settings(terminal.as_raw_fd()).c_lflag & libc::ECHO != 0
}

fn type_keys(controller: &OwnedFd, keys: &[u8]) {
    // SAFETY: write reads the keys, which live for the call.
    let wrote = unsafe { libc::write(controller.as_raw_fd(), keys.as_ptr().cast(), keys.len()) };
    assert_eq!(usize::try_from(wrote).unwrap(), keys.len());
}
