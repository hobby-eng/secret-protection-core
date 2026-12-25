//! Ctrl+Z taken only while the terminal is switched (`Suspend::RequestWhileHidden`): a request
//! while a reading or a hidden echo has it, and the rest of the time what SIGTSTP did before, by
//! default a stop at once, which never finds the terminal hidden.
#![allow(
    unsafe_code,
    reason = "raise, signal, sigaction, waitpid, kill and fcntl are foreign functions"
)]

use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use secret_protection_core::{
    CtrlC, HiddenEcho, HiddenInput, LineEnd, SecretLine, StackProperties, StopHandling, Suspend,
    read_hidden_line, restore_terminal_on_signal, run_on_protected_stack, run_passing_stop_signals,
    stop_signal, suspend_now, suspend_requested,
};

use crate::terminal::{pseudo_terminal, settings};

/// The role that goes on switching the terminal while signals come at any moment.
const RACE: &str = "suspend-race";
/// The roles of this file: every way to switch the terminal and back and to stop, on the main
/// thread, on a second one, on a second one while the main thread blocks SIGTSTP, and on a
/// protected stack; then [`RACE`].
pub(crate) const ROLES: [&str; 5] = [
    "suspend-steps",
    "suspend-steps-thread",
    "suspend-steps-main-blocked",
    "suspend-steps-stack",
    RACE,
];
/// How often each of the first four stops: counted by its parent, which continues it.
const STOPS: usize = 13 + 2 * STOPS_WHILE_TAKEN + 3 + 4;
/// How often [`stops_while_taken`] stops in one mode, every second time on a thread that blocks the
/// signal.
const STOPS_WHILE_TAKEN: usize = 8;

/// The steps, each stop found with the terminal as it was, whichever thread takes them.
pub(crate) fn ctrl_z_is_taken_only_while_the_terminal_is_switched() {
    for role in ROLES.into_iter().filter(|role| *role != RACE) {
        let Some((status, stops, said)) = continued(role) else {
            return crate::support::skip("no pseudo-terminal");
        };
        crate::support::role_ended(role, status, said.as_bytes());
        assert_eq!(stops, STOPS, "{role}");
    }
}

/// The same with SIGTSTP sent again and again, whatever the role is at.
pub(crate) fn no_stop_finds_the_terminal_hidden() {
    let Some((status, stops, said)) = continued(RACE) else {
        return crate::support::skip("no pseudo-terminal");
    };
    crate::support::role_ended(RACE, status, said.as_bytes());
    assert!(stops > 0, "no signal came between two readings");
}

/// How many SIGCHLD came while [`ChildSignals`] counts them.
static CHILD_SIGNALS: AtomicUsize = AtomicUsize::new(0);

extern "C" fn child_signal(_: libc::c_int) {
    CHILD_SIGNALS.fetch_add(1, Ordering::SeqCst);
}

/// Counts SIGCHLD until it is dropped.
///
/// The kernel of macOS tells `waitpid` of a stop before it suspends the process: `p_stat` is
/// `SSTOP` some steps before `task_suspend`, in `psignal_internal` and `stop` of
/// bsd/kern/kern_sig.c. A SIGCONT between the two resumes nothing, and the process is then
/// suspended for good. SIGCHLD follows the suspension, so a stop is continued only after it.
pub(crate) struct ChildSignals {
    before: libc::sigaction,
    stops: usize,
}

impl ChildSignals {
    pub(crate) fn counted() -> Self {
        // SAFETY: zeroed sigactions are valid; the calls fill the mask, read one and write the
        // other, both living for them. The handler only adds to an atomic number.
        let before = unsafe {
            let mut count: libc::sigaction = std::mem::zeroed();
            count.sa_sigaction = child_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
            count.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&raw mut count.sa_mask);
            let mut before: libc::sigaction = std::mem::zeroed();
            assert_eq!(
                libc::sigaction(libc::SIGCHLD, &raw const count, &raw mut before),
                0
            );
            before
        };
        CHILD_SIGNALS.store(0, Ordering::SeqCst);
        Self { before, stops: 0 }
    }

    /// Waits for the signal of the stop that `waitpid` has just told of; false if none comes.
    pub(crate) fn stop_is_whole(&mut self) -> bool {
        self.stops += 1;
        let start = Instant::now();
        while CHILD_SIGNALS.load(Ordering::SeqCst) < self.stops {
            if start.elapsed() > Duration::from_secs(10) {
                return false;
            }
            std::thread::sleep(Duration::from_micros(50));
        }
        true
    }
}

impl Drop for ChildSignals {
    fn drop(&mut self) {
        // SAFETY: puts back the action that the system gave.
        unsafe { libc::sigaction(libc::SIGCHLD, &raw const self.before, std::ptr::null_mut()) };
    }
}

/// Ends the role `id`, which is not reaped yet, and what it started, all in its process group: a
/// program left stopped would keep the pipe of the role's errors open.
fn end_group(id: libc::pid_t) {
    // SAFETY: sends a signal to the group that the child not yet reaped leads.
    unsafe { libc::kill(-id, libc::SIGKILL) };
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
    // A role that no longer reads leaves the terminal's input full, and the Enter below would
    // wait there past the time given to the role.
    // SAFETY: reads and sets the flags of a descriptor owned here.
    unsafe {
        let flags = libc::fcntl(controller.as_raw_fd(), libc::F_GETFL);
        let waits_not = flags | libc::O_NONBLOCK;
        assert!(
            flags >= 0 && libc::fcntl(controller.as_raw_fd(), libc::F_SETFL, waits_not) == 0,
            "{}",
            std::io::Error::last_os_error()
        );
    }
    let mut signals = ChildSignals::counted();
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
                end_group(id);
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
        let whole = signals.stop_is_whole();
        // SAFETY: continues the child, which is not reaped yet.
        unsafe { libc::kill(id, libc::SIGCONT) };
        if !whole || found != (libc::SIGTSTP, before) {
            end_group(id);
            child.wait().unwrap();
            panic!("{role}, stop {stops}, SIGCHLD {whole}: {found:?}, before {before:?}");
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

/// Plays one of [`ROLES`].
pub(crate) fn role(role: &str) {
    match role {
        "suspend-steps" => all_steps(),
        "suspend-steps-stack" => {
            // While the stack is in use the process must not fork, as the standard library does on
            // Android to start a program: the steps that start one follow without the stack there.
            let on_stack = if cfg!(target_os = "android") {
                steps
            } else {
                all_steps
            };
            run_on_protected_stack(1 << 20, StackProperties::default(), on_stack).unwrap();
            if cfg!(target_os = "android") {
                steps_with_programs();
            }
        }
        RACE => race(),
        _ => {
            let (sender, ready) = std::sync::mpsc::channel::<()>();
            let second = std::thread::spawn(move || {
                ready.recv().unwrap();
                all_steps();
            });
            // After the start, as a thread takes over its starter's mask.
            if role == "suspend-steps-main-blocked" {
                block(true);
            }
            sender.send(()).unwrap();
            second.join().unwrap();
        }
    }
}

/// Blocks SIGTSTP for this thread, or lets it through, and gives whether it was blocked before.
fn block(blocked: bool) -> bool {
    let how = if blocked {
        libc::SIG_BLOCK
    } else {
        libc::SIG_UNBLOCK
    };
    // SAFETY: all-zero sets are valid; the calls fill one, read it and write the mask from before
    // into the other, both living for them.
    unsafe {
        let mut one: libc::sigset_t = std::mem::zeroed();
        let mut before: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut one);
        libc::sigaddset(&raw mut one, libc::SIGTSTP);
        assert_eq!(
            libc::pthread_sigmask(how, &raw const one, &raw mut before),
            0
        );
        libc::sigismember(&raw const before, libc::SIGTSTP) == 1
    }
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

/// The steps that start programs.
fn steps_with_programs() {
    stops_while_taken();
    commands_that_stop_themselves();
    requests_around_commands();
}

fn all_steps() {
    steps();
    steps_with_programs();
}

/// A program that ends with the step that started it, also where the step fails and leaves it
/// stopped.
struct Other(Child);

impl Drop for Other {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Where the crate takes SIGTSTP all the time, `suspend_now` stops the program all the same, and
/// the other programs of its job: the signal is no new request, and no Ctrl+C where Ctrl+Z stands
/// for one. So it does on a thread that blocks the signal, which it blocks again after.
fn stops_while_taken() {
    let mut other = Other(
        Command::new(std::env::current_exe().unwrap())
            .env(crate::ROLE, "idle")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let id = libc::pid_t::try_from(other.0.id()).unwrap();
    for mode in [Suspend::Request, Suspend::AsInterrupt] {
        install(mode);
        let taken = action();
        assert_ne!(taken, libc::SIG_DFL);
        for turn in 0..STOPS_WHILE_TAKEN {
            let blocked = turn % 2 == 1;
            block(blocked);
            suspend_now();
            assert_eq!(block(false), blocked);
            assert_eq!(action(), taken);
            assert!(!suspend_requested(), "{mode:?}, stop {turn}");
            assert_eq!(stop_signal(), None, "{mode:?}, stop {turn}");
            let mut status = 0;
            // SAFETY: waits for the stop of the child just made, writing its status, and continues
            // the child, which is not reaped yet.
            let waited = unsafe { libc::waitpid(id, &raw mut status, libc::WUNTRACED) };
            assert_eq!(waited, id);
            assert!(
                libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGTSTP,
                "{status:#x}"
            );
            // SAFETY: as above.
            assert_eq!(unsafe { libc::kill(id, libc::SIGCONT) }, 0);
        }
    }
    // The end of its input ends it.
    assert!(other.0.wait().unwrap().success());
}

/// A command that stops itself stops the job in each mode, and goes on once that is continued: its
/// stop is no request to this program, and no Ctrl+C, which would end the command.
fn commands_that_stop_themselves() {
    for mode in [
        Suspend::Request,
        Suspend::AsInterrupt,
        Suspend::RequestWhileHidden,
    ] {
        install(mode);
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "kill -TSTP $$; exit 7"])
            .stdin(Stdio::null());
        let end = run_passing_stop_signals(&mut command).unwrap();
        assert_eq!((end.code(), end.killed()), (7, false), "{mode:?}: {end:?}");
        assert!(!suspend_requested(), "{mode:?}");
        assert_eq!(stop_signal(), None, "{mode:?}");
    }
}

/// A request stays through a command that does not stop, whether it came before the command or
/// while the command ran. The stop of a command answers the request the program had by then, and a
/// request that comes after that stop is a new one.
fn requests_around_commands() {
    install(Suspend::Request);
    let ends = |command: &mut Command| {
        let end = run_passing_stop_signals(command).unwrap();
        assert_eq!((end.code(), end.killed()), (7, false), "{end:?}");
    };
    let shell = |script: &str| {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]).stdin(Stdio::null());
        command
    };
    // `script` goes on to its end only once the program was asked to stop, after its first line.
    let asked_meanwhile = |script: &str| {
        let (input, gate) = std::io::pipe().unwrap();
        let (mut said, output) = std::io::pipe().unwrap();
        let mut command = shell(script);
        command.stdin(input).stdout(output);
        std::thread::scope(|scope| {
            scope.spawn(move || {
                said.read_exact(&mut [0]).unwrap();
                assert!(!suspend_requested());
                asks();
                drop(gate);
            });
            ends(&mut command);
        });
    };
    asks();
    ends(&mut shell("exit 7"));
    assert!(suspend_requested(), "asked before the command");
    suspend_now();
    assert!(!suspend_requested());
    asked_meanwhile("echo; read line; exit 7");
    assert!(suspend_requested(), "asked while the command ran");
    ends(&mut shell("kill -TSTP $$; exit 7"));
    assert!(!suspend_requested(), "answered by the command's stop");
    asked_meanwhile("kill -TSTP $$; echo; read line; exit 7");
    assert!(suspend_requested(), "asked after the command's stop");
    suspend_now();
    assert!(!suspend_requested());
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
