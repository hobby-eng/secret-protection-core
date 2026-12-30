//! Ctrl+Z taken only while the terminal is switched (`Suspend::RequestWhileHidden`): a request
//! while a reading or a hidden echo has it, and the rest of the time what SIGTSTP did before, by
//! default a stop at once, which never finds the terminal hidden.
#![allow(
    unsafe_code,
    reason = "raise, signal, sigaction, waitpid and kill are foreign functions"
)]

use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use secret_protection_core::{
    CtrlC, HiddenEcho, HiddenInput, LineEnd, SecretLine, StackProperties, StopHandling, StopSignal,
    Suspend, forget_cancel, read_hidden_line, restore_terminal_on_signal, run_on_protected_stack,
    run_passing_stop_signals, stop_signal, suspend_now, suspend_requested,
};

use crate::patience::{ALARM, COMING};
use crate::pty::{as_set, pseudo_terminal, set_waiting, settings};

/// The role that goes on switching the terminal while signals come at any moment.
const RACE: &str = "suspend-race";
/// The role that gets Ctrl+Z as a shell's job does: with its command, and continued with it.
const ONE_KEY: &str = "suspend-one-key";
/// The role that a script runs, which gets Ctrl+Z with it.
const SCRIPTED: &str = "suspend-scripted";
/// The command of [`ONE_KEY`] that Ctrl+Z as Ctrl+C is to reach.
const UNTIL_CTRL_C: &str = "suspend-until-ctrl-c";
/// Asks it to start no program: a process that is just starting one shows no stop of its own.
const ALONE: &str = "alone";
/// The roles of this file: every way to switch the terminal and back and to stop, on the main
/// thread, on a second one, on a second one while the main thread blocks SIGTSTP, and on a
/// protected stack; then [`RACE`], [`ONE_KEY`], [`SCRIPTED`] and [`UNTIL_CTRL_C`].
pub(crate) const ROLES: [&str; 8] = [
    "suspend-steps",
    "suspend-steps-thread",
    "suspend-steps-main-blocked",
    "suspend-steps-stack",
    RACE,
    ONE_KEY,
    SCRIPTED,
    UNTIL_CTRL_C,
];
/// How often each of the first four stops: counted by its parent, which continues it.
const STOPS: usize = 13 + 2 * STOPS_WHILE_TAKEN + 3 + 4;
/// How often [`stops_while_taken`] stops in one mode, every second time on a thread that blocks the
/// signal.
const STOPS_WHILE_TAKEN: usize = 8;
/// How often [`ONE_KEY`] gets Ctrl+Z in one mode.
const KEYS: usize = 8;

/// The steps, each stop found with the terminal as it was, whichever thread takes them.
pub(crate) fn ctrl_z_is_taken_only_while_the_terminal_is_switched() {
    let steps = |role: &&str| ![RACE, ONE_KEY, SCRIPTED, UNTIL_CTRL_C].contains(role);
    for role in ROLES.into_iter().filter(steps) {
        let Some((status, stops, said)) = continued(role) else {
            return crate::support::skip_off_ci("no pseudo-terminal");
        };
        crate::support::role_ended(role, status, said.as_bytes());
        assert_eq!(stops, STOPS, "{role}");
    }
}

/// The same with SIGTSTP sent again and again, whatever the role is at.
pub(crate) fn no_stop_finds_the_terminal_hidden() {
    let Some((status, stops, said)) = continued(RACE) else {
        return crate::support::skip_off_ci("no pseudo-terminal");
    };
    crate::support::role_ended(RACE, status, said.as_bytes());
    assert!(stops > 0, "no signal came between two readings");
}

/// One Ctrl+Z, which reaches the program and its command at once, stops the job once, so that one
/// `fg` goes on, and never where it counts as Ctrl+C.
pub(crate) fn one_ctrl_z_during_a_command_stops_the_job_once_at_most() {
    let Some((status, stops, said)) = continued(ONE_KEY) else {
        return crate::support::skip_off_ci("no pseudo-terminal");
    };
    crate::support::role_ended(ONE_KEY, status, said.as_bytes());
    // Once more for a command that stopped itself, with no key of its own.
    assert_eq!(stops, 3 * KEYS + 1);
}

/// Ctrl+Z that counts as Ctrl+C in a program that a script runs stops the script, as the shell that
/// waits for the script sees, and it stays stopped until the shell continues it: else it would go on
/// behind the shell's back, which has the terminal by then.
pub(crate) fn a_script_stopped_with_its_program_is_left_to_the_shell() {
    let mut signals = ChildSignals::counted();
    let program = std::env::current_exe().unwrap();
    let mut script = Command::new("/bin/sh")
        .args(["-c", "\"$0\"; exit $?"])
        .arg(program)
        .env(crate::ROLE, SCRIPTED)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .process_group(0)
        .spawn()
        .unwrap();
    let id = libc::pid_t::try_from(script.id()).unwrap();
    let told = |options| {
        let mut status = 0;
        // SAFETY: waits for the child just made, writing its status.
        let waited = unsafe { libc::waitpid(id, &raw mut status, options) };
        (waited == id).then_some(status)
    };
    let status = told(libc::WUNTRACED).unwrap();
    let stopped = libc::WIFSTOPPED(status) && signals.stop_is_whole();
    // Longer than the program goes on continuing its own job.
    std::thread::sleep(Duration::from_millis(400));
    let went_on = told(libc::WNOHANG | libc::WCONTINUED | libc::WUNTRACED);
    // SAFETY: continues the group that the child, which is not reaped yet, leads, as `fg` does.
    unsafe { libc::kill(-id, libc::SIGCONT) };
    if !stopped || went_on.is_some() {
        end_group(id);
    }
    let end = script.wait().unwrap();
    assert!(stopped, "{status:#x}");
    assert_eq!(went_on, None, "the script went on by itself");
    assert_eq!(end.code(), Some(0), "{end}");
}

/// What [`a_script_stopped_with_its_program_is_left_to_the_shell`] runs in a script.
fn in_a_script() {
    install(Suspend::AsInterrupt);
    // SAFETY: sends a signal to this role's own process group, as the terminal does.
    assert_eq!(unsafe { libc::kill(0, libc::SIGTSTP) }, 0);
    assert_eq!(stop_signal(), Some(StopSignal::Interrupt));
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
            if start.elapsed() > COMING {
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

/// Whether the number that a stop is told with is the status of an exit.
///
/// The kernel of macOS writes that status where the signal of a stop lies, and tells of the stop
/// until the process is gone: `exit_with_reason` and `wait4_nocancel` in bsd/kern/kern_exit.c. So a
/// stop that comes just as a process exits is told with 0, or with another status, which has no
/// signal in its last byte. The end follows with the same status.
fn is_of_an_exit(number: libc::c_int) -> bool {
    cfg!(target_vendor = "apple") && number & 0xff == 0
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
    let kept = || as_set(&settings(terminal.as_raw_fd()));
    let before = kept();
    // A role that no longer reads leaves the terminal's input full, and the Enter below would
    // wait there past the time given to the role.
    set_waiting(controller.as_raw_fd(), false);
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
    let mut exiting = None;
    let status = loop {
        let mut status = 0;
        // SAFETY: waits for the child just made, without blocking, writing its status.
        let waited = unsafe { libc::waitpid(id, &raw mut status, libc::WNOHANG | libc::WUNTRACED) };
        if waited == 0 {
            // First, so that the role goes on for a while after each stop; of different lengths, so
            // that the signals come at different points of its work.
            std::thread::sleep(Duration::from_micros(200 + u64::from(looks % 7) * 150));
            if start.elapsed() > Duration::from_secs(ALARM.into()) {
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
            assert!(
                exiting.is_none_or(|told| told == status),
                "{role}: {status:#x}, {exiting:x?}"
            );
            break ExitStatus::from_raw(status);
        }
        let found = (libc::WSTOPSIG(status), kept());
        let at_exit = exiting.is_none() && is_of_an_exit(found.0);
        if at_exit {
            exiting = Some(found.0);
            println!("TOLD AT EXIT {} at stop {stops}", found.0);
        }
        let whole = signals.stop_is_whole();
        // As a shell's `fg`, but where the steps continue their programs by themselves.
        let to = if role == ONE_KEY { -id } else { id };
        // SAFETY: continues the child, which is not reaped yet, or the group that it leads.
        unsafe { libc::kill(to, libc::SIGCONT) };
        if !whole || !(at_exit || found.0 == libc::SIGTSTP) || found.1 != before {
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
        ONE_KEY => one_key_during_a_command(),
        SCRIPTED => in_a_script(),
        UNTIL_CTRL_C => goes_on_until_ctrl_c(),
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
    for refused in [
        HiddenInput::open(CtrlC::Key).map(drop),
        HiddenEcho::hide().map(drop),
    ] {
        assert_eq!(refused.unwrap_err().kind(), ErrorKind::ResourceBusy);
    }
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

/// Says when it is ready and goes on until Ctrl+C reaches it, however late that is: it ends with 7
/// only where none comes. Meanwhile it runs one short program after another, as a script does, or,
/// asked for [`ALONE`], none. No shell plays this part: bash, the `sh` of macOS, loses a SIGINT that
/// comes once the program it waited for has ended and before it starts the next, so that its `trap`
/// never runs.
fn goes_on_until_ctrl_c() {
    let handler = child_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: signal takes a number and a handler that only counts.
    unsafe { libc::signal(libc::SIGINT, handler) };
    let mut said = std::io::stdout();
    said.write_all(b"\n").unwrap();
    said.flush().unwrap();
    let alone = std::env::args().any(|asked| asked == ALONE);
    let start = Instant::now();
    while CHILD_SIGNALS.load(Ordering::SeqCst) == 0 {
        if start.elapsed() > COMING {
            std::process::exit(7);
        }
        if alone {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        let mut short = Command::new("/bin/sleep");
        let end = short.arg("0.01").stdin(Stdio::null()).status().unwrap();
        assert!(end.success(), "{end}");
    }
    std::process::exit(8);
}

/// The command that plays [`UNTIL_CTRL_C`], saying so to `output`.
fn until_ctrl_c(output: std::io::PipeWriter) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.env(crate::ROLE, UNTIL_CTRL_C).stdout(output);
    command
}

/// Ctrl+Z as the terminal sends it, to every program of the job: this one, its command and what that
/// started. Where it counts as Ctrl+C they all go on and the command gets that; else the job stops
/// and the command goes on to its end once continued.
fn one_key_during_a_command() {
    for mode in [
        Suspend::RequestWhileHidden,
        Suspend::Unhandled,
        Suspend::Request,
        Suspend::AsInterrupt,
    ] {
        install(mode);
        let interrupts = mode == Suspend::AsInterrupt;
        // The key comes while the command waits for the program it started, or, where nothing is to
        // stop, also as it starts that: one that does so by `vfork` shows no stop then, as it waits
        // for the other one, stopped, to become that program.
        let script = "trap 'exit 8' INT; /bin/sh -c 'echo; exec cat'; exit 7";
        for key in 0..KEYS {
            let (input, gate) = std::io::pipe().unwrap();
            let (mut said, output) = std::io::pipe().unwrap();
            let mut command = if interrupts {
                until_ctrl_c(output)
            } else {
                let mut shell = Command::new("/bin/sh");
                shell.args(["-c", script]).stdout(output);
                shell
            };
            command.stdin(input);
            let end = std::thread::scope(|scope| {
                scope.spawn(move || {
                    said.read_exact(&mut [0]).unwrap();
                    // SAFETY: sends a signal to this role's own process group.
                    assert_eq!(unsafe { libc::kill(0, libc::SIGTSTP) }, 0);
                    std::thread::sleep(Duration::from_millis(20));
                    drop(gate);
                });
                run_passing_stop_signals(&mut command).unwrap()
            });
            let expected = (if interrupts { 8 } else { 7 }, false);
            let signal = interrupts.then_some(StopSignal::Interrupt);
            assert_eq!(stop_signal(), signal, "{mode:?}, {key}: {end:?}");
            assert_eq!(
                (end.code(), end.killed()),
                expected,
                "{mode:?}, {key}: {end:?}"
            );
            forget_cancel();
        }
    }
    // Counted as Ctrl+C, it leaves no other program of the job stopped, nor does a command that
    // answers it by a stop of its own, as an editor does, stop the job, also once the job is no
    // longer continued for the key.
    let mut other = Command::new("/bin/cat")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    // SAFETY: sends a signal to this role's own process group.
    assert_eq!(unsafe { libc::kill(0, libc::SIGTSTP) }, 0);
    drop(other.stdin.take());
    assert!(other.wait().unwrap().success());
    forget_cancel();
    let answering = "trap '' INT; trap 'sleep 0.4; kill -STOP $$' TSTP; kill -TSTP 0; exit 7";
    let mut command = Command::new("/bin/sh");
    let end = run_passing_stop_signals(command.args(["-c", answering])).unwrap();
    assert_eq!(
        (end.code(), stop_signal()),
        (7, Some(StopSignal::Interrupt))
    );
    forget_cancel();
    // A program can stop itself just after it was continued, so that is done more than once.
    let handler = child_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: signal takes a number and a handler that only counts, then the default again.
    let before = unsafe { libc::signal(libc::SIGCONT, handler) };
    CHILD_SIGNALS.store(0, Ordering::SeqCst);
    raise();
    // SAFETY: as above.
    unsafe { libc::signal(libc::SIGCONT, before) };
    assert!(CHILD_SIGNALS.load(Ordering::SeqCst) > 1);
    forget_cancel();
    key_seen_late();
    stopped_again_and_again();
    // The next command that stops itself, with no key, stops the job as ever.
    let mut command = Command::new("/bin/sh");
    let end = run_passing_stop_signals(command.args(["-c", "kill -STOP $$; exit 7"])).unwrap();
    assert_eq!((end.code(), stop_signal()), (7, None));
}

/// A command that stops again as soon as it is continued, as one does that ignores Ctrl+C and reads
/// a terminal it is behind, is given a pause each time: the two would take a processor for good.
fn stopped_again_and_again() {
    const STOPS: u32 = 40;
    let (input, gate) = std::io::pipe().unwrap();
    let (mut said, output) = std::io::pipe().unwrap();
    let script = format!(
        "trap '' INT; echo; read line; n=0; \
         while [ $n -lt {STOPS} ]; do kill -STOP $$; n=$((n + 1)); done; exit $n"
    );
    let mut command = Command::new("/bin/sh");
    command.args(["-c", &script]).stdin(input).stdout(output);
    // Out of reach of the key, and of what continues this job for it.
    command.process_group(0);
    let (end, took) = std::thread::scope(|scope| {
        let key = scope.spawn(move || {
            said.read_exact(&mut [0]).unwrap();
            raise();
            assert_eq!(stop_signal(), Some(StopSignal::Interrupt));
            // Before the command can stop for the first time, however late this thread goes on.
            let start = Instant::now();
            drop(gate);
            start
        });
        let end = run_passing_stop_signals(&mut command).unwrap();
        // As the command's end is told: the thread above may end late.
        let ended = Instant::now();
        (end, ended.duration_since(key.join().unwrap()))
    });
    let stops = i32::try_from(STOPS).unwrap();
    assert_eq!((end.code(), end.killed()), (stops, false), "{end:?}");
    assert!(took >= STOPS * Duration::from_millis(10), "{took:?}");
    forget_cancel();
}

/// The command's stop can be seen well before this program's own handler told of the key, as where
/// the thread that takes it is held up: no stop of the job either, also where other signals, every
/// second time, end each wait of the thread that waits for the command.
fn key_seen_late() {
    let handler = own as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: signal takes a number and a handler that only counts.
    let before = unsafe { libc::signal(libc::SIGUSR1, handler) };
    for key in 0..KEYS {
        let (mut said, output) = std::io::pipe().unwrap();
        let mut command = until_ctrl_c(output);
        command.arg(ALONE);
        // For the thread that waits too, which takes the mask over, so that the key waits here.
        block(true);
        let before = OWN.load(Ordering::SeqCst);
        let end = std::thread::scope(|scope| {
            let (name, waiting) = std::sync::mpsc::channel();
            let command = &mut command;
            let waits = scope.spawn(move || {
                // SAFETY: names the calling thread.
                name.send(unsafe { libc::pthread_self() }).unwrap();
                run_passing_stop_signals(command).unwrap()
            });
            let waiting = waiting.recv().unwrap();
            said.read_exact(&mut [0]).unwrap();
            // SAFETY: sends a signal to this role's own process group.
            assert_eq!(unsafe { libc::kill(0, libc::SIGTSTP) }, 0);
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(200) {
                std::thread::sleep(Duration::from_micros(500));
                if key % 2 == 1 {
                    // SAFETY: the thread is joined only below, so it is there.
                    unsafe { libc::pthread_kill(waiting, libc::SIGUSR1) };
                }
            }
            block(false);
            waits.join().unwrap()
        });
        let came = OWN.load(Ordering::SeqCst) - before;
        assert_eq!(came > 0, key % 2 == 1, "{key}: {came} other signals came");
        // The harness of AUD-102 for a key that is lost knows this check by these words.
        assert_eq!(
            stop_signal(),
            Some(StopSignal::Interrupt),
            "the key seen late, {key}: {end:?}"
        );
        assert_eq!((end.code(), end.killed()), (8, false), "{key}: {end:?}");
        forget_cancel();
    }
    // SAFETY: as above, with what the signal did before.
    unsafe { libc::signal(libc::SIGUSR1, before) };
}

/// Each request ends one wait for a key, and the next reads one that this role's parent types: a
/// request that came before the wait, one that another thread took and one that the waiting thread
/// took.
fn end_waits(input: &mut HiddenInput) {
    let interrupted = std::io::ErrorKind::Interrupted;
    asks();
    let ended = input.key_within(COMING).map_err(|error| error.kind());
    assert_eq!(ended, Err(interrupted));
    assert!(input.key_within(COMING).unwrap());
    asks();
    let ended = input.next_char().map_err(|error| error.kind());
    assert_eq!(ended, Err(interrupted));
    assert!(input.next_char().unwrap().is_some());
    // SAFETY: names the calling thread.
    let waiting = unsafe { libc::pthread_self() };
    for on_the_waiting_thread in [false, true] {
        let known = crate::waiting::Waiter::this();
        let start = Instant::now();
        std::thread::scope(|scope| {
            let asking = scope.spawn(|| {
                let waits = known.waits();
                if on_the_waiting_thread {
                    // SAFETY: the thread waits for this one, so it is there.
                    assert_eq!(unsafe { libc::pthread_kill(waiting, libc::SIGTSTP) }, 0);
                } else {
                    raise();
                }
                waits
            });
            known.through(|| {
                while input.next_char().map_err(|error| error.kind()) != Err(interrupted) {
                    assert!(start.elapsed() < COMING, "{on_the_waiting_thread}");
                }
            });
            assert!(asking.join().unwrap(), "no wait for a key was seen");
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
                Ok(_) if start.elapsed() > COMING => break None,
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
    while rounds < 4 || start.elapsed() < Duration::from_millis(15) {
        assert!(start.elapsed() < COMING, "{rounds} rounds");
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
