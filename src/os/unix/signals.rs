//! The handlers of the stop signals on Unix: each records the signal, puts the terminal back with
//! the hidden reading's own handler-safe restore, passes the signal on to the command being
//! waited for and wakes the thread of `on_stop_signal`, with calls that are safe in a handler.
#![allow(
    unsafe_code,
    reason = "sigaction, kill, raise, waitid, poll, clock_gettime, pipe, fcntl, read and write are \
              foreign functions"
)]

use std::io;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use crate::signals::{StopSignal, Suspend};

/// The command this process waits for, which the stop signals are passed on to; 0 for none.
static COMMAND: AtomicI32 = AtomicI32::new(0);
/// SA_NOCLDWAIT, by which the system reaps children by itself.
#[cfg(any(target_os = "linux", target_os = "android"))]
const NO_CHILD_WAIT: libc::c_int = 0x2;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const NO_CHILD_WAIT: libc::c_int = libc::SA_NOCLDWAIT;
/// Handlers between taking the command and sending to it: the command is reaped, and a signal
/// recorded is looked for, only once none is.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
static PASSING: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// The write end of the pipe that wakes the thread of `on_stop_signal`; -1 before it is made.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
static WAKE: AtomicI32 = AtomicI32::new(-1);
/// The process that made [`WAKE`], stored before it: a child of `fork` inherits the pipe and the
/// handlers, and its signals must not wake its parent's thread.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
static WAKE_OWNER: AtomicI32 = AtomicI32::new(0);
/// The process whose command [`COMMAND`] and [`STARTING`] name, stored before them: a child of
/// `fork` inherits them, and must neither send to nor wait for its parent's command.
static COMMAND_OWNER: AtomicI32 = AtomicI32::new(0);
/// Whether the system refused a signal passed on to the command since its start, other than for
/// a command already gone, so that it may have missed one.
static REFUSED: AtomicBool = AtomicBool::new(false);
/// The thread starting a command, from just before its spawn until the signals go to it, as
/// [`this_thread`] names it; 0 for none. An abort on another thread meanwhile waits for that, so
/// as to hang the command up; one on that thread, which cannot go on under it, sends by number.
static STARTING: AtomicUsize = AtomicUsize::new(0);
/// What SIGTSTP does, as `Suspend`'s index: 0 a request, 1 as SIGINT.
static SUSPEND_MODE: AtomicU8 = AtomicU8::new(0);
/// Whether a Ctrl+Z that counts as Ctrl+C came since the start of the command of now: no stop of
/// that command stops this job then, neither the one the terminal gave it with the key nor its own
/// answer to the key later.
static KEY_AS_INTERRUPT: AtomicBool = AtomicBool::new(false);
/// How long a stop of a command waits for the handler here of the key that may have caused it, in
/// steps of 10 ms: one second. The system tells both of the key within a millisecond, but a thread
/// here can be held up for longer: on Macs of CI a sleep of 20 ms took up to 179 ms. Taken for a stop
/// of the command's own, the key would be lost and would stop this job, which it must not. A stop
/// without a key only comes to the shell that much later.
const KEY_STEPS: u32 = 100;
/// The waits before each SIGCONT to the job after such a key, in steps of 10 ms: 150 ms together,
/// for which the thread that took the key is held in the handler.
const CONTINUED_AFTER: [u32; 4] = [1, 2, 4, 8];
/// The work of `on_stop_signal`, set once.
static WORK: OnceLock<Box<dyn Fn(StopSignal) + Send + Sync>> = OnceLock::new();
/// How long a SIGABRT waits for the command it hung up, in steps of 10 ms.
const COMMAND_END_STEPS: u32 = 100;

fn number_of(signal: StopSignal) -> libc::c_int {
    match signal {
        StopSignal::Interrupt => libc::SIGINT,
        StopSignal::Quit => libc::SIGQUIT,
        StopSignal::Terminate => libc::SIGTERM,
        StopSignal::Hangup => libc::SIGHUP,
    }
}

fn signal_of(number: libc::c_int) -> Option<StopSignal> {
    match number {
        libc::SIGINT => Some(StopSignal::Interrupt),
        libc::SIGQUIT => Some(StopSignal::Quit),
        libc::SIGTERM => Some(StopSignal::Terminate),
        libc::SIGHUP => Some(StopSignal::Hangup),
        _ => None,
    }
}

/// Sends `number` to the command, and SIGCONT after it, so that one that Ctrl+Z stopped before it
/// set its own handlers takes it; whether there was a command. Its number stays its own until
/// this process reaps it, which it does only after it forgot it.
fn pass_on(number: libc::c_int) -> bool {
    pass_to(taken_then(|_| {}), number)
}

/// What the stop signals go to now, taken before `record` runs, which records a handler's
/// signal and is told whether there is anything: a signal the program saw recorded and forgot,
/// before it started another command, then reaches only the command it came for. Safe in a
/// handler.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn taken_then(record: impl FnOnce(bool)) -> u32 {
    super::relay::taken_then(record)
}

/// [`pass_on`] to `target`, taken by [`taken_then`]: on Linux and Android a thread of this
/// process passes them on, with no descriptor here.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn pass_to(target: u32, number: libc::c_int) -> bool {
    super::relay::pass_on_to(target, number)
}

/// As above, by the command's number, where a thread shares the process's one table of
/// descriptors: the handler counts in [`PASSING`] from taking it to sending to it.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn taken_then(record: impl FnOnce(bool)) -> libc::pid_t {
    PASSING.fetch_add(1, Ordering::SeqCst);
    let command = if ours(&COMMAND_OWNER) {
        COMMAND.load(Ordering::SeqCst)
    } else {
        0
    };
    record(command > 0);
    command
}

/// Whether this process is `owner`, and not a child of `fork` that inherited what it names. Safe
/// in a handler.
fn ours(owner: &AtomicI32) -> bool {
    // SAFETY: getpid takes nothing and answers.
    owner.load(Ordering::SeqCst) == unsafe { libc::getpid() }
}

/// Stores this process as `owner`, before what it owns is stored.
fn own(owner: &AtomicI32) {
    // SAFETY: getpid takes nothing and answers.
    owner.store(unsafe { libc::getpid() }, Ordering::SeqCst);
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn pass_to(command: libc::pid_t, number: libc::c_int) -> bool {
    if command > 0 {
        send(command, number);
        send(command, libc::SIGCONT);
    }
    PASSING.fetch_sub(1, Ordering::SeqCst);
    command > 0
}

/// Sends `number` to the command `command` by its number, which stays its own while this process
/// leaves it unreaped. Safe in a handler.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn send(command: libc::pid_t, number: libc::c_int) {
    #[cfg(test)]
    tests::sending(number);
    // SAFETY: kill takes integers.
    if unsafe { libc::kill(command, number) } != 0 {
        note_refused(io::Error::last_os_error().raw_os_error());
    }
}

/// Notes that the system refused a signal passed on to the command with `error`, but where the
/// command is gone (`ESRCH`). Safe in a handler: it sets an atomic.
pub(super) fn note_refused(error: Option<libc::c_int>) {
    if error != Some(libc::ESRCH) {
        REFUSED.store(true, Ordering::SeqCst);
    }
}

/// Whether the system refused a signal passed on to the last command started, so that it may
/// have missed one; read once the signals no longer go to it.
pub(crate) fn passing_refused() -> bool {
    REFUSED.load(Ordering::SeqCst)
}

/// Whether this process leaves its children to their waits: not where SIGCHLD is ignored or
/// SA_NOCLDWAIT set, by which the system reaps them by itself, and a command's number could pass
/// to another process while the stop signals still went to it.
pub(crate) fn children_kept() -> io::Result<()> {
    // SAFETY: a zeroed sigaction is valid; a null new action only reads the current one.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &raw mut current) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if current.sa_sigaction == libc::SIG_IGN || current.sa_flags & NO_CHILD_WAIT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the system reaps this process's children by itself: SIGCHLD is ignored or \
             SA_NOCLDWAIT set",
        ));
    }
    Ok(())
}

/// Wakes the thread of `on_stop_signal` with the signal's index: on Linux and Android through a
/// futex, elsewhere through its pipe, which drops it where full, a wake being on its way already.
fn wake(signal: StopSignal) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    super::relay::wake(signal);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    wake_by_pipe(signal);
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn wake_by_pipe(signal: StopSignal) {
    wake_with(signal.index());
}

/// Has the thread of `on_stop_signal` take a signal that waits for it, after a stop of the process:
/// Apple's systems keep one sent to a stopped process for the first thread that lets it through,
/// and the SIGCONT wakes only the thread that takes that one. A signal kept for another waits until
/// its own call comes back, which this has the library's thread's do, for a byte of no signal.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) fn take_what_waits() {
    wake_with(0);
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn wake_with(byte: u8) {
    let end = WAKE.load(Ordering::SeqCst);
    if end >= 0 && ours(&WAKE_OWNER) {
        // SAFETY: write reads one byte of this frame; the end does not block.
        unsafe { libc::write(end, (&raw const byte).cast(), 1) };
    }
}

extern "C" fn on_signal(number: libc::c_int) {
    super::keeping_errno(|| {
        let signal = if number == libc::SIGTSTP {
            if SUSPEND_MODE.load(Ordering::SeqCst) == 0 {
                crate::signals::request_suspend();
                return;
            }
            StopSignal::Interrupt
        } else if let Some(signal) = signal_of(number) {
            signal
        } else {
            return;
        };
        let key = number == libc::SIGTSTP;
        if key {
            KEY_AS_INTERRUPT.store(true, Ordering::SeqCst);
        }
        let target = taken_then(|sent_on| crate::signals::record(signal, sent_on));
        crate::restore_terminal_on_signal();
        pass_to(target, number_of(signal));
        wake(signal);
        if key {
            continue_job();
        }
    });
}

/// Continues this process's whole job after a Ctrl+Z that counts as Ctrl+C: the terminal stopped
/// every other program of it, such as what a command started or the next one of a pipeline, and
/// nobody else would continue them, as the shell sees no stop of this one. Where the shell sees one
/// ([`stops_with_its_parent`]), it continues them all by `fg`, and has the terminal until then: a
/// job continued here would go on behind its back. Safe in a handler.
fn continue_job() {
    if stops_with_its_parent() {
        return;
    }
    // The terminal tells one program after another, XNU tells of a stop some steps before it
    // suspends the process, and a program can answer the key by a stop of its own a moment later:
    // a SIGCONT that comes earlier continues nothing.
    for steps in CONTINUED_AFTER {
        for _ in 0..steps {
            pause();
        }
        // SAFETY: kill takes integers, 0 for this process's own group.
        unsafe { libc::kill(0, libc::SIGCONT) };
    }
}

/// Whether this process's parent lies in the same job, as a script or `make` does: the
/// key stopped that too, and the shell, which waits for it, takes the job for stopped. One that
/// takes the key otherwise is not told apart. Safe in a handler: getpgid is a system call alone.
fn stops_with_its_parent() -> bool {
    // SAFETY: each takes nothing, or an integer, and answers.
    unsafe {
        let parent = libc::getppid();
        // 0 where the parent lies outside the container of this process: getpgid would take that
        // for this process itself.
        parent != 0 && libc::getpgid(parent) == libc::getpgrp()
    }
}

/// SIGABRT, which an abort raises: no drop runs after it. The terminal goes back, the private
/// screen is left, within a second, the command is hung up and given a second to end, an echo
/// hidden for it comes back, then the signal is raised again, which ends the process by its default
/// once the handler returns, the handler being reset as it ran.
extern "C" fn on_abort(number: libc::c_int) {
    crate::screen::leave_on_abort();
    // A child of `fork` leaves its parent's command alone. A command another thread is starting
    // is waited for until the signals go to it, within the second; the thread starting it goes on
    // only once this handler returns.
    let ours = ours(&COMMAND_OWNER);
    let starter = STARTING.load(Ordering::SeqCst);
    let starting_here = ours && starter != 0 && starter == this_thread();
    let mut steps = 0;
    while ours
        && !starting_here
        && STARTING.load(Ordering::SeqCst) != 0
        && !command_taken()
        && steps < COMMAND_END_STEPS
    {
        pause();
        steps += 1;
    }
    if ours && (pass_on(libc::SIGHUP) || (starting_here && hang_up_by_number())) {
        wait_for_command_briefly(COMMAND_END_STEPS - steps);
    }
    // The echo hidden for the command comes back last: at its end the command put back the
    // settings it had found, the echo off.
    super::terminal::restore_input_finally();
    // SAFETY: raise takes a signal number; blocked while its handler runs, it waits for it.
    unsafe { libc::raise(number) };
}

/// For an abort on the thread starting the command, before the signals go to it: SIGHUP and then
/// SIGCONT to the command's number once it is stored, which stays the command's own, as that
/// thread, the one to reap it, is held in the handler. Whether SIGHUP went out: not before the
/// start has the number. Safe in a handler.
fn hang_up_by_number() -> bool {
    let command = COMMAND.load(Ordering::SeqCst);
    // SAFETY: kill takes integers.
    if command <= 0 || unsafe { libc::kill(command, libc::SIGHUP) } != 0 {
        return false;
    }
    // SAFETY: as above.
    unsafe { libc::kill(command, libc::SIGCONT) };
    true
}

/// The calling thread, as `pthread_self` names it: never 0. Safe in a handler, as it reads the
/// thread's own pointer.
#[cfg(target_vendor = "apple")]
fn this_thread() -> usize {
    // SAFETY: takes nothing and answers.
    unsafe { libc::pthread_self() }
}

#[cfg(not(target_vendor = "apple"))]
fn this_thread() -> usize {
    // SAFETY: takes nothing and answers.
    unsafe { libc::pthread_self() as usize }
}

/// Whether the signals go to a command now.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn command_taken() -> bool {
    super::relay::taking()
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn command_taken() -> bool {
    COMMAND.load(Ordering::SeqCst) > 0
}

/// How often [`pause`] was called.
#[cfg(test)]
static PAUSES: AtomicUsize = AtomicUsize::new(0);

/// Waits 10 ms, whatever signals come meanwhile; safe in a handler. One whose handler runs on this
/// thread ends `poll` early, and the rest is waited out: the waits here count these steps, and a
/// program that takes a signal every few milliseconds, as from a timer, would cut them short. They
/// go by steps and not by one moment of their end, as the clock goes on while this process is
/// stopped: a stop then costs a wait one step, not all that is left of it.
pub(super) fn pause() {
    const STEP: Duration = Duration::from_millis(10);
    #[cfg(test)]
    PAUSES.fetch_add(1, Ordering::SeqCst);
    let start = clock();
    let mut left = STEP;
    while !left.is_zero() {
        // Rounded up, as a rest below a millisecond would be a look without a wait.
        let millis = libc::c_int::try_from(left.as_nanos().div_ceil(1_000_000)).unwrap_or(10);
        // SAFETY: poll with no descriptor waits out its timeout, or until a handler ran.
        unsafe { libc::poll(std::ptr::null_mut(), 0, millis) };
        // Without a clock one wait has to do.
        let passed = start.and_then(|start| clock()?.checked_sub(start));
        left = STEP.saturating_sub(passed.unwrap_or(STEP));
    }
}

/// What a clock shows that nobody sets, the one of [`std::time::Instant`], by a call that is safe in
/// a handler.
fn clock() -> Option<Duration> {
    #[cfg(target_vendor = "apple")]
    const CLOCK: libc::clockid_t = libc::CLOCK_UPTIME_RAW;
    #[cfg(not(target_vendor = "apple"))]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
    // SAFETY: a zeroed timespec is valid; the call writes it, which lives for it.
    let now = unsafe {
        let mut now: libc::timespec = std::mem::zeroed();
        (libc::clock_gettime(CLOCK, &raw mut now) == 0).then_some(now)
    }?;
    let whole = Duration::from_secs(u64::try_from(now.tv_sec).ok()?);
    whole.checked_add(Duration::from_nanos(u64::try_from(now.tv_nsec).ok()?))
}

/// Waits `steps` of 10 ms at most for the command to end, with calls that are safe in a handler,
/// and leaves it unreaped.
fn wait_for_command_briefly(steps: u32) {
    let command = COMMAND.load(Ordering::SeqCst);
    for _ in 0..steps {
        if ended(command, libc::WNOHANG).unwrap_or(true) {
            return;
        }
        pause();
    }
}

/// Marks a command as being started by this thread until the value is dropped, once the signals
/// go to it or its start failed: an abort on another thread meanwhile waits for it.
pub(crate) fn command_starting() -> Starting {
    own(&COMMAND_OWNER);
    KEY_AS_INTERRUPT.store(false, Ordering::SeqCst);
    STARTING.store(this_thread(), Ordering::SeqCst);
    Starting
}

/// A command being started; see [`command_starting`].
pub(crate) struct Starting;

impl Drop for Starting {
    fn drop(&mut self) {
        STARTING.store(0, Ordering::SeqCst);
    }
}

/// Whether `command` has ended, left to be reaped; `None` where the wait failed otherwise than by
/// a signal. `flags` adds to `WEXITED | WNOWAIT`.
fn ended(command: libc::pid_t, flags: libc::c_int) -> Option<bool> {
    let Ok(id) = libc::id_t::try_from(command) else {
        return None;
    };
    loop {
        // SAFETY: a zeroed siginfo_t is valid to write into; waitid writes it for the call.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: waitid takes integers and the struct above; WNOWAIT reaps nothing.
        let waited = unsafe {
            libc::waitid(
                libc::P_PID,
                id,
                &raw mut info,
                libc::WEXITED | libc::WNOWAIT | flags,
            )
        };
        if waited == 0 {
            // SAFETY: waitid filled the struct; si_pid is 0 where WNOHANG found nothing.
            return Some(unsafe { info.si_pid() } != 0);
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return None;
        }
    }
}

/// Sets `handler` for `signal` with `flags`; whether it reads back as set.
fn install(signal: libc::c_int, handler: libc::sighandler_t, flags: libc::c_int) -> bool {
    // SAFETY: a zeroed sigaction is a valid empty one; sigaction reads the first and writes the
    // second during the call only.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler;
        action.sa_flags = flags;
        libc::sigemptyset(&raw mut action.sa_mask);
        let mut current: libc::sigaction = std::mem::zeroed();
        // The flags asked are read back too; the C library may add its own, such as
        // SA_RESTORER. Apple's systems do not report SA_RESETHAND back.
        let asked = if cfg!(target_vendor = "apple") {
            libc::SA_RESTART
        } else {
            libc::SA_RESTART | libc::SA_RESETHAND
        };
        libc::sigaction(signal, &raw const action, std::ptr::null_mut()) == 0
            && libc::sigaction(signal, std::ptr::null(), &raw mut current) == 0
            && current.sa_sigaction == handler
            && current.sa_flags & asked == flags & asked
    }
}

fn handler() -> libc::sighandler_t {
    on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t
}

/// What `signal` does now.
fn action_of(signal: libc::c_int) -> Option<libc::sigaction> {
    // SAFETY: a zeroed sigaction is valid to write into; sigaction writes it during the call.
    unsafe {
        let mut current: libc::sigaction = std::mem::zeroed();
        (libc::sigaction(signal, std::ptr::null(), &raw mut current) == 0).then_some(current)
    }
}

/// Runs `work`, a start of a program in this one's place, and where that comes back has SIGPIPE do
/// what it did before: the standard library's `exec` sets it to end the process first and leaves it
/// so where the start fails, and then a write to a pipe that no one reads would end this program,
/// with nothing put back, where it was an error.
#[cfg(target_os = "linux")]
pub(crate) fn keeping_sigpipe<T>(work: impl FnOnce() -> T) -> T {
    let before = action_of(libc::SIGPIPE);
    let result = work();
    if let Some(before) = before {
        // SAFETY: sigaction reads the action an earlier call gave, which lives for the call.
        unsafe { libc::sigaction(libc::SIGPIPE, &raw const before, std::ptr::null_mut()) };
    }
    result
}

/// What SIGTSTP does, which is the whole process's, in the turn of whoever changes it.
struct Suspension {
    /// What it did before [`on_signal`] took it, to be given back; `None` while it is not taken.
    before: Option<libc::sigaction>,
    /// The flags its handler gets.
    flags: libc::c_int,
}

impl Suspension {
    /// [`on_signal`] takes it; whether that reads back, with no stop from before left under way.
    fn take(&mut self) -> bool {
        let Some(now) = action_of(libc::SIGTSTP) else {
            return false;
        };
        if now.sa_sigaction != handler() {
            self.before = Some(now);
        }
        install(libc::SIGTSTP, handler(), self.flags) && stops_are_over()
    }

    /// It does again what it did before it was taken, unless the program has set something else
    /// since; whether the system took that.
    fn give_back(&mut self) -> bool {
        let Some(before) = self.before.take() else {
            return true;
        };
        let taken = action_of(libc::SIGTSTP).is_some_and(|now| now.sa_sigaction == handler());
        // SAFETY: sigaction reads the action an earlier call gave, which lives for the call.
        !taken
            || unsafe {
                libc::sigaction(libc::SIGTSTP, &raw const before, std::ptr::null_mut()) == 0
            }
    }
}

/// Waits out a stop the system decided on before SIGTSTP was taken; whether none is left.
///
/// macOS chooses what a signal does and marks the process as stopped first, and holds its threads
/// only then (`psignal_internal` of xnu): meanwhile a thread could switch the terminal, and the
/// shell would find it so. The mark goes once the process is continued.
#[cfg(target_vendor = "apple")]
fn stops_are_over() -> bool {
    /// How often to look, 1 ms apart: counted, as time passes for a stopped process too.
    const LOOKS: usize = 5000;
    // The system chooses under a lock that this call takes, which changes no mask: each signal has
    // marked the process by now or finds the handler.
    // SAFETY: a zeroed set is valid, sigemptyset empties it and sigprocmask reads it.
    unsafe {
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut none);
        libc::sigprocmask(libc::SIG_BLOCK, &raw const none, std::ptr::null_mut());
    }
    // SAFETY: getpid takes nothing and only answers.
    let own = unsafe { libc::getpid() };
    (0..LOOKS).any(|look| {
        if look > 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        // Where the system does not tell, there is nothing to wait for.
        crate::os::apple::marked_stopped(own) != Some(true)
    })
}

/// Elsewhere the thread that takes a signal out stops before it runs any more of the program.
#[cfg(not(target_vendor = "apple"))]
const fn stops_are_over() -> bool {
    true
}

/// The turn: an install's, that of a stop of the job, which sets the action aside and puts it
/// back, and that of a terminal switched or put back. Never taken in a handler.
static SUSPENSION: Mutex<Suspension> = Mutex::new(Suspension {
    before: None,
    flags: 0,
});
/// Whether SIGTSTP is taken only while the terminal is switched ([`Suspend::RequestWhileHidden`]).
/// Changed in the turn.
static WHILE_HIDDEN: AtomicBool = AtomicBool::new(false);

fn suspension() -> MutexGuard<'static, Suspension> {
    SUSPENSION.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Takes SIGTSTP where it is taken only while the terminal is switched: called with the terminal
/// claimed, before it is switched. An install sets its mark before it looks for the claim, and
/// this call looks for the mark after the claim, so that one of the two takes it.
pub(super) fn terminal_switching() -> io::Result<()> {
    if !WHILE_HIDDEN.load(Ordering::SeqCst) {
        return Ok(());
    }
    let mut turn = suspension();
    if WHILE_HIDDEN.load(Ordering::SeqCst) && !turn.take() {
        return Err(io::Error::other("the handler of SIGTSTP did not take"));
    }
    Ok(())
}

/// Gives SIGTSTP back where it is taken only while the terminal is switched: called with the
/// settings back and the claim given up. Where another has claimed the terminal since, it stays
/// taken, for that claim's end to give back.
pub(super) fn terminal_back() {
    if !WHILE_HIDDEN.load(Ordering::SeqCst) {
        return;
    }
    let mut turn = suspension();
    if WHILE_HIDDEN.load(Ordering::SeqCst) && !super::terminal::claimed_now() {
        turn.give_back();
    }
}

/// Installs every handler, then unblocks the signals handled for this thread where `unblock` asks,
/// and answers the first that did not read back as set, or as let through.
pub(crate) fn handle_stop_signals(
    suspend: Suspend,
    restart_calls: bool,
    unblock: bool,
) -> io::Result<()> {
    // A stop of the job meanwhile would put back what SIGTSTP did before this install.
    let mut turn = suspension();
    let flags = if restart_calls { libc::SA_RESTART } else { 0 };
    let on_abort = on_abort as extern "C" fn(libc::c_int) as libc::sighandler_t;
    let mut signals = vec![
        (libc::SIGINT, "SIGINT"),
        (libc::SIGQUIT, "SIGQUIT"),
        (libc::SIGTERM, "SIGTERM"),
        (libc::SIGHUP, "SIGHUP"),
    ];
    // Every one is tried, whether or not an earlier one was refused.
    let mut refused: Vec<&str> = signals
        .iter()
        .filter(|&&(signal, _)| !install(signal, handler(), flags))
        .map(|&(_, name)| name)
        .collect();
    if suspend != Suspend::Unhandled {
        SUSPEND_MODE.store(u8::from(suspend == Suspend::AsInterrupt), Ordering::SeqCst);
        turn.flags = flags;
        let while_hidden = suspend == Suspend::RequestWhileHidden;
        WHILE_HIDDEN.store(while_hidden, Ordering::SeqCst);
        // Back to what it did before an earlier install, but under a terminal switched now.
        let done = if while_hidden && !super::terminal::claimed_now() {
            turn.give_back()
        } else {
            turn.take()
        };
        if !done {
            refused.push("SIGTSTP");
        }
        signals.push((libc::SIGTSTP, "SIGTSTP"));
    }
    let aborting = install(libc::SIGABRT, on_abort, flags | libc::SA_RESETHAND);
    signals.push((libc::SIGABRT, "SIGABRT"));
    // After the handlers, so that a signal that waited finds its own.
    let blocked = unblock.then(|| still_blocked(&signals)).flatten();
    match (refused.first(), aborting, blocked) {
        (Some(name), ..) => Err(io::Error::other(format!(
            "the handler of {name} did not take"
        ))),
        (None, false, _) => Err(io::Error::other("the handler of SIGABRT did not take")),
        (None, true, Some(name)) => Err(io::Error::other(format!("{name} is still blocked"))),
        (None, true, None) => Ok(()),
    }
}

/// Unblocks `signals` for this thread, whose mask the threads it starts take over: the first that
/// still reads back as blocked, or the first of all where the mask cannot be read.
fn still_blocked(signals: &[(libc::c_int, &'static str)]) -> Option<&'static str> {
    // SAFETY: all-zero sets are valid; sigemptyset and sigaddset fill one, and pthread_sigmask
    // reads it and writes the mask in force into the other, both living for the calls.
    let mask = unsafe {
        let mut open: libc::sigset_t = std::mem::zeroed();
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut open);
        for &(signal, _) in signals {
            libc::sigaddset(&raw mut open, signal);
        }
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const open, std::ptr::null_mut());
        let read = libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &raw mut mask);
        (read == 0).then_some(mask)
    };
    // SAFETY: sigismember reads a set filled above.
    let blocked = |signal| mask.is_none_or(|mask| unsafe { libc::sigismember(&mask, signal) } != 0);
    (signals.iter())
        .find(|&&(signal, _)| blocked(signal))
        .map(|&(_, name)| name)
}

/// Stops the process group as SIGTSTP's default would, so that a shell sees its job stopped, and
/// puts back what SIGTSTP did before once continued. The stop answers the requests to stop that
/// came before it. A process limited to signalling itself stops alone. One at a time, in
/// [`SUSPENSION`]'s turn: two at once could each put back the other's setting.
///
/// The group's signal is for the other programs of the job, and this process, which ignores it
/// meanwhile, stops by one to the calling thread. Linux gives a signal of the group to the main
/// thread, which takes it whenever it next runs: called on another thread, this call could put a
/// handler back before that, and the handler would take the signal as a new request to stop, or as
/// Ctrl+C where Ctrl+Z stands for it, instead of the stop.
///
/// A program that another thread starts in the instant between the two settings below begins with
/// the signal ignored, as `exec` keeps that, and Ctrl+Z does not stop it. A handler that does
/// nothing would not be inherited, but the signal still has to be ignored once to drop one that
/// waits, so that the instant would only be shorter.
pub(crate) fn stop_job() {
    let _turn = suspension();
    let action = |handler| {
        // SAFETY: a zeroed sigaction is valid; sigemptyset fills its mask.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = handler;
            libc::sigemptyset(&raw mut action.sa_mask);
            action
        }
    };
    let (ignored, stopping) = (action(libc::SIG_IGN), action(libc::SIG_DFL));
    // SAFETY: zeroed sigactions and sets are valid; sigaction and pthread_sigmask read and write
    // them during the calls, and sigaddset fills one; kill takes a process group, 0 for this one,
    // and raise a signal number, which stops the process until SIGCONT.
    unsafe {
        let mut before: libc::sigaction = std::mem::zeroed();
        let taken = libc::sigaction(libc::SIGTSTP, &raw const ignored, &raw mut before) == 0;
        // SIGTSTP brings no request from here until the job goes on: this stop answers those that
        // came before, and one that comes after it stays.
        crate::signals::clear_suspend();
        if !taken {
            return;
        }
        libc::kill(0, libc::SIGTSTP);
        // Where the main thread blocks the signal it waits, though ignored, and would stop the
        // process a second time: ignoring it again drops what waits.
        libc::sigaction(libc::SIGTSTP, &raw const ignored, std::ptr::null_mut());
        libc::sigaction(libc::SIGTSTP, &raw const stopping, std::ptr::null_mut());
        // Let through on this thread, which may block it, so that it takes the signal here, before
        // the old action is back.
        let mut open: libc::sigset_t = std::mem::zeroed();
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut open);
        libc::sigaddset(&raw mut open, libc::SIGTSTP);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const open, &raw mut mask);
        libc::raise(libc::SIGTSTP);
        libc::pthread_sigmask(libc::SIG_SETMASK, &raw const mask, std::ptr::null_mut());
        libc::sigaction(libc::SIGTSTP, &raw const before, std::ptr::null_mut());
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    take_what_waits();
}

/// Passes the stop signals on to `command` from now, none after `None`. The first signal recorded
/// goes to it at once where no handler passes it on, so that it goes once either way; a second one
/// that came before this does not. On Linux and Android an error where no relay can be held for the
/// command (see `relay`).
pub(crate) fn pass_stop_signals_to(command: Option<u32>) -> io::Result<()> {
    let id = command.and_then(|id| libc::pid_t::try_from(id).ok());
    #[cfg(test)]
    tests::meanwhile(tests::Step::GoesToNone);
    if id.is_some() {
        REFUSED.store(false, Ordering::SeqCst);
        own(&COMMAND_OWNER);
        crate::signals::none_sent_on();
    }
    // The number before the relay, and after it at the end: a SIGABRT that finds the relay finds
    // the number too, to wait for the command.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    match id {
        Some(id) => {
            COMMAND.store(id, Ordering::SeqCst);
            if let Err(error) = super::relay::start(id) {
                COMMAND.store(0, Ordering::SeqCst);
                return Err(error);
            }
        }
        None => super::relay::stop(),
    }
    COMMAND.store(id.unwrap_or(0), Ordering::SeqCst);
    // A handler of another thread that took the old number sends to it before it is reaped, and
    // one that took none has recorded its signal before it is looked for below.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    while PASSING.load(Ordering::SeqCst) != 0 {
        std::thread::yield_now();
    }
    #[cfg(test)]
    tests::meanwhile(tests::Step::GoesToIt);
    if id.is_some()
        && let Some(signal) = crate::signals::stop_signal_not_sent_on()
    {
        pass_on(number_of(signal));
    }
    Ok(())
}

/// Waits until `command`, a child of this process, ends, and leaves it to be reaped; a stop of it
/// stops this job too, as an isolated command can stop only itself, but not after a Ctrl+Z that
/// counts as Ctrl+C here: it is continued instead. Its number stays its own the whole time, so the
/// handlers reach no other process.
pub(crate) fn wait_unreaped(command: u32) -> io::Result<()> {
    let id = libc::id_t::from(command);
    loop {
        // SAFETY: a zeroed siginfo_t is valid to write into; waitid writes it for the call.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: waitid takes integers and the struct above; WNOWAIT reaps nothing.
        let waited = unsafe {
            libc::waitid(
                libc::P_PID,
                id,
                &raw mut info,
                libc::WEXITED | libc::WSTOPPED | libc::WNOWAIT,
            )
        };
        if waited != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if info.si_code != libc::CLD_STOPPED {
            return Ok(());
        }
        if !stays_stopped(id) {
            continue;
        }
        if !KEY_AS_INTERRUPT.load(Ordering::SeqCst) {
            stop_job();
        }
        // Where this job did not stop, as after a Ctrl+Z that counts as Ctrl+C, or in a group
        // without a shell, only this gives the time for two things. A command that stops again at
        // once, as one does that reads a terminal it is behind, would take a processor for good
        // together with this loop. And XNU tells of a stop some steps before it suspends the
        // process (`stop` in bsd/kern/kern_sig.c): a SIGCONT in between resumes nothing.
        std::thread::sleep(Duration::from_millis(10));
        // Continued with this job: the command, which may lie in a group of its own, too.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        super::relay::continue_command();
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let command = COMMAND.load(Ordering::SeqCst);
            if command > 0 {
                send(command, libc::SIGCONT);
            }
        }
    }
}

/// Whether the command `id`, just seen stopped, stays so without this process's doing. One key
/// reaches both: where it stopped this process too, `fg` has continued both, or is about to, and
/// where it counts as Ctrl+C, its handler here may still be on its way. A command that somebody
/// continues or ends meanwhile is waited for no longer. A stop that stays is taken, so that the next
/// wait does not see it again; an end is not.
fn stays_stopped(id: libc::id_t) -> bool {
    let steps = if SUSPEND_MODE.load(Ordering::SeqCst) == 0 {
        1
    } else {
        KEY_STEPS
    };
    for _ in 0..steps {
        if KEY_AS_INTERRUPT.load(Ordering::SeqCst) {
            break;
        }
        pause();
        if !is_stopped(id, libc::WNOWAIT) {
            return false;
        }
    }
    is_stopped(id, 0)
}

/// Whether the command `id` has a stop that no wait took yet; with `WNOWAIT` as `flag` it is left
/// for the next one, with 0 it is taken.
fn is_stopped(id: libc::id_t, flag: libc::c_int) -> bool {
    // SAFETY: a zeroed siginfo_t is valid to write into; waitid takes integers and writes it for the
    // call, and leaves its process 0 where no stop is there.
    unsafe {
        let mut stop: libc::siginfo_t = std::mem::zeroed();
        let options = libc::WSTOPPED | libc::WNOHANG | flag;
        libc::waitid(libc::P_PID, id, &raw mut stop, options) == 0 && stop.si_pid() != 0
    }
}

/// Starts the thread that runs `work` with each signal the handlers wake it for.
pub(crate) fn on_stop_signal(work: Box<dyn Fn(StopSignal) + Send + Sync>) -> io::Result<()> {
    let taken = || io::Error::new(io::ErrorKind::AlreadyExists, "a stop thread runs already");
    if WORK.get().is_some() {
        return Err(taken());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        static STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if STARTED.swap(true, Ordering::SeqCst) {
            return Err(taken());
        }
        super::relay::forget_woken();
        let started = std::thread::Builder::new()
            .name("stop-signals".to_owned())
            .spawn(|| super::relay::run_woken(|| WORK.get().map(|work| &**work)));
        if let Err(error) = started {
            STARTED.store(false, Ordering::SeqCst);
            return Err(error);
        }
        WORK.set(work).map_err(|_| taken())?;
        // The signals counted meanwhile are taken now that the work is there.
        super::relay::kick();
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    on_stop_signal_by_pipe(work, taken)
}

/// [`on_stop_signal`] with a pipe that wakes its thread, where every thread shares the process's one
/// table of descriptors.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn on_stop_signal_by_pipe(
    work: Box<dyn Fn(StopSignal) + Send + Sync>,
    taken: impl Fn() -> io::Error,
) -> io::Result<()> {
    use std::os::fd::{AsRawFd, IntoRawFd};
    let (reader, writer) = closed_on_exec_pipe()?;
    // SAFETY: fcntl takes integers on this process's own descriptor: a write never blocks.
    if unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // The thread reads the work only once a byte comes, which only the wake set below sends.
    std::thread::Builder::new()
        .name("stop-signals".to_owned())
        .spawn(move || {
            let mut byte = 0u8;
            loop {
                // SAFETY: read writes at most one byte into `byte`, which lives for the call.
                match unsafe { libc::read(reader.as_raw_fd(), (&raw mut byte).cast(), 1) } {
                    1 => {
                        if let (Some(signal), Some(work)) = (StopSignal::of_index(byte), WORK.get())
                        {
                            work(signal);
                        }
                    }
                    -1 if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
                    _ => return,
                }
            }
        })?;
    // Another call that got here first keeps its thread; this one's ends with its pipe.
    if WORK.set(work).is_err() {
        return Err(taken());
    }
    own(&WAKE_OWNER);
    WAKE.store(writer.into_raw_fd(), Ordering::SeqCst);
    Ok(())
}

/// A pipe whose two ends no program started later inherits: made so in one call on Linux and
/// Android. macOS has no such call and marks the ends just after, so that a program that starts
/// programs from other threads meanwhile starts `on_stop_signal` before them.
pub(super) fn closed_on_exec_pipe() -> io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let mut ends = [0 as libc::c_int; 2];
    // SAFETY: the call writes two descriptors into the array, which lives for the call.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let made = unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } == 0;
    // SAFETY: as above.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let made = unsafe { libc::pipe(ends.as_mut_ptr()) } == 0;
    if !made {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the two descriptors just made, which nothing else holds: closed on every way out.
    let (reader, writer) =
        unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: fcntl takes integers on this process's own descriptors.
        if unsafe {
            libc::fcntl(reader.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) != 0
                || libc::fcntl(writer.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) != 0
        } {
            return Err(io::Error::last_os_error());
        }
    }
    // A pipe takes the lowest free numbers: a standard stream the caller closed stays closed.
    Ok((super::above_streams(reader)?, super::above_streams(writer)?))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// How many signals went out to a command, SIGCONT not counted.
    static SENT: AtomicUsize = AtomicUsize::new(0);

    /// Counts `number`, which goes out to a command. Safe in a handler.
    pub(crate) fn sending(number: libc::c_int) {
        if number != libc::SIGCONT {
            SENT.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn sent() -> usize {
        SENT.load(Ordering::SeqCst)
    }

    /// A moment in the start or the end of a command's taking of the signals.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Step {
        /// They go to no command yet; at the end still to the one that ended.
        GoesToNone,
        /// They go to the command, and one that came before was not looked for yet.
        GoesToIt,
    }

    type Meanwhile = Box<dyn Fn(Step)>;

    thread_local! {
        /// What a test has happen on this thread while it gives the signals to a command.
        static MEANWHILE: std::cell::RefCell<Option<Meanwhile>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn meanwhile(now: Step) {
        MEANWHILE.with_borrow(|happens| {
            if let Some(happens) = happens {
                happens(now);
            }
        });
    }

    #[test]
    fn a_stop_signal_goes_once_to_a_command_that_starts_in_a_process_of_its_own() {
        crate::os::alone(
            module_path!(),
            "a_stop_signal_goes_once_to_a_command_that_starts",
        );
    }

    /// The first stop signal goes to a command once, whenever it comes in the command's start:
    /// before the signals go to it, right after, before the start looks for one that came earlier,
    /// though its handler sent it on already, and after that. A second one goes too once the
    /// signals go to the command, and not where both came before. One that came under an earlier
    /// command goes to the next once too, as does a Ctrl+C that a reading took as a key before the
    /// start or during it. Apart from the check above, as the signals recorded are the process's.
    #[test]
    #[ignore = "run in a process of its own by the check above"]
    fn a_stop_signal_goes_once_to_a_command_that_starts() {
        use crate::signals::{forget_cancel, record_cancel, repeated_stop_signal, stop_signal};
        if !crate::os::is_alone() {
            return;
        }
        /// When a cancel comes, and as what.
        #[derive(Clone, Copy, Debug)]
        enum Comes {
            Before,
            At(Step),
            KeyBefore,
            KeyAt(Step),
            After,
        }
        use Comes::{After, At, Before, KeyAt, KeyBefore};
        use Step::{GoesToIt, GoesToNone};
        // Two of one kind that wait to go out together go as one, as the system's do, so each is
        // out before the next one comes.
        let out = |all: usize| {
            let start = std::time::Instant::now();
            while sent() < all && start.elapsed() < crate::patience::COMING {
                std::thread::yield_now();
            }
        };
        // The handler, as a signal to this thread runs it.
        let signal = move || {
            let all = sent() + usize::from(command_taken());
            on_signal(libc::SIGINT);
            out(all);
        };
        let cases: [(&[Comes], usize); 14] = [
            (&[], 0),
            (&[Before], 1),
            (&[At(GoesToNone)], 1),
            (&[At(GoesToIt)], 1),
            (&[After], 1),
            (&[KeyBefore], 1),
            (&[KeyAt(GoesToNone)], 1),
            (&[KeyAt(GoesToIt)], 1),
            (&[Before, At(GoesToNone)], 1),
            (&[Before, At(GoesToIt)], 2),
            (&[At(GoesToNone), At(GoesToIt)], 2),
            (&[Before, After], 2),
            (&[At(GoesToIt), After], 2),
            (&[KeyBefore, At(GoesToIt)], 2),
        ];
        for (comes, times) in cases {
            forget_cancel();
            let mut command = crate::os::unix::waiting_command(crate::patience::ALARM.into())
                .spawn()
                .unwrap();
            // Twice: the command after this one gets once what is recorded by then.
            for (again, times) in [(false, times), (true, usize::from(times > 0))] {
                let before = sent();
                let now = if again { &[] } else { comes };
                for came in now {
                    match came {
                        Before => signal(),
                        KeyBefore => record_cancel(),
                        _ => {}
                    }
                }
                let during = now.to_vec();
                MEANWHILE.set(Some(Box::new(move |step| {
                    for came in &during {
                        match came {
                            At(at) if *at == step => signal(),
                            KeyAt(at) if *at == step => record_cancel(),
                            _ => {}
                        }
                    }
                })));
                pass_stop_signals_to(Some(command.id())).unwrap();
                MEANWHILE.set(None);
                if now.iter().any(|came| matches!(came, After)) {
                    out(before + times - 1);
                    signal();
                }
                // The end sends what is still marked.
                pass_stop_signals_to(None).unwrap();
                assert_eq!(sent() - before, times, "{comes:?} {again}");
                // The program finds them recorded all the same, whoever sent them on.
                let interrupt = |after| (comes.len() > after).then_some(StopSignal::Interrupt);
                assert_eq!(stop_signal(), interrupt(0), "{comes:?} {again}");
                if !again {
                    assert_eq!(repeated_stop_signal(), interrupt(1), "{comes:?}");
                }
            }
            command.kill().unwrap();
            command.wait().unwrap();
        }
    }

    /// The mark that a stop is under way is read right: on a command that is stopped, not once it
    /// is continued, and never on this process, which runs.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_stopped_process_is_marked() {
        use crate::os::apple::marked_stopped;
        assert!(stops_are_over());
        assert_eq!(
            marked_stopped(libc::pid_t::try_from(std::process::id()).unwrap()),
            Some(false)
        );
        let mut command = crate::os::unix::waiting_command(crate::patience::ALARM.into())
            .spawn()
            .unwrap();
        let id = libc::pid_t::try_from(command.id()).unwrap();
        for (signal, stopped) in [(libc::SIGSTOP, true), (libc::SIGCONT, false)] {
            // SAFETY: sends a signal to the command, which is not reaped yet.
            assert_eq!(unsafe { libc::kill(id, signal) }, 0);
            let start = std::time::Instant::now();
            while marked_stopped(id) != Some(stopped) {
                assert!(
                    start.elapsed() < crate::patience::COMING,
                    "{signal}: {:?}",
                    marked_stopped(id)
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        command.kill().unwrap();
        command.wait().unwrap();
    }

    #[test]
    fn a_pause_lasts_whatever_signals_come_in_a_process_of_its_own() {
        crate::os::alone(module_path!(), "a_pause_lasts_whatever_signals_come");
    }

    /// Signals that come to a waiting thread faster than a step of its wait lasts make no step
    /// shorter: every wait here counts its steps. Apart from the check above, as what a signal does
    /// is the process's.
    #[test]
    #[ignore = "run in a process of its own by the check above"]
    fn a_pause_lasts_whatever_signals_come() {
        const STEPS: u32 = 20;
        static CAME: AtomicUsize = AtomicUsize::new(0);
        extern "C" fn count(_: libc::c_int) {
            CAME.fetch_add(1, Ordering::SeqCst);
        }
        if !crate::os::is_alone() {
            return;
        }
        let handler = count as extern "C" fn(libc::c_int) as libc::sighandler_t;
        // SAFETY: signal takes a number and a handler that only counts; pthread_self names this
        // thread.
        let waiting = unsafe {
            assert_ne!(libc::signal(libc::SIGUSR1, handler), libc::SIG_ERR);
            libc::pthread_self()
        };
        let done = AtomicBool::new(false);
        let took = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    // SAFETY: the thread waits for this one at the scope's end, so it is there.
                    assert_eq!(unsafe { libc::pthread_kill(waiting, libc::SIGUSR1) }, 0);
                    std::thread::sleep(Duration::from_micros(200));
                }
            });
            let start = std::time::Instant::now();
            // The first signal is there before the first step.
            while CAME.load(Ordering::SeqCst) == 0 && start.elapsed() < crate::patience::COMING {
                std::thread::yield_now();
            }
            let start = std::time::Instant::now();
            for _ in 0..STEPS {
                pause();
            }
            let took = start.elapsed();
            done.store(true, Ordering::SeqCst);
            took
        });
        let came = CAME.load(Ordering::SeqCst);
        assert!(came > 1, "{came} signals in {took:?}");
        assert!(
            took >= STEPS * Duration::from_millis(10),
            "{took:?}, {came} signals"
        );
    }

    #[test]
    fn an_abort_on_the_thread_starting_a_command_hangs_it_up_in_a_process_of_its_own() {
        crate::os::alone(
            module_path!(),
            "an_abort_on_the_thread_starting_a_command_hangs_it_up",
        );
    }

    /// An abort on the thread starting a command, before the signals go to it, hangs the command
    /// up by its number at once, rather than wait out the second for a start that cannot go on
    /// under it; before the start has the number, it waits for nothing and sends nothing. Apart
    /// from the check above, as it forks.
    #[test]
    #[ignore = "run in a process of its own by the check above"]
    fn an_abort_on_the_thread_starting_a_command_hangs_it_up() {
        if !crate::os::is_alone() {
            return;
        }
        let mut command = crate::os::unix::waiting_command(crate::patience::ALARM.into());
        // SAFETY: the child sets SIGHUP to its default and lets it through before `exec`, calls a
        // child of `fork` may make: a parent that ignores it, as under `nohup`, or blocks it would
        // pass that on.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut command, || {
                libc::signal(libc::SIGHUP, libc::SIG_DFL);
                std::mem::forget(crate::os::unix::LetThrough::new(libc::SIGHUP));
                Ok(())
            })
        };
        let mut command = command.spawn().unwrap();
        let id = libc::pid_t::try_from(command.id()).unwrap();
        assert!(abort_while_starting(id), "the handler waited");
        let ended = command.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&ended),
            Some(libc::SIGHUP)
        );
        assert!(abort_while_starting(0), "the handler waited");
    }

    /// Runs SIGABRT's handler in a child of `fork`, which has no relay, as on the thread starting
    /// a command whose number the start has stored as `command`, 0 for none yet: whether it was
    /// done without a wait. SIGABRT is ignored there, so that the handler's raise returns.
    fn abort_while_starting(command: libc::pid_t) -> bool {
        // SAFETY: the child calls only what a handler may, then `_exit`.
        let child = unsafe { libc::fork() };
        if child == 0 {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            super::super::relay::withdraw();
            own(&COMMAND_OWNER);
            COMMAND.store(command, Ordering::SeqCst);
            STARTING.store(this_thread(), Ordering::SeqCst);
            // SAFETY: SIGABRT ignored in this child alone.
            unsafe { libc::signal(libc::SIGABRT, libc::SIG_IGN) };
            // Counted, as a time could be the system's, which held the child up.
            let before = PAUSES.load(Ordering::SeqCst);
            on_abort(libc::SIGABRT);
            let waited = PAUSES.load(Ordering::SeqCst) != before;
            // SAFETY: ends the child at once with the answer.
            unsafe { libc::_exit(i32::from(waited)) };
        }
        // A wait for -1, where `fork` made none, would be one for any child.
        assert!(child > 0, "fork: {}", io::Error::last_os_error());
        let mut status = 0;
        // SAFETY: waits for the child just made, writing its status.
        assert_eq!(unsafe { libc::waitpid(child, &raw mut status, 0) }, child);
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    }
}
