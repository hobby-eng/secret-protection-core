//! The handlers of the stop signals on Unix: each records the signal, puts the terminal back with
//! the hidden reading's own handler-safe restore, passes the signal on to the command being
//! waited for and wakes the thread of `on_stop_signal`, with calls that are safe in a handler.
#![allow(
    unsafe_code,
    reason = "sigaction, kill, raise, waitid, poll, pipe, fcntl, read and write are foreign \
              functions"
)]

use std::io;
use std::sync::atomic::{AtomicI32, AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use crate::signals::{StopSignal, Suspend};

/// The command this process waits for, which the stop signals are passed on to; 0 for none.
static COMMAND: AtomicI32 = AtomicI32::new(0);
/// The command's pidfd on Linux and Android, which names that process itself, not its number;
/// -1 where there is none, and the signals go by the number.
#[cfg(any(target_os = "linux", target_os = "android"))]
static COMMAND_FD: AtomicI32 = AtomicI32::new(-1);
/// SA_NOCLDWAIT, by which the system reaps children by itself.
#[cfg(any(target_os = "linux", target_os = "android"))]
const NO_CHILD_WAIT: libc::c_int = 0x2;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const NO_CHILD_WAIT: libc::c_int = libc::SA_NOCLDWAIT;
/// Handlers between reading the command and sending to it: the command is reaped only once none
/// is.
static PASSING: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// The write end of the pipe that wakes the thread of `on_stop_signal`; -1 before it is made.
static WAKE: AtomicI32 = AtomicI32::new(-1);
/// What SIGTSTP does, as `Suspend`'s index: 0 a request, 1 as SIGINT.
static SUSPEND_MODE: AtomicU8 = AtomicU8::new(0);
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
    PASSING.fetch_add(1, Ordering::SeqCst);
    let command = COMMAND.load(Ordering::SeqCst);
    if command > 0 {
        send(command, number);
        send(command, libc::SIGCONT);
    }
    PASSING.fetch_sub(1, Ordering::SeqCst);
    command > 0
}

/// Sends `number` to the command `command`: through its pidfd where it has one, else by its
/// number, which stays its own while this process leaves it unreaped. Safe in a handler.
fn send(command: libc::pid_t, number: libc::c_int) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let fd = COMMAND_FD.load(Ordering::SeqCst);
        if fd >= 0 {
            // SAFETY: pidfd_send_signal takes a descriptor, a number, no siginfo and no flags.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd,
                    number,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            return;
        }
    }
    // SAFETY: kill takes integers.
    unsafe { libc::kill(command, number) };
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

/// The pidfd of `id` where it is this process's own child, not yet reaped: `Ok(None)` where the
/// system gives none, an error where the number is no longer this process's child.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn command_fd(id: libc::pid_t) -> io::Result<Option<libc::c_int>> {
    // SAFETY: pidfd_open takes a number and flags; the descriptor is closed or kept below.
    let opened = unsafe { libc::syscall(libc::SYS_pidfd_open, id, 0) };
    // A descriptor fits a c_int; -1 stands for any failure.
    let fd = libc::c_int::try_from(opened).unwrap_or(-1);
    if fd < 0 {
        return Ok(None);
    }
    // SAFETY: a zeroed siginfo_t is valid to write into; WNOWAIT reaps nothing.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let flags = libc::WEXITED | libc::WSTOPPED | libc::WNOHANG | libc::WNOWAIT;
    let waited = libc::id_t::try_from(fd).map_or(-1, |idt| {
        // SAFETY: waitid takes integers and the struct above.
        unsafe { libc::waitid(libc::P_PIDFD, idt, &raw mut info, flags) }
    });
    if waited == 0 {
        return Ok(Some(fd));
    }
    let error = io::Error::last_os_error();
    // SAFETY: the descriptor opened above, closed once.
    unsafe { libc::close(fd) };
    Err(error)
}

/// Wakes the thread of `on_stop_signal` with the signal's index; a full pipe drops it, a wake
/// being on its way already.
fn wake(signal: StopSignal) {
    let end = WAKE.load(Ordering::SeqCst);
    if end >= 0 {
        let byte = signal.index();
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
        crate::signals::record(signal);
        crate::restore_terminal_on_signal();
        pass_on(number_of(signal));
        wake(signal);
    });
}

/// SIGABRT, which an abort raises: no drop runs after it. The terminal goes back, the command is
/// hung up and given a second to end, then the signal is raised again, which ends the process by
/// its default once the handler returns, the handler being reset as it ran.
extern "C" fn on_abort(number: libc::c_int) {
    crate::restore_terminal_on_signal();
    if pass_on(libc::SIGHUP) {
        wait_for_command_briefly();
    }
    // SAFETY: raise takes a signal number; blocked while its handler runs, it waits for it.
    unsafe { libc::raise(number) };
}

/// Waits a second at most for the command to end, with calls that are safe in a handler, and
/// leaves it unreaped.
fn wait_for_command_briefly() {
    let command = COMMAND.load(Ordering::SeqCst);
    for _ in 0..COMMAND_END_STEPS {
        if ended(command, libc::WNOHANG).unwrap_or(true) {
            return;
        }
        // SAFETY: poll with no descriptor waits out its timeout; safe in a handler.
        unsafe { libc::poll(std::ptr::null_mut(), 0, 10) };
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

/// The turn of whoever changes what SIGTSTP does, which is the whole process's: an install, and a
/// stop of the job, which sets it aside and puts it back. Never taken in a handler.
static SUSPENSION: Mutex<()> = Mutex::new(());

/// Installs every handler, and answers the first that did not read back as set.
pub(crate) fn handle_stop_signals(suspend: Suspend, restart_calls: bool) -> io::Result<()> {
    // A stop of the job meanwhile would put back what SIGTSTP did before this install.
    let _turn = SUSPENSION.lock().unwrap_or_else(PoisonError::into_inner);
    let flags = if restart_calls { libc::SA_RESTART } else { 0 };
    if suspend != Suspend::Unhandled {
        SUSPEND_MODE.store(u8::from(suspend == Suspend::AsInterrupt), Ordering::SeqCst);
    }
    let on_abort = on_abort as extern "C" fn(libc::c_int) as libc::sighandler_t;
    let mut signals = vec![
        (libc::SIGINT, "SIGINT"),
        (libc::SIGQUIT, "SIGQUIT"),
        (libc::SIGTERM, "SIGTERM"),
        (libc::SIGHUP, "SIGHUP"),
    ];
    if suspend != Suspend::Unhandled {
        signals.push((libc::SIGTSTP, "SIGTSTP"));
    }
    // Every one is tried, whether or not an earlier one was refused.
    let refused: Vec<&str> = signals
        .into_iter()
        .filter(|&(signal, _)| !install(signal, handler(), flags))
        .map(|(_, name)| name)
        .collect();
    let aborting = install(libc::SIGABRT, on_abort, flags | libc::SA_RESETHAND);
    match (refused.first(), aborting) {
        (Some(name), _) => Err(io::Error::other(format!(
            "the handler of {name} did not take"
        ))),
        (None, false) => Err(io::Error::other("the handler of SIGABRT did not take")),
        (None, true) => Ok(()),
    }
}

/// Stops the process group as SIGTSTP's default would, so that a shell sees its job stopped, and
/// puts back what SIGTSTP did before once continued. A process limited to signalling itself stops
/// alone. One at a time, in [`SUSPENSION`]'s turn: two at once could each put back the other's
/// setting.
pub(crate) fn stop_job() {
    let _turn = SUSPENSION.lock().unwrap_or_else(PoisonError::into_inner);
    // SAFETY: zeroed sigactions are valid; sigaction reads and writes them during the call; kill
    // takes a process group, 0 for this one, and raise a signal number: either stops the process
    // until SIGCONT.
    unsafe {
        let mut stopping: libc::sigaction = std::mem::zeroed();
        stopping.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&raw mut stopping.sa_mask);
        let mut before: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGTSTP, &raw const stopping, &raw mut before) != 0 {
            return;
        }
        if libc::kill(0, libc::SIGTSTP) != 0 {
            libc::raise(libc::SIGTSTP);
        }
        libc::sigaction(libc::SIGTSTP, &raw const before, std::ptr::null_mut());
    }
}

/// Passes the stop signals on to `command` from now, none after `None`; a signal that came
/// before, which no handler could pass on, goes to it at once.
pub(crate) fn pass_stop_signals_to(command: Option<u32>) {
    let id = command.and_then(|id| libc::pid_t::try_from(id).ok());
    // The pidfd first, so that a handler that finds the number finds it too; a number no longer
    // this process's child takes no signal.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let id = id.filter(|&id| match command_fd(id) {
        Ok(fd) => {
            COMMAND_FD.store(fd.unwrap_or(-1), Ordering::SeqCst);
            true
        }
        Err(_) => false,
    });
    COMMAND.store(id.unwrap_or(0), Ordering::SeqCst);
    // A handler of another thread that read the old number sends to it before it is reaped.
    while command.is_none() && PASSING.load(Ordering::SeqCst) != 0 {
        std::thread::yield_now();
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if command.is_none() {
        let fd = COMMAND_FD.swap(-1, Ordering::SeqCst);
        if fd >= 0 {
            // SAFETY: the pidfd this module opened, which no handler uses any longer.
            unsafe { libc::close(fd) };
        }
    }
    if let Some(signal) = crate::signals::stop_signal() {
        pass_on(number_of(signal));
    }
}

/// Waits until `command`, a child of this process, ends, and leaves it to be reaped; a stop of it
/// stops this job too, as an isolated command can stop only itself. Its number stays its own the
/// whole time, so the handlers reach no other process.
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
        // The stop is taken, so that the next wait does not see it again; the end is not.
        // SAFETY: as above, for the stop alone.
        unsafe {
            let mut taken: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(
                libc::P_PID,
                id,
                &raw mut taken,
                libc::WSTOPPED | libc::WNOHANG,
            );
        }
        stop_job();
        // Continued with this job: the command, which may lie in a group of its own, too.
        let command = COMMAND.load(Ordering::SeqCst);
        if command > 0 {
            send(command, libc::SIGCONT);
        }
    }
}

/// Starts the thread that runs `work` with each signal the handlers wake it for.
pub(crate) fn on_stop_signal(work: Box<dyn Fn(StopSignal) + Send + Sync>) -> io::Result<()> {
    use std::os::fd::{AsRawFd, IntoRawFd};
    let taken = || io::Error::new(io::ErrorKind::AlreadyExists, "a stop thread runs already");
    if WORK.get().is_some() {
        return Err(taken());
    }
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
    Ok((reader, writer))
}
