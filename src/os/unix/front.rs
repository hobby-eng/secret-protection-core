//! Job control on a terminal: a program behind another group of processes, as a shell starts one
//! with `&`, waits here to be brought to the front before it changes the terminal, or writes to
//! one that stops it for that, and puts nothing back over another program's settings.
#![allow(
    unsafe_code,
    reason = "tcgetpgrp, getpgrp, tcgetattr, sigaction, pthread_sigmask, ioctl, tcsetpgrp and \
              raise are foreign functions"
)]

use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::signals::pause;
use super::terminal::SignalsBlocked;

/// How often this process was asked to put its terminal back for good, by a signal handler or
/// before it ends: a program that waits to come to the front then waits no longer.
static ASKED: AtomicUsize = AtomicUsize::new(0);

/// Ends the wait of [`come_to_front`], on whichever thread it is. Safe in a handler.
pub(super) fn wait_no_longer() {
    ASKED.fetch_add(1, Ordering::SeqCst);
}

/// How many steps of 10 ms a program that was continued, and still lies behind, goes on before it
/// stops again: a second, in which a signal that came with the SIGCONT, as from `kill %1` in a
/// shell or from `timeout`, reaches its handler and [`wait_no_longer`], whichever thread it takes.
/// Stopped before that, the program would stay so: nobody continues it again. A machine under load
/// has needed more than 100 ms to give that thread a turn.
const STEPS: u32 = 100;

/// The same where the system does not say who is in front, as under the filter of an isolated
/// program: 100 ms, as one brought to the front waits them out too before it goes on.
const STEPS_UNTOLD: u32 = 10;

/// Comes back once this program may change `terminal`. Behind another group of processes it stops
/// here with its group, as the system stops it at the change itself, but with the thread's own
/// signals: one that ends the program does so once it is continued. An error of the kind
/// `Interrupted` where a handler asked for the terminal to be put back since the count `before`
/// ([`asked`]), taken ahead of the caller's own look at what a handler leaves, and from behind once
/// the process is ending, which nothing holds up any more.
///
/// Where the system would stop nothing, as for a group whose shell is gone, it comes back too, and
/// the change that follows gives the error.
pub(super) fn come_to_front(terminal: RawFd, before: usize) -> io::Result<()> {
    loop {
        if asked() != before {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if in_front(terminal) {
            return Ok(());
        }
        if crate::screen::sealed() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if !stopped_behind(terminal) {
            return Ok(());
        }
        for step in 0..STEPS {
            let front = group_in_front(terminal);
            if asked() != before || is_own(front) || (front < 0 && step >= STEPS_UNTOLD) {
                break;
            }
            pause();
        }
    }
}

/// The group in front on `terminal`: negative where the system does not say, as under the filter
/// of an isolated program. Safe in a handler.
pub(super) fn group_in_front(terminal: RawFd) -> libc::pid_t {
    // SAFETY: takes a descriptor and answers with a number.
    unsafe { libc::tcgetpgrp(terminal) }
}

/// Whether this process's group is known to be in front on `terminal`. Safe in a handler.
fn in_front(terminal: RawFd) -> bool {
    is_own(group_in_front(terminal))
}

/// Whether `group` is this process's own. Safe in a handler.
fn is_own(group: libc::pid_t) -> bool {
    // SAFETY: getpgrp only answers.
    group == unsafe { libc::getpgrp() }
}

/// Whether SIGTTOU, which a change from behind brings, is neither ignored nor blocked on this
/// thread: the change goes through where it is.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn stops_at_a_change() -> bool {
    // SAFETY: a zeroed sigaction and set are valid to write into; both calls write them and
    // change nothing, given no new value; sigismember reads the set.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigaction(libc::SIGTTOU, std::ptr::null(), &raw mut action) == 0
            && action.sa_sigaction != libc::SIG_IGN
            && libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &raw mut mask) == 0
            && libc::sigismember(&raw const mask, libc::SIGTTOU) == 0
    }
}

/// Asks the system for a change of `terminal` that it checks as any other and that changes
/// nothing. Behind another group it stops this program and the rest of its group: whether it did,
/// once the program is continued.
///
/// Linux makes a call that a stop cut short again by itself as soon as the program is continued,
/// which would stop it again before a handler on another thread is done. For this one call a
/// handler that does nothing takes the signal: the call then ends, the system having stopped the
/// others of the group, which an isolated program could not signal itself, and this process stops
/// by the signal of its own that follows.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn stopped_behind(terminal: RawFd) -> bool {
    use std::sync::{Mutex, PoisonError};

    extern "C" fn nothing(_: libc::c_int) {}
    /// One at a time: two at once could each put back the other's handler.
    static TURN: Mutex<()> = Mutex::new(());

    if !stops_at_a_change() {
        return false;
    }
    let behind = {
        let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: zeroed sigactions are valid; the calls fill the mask, read one and write the
        // other, both living for them. The settings lie where no program has memory, so that the
        // ioctl, once the check let it through, reads none and is refused.
        unsafe {
            let mut take: libc::sigaction = std::mem::zeroed();
            take.sa_sigaction = nothing as extern "C" fn(libc::c_int) as libc::sighandler_t;
            libc::sigemptyset(&raw mut take.sa_mask);
            let mut before: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGTTOU, &raw const take, &raw mut before) != 0 {
                return false;
            }
            let nowhere = std::ptr::without_provenance::<libc::termios>(usize::MAX);
            let refused = libc::ioctl(terminal, libc::TCSETS, nowhere) != 0;
            let error = io::Error::last_os_error();
            libc::sigaction(libc::SIGTTOU, &raw const before, std::ptr::null_mut());
            refused && error.kind() == io::ErrorKind::Interrupted
        }
    };
    if behind {
        // SAFETY: raise takes a signal number, and comes back once the program is continued.
        unsafe { libc::raise(libc::SIGTTOU) };
    }
    behind
}

/// As above: Apple's systems end a call that a stop cut short, once the program is continued. A
/// signal that came with the SIGCONT may still wait for the library's own thread, which takes it.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn stopped_behind(terminal: RawFd) -> bool {
    // SAFETY: tcsetpgrp takes integers; no group has this number, so that it changes nothing.
    let refused = unsafe { libc::tcsetpgrp(terminal, -1) } != 0;
    let behind = refused && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted;
    if behind {
        super::signals::take_what_waits();
    }
    behind
}

/// Runs `work`, which puts `terminal` back as a handler asked, and stops nowhere: SIGTTOU waits
/// meanwhile, as an isolated program is not told that it lies behind. `None`, and nothing done,
/// where another group is known to have come to the front since this program switched the terminal,
/// with the group `then` in front: the terminal has that one's own settings. A program that
/// switched it from behind, as one that ignores SIGTTOU can, still finds its own there. The signals
/// of the calling thread tell nothing of it, as a program's handler may run with all of them
/// blocked. Safe in a handler.
pub(super) fn unless_behind<T>(
    terminal: RawFd,
    then: libc::pid_t,
    work: impl FnOnce() -> T,
) -> Option<T> {
    let now = group_in_front(terminal);
    if now >= 0 && now != then && !in_front(terminal) {
        return None;
    }
    let _unstopped = SignalsBlocked::output_stop();
    Some(work())
}

/// How often this process was asked to put its terminal back for good so far.
pub(super) fn asked() -> usize {
    ASKED.load(Ordering::SeqCst)
}

/// Whether a write to `terminal` from behind another group stops a program (`stty tostop`), and
/// this process is not known to be in front.
pub(super) fn stops_writes(terminal: RawFd) -> bool {
    // SAFETY: a zeroed termios is valid to write into, and lives for the call.
    let stops = unsafe {
        let mut now: libc::termios = std::mem::zeroed();
        libc::tcgetattr(terminal, &raw mut now) == 0 && now.c_lflag & libc::TOSTOP != 0
    };
    stops && !in_front(terminal)
}
