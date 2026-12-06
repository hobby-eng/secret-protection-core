//! On Linux and Android a handler touches no descriptor to pass a stop signal on or to wake the
//! thread of `on_stop_signal`: a handler may run on a thread whose descriptor table is its own,
//! where a number names another file or none. It marks what came in atomics and wakes, through a
//! futex, a thread of this process that holds the descriptors itself.
#![allow(
    unsafe_code,
    reason = "futex, pidfd_open, pidfd_send_signal, waitid and kill are foreign functions"
)]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::signals::StopSignal;

/// Waits while `word` is `seen`, or until a wake; a signal may end the wait early.
fn futex_wait(word: &AtomicU32, seen: u32) {
    // SAFETY: FUTEX_WAIT on a word of this process, with no timeout; it returns at once where
    // the word is no longer `seen`.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            word.as_ptr(),
            libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG,
            seen,
            std::ptr::null::<libc::timespec>(),
        )
    };
}

/// Wakes every thread waiting on `word`. Safe in a handler.
fn futex_wake(word: &AtomicU32) {
    // SAFETY: FUTEX_WAKE on a word of this process; it touches no memory but the word's queue.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            word.as_ptr(),
            libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG,
            libc::c_int::MAX,
        )
    };
}

/// The signals that came for the thread of `on_stop_signal`, counted by their index, and the word
/// it waits on.
static COUNTS: [AtomicU32; 5] = [const { AtomicU32::new(0) }; 5];
static WOKEN: AtomicU32 = AtomicU32::new(0);

/// Counts `signal` for the thread of `on_stop_signal` and wakes it. Safe in a handler.
pub(super) fn wake(signal: StopSignal) {
    if let Some(count) = COUNTS.get(usize::from(signal.index())) {
        count.fetch_add(1, Ordering::SeqCst);
        WOKEN.fetch_add(1, Ordering::SeqCst);
        futex_wake(&WOKEN);
    }
}

/// Forgets the signals counted before a thread of `on_stop_signal` takes them.
pub(super) fn forget_woken() {
    for count in &COUNTS {
        count.store(0, Ordering::SeqCst);
    }
}

/// The loop of the thread of `on_stop_signal`: `work` runs once for each signal counted, those
/// that came together by their index, and then the thread waits for more.
pub(super) fn run_woken(work: &(dyn Fn(StopSignal) + Send + Sync)) -> ! {
    loop {
        let seen = WOKEN.load(Ordering::SeqCst);
        for (index, count) in COUNTS.iter().enumerate() {
            let came = count.swap(0, Ordering::SeqCst);
            let signal = u8::try_from(index).ok().and_then(StopSignal::of_index);
            if let Some(signal) = signal {
                for _ in 0..came {
                    work(signal);
                }
            }
        }
        futex_wait(&WOKEN, seen);
    }
}

/// Whether a command takes the signals now, the numbers to pass on to it as bits, and the word its
/// thread waits on.
static ON: AtomicBool = AtomicBool::new(false);
static BITS: AtomicU32 = AtomicU32::new(0);
static PASSED: AtomicU32 = AtomicU32::new(0);

/// Marks `number` for the command, followed by SIGCONT, and wakes the thread that passes them on:
/// whether a command takes them. Safe in a handler.
pub(super) fn pass_on(number: libc::c_int) -> bool {
    if !ON.load(Ordering::SeqCst) {
        return false;
    }
    mark(number);
    mark(libc::SIGCONT);
    PASSED.fetch_add(1, Ordering::SeqCst);
    futex_wake(&PASSED);
    true
}

/// Marks SIGCONT alone for the command and wakes the thread that passes it on.
pub(super) fn continue_command() {
    if ON.load(Ordering::SeqCst) {
        mark(libc::SIGCONT);
        PASSED.fetch_add(1, Ordering::SeqCst);
        futex_wake(&PASSED);
    }
}

fn mark(number: libc::c_int) {
    if let Some(bit) = u32::try_from(number)
        .ok()
        .and_then(|n| 1_u32.checked_shl(n))
    {
        BITS.fetch_or(bit, Ordering::SeqCst);
    }
}

/// What the signals go to: the command's pidfd, which names the process itself, or, where the
/// kernel gives none, its number, which stays its own while this process leaves it unreaped.
enum Target {
    Pidfd(OwnedFd),
    Number(libc::pid_t),
}

impl Target {
    fn send(&self, number: libc::c_int) {
        match self {
            // SAFETY: pidfd_send_signal takes a descriptor, a number, no siginfo and no flags.
            Self::Pidfd(fd) => unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    number,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                );
            },
            // SAFETY: kill takes integers.
            Self::Number(id) => unsafe {
                libc::kill(*id, number);
            },
        }
    }
}

/// The thread that passes the signals on to the command, while one runs.
struct Relay {
    done: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

static RELAY: Mutex<Option<Relay>> = Mutex::new(None);

/// The target of the command `id`, this process's child, just started: its pidfd, checked to be
/// that child, or its number where the kernel has no pidfd_open (before Linux 5.3) or a filter
/// refuses it (`ENOSYS`, `EPERM`). Any other failure is an error: no relay is promised.
fn target_of(id: libc::pid_t) -> io::Result<Target> {
    // SAFETY: pidfd_open takes a number and flags; a descriptor returned is owned below.
    let opened = unsafe { libc::syscall(libc::SYS_pidfd_open, id, 0) };
    if opened < 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENOSYS | libc::EPERM) => Ok(Target::Number(id)),
            _ => Err(error),
        };
    }
    let raw =
        libc::c_int::try_from(opened).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    // SAFETY: a descriptor the call just opened, which nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: a zeroed siginfo_t is valid to write into; WNOWAIT and WNOHANG reap and wait for
    // nothing.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let flags = libc::WEXITED | libc::WSTOPPED | libc::WNOHANG | libc::WNOWAIT;
    let id_t =
        libc::id_t::try_from(raw).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    // SAFETY: waitid takes integers and the struct above.
    if unsafe { libc::waitid(libc::P_PIDFD, id_t, &raw mut info, flags) } == 0 {
        return Ok(Target::Pidfd(fd));
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        // Before Linux 5.4 waitid takes no pidfd: the child just started is this process's own.
        Some(libc::EINVAL) => Ok(Target::Pidfd(fd)),
        _ => Err(error),
    }
}

/// Starts passing the signals on to the command `id`, through a thread of this process that holds
/// its target; an error where none can be held for it.
pub(super) fn start(id: libc::pid_t) -> io::Result<()> {
    let target = target_of(id)?;
    let done = Arc::new(AtomicBool::new(false));
    let finished = Arc::clone(&done);
    BITS.store(0, Ordering::SeqCst);
    let thread = std::thread::Builder::new()
        .name("command-signals".to_owned())
        .spawn(move || {
            loop {
                let seen = PASSED.load(Ordering::SeqCst);
                let bits = BITS.swap(0, Ordering::SeqCst);
                // SIGCONT last, after the signals it follows.
                for number in (1..32).filter(|&n| n != libc::SIGCONT) {
                    if bits & (1_u32 << number) != 0 {
                        target.send(number);
                    }
                }
                if bits & (1_u32 << libc::SIGCONT) != 0 {
                    target.send(libc::SIGCONT);
                }
                if finished.load(Ordering::SeqCst) {
                    return;
                }
                futex_wait(&PASSED, seen);
            }
        })?;
    ON.store(true, Ordering::SeqCst);
    *RELAY.lock().unwrap_or_else(PoisonError::into_inner) = Some(Relay { done, thread });
    Ok(())
}

/// Stops passing the signals on, and waits for the thread to end: the command may be reaped then,
/// as nothing sends to it any longer.
pub(super) fn stop() {
    ON.store(false, Ordering::SeqCst);
    let relay = RELAY.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(relay) = relay {
        relay.done.store(true, Ordering::SeqCst);
        PASSED.fetch_add(1, Ordering::SeqCst);
        futex_wake(&PASSED);
        let _ = relay.thread.join();
    }
}
