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

/// Wakes the thread of `on_stop_signal` to look again, once its work is in place.
pub(super) fn kick() {
    WOKEN.fetch_add(1, Ordering::SeqCst);
    futex_wake(&WOKEN);
}

/// The loop of the thread of `on_stop_signal`: once `ready` gives the work, it runs once for each
/// signal counted, those that came together by their index, and then the thread waits for more.
/// No count is taken before the work is there.
pub(super) fn run_woken(
    ready: impl Fn() -> Option<&'static (dyn Fn(StopSignal) + Send + Sync)>,
) -> ! {
    loop {
        let seen = WOKEN.load(Ordering::SeqCst);
        let Some(work) = ready() else {
            futex_wait(&WOKEN, seen);
            continue;
        };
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

/// The generation of the command that takes the signals now, 0 for none; the last one given; the
/// signals marked, the generation they are meant for in the high 24 bits and the signals as bits
/// of [`PASSED_ON`] in the low 8, in one word, which every target has atomics of, so that a mark
/// meant for one command never reaches a later one; and the word the command's thread waits on.
static GENERATION: AtomicU32 = AtomicU32::new(0);
static GENERATIONS: AtomicU32 = AtomicU32::new(0);
static MARKED: AtomicU32 = AtomicU32::new(0);

/// The signals a command is passed, by their bit in [`MARKED`]: SIGCONT last, after those it
/// follows.
const PASSED_ON: [libc::c_int; 5] = [
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGCONT,
];

/// The generations, 24 bits each, never 0.
const GENERATION_MASK: u32 = 0x00FF_FFFF;
static PASSED: AtomicU32 = AtomicU32::new(0);
/// Handlers between taking the generation and recording their signal: a command's start waits
/// until none is, before it looks for a signal recorded.
static TAKING: AtomicU32 = AtomicU32::new(0);

/// The generation of the command that takes the signals now, taken before `record` runs: a
/// signal the program saw recorded and forgot, before it started another command, then reaches
/// only the command it came for. Safe in a handler.
pub(super) fn taken_then(record: impl FnOnce()) -> u32 {
    TAKING.fetch_add(1, Ordering::SeqCst);
    let generation = GENERATION.load(Ordering::SeqCst);
    record();
    TAKING.fetch_sub(1, Ordering::SeqCst);
    generation
}

/// Whether a command takes the signals now.
pub(super) fn taking() -> bool {
    GENERATION.load(Ordering::SeqCst) != 0
}

/// Marks `number` for the command of `generation`, followed by SIGCONT, and wakes the thread that
/// passes them on: whether that command still takes them. Safe in a handler.
pub(super) fn pass_on_to(generation: u32, number: libc::c_int) -> bool {
    if generation == 0 {
        return false;
    }
    let marked = mark(generation, number) && mark(generation, libc::SIGCONT);
    PASSED.fetch_add(1, Ordering::SeqCst);
    futex_wake(&PASSED);
    marked
}

/// Marks SIGCONT alone for the command and wakes the thread that passes it on.
pub(super) fn continue_command() {
    let generation = GENERATION.load(Ordering::SeqCst);
    if generation != 0 && mark(generation, libc::SIGCONT) {
        PASSED.fetch_add(1, Ordering::SeqCst);
        futex_wake(&PASSED);
    }
}

/// Marks `number` for the command of `generation`: whether that command still takes the signals.
fn mark(generation: u32, number: libc::c_int) -> bool {
    let Some(index) = PASSED_ON.iter().position(|&passed| passed == number) else {
        return false;
    };
    let bit = 1_u32 << index;
    MARKED
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |word| {
            (word >> 8 == generation).then_some(word | bit)
        })
        .is_ok()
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

/// The generation after `last`: never 0, which stands for none, nor `last`, also where the 24
/// bits run over.
fn generation_after(last: u32) -> u32 {
    last % GENERATION_MASK + 1
}

/// Starts passing the signals on to the command `id`, through a thread of this process that holds
/// its target; an error where none can be held for it.
pub(super) fn start(id: libc::pid_t) -> io::Result<()> {
    let target = target_of(id)?;
    let done = Arc::new(AtomicBool::new(false));
    let finished = Arc::clone(&done);
    // A new generation, whose marks alone this command's thread takes.
    let last = GENERATIONS
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |last| {
            Some(generation_after(last))
        })
        .unwrap_or_else(|last| last);
    let generation = generation_after(last);
    MARKED.store(generation << 8, Ordering::SeqCst);
    // The thread takes the mask of this one, the stop signals and SIGABRT blocked from its start:
    // a handler that waits for the command never takes its place.
    let before = block_stop_signals();
    let spawned = std::thread::Builder::new()
        .name("command-signals".to_owned())
        .spawn(move || {
            loop {
                let seen = PASSED.load(Ordering::SeqCst);
                let bits = MARKED
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |word| {
                        (word >> 8 == generation).then_some(word & !0xFF)
                    })
                    .map_or(0, |word| word & 0xFF);
                for (index, &number) in PASSED_ON.iter().enumerate() {
                    if bits & (1 << index) != 0 {
                        target.send(number);
                    }
                }
                if finished.load(Ordering::SeqCst) {
                    return;
                }
                futex_wait(&PASSED, seen);
            }
        });
    set_mask(&before);
    let thread = spawned?;
    GENERATION.store(generation, Ordering::SeqCst);
    // A handler that took the generation before has recorded its signal once none is taking:
    // the caller then finds it recorded and passes it on.
    while TAKING.load(Ordering::SeqCst) != 0 {
        std::thread::yield_now();
    }
    *RELAY.lock().unwrap_or_else(PoisonError::into_inner) = Some(Relay { done, thread });
    Ok(())
}

/// Stops passing the signals on, and waits for the thread to end: the command may be reaped then,
/// as nothing sends to it any longer.
pub(super) fn stop() {
    GENERATION.store(0, Ordering::SeqCst);
    MARKED.store(0, Ordering::SeqCst);
    // A handler that took the generation before has recorded its signal once none is taking:
    // the program finds it recorded once the command has ended, before it starts another.
    while TAKING.load(Ordering::SeqCst) != 0 {
        std::thread::yield_now();
    }
    let relay = RELAY.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(relay) = relay {
        relay.done.store(true, Ordering::SeqCst);
        PASSED.fetch_add(1, Ordering::SeqCst);
        futex_wake(&PASSED);
        let _ = relay.thread.join();
    }
}

/// Blocks the stop signals and SIGABRT on the calling thread: the mask it had before.
fn block_stop_signals() -> libc::sigset_t {
    // SAFETY: all-zero sets are valid; sigemptyset and sigaddset write the first and
    // pthread_sigmask reads it and writes the second, which live for the calls.
    unsafe {
        let mut before: libc::sigset_t = std::mem::zeroed();
        let mut stops: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut stops);
        for number in [
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGTSTP,
            libc::SIGABRT,
        ] {
            libc::sigaddset(&raw mut stops, number);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &raw const stops, &raw mut before);
        before
    }
}

/// Gives the calling thread the mask `mask` again.
fn set_mask(mask: &libc::sigset_t) {
    // SAFETY: pthread_sigmask reads the set, which lives for the call.
    unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, mask, std::ptr::null_mut()) };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two commands one after the other never share a generation, nor take 0, where the 24 bits
    /// run over too.
    #[test]
    fn a_generation_differs_from_the_one_before() {
        for last in [0, 1, 2, GENERATION_MASK - 1, GENERATION_MASK] {
            let next = generation_after(last);
            assert!(
                next != 0 && next != last && next <= GENERATION_MASK,
                "{last}: {next}"
            );
        }
        assert_eq!(generation_after(GENERATION_MASK), 1);
    }

    /// The end of a command waits for a handler that took the generation and has not yet
    /// recorded its signal, so that the program finds the signal once the command has ended.
    #[test]
    fn the_end_of_a_command_waits_for_a_handler_recording() {
        TAKING.fetch_add(1, Ordering::SeqCst);
        let stopping = std::thread::spawn(stop);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(
            !stopping.is_finished(),
            "the end did not wait for the handler"
        );
        TAKING.fetch_sub(1, Ordering::SeqCst);
        stopping.join().unwrap();
        assert!(!taking());
    }
}
