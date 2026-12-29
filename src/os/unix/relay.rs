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

/// The generation of the command that takes the signals now, taken before `record` runs, which is
/// told whether there is one: a signal the program saw recorded and forgot, before it started
/// another command, then reaches only the command it came for. Safe in a handler.
pub(super) fn taken_then(record: impl FnOnce(bool)) -> u32 {
    TAKING.fetch_add(1, Ordering::SeqCst);
    let generation = GENERATION.load(Ordering::SeqCst);
    record(generation != 0);
    TAKING.fetch_sub(1, Ordering::SeqCst);
    generation
}

/// Withdraws the generation, as in a child of `fork` that a test makes, which has no relay.
#[cfg(test)]
pub(super) fn withdraw() {
    GENERATION.store(0, Ordering::SeqCst);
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
/// kernel gives none or will not send through it, its number, which stays its own while this
/// process leaves it unreaped. A signal the kernel refuses later is not sent another way: it is
/// noted, for [`crate::CommandEnd::signal_refused`].
enum Target {
    Pidfd(OwnedFd),
    Number(libc::pid_t),
}

impl Target {
    fn send(&self, number: libc::c_int) -> io::Result<()> {
        #[cfg(test)]
        super::signals::tests::sending(number);
        match self {
            Self::Pidfd(fd) => send_through(fd, number),
            // SAFETY: kill takes integers.
            Self::Number(id) => match unsafe { libc::kill(*id, number) } {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            },
        }
    }
}

/// Sends `number` to the process of the pidfd `fd`; 0 sends nothing and only asks whether the
/// kernel would.
fn send_through(fd: &OwnedFd, number: libc::c_int) -> io::Result<()> {
    // SAFETY: pidfd_send_signal takes a descriptor, a number, no siginfo and no flags.
    let sent = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            number,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if sent == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The thread that passes the signals on to the command, while one runs.
struct Relay {
    done: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<()>,
}

static RELAY: Mutex<Option<Relay>> = Mutex::new(None);

/// The target of the command `id`, this process's child, just started: its pidfd, checked to be
/// that child, or its number where the kernel has no pidfd_open (before Linux 5.3), or a filter or
/// a security module refuses it or pidfd_send_signal (`ENOSYS`, `EPERM`, `EACCES`). Any other
/// failure is an error: no relay is promised.
fn target_of(id: libc::pid_t) -> io::Result<Target> {
    // SAFETY: pidfd_open takes a number and flags; a descriptor returned is owned below.
    let opened = unsafe { libc::syscall(libc::SYS_pidfd_open, id, 0) };
    if opened < 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENOSYS | libc::EPERM | libc::EACCES) => Ok(Target::Number(id)),
            _ => Err(error),
        };
    }
    let raw =
        libc::c_int::try_from(opened).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    // SAFETY: a descriptor the call just opened, which nothing else owns; then above the
    // standard streams, so that one the caller closed stays closed.
    let fd = super::above_streams(unsafe { OwnedFd::from_raw_fd(raw) })?;
    let raw = fd.as_raw_fd();
    // SAFETY: a zeroed siginfo_t is valid to write into; WNOWAIT and WNOHANG reap and wait for
    // nothing.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let flags = libc::WEXITED | libc::WSTOPPED | libc::WNOHANG | libc::WNOWAIT;
    let id_t =
        libc::id_t::try_from(raw).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    // SAFETY: waitid takes integers and the struct above.
    if unsafe { libc::waitid(libc::P_PIDFD, id_t, &raw mut info, flags) } != 0 {
        let error = io::Error::last_os_error();
        // Before Linux 5.4 waitid takes no pidfd: the child just started is this process's own.
        if error.raw_os_error() != Some(libc::EINVAL) {
            return Err(error);
        }
    }
    // A filter may pass pidfd_open and refuse pidfd_send_signal, and a security module judge no
    // signal apart from the others: asked first with no signal, a refusal takes the number, as a
    // refused pidfd_open does.
    match send_through(&fd, 0) {
        Ok(()) => Ok(Target::Pidfd(fd)),
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::ENOSYS | libc::EPERM | libc::EACCES)
            ) =>
        {
            Ok(Target::Number(id))
        }
        Err(error) => Err(error),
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
    let before = block_stop_signals()?;
    let spawned = std::thread::Builder::new()
        .name("command-signals".to_owned())
        .spawn(move || {
            loop {
                let seen = PASSED.load(Ordering::SeqCst);
                // Read before the marks are taken: the pass that ends takes every mark made
                // before the end was asked.
                let ending = finished.load(Ordering::SeqCst);
                let bits = MARKED
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |word| {
                        (word >> 8 == generation).then_some(word & !0xFF)
                    })
                    .map_or(0, |word| word & 0xFF);
                for (index, &number) in PASSED_ON.iter().enumerate() {
                    if bits & (1 << index) != 0
                        && let Err(error) = target.send(number)
                    {
                        super::signals::note_refused(error.raw_os_error());
                    }
                }
                if ending {
                    return;
                }
                futex_wait(&PASSED, seen);
            }
        });
    // The caller's mask back; where it cannot be, the thread is stopped and no relay promised, and
    // the caller's stop signals stay blocked: pthread_sigmask gives no other way back.
    let thread = match (spawned, set_mask(&before)) {
        (Ok(thread), Ok(())) => thread,
        (Ok(thread), Err(error)) => {
            done.store(true, Ordering::SeqCst);
            PASSED.fetch_add(1, Ordering::SeqCst);
            futex_wake(&PASSED);
            let _ = thread.join();
            return Err(error);
        }
        (Err(error), _) => return Err(error),
    };
    GENERATION.store(generation, Ordering::SeqCst);
    // A handler that took no generation has recorded its signal once none is taking: the caller
    // then finds it recorded and passes it on.
    wait_for_the_taking();
    *RELAY.lock().unwrap_or_else(PoisonError::into_inner) = Some(Relay { done, thread });
    Ok(())
}

/// Waits until no handler is between taking the generation and recording its signal.
fn wait_for_the_taking() {
    while TAKING.load(Ordering::SeqCst) != 0 {
        #[cfg(test)]
        tests::WAITED.fetch_add(1, Ordering::SeqCst);
        std::thread::yield_now();
    }
}

/// Stops passing the signals on, and waits for the thread to end: the command may be reaped then,
/// as nothing sends to it any longer.
pub(super) fn stop() {
    GENERATION.store(0, Ordering::SeqCst);
    // A handler that took the generation before has recorded its signal once none is taking:
    // the program finds it recorded once the command has ended, before it starts another.
    wait_for_the_taking();
    // The thread's last pass sends what is marked, or notes its refusal, before the end returns;
    // what a handler marks after it reaches no command.
    let relay = RELAY.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(relay) = relay {
        relay.done.store(true, Ordering::SeqCst);
        PASSED.fetch_add(1, Ordering::SeqCst);
        futex_wake(&PASSED);
        let _ = relay.thread.join();
    }
    MARKED.store(0, Ordering::SeqCst);
}

/// Blocks the stop signals and SIGABRT on the calling thread: the mask it had before.
fn block_stop_signals() -> io::Result<libc::sigset_t> {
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
        mask_answer(libc::pthread_sigmask(
            libc::SIG_BLOCK,
            &raw const stops,
            &raw mut before,
        ))?;
        Ok(before)
    }
}

/// Gives the calling thread the mask `mask` again.
fn set_mask(mask: &libc::sigset_t) -> io::Result<()> {
    // SAFETY: pthread_sigmask reads the set, which lives for the call.
    mask_answer(unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, mask, std::ptr::null_mut()) })
}

/// What pthread_sigmask answered: 0, or the error's number itself.
fn mask_answer(answer: libc::c_int) -> io::Result<()> {
    match answer {
        0 => Ok(()),
        error => Err(io::Error::from_raw_os_error(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// How often a wait for the handlers has found one taking the generation.
    pub(super) static WAITED: AtomicU32 = AtomicU32::new(0);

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

    /// Runs `call` on another thread while a handler is between taking the generation and recording
    /// its signal: whether it came to the wait for it within `limit`, seen there round after
    /// round, and what it gave, once the handler was through.
    fn while_a_handler_records<T: Send>(
        limit: Duration,
        call: impl FnOnce() -> T + Send,
    ) -> (bool, T) {
        /// The handler is through when this is dropped, on a panic too.
        struct Recording;
        impl Drop for Recording {
            fn drop(&mut self) {
                TAKING.fetch_sub(1, Ordering::SeqCst);
            }
        }
        std::thread::scope(|scope| {
            TAKING.fetch_add(1, Ordering::SeqCst);
            let recording = Recording;
            let before = WAITED.load(Ordering::SeqCst);
            let calling = scope.spawn(call);
            let late = Instant::now() + limit;
            let rounds = || WAITED.load(Ordering::SeqCst).wrapping_sub(before);
            while rounds() < 3 && !calling.is_finished() && Instant::now() < late {
                std::thread::yield_now();
            }
            let waits = rounds() >= 3 && !calling.is_finished();
            drop(recording);
            (waits, calling.join().unwrap())
        })
    }

    /// The start and the end of a command wait for a handler that took the generation, or found
    /// none, and has not yet recorded its signal, so that the program finds the signal recorded:
    /// after the start to pass it on, after the end before it starts another command.
    #[test]
    fn the_start_and_the_end_of_a_command_wait_for_a_handler_recording() {
        let _turn = crate::os::unix::relay_turn();
        let long = crate::patience::COMING;
        let mut command = crate::os::unix::waiting_command(crate::patience::ALARM.into())
            .spawn()
            .unwrap();
        let id = libc::pid_t::try_from(command.id()).unwrap();
        let (start_waits, started) = while_a_handler_records(long, || start(id));
        let taken = taking();
        let (end_waits, ()) = while_a_handler_records(long, stop);
        command.kill().unwrap();
        command.wait().unwrap();
        started.unwrap();
        assert!(taken && !taking());
        assert!(start_waits, "the start did not wait for the handler");
        assert!(end_waits, "the end did not wait for the handler");
    }

    /// An end that has not begun, its thread held up, is not taken for one that waits: the check
    /// above says so within its limit.
    #[test]
    fn an_end_that_has_not_begun_is_not_seen_to_wait() {
        let _turn = crate::os::unix::relay_turn();
        let begun = Instant::now();
        let (waits, ()) = while_a_handler_records(Duration::from_millis(100), || {
            // Held up for as long as the check looks.
            while TAKING.load(Ordering::SeqCst) != 0 {
                std::thread::sleep(Duration::from_millis(1));
            }
            stop();
        });
        assert!(!waits, "an end not begun was seen to wait");
        assert!(begun.elapsed() < crate::patience::COMING);
    }

    /// Why no pidfd of the child `id` takes a signal here, asked apart from the relay, which would
    /// else decide by itself whether it is checked; `None` where one does.
    fn no_pidfd_takes_signals(id: libc::pid_t) -> Option<io::Error> {
        // SAFETY: the calls take numbers and a null pointer and send no signal; the descriptor that
        // the first one opened is owned here alone.
        unsafe {
            let opened = libc::syscall(libc::SYS_pidfd_open, id, 0);
            if opened < 0 {
                return Some(io::Error::last_os_error());
            }
            let pidfd = OwnedFd::from_raw_fd(libc::c_int::try_from(opened).unwrap());
            let none = std::ptr::null::<libc::siginfo_t>();
            let asked = libc::syscall(libc::SYS_pidfd_send_signal, pidfd.as_raw_fd(), 0, none, 0);
            (asked != 0).then(io::Error::last_os_error)
        }
    }

    /// Where a filter passes pidfd_open and refuses pidfd_send_signal, the command's number takes
    /// its signals; with no such filter its pidfd does. A signal the kernel refuses is an error,
    /// which the relay notes for the command's end.
    #[test]
    fn a_refused_pidfd_send_signal_sends_by_the_number() {
        let mut command = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let id = libc::pid_t::try_from(command.id()).unwrap();
        let by_pidfd = matches!(target_of(id).unwrap(), Target::Pidfd(_));
        let lacking = no_pidfd_takes_signals(id);
        if !by_pidfd || lacking.is_some() {
            command.kill().unwrap();
            command.wait().unwrap();
            let why = lacking.expect("a pidfd takes signals, and the relay uses the number");
            assert!(
                !by_pidfd,
                "the relay uses a pidfd that takes no signal: {why}"
            );
            assert!(
                matches!(
                    why.raw_os_error(),
                    Some(libc::ENOSYS | libc::EPERM | libc::EACCES)
                ),
                "{why}"
            );
            return crate::os::not_checked(&format!("a relay by pidfd: {why}"));
        }
        let filtered = std::thread::spawn(move || {
            refuse(&[libc::SYS_pidfd_send_signal]);
            target_of(id).unwrap()
        })
        .join()
        .unwrap();
        assert!(matches!(filtered, Target::Number(number) if number == id));
        // SIGKILL, which no disposition the command inherits can turn away.
        filtered.send(libc::SIGKILL).unwrap();
        let ended = command.wait().unwrap();
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&ended),
            Some(libc::SIGKILL)
        );
        let mut command = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let id = libc::pid_t::try_from(command.id()).unwrap();
        let refused = std::thread::spawn(move || {
            refuse(&[libc::SYS_pidfd_send_signal, libc::SYS_kill]);
            Target::Number(id).send(libc::SIGCONT)
        })
        .join()
        .unwrap();
        command.kill().unwrap();
        command.wait().unwrap();
        assert_eq!(refused.unwrap_err().raw_os_error(), Some(libc::EPERM));
    }

    /// Refuses `calls` with EPERM on the calling thread alone, and on the threads it starts after.
    fn refuse(calls: &[libc::c_long]) {
        let step = |code, jf, k| libc::sock_filter { code, jt: 0, jf, k };
        // Load the call's number; refuse those named, allow the rest.
        let mut program = vec![step(0x20, 0, 0)];
        for &call in calls {
            program.push(step(0x15, 1, u32::try_from(call).unwrap()));
            program.push(step(
                0x06,
                0,
                libc::SECCOMP_RET_ERRNO | libc::EPERM.cast_unsigned(),
            ));
        }
        program.push(step(0x06, 0, libc::SECCOMP_RET_ALLOW));
        let filter = libc::sock_fprog {
            len: u16::try_from(program.len()).unwrap(),
            filter: program.as_mut_ptr(),
        };
        let none: libc::c_ulong = 0;
        // SAFETY: prctl takes words and the program, which lives for the call; without TSYNC the
        // filter binds this thread alone.
        unsafe {
            assert_eq!(
                libc::prctl(
                    libc::PR_SET_NO_NEW_PRIVS,
                    1 as libc::c_ulong,
                    none,
                    none,
                    none
                ),
                0
            );
            assert_eq!(
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                    &raw const filter
                ),
                0
            );
        }
    }
}
