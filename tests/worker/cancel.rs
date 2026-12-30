//! Calls that a cancel can end: by a flag the program sets, by a Ctrl+C a reading recorded, and on
//! Unix by a real SIGINT that the program's handlers take.
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use secret_protection_core::{CallEnd, Options, Worker};

#[cfg(unix)]
use super::ROLE;
use super::patience::{COMING, Event, so_far, unpaused};
#[cfg(windows)]
use super::{snapshot::threads_of, windows};

/// How long a call may go on after its cancel at most: the look for the cancel, 20 ms, the end
/// grace of one second, a termination and as long again, and room for a loaded runner; far under
/// the time the slow request takes.
const CANCELLED_WITHIN: Duration = Duration::from_millis(2900);

/// A request that the worker works on until it is ended or, on Unix, let go, and word from the
/// worker that it has it, so that a cancel is known to come during the call, however late the machine
/// starts it or looks for the word.
pub(super) struct Slow {
    /// The worker has this named pipe open to read while it works on the request, until a byte
    /// comes.
    #[cfg(unix)]
    pipe: std::path::PathBuf,
    /// The worker.
    #[cfg(unix)]
    id: libc::id_t,
    /// The worker, which starts [`windows::MARKS`] threads then, and how many it had before.
    #[cfg(windows)]
    threads: (u32, usize),
}

impl Slow {
    pub(super) fn of(worker: &mut Worker) -> Self {
        #[cfg(any(unix, windows))]
        let id = worker.call(b"pid", 10).unwrap();
        #[cfg(any(unix, windows))]
        let id = id.as_str().unwrap().parse().unwrap();
        #[cfg(unix)]
        {
            let pipe = super::unix::named_pipe("slow");
            Self { pipe, id }
        }
        #[cfg(windows)]
        {
            let threads = (id, threads_of(id).len());
            Self { threads }
        }
        // Where no worker starts these checks are compiled and never run.
        #[cfg(not(any(unix, windows)))]
        {
            let _ = worker;
            Self {}
        }
    }

    pub(super) fn request(&self) -> Vec<u8> {
        #[cfg(unix)]
        let place = std::os::unix::ffi::OsStrExt::as_bytes(self.pipe.as_os_str());
        #[cfg(windows)]
        let place = b"threads".as_slice();
        #[cfg(not(any(unix, windows)))]
        let place = b"nothing".as_slice();
        [b"slow at ", place].concat()
    }

    /// The pipe opened to write without waiting, which answers `ENXIO` while nobody has it open to
    /// read.
    #[cfg(unix)]
    fn sign(&self) -> Option<std::fs::File> {
        let opened = std::os::unix::fs::OpenOptionsExt::custom_flags(
            std::fs::File::options().write(true),
            libc::O_NONBLOCK,
        )
        .open(&self.pipe);
        opened
            .map_err(|error| assert_eq!(error.raw_os_error(), Some(libc::ENXIO), "{error}"))
            .ok()
    }

    /// Whether the worker works on the request now.
    fn is_worked_on(&self) -> bool {
        #[cfg(unix)]
        return self.sign().is_some();
        // Windows ends some threads of its own meanwhile, far fewer than the marks.
        #[cfg(windows)]
        return threads_of(self.threads.0).len() >= self.threads.1 + windows::MARKS / 2;
        #[cfg(not(any(unix, windows)))]
        return false;
    }

    /// Waits until the worker works on the request, and tells when it was seen at it; `None` where
    /// the call has `ended` without that.
    fn begun(&self, ended: &AtomicBool) -> Option<Instant> {
        let late = Instant::now() + COMING;
        while !ended.load(Ordering::SeqCst) {
            if self.is_worked_on() {
                return Some(Instant::now());
            }
            assert!(Instant::now() < late, "the worker never had the request");
            std::thread::sleep(Duration::from_millis(5));
        }
        None
    }

    /// Lets the worker, which is given up, go on, and waits until it has ended.
    pub(super) fn over(self) {
        #[cfg(unix)]
        {
            let id = self.id;
            drop(self);
            super::gone(id);
        }
        #[cfg(windows)]
        windows::gone(self.threads.0);
    }
}

/// Lets the worker go on where it is still at the request, as one that was given up is where its
/// parent has nothing to end it through. One that has the request, but not the pipe yet, finds none
/// and ends.
#[cfg(unix)]
impl Drop for Slow {
    fn drop(&mut self) {
        if let Some(mut sign) = self.sign() {
            let _ = io::Write::write_all(&mut sign, b".");
        }
        let _ = std::fs::remove_file(&self.pipe);
    }
}

/// A call that [`at_work`] watched.
struct Watched {
    /// How it ended.
    end: io::Result<CallEnd>,
    /// How long the call took, as [`unpaused`] counts: `then` may go on after it.
    took: Duration,
    /// How much of that came once `then` was done.
    since: Duration,
    /// How long after its start at most the worker was seen at work on the request; `None` where
    /// the call ended without that.
    begun: Option<Duration>,
}

/// Has `call` ask `worker` what it is slow to answer, and does `then` once the worker works on it,
/// or once the call has ended without that.
fn at_work(
    worker: &mut Worker,
    call: impl FnOnce(&mut Worker, &[u8]) -> io::Result<CallEnd>,
    then: impl FnOnce() + Send,
) -> Watched {
    let slow = Slow::of(worker);
    let ended = AtomicBool::new(false);
    let done = Event::new();
    let (watched, _) = unpaused(|counted| {
        std::thread::scope(|scope| {
            let asked = Instant::now();
            let watch = scope.spawn(|| {
                let begun = slow.begun(&ended);
                then();
                done.came(counted);
                begun
            });
            let end = call(worker, &slow.request());
            let (took, since) = (so_far(counted), done.since(counted));
            ended.store(true, Ordering::SeqCst);
            let begun = watch.join().unwrap();
            let begun = begun.map(|begun| begun.duration_since(asked));
            Watched {
                end,
                took,
                since,
                begun,
            }
        })
    });
    if worker.given_up() {
        slow.over();
    }
    watched
}

/// As [`at_work`], for a `cancel` that must come while the worker works on the request, and how long
/// after it the call ended.
fn cancelled_at_work(
    worker: &mut Worker,
    call: impl FnOnce(&mut Worker, &[u8]) -> io::Result<CallEnd>,
    cancel: impl FnOnce() + Send,
) -> (io::Result<CallEnd>, Duration) {
    let watched = at_work(worker, call, cancel);
    let end = watched.end;
    assert!(
        watched.begun.is_some(),
        "the call ended before the cancel: {end:?}"
    );
    (end, watched.since)
}

/// Asks the worker how many requests it has had, this one counted.
const COUNT: &[u8] = b"requests so far";

/// A cancel before the request goes out sends nothing, as the worker's own count of its requests
/// tells, and keeps the worker; one that comes while the worker works ends the call at once and
/// gives the worker up; a call with an unset flag is answered as any other.
pub(super) fn a_cancelled_call_gives_the_worker_up() {
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    let flag = AtomicBool::new(false);
    let answered = worker.call_cancellable(b"abc", 10, &flag, None).unwrap();
    assert!(matches!(answered, CallEnd::Answered(ref answer) if answer.as_bytes() == b"cba"));
    assert_eq!(worker.call(COUNT, 10).unwrap().as_bytes(), b"2");
    flag.store(true, Ordering::SeqCst);
    let before = worker.call_cancellable(b"abc", 10, &flag, None).unwrap();
    assert!(matches!(before, CallEnd::Cancelled), "{before:?}");
    assert!(
        !worker.given_up(),
        "a cancel before the request keeps the worker"
    );
    assert_eq!(worker.call(COUNT, 10).unwrap().as_bytes(), b"3");
    flag.store(false, Ordering::SeqCst);
    let (during, took) = cancelled_at_work(
        &mut worker,
        |worker, slow| worker.call_cancellable(slow, 10, &flag, Some(COMING)),
        || flag.store(true, Ordering::SeqCst),
    );
    assert!(matches!(during, Ok(CallEnd::Cancelled)), "{during:?}");
    assert!(took < CANCELLED_WITHIN, "{took:?}");
    assert!(
        worker.given_up(),
        "a cancel during the call gives the worker up"
    );
    let after = worker.call(b"abc", 10).unwrap_err();
    assert_eq!(after.kind(), io::ErrorKind::BrokenPipe);
}

/// Where a deadline and a cancel both end a call, `TimedOut` comes first: a deadline that passes
/// before the flag turns true, and one already passed at the start, where a cancel would have kept
/// the worker. That the first one passes while the worker has the request is seen, or said not to
/// be: the deadline runs from the start of the call, and a machine under load may be late with it.
pub(super) fn a_deadline_comes_before_a_cancel() {
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    let flag = AtomicBool::new(false);
    const DEADLINE: Duration = Duration::from_millis(300);
    // A request answered at once is none that the worker was seen at.
    let answered = at_work(
        &mut worker,
        |worker, _| worker.call_cancellable(b"abc", 10, &flag, None),
        // Its watcher goes on for a while, which is no part of the call.
        || std::thread::sleep(Duration::from_secs(1)),
    );
    assert!(
        matches!(answered.end, Ok(CallEnd::Answered(_))),
        "{:?}",
        answered.end
    );
    assert_eq!(answered.begun, None);
    assert!(
        answered.took < Duration::from_secs(1),
        "{:?}",
        answered.took
    );
    let timed = at_work(
        &mut worker,
        |worker, slow| worker.call_cancellable(slow, 10, &flag, Some(DEADLINE)),
        || {
            // The call began before this, and its deadline with it.
            std::thread::sleep(DEADLINE);
            flag.store(true, Ordering::SeqCst);
        },
    );
    assert_eq!(
        timed.end.unwrap_err().kind(),
        io::ErrorKind::TimedOut,
        "the deadline came first"
    );
    if timed.begun.is_none_or(|begun| begun >= DEADLINE) {
        super::support::not_checked(
            "a deadline that passes while the worker has the request: it had it too late",
        );
    }
    let mut next = Worker::start(Options::new(), &[]).unwrap();
    let set = AtomicBool::new(true);
    let passed = next.call_cancellable(b"abc", 10, &set, Some(Duration::ZERO));
    assert_eq!(passed.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(
        next.given_up(),
        "a deadline gives the worker up, as a cancel there would not"
    );
    let after = next.call(b"abc", 10).unwrap_err();
    assert_eq!(after.kind(), io::ErrorKind::BrokenPipe);
}

/// A Ctrl+C that a reading recorded as a key cancels a call as the signal would, and once it is
/// forgotten the next worker's calls are answered.
pub(super) fn a_recorded_ctrl_c_cancels_a_call() {
    let unset = AtomicBool::new(false);
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    let (during, took) = cancelled_at_work(
        &mut worker,
        |worker, slow| worker.call_cancellable(slow, 10, &unset, None),
        secret_protection_core::record_cancel,
    );
    secret_protection_core::forget_cancel();
    assert!(matches!(during, Ok(CallEnd::Cancelled)), "{during:?}");
    assert!(took < CANCELLED_WITHIN, "{took:?}");
    let mut next = Worker::start(Options::new(), &[]).unwrap();
    let answered = next.call_cancellable(b"abc", 10, &unset, None).unwrap();
    assert!(matches!(answered, CallEnd::Answered(_)), "{answered:?}");
}

/// One Ctrl+C leaves a call that only a repeated one cancels as it is, also one that came before
/// it; the second ends it, and so does the flag alone.
pub(super) fn a_repeated_ctrl_c_cancels_a_call() {
    use secret_protection_core::{forget_cancel, record_cancel};
    let unset = AtomicBool::new(false);
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    record_cancel();
    let answered = worker
        .call_cancellable_by_repeat(b"abc", 10, &unset, None)
        .unwrap();
    assert!(matches!(answered, CallEnd::Answered(_)), "{answered:?}");
    let (during, took) = cancelled_at_work(
        &mut worker,
        |worker, slow| worker.call_cancellable_by_repeat(slow, 10, &unset, None),
        record_cancel,
    );
    assert!(matches!(during, Ok(CallEnd::Cancelled)), "{during:?}");
    assert!(took < CANCELLED_WITHIN, "{took:?}");
    assert!(worker.given_up());
    // Two there before the call cancel it at once: nothing is sent, and the worker stays.
    let mut next = Worker::start(Options::new(), &[]).unwrap();
    let before = next.call_cancellable_by_repeat(b"abc", 10, &unset, None);
    assert!(matches!(before, Ok(CallEnd::Cancelled)), "{before:?}");
    forget_cancel();
    assert!(!next.given_up());
    let set = AtomicBool::new(true);
    let flagged = next.call_cancellable_by_repeat(b"abc", 10, &set, None);
    assert!(matches!(flagged, Ok(CallEnd::Cancelled)), "{flagged:?}");
    // The first request that this worker has.
    let answered = next
        .call_cancellable_by_repeat(COUNT, 10, &unset, None)
        .unwrap();
    assert!(
        matches!(answered, CallEnd::Answered(ref had) if had.as_bytes() == b"1"),
        "{answered:?}"
    );
}

/// A real SIGINT, sent to a program whose handlers are installed, cancels its call: run as a role
/// of its own, as the signal's record stays with the process, and started with the signal blocked,
/// as a launcher may leave it.
#[cfg(unix)]
pub(super) fn a_signal_cancels_a_call() {
    use std::os::unix::process::CommandExt;
    let mut role = std::process::Command::new(std::env::current_exe().unwrap());
    // SAFETY: between fork and exec the child only changes its signal mask, which may be done
    // there, by a set on its own stack.
    unsafe {
        role.pre_exec(|| {
            crate::support::set_mask(libc::SIG_BLOCK, &[libc::SIGINT]);
            Ok(())
        });
    }
    let output = role.env(ROLE, "signalled").output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The `signalled` role: the program installs its handlers, starts a worker and asks it the slow
/// request, and a thread sends the program SIGINT. The call ends cancelled, and the signal is
/// the one recorded.
#[cfg(unix)]
pub(super) fn signalled() {
    use secret_protection_core::{StopHandling, StopSignal, stop_signal};
    StopHandling::new().install().unwrap();
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    let unset = AtomicBool::new(false);
    let (during, took) = cancelled_at_work(
        &mut worker,
        |worker, slow| worker.call_cancellable(slow, 10, &unset, None),
        || {
            // SAFETY: kill and getpid take integers and touch no memory.
            assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGINT) }, 0);
        },
    );
    assert!(matches!(during, Ok(CallEnd::Cancelled)), "{during:?}");
    assert!(took < CANCELLED_WITHIN, "{took:?}");
    assert_eq!(stop_signal(), Some(StopSignal::Interrupt));
}

/// The timer of the cancel checks ends with its work: after a return, having counted the time the
/// work ran, but for what may have been a pause, and during a panic of the work, which then comes
/// out of it. Watched from here, so that a timer that does not end fails the check
/// instead of hanging it.
pub(super) fn the_timer_ends_with_its_work() {
    let (sent, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ((), took) = unpaused(|_| std::thread::sleep(Duration::from_millis(200)));
        let unwound = std::panic::catch_unwind(|| {
            unpaused::<()>(|_| std::panic::resume_unwind(Box::new(7_u8)))
        });
        let carried = unwound
            .err()
            .and_then(|panic| panic.downcast_ref::<u8>().copied());
        let _ = sent.send((took, carried));
    });
    let (took, carried) = ended
        .recv_timeout(COMING)
        .unwrap_or_else(|_| panic!("the timer did not end with its work"));
    // Whole, or with a pause that counted for 100 ms.
    assert!(took >= Duration::from_micros(99_900), "{took:?}");
    assert_eq!(carried, Some(7));
}
