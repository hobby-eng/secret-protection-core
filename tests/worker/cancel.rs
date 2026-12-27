//! Calls that a cancel can end: by a flag the program sets, by a Ctrl+C a reading recorded, and on
//! Unix by a real SIGINT that the program's handlers take.
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use secret_protection_core::{CallEnd, Options, Worker};

#[cfg(unix)]
use super::ROLE;
#[cfg(windows)]
use super::windows;

/// How long a call may go on after its cancel at most: the look for the cancel, 20 ms, the end
/// grace of one second, a termination and as long again, and room for a loaded runner; under the
/// three seconds the slow request takes.
const CANCELLED_WITHIN: Duration = Duration::from_millis(2900);

/// Runs `work` and tells how long it took in ticks of 5 ms that a thread counts meanwhile, from
/// when `work` last set them to 0: a pause of the whole test, as a thermal guard freezes it, stops
/// the ticks too, so it is not taken for a slow cancel, and a loaded runner counts a little short.
/// A `work` that panics stops the ticks as well, so that its panic, not a hang, is what the test
/// shows.
fn unpaused<T>(work: impl FnOnce(&AtomicU32) -> T) -> (T, Duration) {
    /// Marks the work done when dropped, after a return or during an unwind.
    struct Done<'a>(&'a AtomicBool);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    const TICK: Duration = Duration::from_millis(5);
    let done = AtomicBool::new(false);
    let ticks = AtomicU32::new(0);
    let result = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Acquire) {
                std::thread::sleep(TICK);
                ticks.fetch_add(1, Ordering::Relaxed);
            }
        });
        let _done = Done(&done);
        work(&ticks)
    });
    (result, TICK * ticks.load(Ordering::Relaxed))
}

/// A request that takes the worker [`super::SLOW`], and word from the worker that it has it, so
/// that a cancel is known to come during the call, however late the machine starts it.
struct Slow {
    /// The worker has this named pipe open to read while it works on the request.
    #[cfg(unix)]
    pipe: std::path::PathBuf,
    /// The worker, which starts [`windows::MARKS`] threads then, and how many it had before.
    #[cfg(windows)]
    threads: (u32, u32),
}

impl Slow {
    fn of(worker: &mut Worker) -> Self {
        #[cfg(unix)]
        {
            let _ = worker;
            let pipe = super::unix::named_pipe("slow");
            Self { pipe }
        }
        #[cfg(windows)]
        {
            let id = worker.call(b"pid", 10).unwrap();
            let id = id.as_str().unwrap().parse().unwrap();
            let threads = (id, windows::threads_of(id));
            Self { threads }
        }
        // Where no worker starts these checks are compiled and never run.
        #[cfg(not(any(unix, windows)))]
        {
            let _ = worker;
            Self {}
        }
    }

    fn request(&self) -> Vec<u8> {
        #[cfg(unix)]
        let place = std::os::unix::ffi::OsStrExt::as_bytes(self.pipe.as_os_str());
        #[cfg(windows)]
        let place = b"threads".as_slice();
        #[cfg(not(any(unix, windows)))]
        let place = b"nothing".as_slice();
        [b"slow at ", place].concat()
    }

    /// Whether the worker works on the request now.
    fn is_worked_on(&self) -> bool {
        // Opened to write without waiting, it answers `ENXIO` while nobody has it open to read.
        #[cfg(unix)]
        return std::os::unix::fs::OpenOptionsExt::custom_flags(
            std::fs::File::options().write(true),
            libc::O_NONBLOCK,
        )
        .open(&self.pipe)
        .map_err(|error| assert_eq!(error.raw_os_error(), Some(libc::ENXIO), "{error}"))
        .is_ok();
        // Windows ends some threads of its own meanwhile, far fewer than the marks.
        #[cfg(windows)]
        return windows::threads_of(self.threads.0) >= self.threads.1 + windows::MARKS / 2;
        #[cfg(not(any(unix, windows)))]
        return false;
    }

    /// Waits until the worker works on the request, or until the call has `ended` without that.
    fn begun(&self, ended: &AtomicBool) {
        let late = Instant::now() + Duration::from_secs(60);
        while !ended.load(Ordering::SeqCst) && !self.is_worked_on() {
            assert!(Instant::now() < late, "the worker never had the request");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[cfg(unix)]
impl Drop for Slow {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.pipe);
    }
}

/// Has `call` ask `worker` what it is slow to answer, does `cancel` once the worker works on it,
/// and tells how the call ended and how long after that, as [`unpaused`] counts.
fn cancelled_at_work(
    worker: &mut Worker,
    call: impl FnOnce(&mut Worker, &[u8]) -> io::Result<CallEnd>,
    cancel: impl FnOnce() + Send,
) -> (io::Result<CallEnd>, Duration) {
    let slow = Slow::of(worker);
    let ended = AtomicBool::new(false);
    unpaused(|ticks| {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                slow.begun(&ended);
                ticks.store(0, Ordering::Relaxed);
                cancel();
            });
            let end = call(worker, &slow.request());
            ended.store(true, Ordering::SeqCst);
            end
        })
    })
}

/// A cancel before the request goes out sends nothing and keeps the worker; one that comes while
/// the worker works ends the call at once and gives the worker up; a call with an unset flag is
/// answered as any other.
pub(super) fn a_cancelled_call_gives_the_worker_up() {
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    let flag = AtomicBool::new(false);
    let answered = worker.call_cancellable(b"abc", 10, &flag, None).unwrap();
    assert!(matches!(answered, CallEnd::Answered(ref answer) if answer.as_bytes() == b"cba"));
    flag.store(true, Ordering::SeqCst);
    let before = worker.call_cancellable(b"abc", 10, &flag, None).unwrap();
    assert!(matches!(before, CallEnd::Cancelled), "{before:?}");
    assert!(
        !worker.given_up(),
        "a cancel before the request keeps the worker"
    );
    assert_eq!(worker.call(b"abc", 10).unwrap().as_bytes(), b"cba");
    flag.store(false, Ordering::SeqCst);
    let (during, took) = cancelled_at_work(
        &mut worker,
        |worker, slow| worker.call_cancellable(slow, 10, &flag, Some(Duration::from_secs(60))),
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
/// the worker.
pub(super) fn a_deadline_comes_before_a_cancel() {
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    let flag = AtomicBool::new(false);
    const DEADLINE: Duration = Duration::from_millis(300);
    let (timed, _) = cancelled_at_work(
        &mut worker,
        |worker, slow| worker.call_cancellable(slow, 10, &flag, Some(DEADLINE)),
        || {
            // The deadline runs from the start of the call, which was before this.
            std::thread::sleep(DEADLINE);
            flag.store(true, Ordering::SeqCst);
        },
    );
    assert_eq!(
        timed.unwrap_err().kind(),
        io::ErrorKind::TimedOut,
        "the deadline came first"
    );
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
    // Two there before the call cancel it at once, and the worker stays.
    let mut next = Worker::start(Options::new(), &[]).unwrap();
    let before = next.call_cancellable_by_repeat(b"abc", 10, &unset, None);
    assert!(matches!(before, Ok(CallEnd::Cancelled)), "{before:?}");
    forget_cancel();
    assert!(!next.given_up());
    let set = AtomicBool::new(true);
    let flagged = next.call_cancellable_by_repeat(b"abc", 10, &set, None);
    assert!(matches!(flagged, Ok(CallEnd::Cancelled)), "{flagged:?}");
    let answered = next
        .call_cancellable_by_repeat(b"abc", 10, &unset, None)
        .unwrap();
    assert!(matches!(answered, CallEnd::Answered(_)), "{answered:?}");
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

/// The timer of the cancel checks ends with its work: after a return, having counted ticks
/// while the work ran, and during a panic of the work, which then comes out of it. Watched from
/// here for 10 seconds, so that a timer that does not end fails the check instead of hanging it.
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
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_else(|_| panic!("the timer did not end with its work"));
    assert!(took >= Duration::from_millis(5), "{took:?}");
    assert_eq!(carried, Some(7));
}
