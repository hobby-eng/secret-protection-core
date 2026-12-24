//! Calls that a cancel can end: by a flag the program sets, by a Ctrl+C a reading recorded, and on
//! Unix by a real SIGINT that the program's handlers take.
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use secret_protection_core::{CallEnd, Options, Worker};

#[cfg(unix)]
use super::ROLE;

/// How long a cancelled call may take at most: the look for the cancel, 20 ms, the end grace of
/// one second, a termination and as long again, and room for a loaded runner; well under the
/// three seconds the slow request takes.
const CANCELLED_WITHIN: Duration = Duration::from_millis(2900);

/// Runs `work` and tells how long it took in ticks of 5 ms that a thread counts meanwhile: a pause
/// of the whole test, as a thermal guard freezes it, stops the ticks too, so it is not taken for a
/// slow cancel, and a loaded runner counts a little short. A `work` that panics stops the ticks
/// as well, so that its panic, not a hang, is what the test shows.
fn unpaused<T>(work: impl FnOnce() -> T) -> (T, Duration) {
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
        work()
    });
    (result, TICK * ticks.load(Ordering::Relaxed))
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
    let (during, took) = unpaused(|| {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(300));
                flag.store(true, Ordering::SeqCst);
            });
            worker.call_cancellable(b"slow", 10, &flag, Some(Duration::from_secs(60)))
        })
    });
    assert!(matches!(during, Ok(CallEnd::Cancelled)), "{during:?}");
    assert!(took < CANCELLED_WITHIN, "{took:?}");
    assert!(
        worker.given_up(),
        "a cancel during the call gives the worker up"
    );
    let after = worker.call(b"abc", 10).unwrap_err();
    assert_eq!(after.kind(), std::io::ErrorKind::BrokenPipe);
}

/// Where a deadline and a cancel both end a call, `TimedOut` comes first: a deadline that passes
/// before the flag turns true, and one already passed at the start, where a cancel would have kept
/// the worker.
pub(super) fn a_deadline_comes_before_a_cancel() {
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    let flag = AtomicBool::new(false);
    let timed = std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(400));
            flag.store(true, Ordering::SeqCst);
        });
        worker.call_cancellable(b"slow", 10, &flag, Some(Duration::from_millis(200)))
    });
    assert_eq!(
        timed.unwrap_err().kind(),
        std::io::ErrorKind::TimedOut,
        "the deadline came first"
    );
    let mut next = Worker::start(Options::new(), &[]).unwrap();
    let set = AtomicBool::new(true);
    let passed = next.call_cancellable(b"abc", 10, &set, Some(Duration::ZERO));
    assert_eq!(passed.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert!(
        next.given_up(),
        "a deadline gives the worker up, as a cancel there would not"
    );
    let after = next.call(b"abc", 10).unwrap_err();
    assert_eq!(after.kind(), std::io::ErrorKind::BrokenPipe);
}

/// A Ctrl+C that a reading recorded as a key cancels a call as the signal would, and once it is
/// forgotten the next worker's calls are answered.
pub(super) fn a_recorded_ctrl_c_cancels_a_call() {
    let unset = AtomicBool::new(false);
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    let (during, took) = unpaused(|| {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(300));
                secret_protection_core::record_cancel();
            });
            worker.call_cancellable(b"slow", 10, &unset, None)
        })
    });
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
    let (during, took) = unpaused(|| {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(300));
                record_cancel();
            });
            worker.call_cancellable_by_repeat(b"slow", 10, &unset, None)
        })
    });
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
    let (during, took) = unpaused(|| {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(300));
                // SAFETY: kill and getpid take integers and touch no memory.
                assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGINT) }, 0);
            });
            worker.call_cancellable(b"slow", 10, &unset, None)
        })
    });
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
        let ((), took) = unpaused(|| std::thread::sleep(Duration::from_millis(200)));
        let unwound = std::panic::catch_unwind(|| {
            unpaused::<()>(|| std::panic::resume_unwind(Box::new(7_u8)))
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
