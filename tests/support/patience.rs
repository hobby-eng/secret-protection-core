//! How long the checks wait, and how they measure a time, on a machine that can stand still for a
//! while, as those of CI do. The library's unit tests take it too.
#![allow(dead_code, reason = "each test program uses a part")]

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// How long a check waits for what has to come, as a key, a signal or the end of a program: far
/// longer than a machine has stood still, as the check fails only where it never comes. A look that
/// shows that nothing comes is a short one, and a time that has a bound is measured [`unpaused`].
pub(crate) const COMING: Duration = Duration::from_millis(COMING_MILLIS as u64);

/// [`COMING`] for a call that takes milliseconds.
pub(crate) const COMING_MILLIS: u32 = 60_000;

/// The seconds after which a process of a check that is still there is ended by an alarm: twice
/// [`COMING`], so that a wait of its own ends first and says what did not come.
pub(crate) const ALARM: u32 = 120;

/// Runs `work` and tells how long it took, in microseconds that a thread adds up every 5 ms. A pause
/// of the whole test, as a thermal guard freezes it, or of that thread adds 100 ms at most, so it is
/// not taken for slow work. Without one the time is no shorter than the clock's, but for less than a
/// microsecond at each addition, and longer by an addition or two. A `work` that panics ends the
/// count as well, so that its panic, not a hang, is what the test shows. One that goes on after what
/// is measured, as it waits for another thread, reads the count itself: [`so_far`], or the time
/// since an [`Event`] on that thread.
pub(crate) fn unpaused<T>(work: impl FnOnce(&AtomicU32) -> T) -> (T, Duration) {
    /// Marks the work done when dropped, after a return or during an unwind.
    struct Done<'a>(&'a AtomicBool);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    /// What one addition counts at most.
    const PAUSED: Duration = Duration::from_millis(100);
    let counted = AtomicU32::new(0);
    let done = AtomicBool::new(false);
    let mut last = Instant::now();
    let result = std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut going = true;
            // Once more after the work is done, for the time since the addition before.
            while going {
                std::thread::sleep(Duration::from_millis(5));
                going = !done.load(Ordering::Acquire);
                let now = Instant::now();
                let since = u32::try_from((now - last).min(PAUSED).as_micros()).unwrap();
                counted.fetch_add(since, Ordering::Relaxed);
                last = now;
            }
        });
        let _done = Done(&done);
        work(&counted)
    });
    (result, so_far(&counted))
}

/// The time of [`unpaused`] until now. It may lack what came since the last addition.
pub(crate) fn so_far(counted: &AtomicU32) -> Duration {
    Duration::from_micros(counted.load(Ordering::SeqCst).into())
}

/// When something came about on another thread, in the time of [`unpaused`]: not yet, as it is made.
pub(crate) struct Event(AtomicU32);

impl Event {
    pub(crate) const fn new() -> Self {
        Self(AtomicU32::new(u32::MAX))
    }

    /// It came about, says the thread that brought it about, right after: however late that thread
    /// comes to it, or to this call, the time until then counts as before it.
    pub(crate) fn came(&self, counted: &AtomicU32) {
        self.0
            .store(counted.load(Ordering::SeqCst), Ordering::SeqCst);
    }

    /// The time since then: none where that thread has not come to say so yet.
    pub(crate) fn since(&self, counted: &AtomicU32) -> Duration {
        let then = self.0.load(Ordering::SeqCst);
        Duration::from_micros(counted.load(Ordering::SeqCst).saturating_sub(then).into())
    }
}
