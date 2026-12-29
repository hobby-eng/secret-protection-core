//! Records that come into a queue while another thread looks at it, as keys come at a console while
//! a program looks for one, and the evidence that they came while the look ran.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Barrier, Condvar, Mutex};
use std::time::Duration;

/// A queue of input records, from which only the look takes any.
pub(crate) trait Queue: Sync {
    /// Puts `count` records in, all of them.
    fn put(&self, count: usize);
    /// How many records wait in it now.
    fn waiting(&self) -> usize;
}

/// How many records are put in at a time.
const AT_A_TIME: usize = 64;

/// What `look` gives while another thread puts records into `queue`, [`AT_A_TIME`] of them again
/// and again from the moment both are ready until `look` is done, and how many of the puts came
/// while it ran: the look had taken a record before such a put began, and it took another once that
/// put was through. One that wrote its records before the look began, and came back to be counted
/// while it ran, is none of them. The putting stops however `look` ends, and a look not done in 10
/// seconds ends the process with 5.
pub(crate) fn with_records_coming<T>(queue: &impl Queue, look: impl FnOnce() -> T) -> (T, usize) {
    /// Stops the putting when dropped, on an unwind too.
    struct Stop<'a>(&'a AtomicBool);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    let done = AtomicBool::new(false);
    let ready = Barrier::new(2);
    let at_first = queue.waiting();
    // How many records the look has taken once `put` have come. One that the system adds itself
    // makes it less, never more.
    let taken = |put: usize| (at_first + put).saturating_sub(queue.waiting());
    let (looked, finished) = channel::<()>();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            if finished.recv_timeout(Duration::from_secs(10)) == Err(RecvTimeoutError::Timeout) {
                eprintln!("a look with no time to wait did not end in 10 seconds");
                std::process::exit(5);
            }
        });
        // A pause between puts, as a person's keys come, so that the console still answers the
        // look: puts without one held the console for longer than the watchdog's time.
        let putting = scope.spawn(|| {
            ready.wait();
            let mut put = 0;
            // Of each put that began once the look had taken a record: how many it had taken when
            // the put was through.
            let mut through = Vec::new();
            while !done.load(Ordering::Acquire) {
                let looking = taken(put) > 0;
                queue.put(AT_A_TIME);
                put += AT_A_TIME;
                if looking {
                    through.push(taken(put));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            let in_all = taken(put);
            through.into_iter().filter(|&then| then < in_all).count()
        });
        let stop = Stop(&done);
        ready.wait();
        let answer = look();
        drop(stop);
        drop(looked);
        (answer, putting.join().unwrap())
    })
}

/// A step of the putting thread or of the look, in the order that a case below gives.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    /// The queue is asked how many records wait: first once before both threads begin.
    Asked,
    /// A put has written its records.
    Written,
    /// That put comes back.
    Back,
    /// The look takes a record.
    Taken,
    /// The look ends.
    Ended,
}

/// A queue that is a count alone, whose steps wait for their turn in the case's order; one that the
/// rest of the order does not name goes on at once.
struct Ordered {
    order: Mutex<VecDeque<Step>>,
    moved: Condvar,
    records: Mutex<usize>,
}

impl Ordered {
    /// Does the `work` of `step` on the records once its turn has come, and only then lets the next
    /// step go on, which so finds it done.
    fn reach<T>(&self, step: Step, work: impl FnOnce(&mut usize) -> T) -> T {
        let mut order = self.order.lock().unwrap();
        while order.contains(&step) && order.front() != Some(&step) {
            order = self.moved.wait(order).unwrap();
        }
        let done = work(&mut self.records.lock().unwrap());
        if order.front() == Some(&step) {
            order.pop_front();
            self.moved.notify_all();
        }
        done
    }

    fn take(&self) {
        self.reach(Step::Taken, |records| *records -= 1);
    }
}

impl Queue for Ordered {
    fn put(&self, count: usize) {
        self.reach(Step::Written, |records| *records += count);
        self.reach(Step::Back, |_| ());
    }

    fn waiting(&self) -> usize {
        self.reach(Step::Asked, |records| *records)
    }
}

/// Only a put that began and was through while the look ran, between two records it took, shows
/// that records came during the look. One that wrote before the look began and came back during it
/// does not, nor does one the look did not outlast.
pub(crate) fn only_a_put_within_the_look_shows_that_records_came() {
    use Step::{Asked, Back, Ended, Taken, Written};
    let came = |order: &[Step]| {
        let queue = Ordered {
            order: Mutex::new(order.iter().copied().collect()),
            moved: Condvar::new(),
            records: Mutex::new(5),
        };
        let taken = order.iter().filter(|&&step| step == Taken).count();
        let (answer, came) = with_records_coming(&queue, || {
            for _ in 0..taken {
                queue.take();
            }
            queue.reach(Ended, |_| ());
            "looked"
        });
        assert_eq!(answer, "looked");
        let left = queue.order.into_inner().unwrap();
        assert!(left.is_empty(), "{left:?} of {order:?} never came");
        came
    };
    // Written before the look began, held up and back while it runs, which goes on past it. The
    // next put begins during the look, and is through only once that has ended.
    assert_eq!(
        came(&[
            Asked, Asked, Written, Taken, Back, Asked, Taken, Ended, Asked, Asked
        ]),
        0
    );
    // Let in once the look has begun, and through before the look goes on.
    assert_eq!(
        came(&[
            Asked, Taken, Asked, Written, Back, Asked, Taken, Ended, Asked
        ]),
        1
    );
    // Let in then too, but through only as the look has taken its last record.
    assert_eq!(came(&[Asked, Taken, Asked, Written, Ended, Back, Asked]), 0);
}
