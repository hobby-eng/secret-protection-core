//! Whether a thread of this process waits in the kernel, for the checks of what ends a wait: they
//! show nothing where the wait had not begun yet, as what is to end it is then found at once. The
//! library's unit tests take it too.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// A thread of this process that goes on to a call which is to wait.
#[derive(Clone)]
pub(crate) struct Waiter {
    /// The thread, as the system knows it.
    known: Known,
    /// Set once that call has come back ([`Waiter::through`]).
    over: Arc<AtomicBool>,
}

/// The folder of the thread in the /proc that is mounted here, whose numbers may be another
/// process namespace's than the thread's own.
#[cfg(any(target_os = "linux", target_os = "android"))]
type Known = std::path::PathBuf;
#[cfg(target_vendor = "apple")]
type Known = libc::mach_port_t;

impl Waiter {
    /// The calling thread, which goes on to its wait [`Waiter::through`] this.
    pub(crate) fn this() -> Self {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let known = std::path::Path::new("/proc")
            .join(std::fs::read_link("/proc/thread-self").expect("/proc names no thread"));
        // SAFETY: both name the calling thread and take nothing else.
        #[cfg(target_vendor = "apple")]
        let known = unsafe { libc::pthread_mach_thread_np(libc::pthread_self()) };
        Self {
            known,
            over: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Runs `call`, the one of this thread that is to wait. Once it is back, a sleep of the thread
    /// is another one, as in the join of the thread that looked, and is not taken for that wait.
    pub(crate) fn through<T>(&self, call: impl FnOnce() -> T) -> T {
        let answer = call();
        self.over.store(true, Ordering::SeqCst);
        answer
    }

    /// Returns once the thread waits in that call: false where the call came back without, or came
    /// to no wait within ten seconds. The caller ends the wait all the same and fails after that,
    /// as the thread would wait on.
    #[must_use]
    pub(crate) fn waits(&self) -> bool {
        self.waits_within(Duration::from_secs(10))
    }

    fn waits_within(&self, limit: Duration) -> bool {
        let late = Instant::now() + limit;
        // Three looks in a row: a lock on the way there is waited for no longer than a moment.
        let mut seen = 0;
        while seen < 3 {
            if self.over.load(Ordering::SeqCst) || Instant::now() >= late {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
            seen = if self.sleeps() { seen + 1 } else { 0 };
        }
        // Still in the call, so what was seen was a sleep there.
        !self.over.load(Ordering::SeqCst)
    }

    /// Whether it sleeps in the kernel now, where a signal would wake it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn sleeps(&self) -> bool {
        // Its state comes behind its name, which stands in brackets and may hold anything.
        let told = std::fs::read(self.known.join("stat")).unwrap_or_default();
        let told = String::from_utf8_lossy(&told);
        told.rsplit_once(") ")
            .is_some_and(|(_, state)| state.starts_with('S'))
    }

    /// Whether it sleeps in the kernel now.
    #[cfg(target_vendor = "apple")]
    fn sleeps(&self) -> bool {
        let mut told = std::mem::MaybeUninit::<libc::thread_basic_info>::zeroed();
        let mut words = libc::THREAD_BASIC_INFO_COUNT;
        // SAFETY: writes no more than the words it is told of into the struct, all-zero before,
        // which lives for the call.
        let (answer, told) = unsafe {
            let flavor = libc::THREAD_BASIC_INFO as libc::thread_flavor_t;
            let answer =
                libc::thread_info(self.known, flavor, told.as_mut_ptr().cast(), &mut words);
            (answer, told.assume_init())
        };
        answer == libc::KERN_SUCCESS && told.run_state == libc::TH_STATE_WAITING
    }
}

/// A thread that waits in its call is told from one that runs there, from one whose call is over,
/// though it waits elsewhere by then, and from one that has ended.
#[test]
fn a_thread_that_waits_is_told_from_one_that_runs() {
    use std::sync::mpsc::channel;
    let (runs, short) = (AtomicBool::new(true), Duration::from_millis(50));
    let (end, ended) = channel::<()>();
    let (let_go, gone_on) = channel::<()>();
    // Each thread has the only sender of its channel: one that fails is told as no thread.
    let ((waits, waiting), (runs_on, running), (is_back, back)) = (channel(), channel(), channel());
    let told = std::thread::scope(|scope| {
        scope.spawn(move || {
            let this = Waiter::this();
            waits.send(this.clone()).unwrap();
            this.through(|| ended.recv())
        });
        let runs = &runs;
        scope.spawn(move || {
            runs_on.send(Waiter::this()).unwrap();
            while runs.load(Ordering::Relaxed) {
                std::hint::spin_loop();
            }
        });
        scope.spawn(move || {
            let this = Waiter::this();
            this.through(|| ());
            is_back.send(this).unwrap();
            gone_on.recv()
        });
        let told = (
            waiting.recv().map(|thread| thread.waits()),
            running.recv().map(|thread| thread.waits_within(short)),
            back.recv().map(|thread| thread.waits_within(short)),
        );
        runs.store(false, Ordering::Relaxed);
        drop((end, let_go));
        told
    });
    assert_eq!(told, (Ok(true), Ok(false), Ok(false)));
    let gone = std::thread::spawn(Waiter::this).join().unwrap();
    assert!(!gone.waits_within(short));
}
