//! A worker reports its startup checks and isolation before the parent sends a request.
//! Frames travel over standard streams on Unix and a named pipe on Windows.

use std::fmt;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use zeroize::Zeroize;

use crate::protect::{Isolation, Missing, Options, Protection, Secret};

/// The variable through which a worker learns that it is one: the options its parent chose, and
/// whether it works on the terminal.
pub(crate) const WORKER: &str = "SECRET_PROTECTION_CORE_WORKER";

/// The name of every worker's pipe on Windows, before its parent's process number in 8
/// hexadecimal digits, a dot and 32 random ones.
pub(crate) const PIPE_PREFIX: &str = r"\\.\pipe\secret-protection-core.";

/// The first size of the worker's request buffer, at most the limit: one page, which the smallest
/// secret takes anyway.
const REQUEST_BUFFER: usize = 4096;

/// The startup report sent after the platform checks and before application requests.
/// It contains one byte per protection followed by the clean-start flag.
pub(crate) const REPORT_BYTES: usize = Protection::COUNT + 1;

/// The longest frame either side reads, whatever `most` allows: past it a 32-bit system could not
/// reserve the pages, and a `Secret` of that size would end the program. The 256 KiB under
/// `isize::MAX` leave room for the guard pages and the rounding up to pages of up to 64 KiB.
const FRAME_LIMIT: usize = isize::MAX.unsigned_abs() - (256 << 10);

/// A separate process running the same executable on Linux, macOS or Windows.
/// Call [`serve`] first in the worker. The parent checks the startup report and the protections
/// it required before sending a request. A worker must confirm [`Protection::WholeProcess`].
/// Linux closes inherited nonstandard descriptors during spawn. Windows disables inheritance and
/// uses a named pipe in an AppContainer without network capabilities.
///
/// A worker belongs to the thread that started it, which alone calls, ends and drops it: on Linux
/// and Android another thread may have a descriptor table of its own, where the worker's numbers
/// name other files. It is neither `Send` nor `Sync`:
///
/// ```compile_fail
/// fn sent<T: Send>() {}
/// sent::<secret_protection_core::Worker>();
/// ```
///
/// ```compile_fail
/// fn shared<T: Sync>() {}
/// shared::<secret_protection_core::Worker>();
/// ```
pub struct Worker {
    process: crate::os::WorkerProcess,
    isolation: Isolation,
    /// How long a shutdown waits for the worker to end, and again after a termination.
    grace: Duration,
    broken: bool,
    /// Whether the worker ended, once it was ended.
    ended: Option<bool>,
    /// Neither `Send` nor `Sync`.
    bound: std::marker::PhantomData<*const ()>,
}

/// Why the parent could not admit a worker. It sent no request and attempts to clean up any
/// process it started.
#[derive(Debug)]
pub enum WorkerError {
    /// Launch, transport or startup protocol failed before admission.
    Start(io::Error),
    /// The worker's start was not clean: it holds a descriptor besides its standard streams,
    /// inherited or opened by the program before `serve`, could not list its descriptors, could
    /// not leave its parent's session, or on Linux had another thread at its start.
    Unclean,
    /// Protections the parent required are not confirmed in the worker.
    Missing(Missing),
}

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Start(error) => write!(f, "the start of the worker failed: {error}"),
            Self::Unclean => f.write_str("the worker's start was not clean"),
            Self::Missing(missing) => write!(f, "the worker is not isolated enough: {missing}"),
        }
    }
}

impl std::error::Error for WorkerError {}

/// How a call that a cancel could end came out ([`Worker::call_cancellable`],
/// [`Worker::call_cancellable_by_repeat`]).
#[derive(Debug)]
pub enum CallEnd {
    /// The worker's answer, read whole before the wait saw a cancel.
    Answered(Secret),
    /// The call was cancelled before its answer: by its flag, or by a stop signal. The worker is
    /// kept where the cancel was there when the call started, as nothing was sent then, else given
    /// up, even before the request's first byte went out, which [`Worker::given_up`] tells.
    Cancelled,
}

/// How often a wait that a cancel can end looks at it: a flag set by another thread, or a stop
/// signal recorded, is seen within this.
#[cfg_attr(
    not(any(unix, windows, test)),
    expect(
        dead_code,
        reason = "no worker starts here, so no wait looks for a cancel"
    )
)]
pub(crate) const CANCEL_LOOK: Duration = Duration::from_millis(20);

/// What ends the wait of an exchange before its answer: its deadline, and in a call that a cancel
/// can end, the cancel's flag and the stop signals.
#[derive(Clone, Copy, Default)]
pub(crate) struct Until<'a> {
    pub(crate) deadline: Option<Instant>,
    cancel: Option<&'a AtomicBool>,
    /// Whether the first stop signal cancels nothing, only the one after it.
    by_repeat: bool,
}

impl<'a> Until<'a> {
    /// A wait that `deadline` ends early where there is one, and `cancel` where given: the flag
    /// turning true, or a stop signal recorded.
    pub(crate) const fn new(deadline: Option<Instant>, cancel: Option<&'a AtomicBool>) -> Self {
        Self {
            deadline,
            cancel,
            by_repeat: false,
        }
    }

    /// Whether work that ended at `finished` is late: at the deadline or past it. The one rule of
    /// the clock, on Unix and Windows alike.
    #[cfg_attr(
        not(any(unix, windows, test)),
        expect(
            dead_code,
            reason = "no worker starts here, so no wait looks for a cancel"
        )
    )]
    pub(crate) fn late_at(self, finished: Instant) -> bool {
        self.deadline.is_some_and(|deadline| finished >= deadline)
    }

    /// Whether nothing but the answer ends the wait.
    #[cfg_attr(
        not(any(unix, windows, test)),
        expect(
            dead_code,
            reason = "no worker starts here, so no wait looks for a cancel"
        )
    )]
    pub(crate) const fn unbounded(self) -> bool {
        self.deadline.is_none() && self.cancel.is_none()
    }

    /// Whether the call was cancelled: its flag is true, or the stop signal that cancels it was
    /// recorded.
    pub(crate) fn cancelled(self) -> bool {
        let signal = if self.by_repeat {
            crate::repeated_stop_signal
        } else {
            crate::stop_signal
        };
        self.cancel
            .is_some_and(|flag| flag.load(Ordering::SeqCst) || signal().is_some())
    }

    /// How long the wait from `now` may last before it looks again: until the deadline, and at
    /// most [`CANCEL_LOOK`] where a cancel can end it; `None` for no end.
    #[cfg_attr(
        not(any(unix, windows, test)),
        expect(
            dead_code,
            reason = "no worker starts here, so no wait looks for a cancel"
        )
    )]
    pub(crate) fn next_look(self, now: Instant) -> Option<Duration> {
        let left = (self.deadline).map(|deadline| deadline.saturating_duration_since(now));
        match (left, self.cancel.is_some()) {
            (Some(left), true) => Some(left.min(CANCEL_LOOK)),
            (None, true) => Some(CANCEL_LOOK),
            (left, false) => left,
        }
    }
}

/// The error of a deadline that passed.
pub(crate) fn late() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the worker did not answer in time")
}

/// `error`, as `TimedOut` keeping its text where `deadline` has passed: the one mapping of a
/// failure past the deadline, of the start, the startup report and its watchdog alike.
pub(crate) fn late_past(deadline: Option<Instant>, error: io::Error) -> io::Error {
    let passed = deadline.is_some_and(|deadline| Instant::now() >= deadline);
    if passed && error.kind() != io::ErrorKind::TimedOut {
        io::Error::new(io::ErrorKind::TimedOut, format!("{}: {error}", late()))
    } else {
        error
    }
}

/// The error of an exchange that a cancel ended, inside the crate: [`Worker::call_cancellable`]
/// answers [`CallEnd::Cancelled`] for it.
pub(crate) fn cancelled() -> io::Error {
    io::Error::other(Cancel)
}

/// Whether `error` is the one [`cancelled`] makes.
fn is_cancel(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<Cancel>())
}

/// What [`cancelled`] carries, so that no other error is taken for a cancel.
#[derive(Debug)]
struct Cancel;

impl fmt::Display for Cancel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the call was cancelled")
    }
}

impl std::error::Error for Cancel {}

impl Worker {
    /// The least a shutdown waits for a worker to end by itself once its channels are closed, and
    /// again after a termination, and what it waits unless [`Worker::set_end_grace`] raised it: a
    /// worker ended sooner by a termination does not wipe what it holds, as its own end does. A
    /// worker whose start fails is shut down with it.
    pub const LEAST_END_GRACE: Duration = crate::os::GRACE;

    /// Starts the current executable without a terminal or a deadline. Returns the worker
    /// after confirming a clean start, whole-process isolation and `required`. Pass inputs
    /// in a request. The worker gets neither this program's arguments nor its environment, only a
    /// variable with its setting. Windows also passes `SystemRoot`, `LOCALAPPDATA`, `TEMP` and
    /// `TMP` when set. Unix coverage builds pass `LLVM_PROFILE_FILE` when set.
    ///
    /// Linux refuses startup with `PermissionDenied` unless Yama's `ptrace_scope` is at least 1 and
    /// the program is in the first user namespace: else any process of the user could take the
    /// worker (docs/API.md, "When a worker cannot be started safely"). On macOS start it before
    /// other threads start programs: one started in the moment in which the worker's pipes are made
    /// inherits them, and could read what the two send each other. On Unix a thread of this library
    /// waits for the worker in this program from then on: on Linux an isolation that the program
    /// enters after the start needs [`Options::all_threads`] to reach the whole process.
    pub fn start(options: Options, required: &[Protection]) -> Result<Self, WorkerError> {
        Self::starting(options, required, false, None)
    }

    /// As [`Worker::start`], but the start fails with [`WorkerError::Start`] of kind `TimedOut`
    /// when the worker has not been launched, connected and sent its startup report within
    /// `deadline`: the error does not tell that the worker never ran. On Unix no launch begins once
    /// the deadline has passed, but one under way may finish after it: the launcher then ends that
    /// worker where a stable handle exists, else it ends when it finds its channels closed. On
    /// Windows the profile, the pipe and the process creation are calls that cannot be cut short:
    /// the deadline is read before and after them, and a worker created past it is ended before it
    /// runs.
    /// A worker launched by then is given up: its channels close, and where a stable handle exists
    /// (Windows, and Linux with a pidfd) it is terminated; elsewhere it ends when it next touches
    /// its channels. The start returns after that shutdown, which waits up to
    /// [`Worker::LEAST_END_GRACE`], and after a termination as long again (see [`Worker::end`]).
    /// A deadline too far ahead for the clock to hold, such as `Duration::MAX`, waits without one.
    pub fn start_within(
        options: Options,
        required: &[Protection],
        deadline: Duration,
    ) -> Result<Self, WorkerError> {
        Self::starting(options, required, false, due(deadline))
    }

    /// Starts a Linux or macOS worker whose standard error is this program's terminal, the first of
    /// standard input, standard error and standard output that is one, opened for reading and
    /// writing, so that the application can read input there without routing it through the
    /// parent; `/dev/null` when none of them is a terminal. The worker has no
    /// controlling terminal, so it cannot type into the shell (TIOCSTI) and `/dev/tty` does not
    /// open. There `read_hidden_line` reads with the echo off; as the worker has no job control,
    /// the program must stay the foreground job and leave the terminal alone while it reads. On
    /// Linux it refuses as [`Worker::start`] does.
    pub fn start_on_terminal(
        options: Options,
        required: &[Protection],
    ) -> Result<Self, WorkerError> {
        Self::starting(options, required, true, None)
    }

    fn starting(
        options: Options,
        required: &[Protection],
        terminal: bool,
        deadline: Option<Instant>,
    ) -> Result<Self, WorkerError> {
        // A program whose `main` came here before `serve` would start itself without end.
        if std::env::var_os(WORKER).is_some() {
            return Err(WorkerError::Start(io::Error::other(
                "a worker starts no worker: main calls serve first",
            )));
        }
        // What the system cannot do at all is no matter of time: said before any deadline counts.
        if !cfg!(any(target_os = "linux", target_os = "macos", windows)) {
            return Err(WorkerError::Start(io::ErrorKind::Unsupported.into()));
        }
        // On Linux the worker is dumpable from `exec` until its isolation, and in a user namespace
        // its user owns it stays open to the user's processes after it too. Where any of them may
        // attach, it could take the worker and its channel, and nothing the worker reported could
        // be trusted: no worker starts.
        #[cfg(target_os = "linux")]
        if !crate::os::attaching_restricted() || !crate::os::in_first_user_namespace() {
            return Err(WorkerError::Start(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "any process of this user could attach to a worker: it needs Yama's \
                 kernel.yama.ptrace_scope at 1 or more, and the first user namespace",
            )));
        }
        let setting = format!("{},{}", options.to_bits(), u8::from(terminal));
        let mut process = crate::os::WorkerProcess::start(&setting, terminal, deadline)
            .map_err(|error| WorkerError::Start(late_past(deadline, error)))?;
        let started = Self::report(&mut process, deadline)
            .and_then(|(isolation, clean)| admit(isolation, clean, required));
        match started {
            Ok(isolation) => Ok(Self {
                process,
                isolation,
                grace: Self::LEAST_END_GRACE,
                broken: false,
                ended: None,
                bound: std::marker::PhantomData,
            }),
            Err(error) => {
                process.finish(Self::LEAST_END_GRACE);
                Err(error)
            }
        }
    }

    /// Reads what the worker says of itself: its isolation, and whether its start left it clean.
    fn report(
        process: &mut crate::os::WorkerProcess,
        deadline: Option<Instant>,
    ) -> Result<(Isolation, bool), WorkerError> {
        let unreadable = || io::Error::new(io::ErrorKind::InvalidData, "no report of a worker");
        let mut report = [0; REPORT_BYTES];
        process
            .exchanging(Until::new(deadline, None), |process, until| {
                #[cfg(windows)]
                process.observe_threads(until)?;
                process.read_exact_until(&mut report, until)
            })
            .map_err(|error| {
                // A late start keeps the words it has everywhere.
                if error.kind() == io::ErrorKind::TimedOut {
                    return WorkerError::Start(error);
                }
                WorkerError::Start(io::Error::new(
                    error.kind(),
                    format!("the worker gave no startup report: {error}"),
                ))
            })?;
        understood(&report).ok_or_else(|| WorkerError::Start(unreadable()))
    }

    /// What read back in the worker when it isolated itself.
    pub fn isolation(&self) -> Isolation {
        self.isolation
    }

    /// The numbers under which [`crate::open_channels`] lists what this process holds of the
    /// worker, sorted: the two ends of its channel, and what stands for its process where the
    /// system gave something, a handle on Windows always, on Linux, where glibc 2.39 or later could
    /// start the worker with one, a descriptor of its process and the event counter by which its
    /// end is ordered. They are for [`crate::OpenChannels::only`], on Windows
    /// [`crate::OpenChannels::only_since`], also while a call waits for the worker. Once the worker
    /// was given up ([`Worker::given_up`]) its channel is closed, and what stands for the process
    /// is left until this value is dropped.
    pub fn channels(&self) -> Vec<i32> {
        self.process.channels()
    }

    /// Sends a framed request and reads its reply into a [`Secret`]. A request too large for
    /// the four-byte length is rejected before sending. A reply larger than `most` is refused;
    /// up to `most`, the worker decides how much the parent reserves before the bytes arrive:
    /// choose `most` as the memory a worker may make the parent take. A reservation the system
    /// refuses, or strict work, is an error of the call, `OutOfMemory` or one that carries the
    /// refusal, and the failed exchange then closes the worker.
    /// A failed exchange closes the transport, attempts shutdown and prevents further calls.
    /// Waiting for the reply has no deadline.
    pub fn call(&mut self, request: &[u8], most: usize) -> io::Result<Secret> {
        self.calling(request, most, Until::default())
    }

    /// As [`Worker::call`], but the call fails with `TimedOut` when the exchange has not finished
    /// within `deadline`, an answer that arrives past it included, and later calls fail with
    /// `BrokenPipe`.
    /// When the deadline passes, the worker is given up: its channels close, and where a stable
    /// handle exists (Windows, and Linux with a pidfd) and the program may still use it (see
    /// [`Worker::end`]) it is terminated; elsewhere it ends when it next touches its channels. The
    /// call returns after that shutdown, which waits up to the end grace, one second by default,
    /// and after a termination as long again.
    /// A deadline too far ahead for the clock to hold, such as `Duration::MAX`, waits without one.
    pub fn call_within(
        &mut self,
        request: &[u8],
        most: usize,
        deadline: Duration,
    ) -> io::Result<Secret> {
        self.calling(request, most, Until::new(due(deadline), None))
    }

    /// As [`Worker::call`], but a cancel can end the wait for the answer: `cancel` turning true,
    /// as another thread sets it for a button, or a stop signal recorded
    /// ([`crate::stop_signal`]), as Ctrl+C is once [`crate::StopHandling`] is installed. The wait
    /// looks at both every 20 ms, and on Unix at once when a signal cuts it short. A cancel already
    /// there when the call starts sends nothing and keeps the worker. One that comes during the
    /// call, even before its first byte goes out, gives the worker up, as a deadline does: its
    /// channels close and later calls fail with `BrokenPipe`. On Unix it then ends by itself,
    /// wiping what it holds, or is terminated after the end grace where a stable handle exists
    /// (Linux with a pidfd) and the program may still use it (see [`Worker::end`]), and the call
    /// returns after that shutdown, up to twice the end grace;
    /// on Windows, where nothing else stops a pipe call that waits on it, the worker is terminated
    /// at once, without the grace, and wipes nothing. The answer is [`CallEnd::Answered`] where the
    /// call had read it whole when the cancel was seen; on Windows the first of the two to be
    /// marked, the work done or the cancel, decides. With `deadline` the exchange is also bounded
    /// as by [`Worker::call_within`], whose `TimedOut` comes first where both end it, a deadline
    /// already passed at the start included. A stop signal recorded before the call, and not
    /// forgotten ([`crate::forget_cancel`]), cancels it at once.
    pub fn call_cancellable(
        &mut self,
        request: &[u8],
        most: usize,
        cancel: &AtomicBool,
        deadline: Option<Duration>,
    ) -> io::Result<CallEnd> {
        self.cancelled_by(
            request,
            most,
            Until::new(deadline.and_then(due), Some(cancel)),
        )
    }

    /// As [`Worker::call_cancellable`], but the first stop signal leaves the call as it is, and the
    /// one after it ([`crate::repeated_stop_signal`]) or `cancel` ends it: for a program that asks
    /// its worker to finish at the first Ctrl+C, and gives it up at the second. In a command that
    /// `run_passing_stop_signals` runs, on Unix one key can count as both. Two recorded before the
    /// call, and not forgotten, cancel it at once.
    pub fn call_cancellable_by_repeat(
        &mut self,
        request: &[u8],
        most: usize,
        cancel: &AtomicBool,
        deadline: Option<Duration>,
    ) -> io::Result<CallEnd> {
        let until = Until {
            by_repeat: true,
            ..Until::new(deadline.and_then(due), Some(cancel))
        };
        self.cancelled_by(request, most, until)
    }

    fn cancelled_by(
        &mut self,
        request: &[u8],
        most: usize,
        until: Until<'_>,
    ) -> io::Result<CallEnd> {
        match self.calling(request, most, until) {
            Ok(answer) => Ok(CallEnd::Answered(answer)),
            Err(error) if is_cancel(&error) => Ok(CallEnd::Cancelled),
            Err(error) => Err(error),
        }
    }

    /// Whether the worker was given up: an exchange with it failed, ran past its deadline, or was
    /// cancelled once the call had started, so that its channels are closed and every later call
    /// fails with `BrokenPipe`. A request refused before it is sent, as one of 4 GiB or more, keeps
    /// the worker. After [`CallEnd::Cancelled`] it tells a cancel that was there when the call
    /// started, which keeps the worker, from one that came during the call.
    #[must_use]
    pub fn given_up(&self) -> bool {
        self.broken
    }

    fn calling(&mut self, request: &[u8], most: usize, until: Until<'_>) -> io::Result<Secret> {
        if self.broken {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the worker was given up after a failed call",
            ));
        }
        let length = u32::try_from(request.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "a request of 4 GiB or more")
        })?;
        // Nothing sent yet: the worker stays as it is. A deadline already passed comes first, as
        // the exchange then gives it up with `TimedOut`.
        let late = until
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline);
        if until.cancelled() && !late {
            return Err(cancelled());
        }
        let answer = self.exchange(length, request, most, until);
        if answer.is_err() {
            self.broken = true;
            self.finish();
        }
        answer
    }

    /// Ends the worker, once, and returns whether it ended: a later call waits no second time
    /// and gives the first answer again.
    fn finish(&mut self) -> bool {
        if self.ended.is_none() {
            self.ended = Some(self.process.finish(self.grace));
        }
        self.ended == Some(true)
    }

    /// Sets how long every later shutdown of this worker waits for it to end by itself, and again
    /// after a termination: [`Worker::end`], its drop, and a call that failed, passed its deadline
    /// or was cancelled. On Windows a call ends the worker at its deadline or its cancel, as nothing
    /// else stops a pipe call that waits on it: the grace then only waits for that end. Less than
    /// [`Worker::LEAST_END_GRACE`] (one second) is raised to it, so that a worker gets as long as
    /// before to wipe what it holds; a grace too long for the clock waits without end. Windows
    /// rounds up to whole milliseconds, so any grace longer than 4,294,967,294 ms (about 49.7 days)
    /// means an indefinite wait.
    pub fn set_end_grace(&mut self, grace: Duration) {
        self.grace = grace.max(Self::LEAST_END_GRACE);
    }

    /// Whether the worker ended, by the one shutdown it gets. After a call that failed, passed its
    /// deadline or was cancelled ([`Worker::given_up`]) that shutdown is over: `end` returns what
    /// it found, without another wait, `false` even where the worker has ended since. Otherwise it
    /// closes the transport and waits up to the end grace for exit, one second unless
    /// [`Worker::set_end_grace`] raised it. Windows and Linux with a spawn-time pidfd then
    /// terminate the worker and wait as long again. On Linux the library's thread that waits for
    /// the worker does so, which may still signal it when the program isolated itself after the
    /// start and signals nothing outside it any more; an isolation with [`Options::all_threads`] takes that
    /// thread in too, from Linux 7.0, and on a kernel without Landlock where it also has
    /// [`Options::signals_to_self_only`]. There, on macOS and on Linux without a pidfd, a worker
    /// still running at the deadline yields false. The waiting thread collects the worker when it
    /// exits. On the POSIX fallback let this library own the child's wait status.
    pub fn end(mut self) -> bool {
        self.finish()
    }

    fn exchange(
        &mut self,
        length: u32,
        request: &[u8],
        most: usize,
        until: Until<'_>,
    ) -> io::Result<Secret> {
        self.process.exchanging(until, |process, until| {
            process.write_all_until(&length.to_le_bytes(), until)?;
            process.write_all_until(request, until)?;
            read_answer(|buffer| process.read_exact_until(buffer, until), most)
        })
    }
}

/// Reads an answer: four bytes of length, little-endian, then that many bytes. A length above
/// `most` is refused before anything of it is read.
pub(crate) fn read_answer(
    mut read_exact: impl FnMut(&mut [u8]) -> io::Result<()>,
    most: usize,
) -> io::Result<Secret> {
    let mut length = [0; 4];
    read_exact(&mut length)?;
    let length = u32::from_le_bytes(length) as usize;
    if length > most || length > FRAME_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the answer is longer than allowed",
        ));
    }
    let mut answer = Secret::try_zeroed(length).map_err(crate::protect::io_error_of)?;
    read_exact(answer.as_mut_bytes())?;
    Ok(answer)
}

/// The most thread IDs a roster carries, as many as a Windows census lists: its bytes then fit in
/// a `usize` on every target, 32-bit ones too.
pub(crate) const ROSTER_LIMIT: usize = 1 << 16;

/// Reads the list of thread IDs a Windows worker's census asks its parent for: a count, then as
/// many IDs, all four bytes little-endian. Zero stands for no observation; any other list must be
/// at most `most` and [`ROSTER_LIMIT`] long, of distinct, nonzero, ascending IDs; memory that
/// cannot be had for it is `OutOfMemory`. Portable, so that it is fuzzed.
#[cfg_attr(
    not(any(windows, fuzzing, test)),
    expect(dead_code, reason = "only Windows workers take a census")
)]
pub(crate) fn read_roster(reader: &mut impl Read, most: usize) -> io::Result<Option<Vec<u32>>> {
    let mut word = [0; 4];
    reader.read_exact(&mut word)?;
    let count = u32::from_le_bytes(word) as usize;
    if count == 0 {
        return Ok(None);
    }
    if count > most.min(ROSTER_LIMIT) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(4 * count)
        .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    bytes.resize(4 * count, 0);
    reader.read_exact(&mut bytes)?;
    let mut ids = Vec::new();
    ids.try_reserve_exact(count)
        .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    let mut previous = 0;
    for &word in bytes.as_chunks::<4>().0 {
        let id = u32::from_le_bytes(word);
        if id <= previous {
            return Err(io::ErrorKind::InvalidData.into());
        }
        ids.push(id);
        previous = id;
    }
    Ok(Some(ids))
}

/// The instant `deadline` from now; `None` past the clock's range, or on a target without workers,
/// where the clock is not read: `Instant::now` panics on `wasm32-unknown-unknown`.
fn due(deadline: Duration) -> Option<Instant> {
    if cfg!(any(unix, windows)) {
        Instant::now().checked_add(deadline)
    } else {
        None
    }
}

fn admit(
    isolation: Isolation,
    clean: bool,
    required: &[Protection],
) -> Result<Isolation, WorkerError> {
    if !clean {
        return Err(WorkerError::Unclean);
    }
    isolation
        .require_process_wide(required)
        .map_err(WorkerError::Missing)
}

/// What a worker's report says: its isolation, and whether its start left it clean. `None` for
/// bytes that no worker of this crate sends.
pub(crate) fn understood(report: &[u8; REPORT_BYTES]) -> Option<(Isolation, bool)> {
    let (outcomes, clean) = report.split_at(Protection::COUNT);
    let clean = match clean {
        [0] => false,
        [1] => true,
        _ => return None,
    };
    Some((Isolation::from_bytes(outcomes)?, clean))
}

impl Drop for Worker {
    /// Uses the first shutdown result; the Unix waiter outlives a failed shutdown.
    fn drop(&mut self) {
        self.finish();
    }
}

impl fmt::Debug for Worker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Worker")
            .field("isolation", &self.isolation)
            .finish_non_exhaustive()
    }
}

/// Parses known option bits and a terminal flag. Unix accepts no trailing field. On Windows
/// the terminal flag must be zero, followed by the generated pipe name and launch nonce.
pub(crate) fn setting(text: &str) -> Option<(u64, bool, &str)> {
    let mut parts = text.splitn(3, ',');
    let digits = parts.next()?;
    if digits.len() > 1 && digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let options: u64 = digits.parse().ok()?;
    let terminal = match parts.next()? {
        "0" => false,
        "1" => true,
        _ => return None,
    };
    let rest = parts.next();
    // Only Windows has more: the name of the worker's pipe. On Unix one text, one setting.
    let fits = if cfg!(windows) {
        windows_channel(terminal, rest)
    } else {
        rest.is_none()
    };
    let known = Options::from_bits(options).to_bits() == options;
    (known && fits).then_some((options, terminal, rest.unwrap_or_default()))
}

/// Whether `rest` of a Windows setting names a worker's pipe and its nonce, as the parent writes
/// them: the pipe's name the prefix, the parent's process number in 8 lowercase hex digits, a
/// dot and 128 bits in 32, the nonce 128 bits in 32; never for a worker on the terminal, which
/// Windows does not start. Portable, so that it is fuzzed on any system.
pub(crate) fn windows_channel(terminal: bool, rest: Option<&str>) -> bool {
    let hex = |text: &str, digits: usize| {
        text.len() == digits
            && text
                .bytes()
                .all(|d| d.is_ascii_digit() || (b'a'..=b'f').contains(&d))
    };
    let pipe = |name: &str| {
        name.strip_prefix(PIPE_PREFIX)
            .and_then(|own| own.split_once('.'))
            .is_some_and(|(parent, random)| hex(parent, 8) && hex(random, 32))
    };
    !terminal
        && rest
            .and_then(|channel| channel.split_once(','))
            .is_some_and(|(name, nonce)| pipe(name) && hex(nonce, 32))
}

/// Handles worker requests of at most `most` bytes with `answer`. Call this first in `main`, before
/// [`crate::close_inherited`], [`crate::restart_without_swap`] and any other thread. A recognized
/// worker applies isolation and sends its report before taking requests. Unix checks descriptors
/// still open above standard error, and Linux that the worker has no other thread. Windows does not
/// enumerate handles the worker has opened. Returns true after handling a worker setting, including
/// a failed worker startup, and false outside worker mode or on a later invocation after the worker
/// role was claimed. [`Worker::start`] lists the environment variables passed to a worker.
/// Send any application inputs that `answer` needs in the request.
pub fn serve(most: usize, answer: impl FnMut(&[u8]) -> Secret) -> bool {
    static SERVED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let text = std::env::var(WORKER).unwrap_or_default();
    let Some((options, _terminal, channel)) = setting(&text) else {
        return false;
    };
    if SERVED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    // Whatever a wrong setting makes fail comes before the isolation, which cannot be undone.
    // The streams end when this returns: the parent then sees that the worker serves no more.
    // On Linux one thread first, as the kernel counts them: another could open a descriptor
    // after the census below, or hold a table of its own that the census misses.
    #[cfg(target_os = "linux")]
    let mut clean = crate::os::one_thread();
    #[cfg(not(target_os = "linux"))]
    let mut clean = true;
    clean &= crate::os::starts_clean();
    let Ok(mut streams) = crate::os::worker_streams(channel) else {
        return true;
    };
    // No worker keeps a controlling terminal: through one, input it typed would reach the shell
    // as the user's own (TIOCSTI). A worker on the terminal has it as standard error.
    clean &= crate::os::leave_terminal();
    // A worker isolates itself alone, at its start: no TSYNC.
    let options = Options {
        all_threads: false,
        ..Options::from_bits(options)
    };
    #[cfg(windows)]
    let Ok(isolation) = streams.enter(options) else {
        return true;
    };
    #[cfg(not(windows))]
    let isolation = Isolation::enter_with(options);
    let mut report = [0; REPORT_BYTES];
    report[..Protection::COUNT].copy_from_slice(&isolation.to_bytes());
    report[Protection::COUNT] = u8::from(clean);
    if streams.write_all(&report).is_err() || !clean || !isolation.whole_process {
        return true;
    }
    requests(&mut streams, most, answer);
    true
}

/// Takes the requests on `streams`, each four bytes of length, little-endian, then that many bytes,
/// and writes back, in the same frame, what `answer` makes of each. Ends when the parent ends the
/// channel, a request is longer than `most` or a write fails.
pub(crate) fn requests(
    streams: &mut (impl Read + Write),
    most: usize,
    mut answer: impl FnMut(&[u8]) -> Secret,
) {
    // One request buffer for the whole service, wiped after each request and grown only for a
    // larger one: a new secret per request would repeat the setup of secret memory and the TLB
    // flush of giving it back, for every keystroke.
    let mut request = Secret::zeroed(REQUEST_BUFFER.min(most));
    loop {
        let mut length = [0; 4];
        if streams.read_exact(&mut length).is_err() {
            return;
        }
        let length = u32::from_le_bytes(length) as usize;
        if length > most || length > FRAME_LIMIT {
            return;
        }
        if length > request.capacity() {
            // The old buffer goes first: both at once would hold twice the locked memory.
            drop(request);
            request = Secret::zeroed(length.max(REQUEST_BUFFER));
        }
        if streams
            .read_exact(&mut request.as_mut_bytes()[..length])
            .is_err()
        {
            return;
        }
        let reply = answer(&request.as_bytes()[..length]);
        request.as_mut_bytes()[..length].zeroize();
        let Ok(length) = u32::try_from(reply.as_bytes().len()) else {
            return;
        };
        let sent = streams
            .write_all(&length.to_le_bytes())
            .and_then(|()| streams.write_all(reply.as_bytes()))
            .and_then(|()| streams.flush());
        if sent.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The deadline's own instant is late, as every instant past it; before it, and without a
    /// deadline, nothing is.
    #[test]
    fn the_deadline_s_own_instant_is_late() {
        let at = Instant::now();
        let until = Until::new(Some(at), None);
        assert!(until.late_at(at));
        assert!(until.late_at(at + Duration::from_nanos(1)));
        assert!(!until.late_at(at - Duration::from_nanos(1)));
        assert!(!Until::new(None, None).late_at(at));
    }

    /// Whatever a start failed by, once its deadline has come it is late, and says by what.
    #[test]
    fn a_failure_past_the_deadline_is_late_and_keeps_its_words() {
        let refused = || io::Error::new(io::ErrorKind::PermissionDenied, "refused");
        let now = Instant::now();
        let late = late_past(Some(now), refused());
        assert_eq!(late.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            late.to_string(),
            "the worker did not answer in time: refused"
        );
        for later in [None, now.checked_add(Duration::from_secs(3600))] {
            let early = late_past(later, refused());
            assert_eq!(early.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    /// On a 32-bit system an answer longer than a `Secret` can hold is refused before anything is
    /// allocated, whatever the caller's limit.
    #[cfg(target_pointer_width = "32")]
    #[test]
    fn an_answer_past_what_a_secret_holds_is_refused() {
        let mut header = &u32::MAX.to_le_bytes()[..];
        let refused = read_answer(
            |buffer| io::Read::read_exact(&mut header, buffer),
            usize::MAX,
        );
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    /// A channel in memory: the requests to read and the answers written.
    struct Channel<'a>(&'a [u8], Vec<u8>);

    impl io::Read for Channel<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.0.read(buffer)
        }
    }

    impl io::Write for Channel<'_> {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.1.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Every complete request is taken, in turn, and answered in a frame of its own, up to the
    /// first that is longer than allowed or cut short; the parent takes an answer of the same
    /// lengths.
    #[test]
    fn every_complete_request_is_taken_and_answered() {
        const MOST: usize = 64;
        let frame = |bytes: &[u8]| {
            let length = u32::try_from(bytes.len()).unwrap().to_le_bytes();
            [&length[..], bytes].concat()
        };
        let longest = [7_u8; MOST];
        let over = frame(&[7; MOST + 1]);
        let whole = frame(&longest);
        let cases: [(&[&[u8]], &[u8]); 8] = [
            (&[], &[]),
            (&[], &over),
            (&[], &whole[..MOST]),
            (&[b""], &[]),
            (&[&longest], &over),
            (&[b"a"], &whole[..4]),
            (&[&longest, b"ab"], &[]),
            (&[b"ab", &longest], &[1, 0, 0]),
        ];
        for (expected, rest) in cases {
            let mut input: Vec<u8> = expected.iter().flat_map(|bytes| frame(bytes)).collect();
            input.extend_from_slice(rest);
            let mut taken: Vec<Vec<u8>> = Vec::new();
            let mut channel = Channel(&input, Vec::new());
            requests(&mut channel, MOST, |request| {
                taken.push(request.to_vec());
                let mut reply = Secret::with_capacity(request.len() + 1);
                reply.push(request).unwrap();
                reply.push(b"!").unwrap();
                reply
            });
            assert_eq!(taken, expected);
            let answers: Vec<u8> = (expected.iter())
                .flat_map(|bytes| frame(&[bytes, &b"!"[..]].concat()))
                .collect();
            assert_eq!(channel.1, answers);
            let mut left = &input[..];
            let answer = read_answer(|buffer| io::Read::read_exact(&mut left, buffer), MOST);
            let answer = answer.ok().map(|answer| answer.as_bytes().to_vec());
            assert_eq!(answer.as_deref(), expected.first().copied());
        }
    }

    /// A roster is a count and as many distinct, nonzero, ascending IDs, or zero for none.
    #[test]
    fn only_complete_ordered_rosters_are_accepted() {
        fn parse(words: &[u32]) -> io::Result<Option<Vec<u32>>> {
            let bytes: Vec<_> = words.iter().flat_map(|n| n.to_le_bytes()).collect();
            read_roster(&mut bytes.as_slice(), 1 << 16)
        }
        assert_eq!(parse(&[0]).unwrap(), None);
        assert_eq!(parse(&[2, 1, u32::MAX]).unwrap(), Some(vec![1, u32::MAX]));
        let refused = |words: &[u32]| parse(words).unwrap_err().kind();
        assert_eq!(refused(&[2, 1]), io::ErrorKind::UnexpectedEof);
        // The last is refused for its count, before what it lacks is read.
        for bad in [&[1, 0][..], &[2, 1, 1], &[2, 9, 8], &[65_537]] {
            assert_eq!(refused(bad), io::ErrorKind::InvalidData, "{bad:?}");
        }
    }

    /// A count past the limit is refused before anything is reserved for it, whatever the caller
    /// allows, on 32-bit targets too, where four bytes for each of `u32::MAX` would not fit a
    /// `usize`; a full roster at the limit is read.
    #[test]
    fn a_roster_is_held_to_its_limit_whatever_the_caller_allows() {
        for count in [u32::MAX, u32::try_from(ROSTER_LIMIT + 1).unwrap()] {
            let refused = read_roster(&mut &count.to_le_bytes()[..], usize::MAX);
            assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
        let full = u32::try_from(ROSTER_LIMIT).unwrap();
        let mut bytes = full.to_le_bytes().to_vec();
        bytes.extend((1..=full).flat_map(u32::to_le_bytes));
        let ids = read_roster(&mut bytes.as_slice(), usize::MAX)
            .unwrap()
            .unwrap();
        assert_eq!((ids.len(), ids.last()), (ROSTER_LIMIT, Some(&full)));
        let fewer = read_roster(&mut bytes.as_slice(), ROSTER_LIMIT - 1);
        assert_eq!(fewer.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn whole_process_is_mandatory_even_without_caller_requirements() {
        let mut found = crate::protect::Findings::new();
        found.check(Protection::NoCoreDumps, true, false);
        let report = found.finish();
        for required in [&[][..], &[Protection::NoCoreDumps]] {
            assert!(
                matches!(admit(report, true, required), Err(WorkerError::Missing(m)) if m.missing.contains(&Protection::WholeProcess))
            );
        }
    }

    #[test]
    fn a_required_thread_only_measure_cannot_admit_a_worker() {
        let mut found = crate::protect::Findings::new();
        found.check(Protection::WholeProcess, true, true);
        found.check(Protection::NoNewSockets, true, false);
        assert!(
            matches!(admit(found.finish(), true, &[Protection::NoNewSockets]), Err(WorkerError::Missing(m)) if m.missing == [Protection::NoNewSockets])
        );
    }

    /// A refused start says which refusal it was.
    #[test]
    fn a_refused_start_says_why() {
        let missing = Missing {
            missing: vec![Protection::NoCoreDumps],
            isolation: Isolation::default(),
        };
        let texts = [
            WorkerError::Start(io::ErrorKind::BrokenPipe.into()).to_string(),
            WorkerError::Unclean.to_string(),
            WorkerError::Missing(missing).to_string(),
        ];
        assert!(texts[2].ends_with("no core dumps"), "{texts:?}");
        let unique: std::collections::BTreeSet<&String> = texts.iter().collect();
        assert_eq!(unique.len(), texts.len(), "{texts:?}");
    }

    /// A Windows channel, read the same on any system: the pipe's name gives the parent's
    /// number, a dot and 128 bits, and the nonce follows; never for a worker on the terminal.
    #[test]
    fn a_windows_channel_names_the_parent_and_random_bits() {
        let random = "0123456789abcdef0123456789abcdef";
        let good = format!("{PIPE_PREFIX}00001f2a.{random},{random}");
        assert!(windows_channel(false, Some(&good)));
        assert!(!windows_channel(true, Some(&good)));
        for bad in [
            format!("{PIPE_PREFIX}{random},{random}"),
            format!("{PIPE_PREFIX}1f2a.{random},{random}"),
            format!("{PIPE_PREFIX}00001f2a.{random}0,{random}"),
            format!("{PIPE_PREFIX}00001f2a-{random},{random}"),
            format!("{PIPE_PREFIX}00001f2a.{random}"),
        ] {
            assert!(!windows_channel(false, Some(&bad)), "{bad}");
        }
        assert!(!windows_channel(false, None));
    }

    /// The worker's setting: options, the terminal, and the name of a pipe where there is one.
    #[test]
    fn a_setting_is_read_as_the_parent_writes_it() {
        #[cfg(not(windows))]
        assert_eq!(setting("5,1"), Some((5, true, "")));
        #[cfg(windows)]
        {
            let pipe = format!("{PIPE_PREFIX}00001f2a.0123456789abcdef0123456789abcdef");
            let name = format!("{pipe},fedcba9876543210fedcba9876543210");
            assert_eq!(
                setting(&format!("5,0,{name}")),
                Some((5, false, name.as_str()))
            );
            let nonce = ",fedcba9876543210fedcba9876543210";
            for bad in [
                format!("0,1,{name}"),
                format!("0,0,{pipe}"),
                format!("0,0,{pipe},"),
                format!("0,0,{name},extra"),
                format!("0,0,{name}0"),
                format!("0,0,{}", name.to_uppercase()),
                format!("0,0,{PIPE_PREFIX}0123456789abcdef0123456789abcdef{nonce}"),
                format!("0,0,{PIPE_PREFIX}0001f2a.0123456789abcdef0123456789abcdef{nonce}"),
                format!("0,0,{PIPE_PREFIX}00001F2A.0123456789abcdef0123456789abcdef{nonce}"),
                format!("0,0,{PIPE_PREFIX}00001f2a0123456789abcdef0123456789abcdef{nonce}"),
                "5,1".into(),
            ] {
                assert!(setting(&bad).is_none(), "{bad}");
            }
        }
        // On Unix nothing follows the two flags, not even a comma.
        #[cfg(unix)]
        assert!(setting("0,0,").is_none() && setting("0,0,3.17").is_none());
        // A memory limit past 64 GiB crosses whole; bits above the limit, or a number past 64
        // bits, are no setting.
        #[cfg(unix)]
        {
            let widest = Options::new().limit_memory(u32::MAX).to_bits();
            assert_eq!(widest, 0xFFFF_FFFF_0000);
            assert_eq!(setting(&format!("{widest},0")), Some((widest, false, "")));
            assert_eq!(setting("281474976710656,0"), None);
            assert_eq!(setting("18446744073709551616,0"), None);
        }
        // No other text: a flag that is neither 0 nor 1, or an option this crate does not have.
        for other in [
            "", "none", "x,1", "+1,0", "01,0", "00,0", "7", "0,2", "0,true", "256,0",
        ] {
            assert_eq!(setting(other), None, "{other}");
        }
    }

    /// A wait looks again at its deadline, and every 20 ms where a cancel can end it; only the
    /// flag, of the two waits, makes a cancel, and only the crate's own error counts as one.
    #[test]
    fn a_wait_looks_for_its_cancel_often_and_for_its_deadline_at_it() {
        let now = Instant::now();
        let soon = Some(now + Duration::from_millis(5));
        let later = Some(now + Duration::from_secs(5));
        let flag = AtomicBool::new(false);
        assert!(Until::default().unbounded());
        assert_eq!(Until::default().next_look(now), None);
        assert_eq!(
            Until::new(later, None).next_look(now),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            Until::new(None, Some(&flag)).next_look(now),
            Some(Duration::from_millis(20))
        );
        assert_eq!(
            Until::new(later, Some(&flag)).next_look(now),
            Some(Duration::from_millis(20))
        );
        assert_eq!(
            Until::new(soon, Some(&flag)).next_look(now),
            Some(Duration::from_millis(5))
        );
        assert!(!Until::new(None, Some(&flag)).cancelled());
        flag.store(true, Ordering::SeqCst);
        assert!(Until::new(None, Some(&flag)).cancelled());
        assert!(!Until::new(later, None).cancelled());
        assert!(is_cancel(&cancelled()));
        assert!(!is_cancel(&io::Error::other("the call was cancelled")));
        assert!(!is_cancel(&io::ErrorKind::Interrupted.into()));
    }

    /// A report is taken only as a worker of this crate writes it.
    #[test]
    fn a_report_of_other_bytes_is_refused() {
        let mut report = [0; REPORT_BYTES];
        report[..Protection::COUNT].copy_from_slice(&Isolation::default().to_bytes());
        assert!(matches!(understood(&report), Some((_, false))));
        report[Protection::COUNT] = 1;
        assert!(matches!(understood(&report), Some((_, true))));
        report[Protection::COUNT] = 2;
        assert!(understood(&report).is_none());
        report[Protection::COUNT] = 1;
        report[0] = 16;
        assert!(understood(&report).is_none());
    }
}
