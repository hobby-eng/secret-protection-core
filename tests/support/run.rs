//! Reports each integration check, including why a whole check was skipped or a subcase
//! could not run. A partially exercised check prints its reason alongside the result.
#![allow(dead_code, reason = "each test program uses a part of the runner")]

use std::io::Read;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

/// The exit status of a role that cannot make its check on this system.
pub(crate) const SKIPPED: i32 = 77;

/// Targets that have this crate's Linux seccomp filter.
pub(crate) const LINUX_SECCOMP: bool = cfg!(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
));

/// What the check now running could not do here: all of it, or a part.
enum Mark {
    Whole(String),
    Part(String),
}

static MARK: Mutex<Option<Mark>> = Mutex::new(None);

/// How many checks failed so far; [`finish`] fails the program when any did.
static FAILED: AtomicUsize = AtomicUsize::new(0);

/// Whether this process runs checks, as [`run`] does, and so prints what is marked; a role leaves
/// that to the process that started it.
static RUNS_CHECKS: AtomicBool = AtomicBool::new(false);

/// The process that runs the checks.
#[cfg(unix)]
static RUNNER: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

/// What a test program does before anything else, in each of its roles too.
pub(crate) fn first_steps() {
    #[cfg(unix)]
    let_signals_through();
    #[cfg(target_os = "linux")]
    keep_collectors_out();
    // Read here, before any isolation, and kept.
    #[cfg(target_os = "linux")]
    first_user_namespace();
}

/// Read the actual limits. A window isolation can set them both to zero while
/// leaving the process dumpable, so core_dumps_off alone cannot check them.
#[cfg(target_os = "linux")]
pub(crate) fn core_limits() -> libc::rlimit {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the live, writable limit structure.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut limit) };
    assert_eq!(read, 0, "{}", std::io::Error::last_os_error());
    limit
}

/// Keeps a program that collects crashes, as Ubuntu's does, out of the time that a program started
/// from here takes to end by an abort, which it can hold up for many seconds on a busy machine: at a
/// limit of 1 for core dumps Linux starts none, and at 0 it still does. `false` where the hard limit
/// is 0, which lets no program set it.
#[cfg(target_os = "linux")]
pub(crate) fn keep_collectors_out() -> bool {
    let mut limit = core_limits();
    limit.rlim_cur = 1;
    // SAFETY: setrlimit reads the live limit structure and keeps no pointer.
    limit.rlim_max >= 1 && unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const limit) == 0 }
}

/// How long to wait for a program to end by an abort that is to take `within` at most: a minute more
/// where a collector cannot be kept out of it.
#[cfg(unix)]
pub(crate) fn for_an_abort(within: Duration) -> Duration {
    #[cfg(target_os = "linux")]
    if !keep_collectors_out() {
        return within + Duration::from_mins(1);
    }
    within
}

/// Lets every signal through on the calling thread, a test program's first and before it starts
/// another, as the program that started it may have left some blocked: a check or a role that wants
/// one blocked blocks it itself.
#[cfg(unix)]
pub(crate) fn let_signals_through() {
    // SAFETY: an all-zero set is valid; sigemptyset writes it and pthread_sigmask reads it.
    unsafe {
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut none);
        let set = libc::pthread_sigmask(libc::SIG_SETMASK, &raw const none, std::ptr::null_mut());
        assert_eq!(set, 0);
    }
}

/// Blocks `signals` on the calling thread (`SIG_BLOCK`) or lets them through (`SIG_UNBLOCK`).
#[cfg(unix)]
pub(crate) fn set_mask(how: libc::c_int, signals: &[libc::c_int]) {
    // SAFETY: a set on the stack, filled by sigemptyset and sigaddset, read by pthread_sigmask.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for &signal in signals {
            libc::sigaddset(&mut set, signal);
        }
        assert_eq!(libc::pthread_sigmask(how, &set, std::ptr::null_mut()), 0);
    }
}

/// What the terminal's functions answer once the process is ending.
pub(crate) const ENDING: &str = "the process is ending: the terminal stays as it is";
/// What a write to a private screen answers that a signal handler stopped, as [`refusal_in_full`] says it.
pub(crate) const STOPPED: &str = "Interrupted: a signal handler asked for the terminal back: the \
                                  private screen takes no more";

/// `bytes` of memory, where the process is given them now, its own until they are dropped. They are
/// looked at: a compiler leaves out an allocation that nothing looks at, and takes it for given.
pub(crate) fn given(bytes: usize) -> Option<Vec<u8>> {
    let mut memory = Vec::new();
    memory.try_reserve_exact(bytes).ok()?;
    std::hint::black_box(&mut memory);
    Some(memory)
}

/// Asks for 512 MiB, past the memory limit that a role sets next, and gives the check to make once
/// it is set: they are refused. Where they were not given before it either, by a limit of the
/// launcher's or for want of memory, that shows nothing of the limit set here, and is told.
pub(crate) fn refused_past_the_limit() -> impl FnOnce() {
    const PAST: usize = 512 << 20;
    let given_before = given(PAST).is_some();
    move || {
        assert!(
            given(PAST).is_none(),
            "512 MiB are given past the memory limit"
        );
        if !given_before {
            not_checked_off_ci(
                "a reservation refused past the memory limit: one like it is refused before the \
                 limit too",
            );
        }
    }
}

/// What a refused call says, `None` where it went through. A check compares it with the refusal it
/// is about: one that takes any error takes a failure of its own set-up for it.
pub(crate) fn refusal<T>(answer: std::io::Result<T>) -> Option<String> {
    answer.err().map(|error| error.to_string())
}

/// As [`refusal`], with the kind before it.
pub(crate) fn refusal_in_full<T>(answer: std::io::Result<T>) -> Option<String> {
    answer
        .err()
        .map(|error| format!("{:?}: {error}", error.kind()))
}

/// Runs one check unless a `--skip <part of its name>` argument leaves it out, as the standard
/// harness does. A sanitizer puts its own `mlock` in, which locks nothing, so the checks of
/// locked memory have to be left out under it. A failed check does not stop the next ones, as
/// in the standard harness: [`finish`] fails the program at the end.
pub(crate) fn run(name: &str, check: impl FnOnce() + std::panic::UnwindSafe) {
    RUNS_CHECKS.store(true, Ordering::Relaxed);
    #[cfg(unix)]
    RUNNER.get_or_init(std::process::id);
    let arguments: Vec<String> = std::env::args().collect();
    let left_out = arguments
        .windows(2)
        .any(|pair| pair[0] == "--skip" && name.contains(pair[1].as_str()))
        || std::env::var("SPC_ONLY").is_ok_and(|only| !name.contains(&only));
    if left_out {
        return println!("test {name} ... ignored");
    }
    if std::panic::catch_unwind(check).is_err() {
        #[cfg(unix)]
        end_a_forked_child();
        FAILED.fetch_add(1, Ordering::SeqCst);
        MARK.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        return println!("test {name} ... FAILED");
    }
    match MARK.lock().unwrap().take() {
        Some(Mark::Whole(reason)) => println!("test {name} ... ignored, {reason}"),
        Some(Mark::Part(reason)) => println!("test {name} ... ok, but not checked here: {reason}"),
        None => println!("test {name} ... ok"),
    }
}

/// Ends a child of `fork` whose part of a check panicked, at once and without its parent's exit
/// handlers: the parent reads the failure from its exit status, and the next checks are the
/// parent's to run.
#[cfg(unix)]
fn end_a_forked_child() {
    if RUNNER
        .get()
        .is_some_and(|&runner| runner != std::process::id())
    {
        // SAFETY: _exit ends this process at once and takes no pointer.
        unsafe { libc::_exit(101) };
    }
}

/// The code that `child` ended with, which is what `fork` answered its parent. A `fork` that made
/// no child fails the check here, before a wait for "-1", any child, could answer for one, and so
/// does a child that a signal ended.
#[cfg(unix)]
pub(crate) fn code_of_child(child: libc::pid_t) -> i32 {
    assert!(child > 0, "fork: {}", std::io::Error::last_os_error());
    let mut status = 0;
    loop {
        // SAFETY: waits for one positive child PID and writes into a live status slot.
        let waited = unsafe { libc::waitpid(child, &raw mut status, 0) };
        if waited == child {
            break;
        }
        let error = std::io::Error::last_os_error();
        assert!(
            waited == -1 && error.kind() == std::io::ErrorKind::Interrupted,
            "waitpid: {error}"
        );
    }
    assert!(
        libc::WIFEXITED(status),
        "a signal ended the child: {status:#x}"
    );
    libc::WEXITSTATUS(status)
}

/// Fails the program when a check failed, once every check had its turn.
pub(crate) fn finish() {
    let failed = FAILED.load(Ordering::SeqCst);
    assert_eq!(failed, 0, "{failed} checks failed: see FAILED above");
}

/// Marks the check now running as one this system cannot make, for `reason`. A role ends itself
/// with [`skip_role`] instead: a mark it made would end with it.
pub(crate) fn skip(reason: &str) {
    assert!(
        RUNS_CHECKS.load(Ordering::Relaxed),
        "a role skips with skip_role: {reason}"
    );
    *MARK.lock().unwrap() = Some(Mark::Whole(reason.to_owned()));
}

/// Marks the check now running as [`skip`] does, but for a reason CI must never have, such as a
/// missing pseudo-terminal, where it fails instead.
pub(crate) fn skip_off_ci(reason: &str) {
    never_on_ci(reason);
    skip(reason);
}

/// Marks a part as left out as [`not_checked`] does, but for a reason CI must never have, where the
/// check fails instead.
pub(crate) fn not_checked_off_ci(part: &str) {
    never_on_ci(part);
    not_checked(part);
}

fn never_on_ci(reason: &str) {
    assert!(std::env::var_os("CI").is_none(), "on CI: {reason}");
}

/// Marks the check now running as made but for `part`, which this system cannot check. A role
/// says it on its standard error, which the check that started it reads ([`role_ended`]).
#[allow(
    clippy::print_stderr,
    reason = "a role's part goes to its parent on standard error"
)]
pub(crate) fn not_checked(part: &str) {
    if !RUNS_CHECKS.load(Ordering::Relaxed) {
        return eprintln!("{NOT_CHECKED}{part}");
    }
    mark_part(part);
}

/// Adds `part` to what the check now running left out, once however many of its roles say so; one
/// marked as not made at all stays so.
fn mark_part(part: &str) {
    let mut mark = MARK.lock().unwrap();
    *mark = Some(match mark.take() {
        None => Mark::Part(part.to_owned()),
        // Whole parts are compared: one may be the beginning of another.
        Some(Mark::Part(before)) if !format!("; {before}; ").contains(&format!("; {part}; ")) => {
            Mark::Part(format!("{before}; {part}"))
        }
        Some(marked) => marked,
    });
}

/// Ends a role that cannot make its check on this system: its parent reports the check skipped.
#[allow(
    clippy::print_stderr,
    reason = "the reason goes to the parent on standard error"
)]
pub(crate) fn skip_role(reason: &str) -> ! {
    eprintln!("{reason}");
    std::process::exit(SKIPPED)
}

/// Ends a role as [`skip_role`] does, but for a reason CI must never have, such as a missing
/// pseudo-terminal, where it fails instead.
pub(crate) fn skip_role_off_ci(reason: &str) -> ! {
    never_on_ci(reason);
    skip_role(reason)
}

/// The Landlock ABI of the kernel; 0 or less without Landlock.
#[cfg(target_os = "linux")]
pub(crate) fn landlock_abi() -> libc::c_long {
    // SAFETY: with a null attribute and the version flag the call only returns a number.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0_usize,
            1_u32,
        )
    };
    let refused = std::io::Error::last_os_error();
    // An isolation's filter lets the call through; a refusal of its own says nothing of the kernel.
    let by_filter = abi < 0 && refused.raw_os_error() == Some(libc::EACCES);
    assert!(!by_filter, "the Landlock ABI: {refused}");
    abi
}

/// The prefix of a line on standard error by which a role says that a part was not checked.
pub(crate) const NOT_CHECKED: &str = "not checked here: ";

/// Reads how a role ended: whether it could make its check at all, and every part it could not,
/// which the check now running is marked with. Asserts that it did not fail.
pub(crate) fn role_ended(role: &str, status: ExitStatus, stderr: &[u8]) {
    let said = String::from_utf8_lossy(stderr);
    if status.code() == Some(SKIPPED) {
        return skip(said.trim());
    }
    assert!(status.success(), "{role}: {status} {said}");
    for part in said
        .lines()
        .filter_map(|line| line.strip_prefix(NOT_CHECKED))
    {
        mark_part(part);
    }
}

/// How long a check waits for one step of a role: far longer than any takes on a machine held up,
/// and far shorter than a whole job of CI.
const STEP: Duration = Duration::from_secs(600);

/// A role in a process of its own, of which no step is waited for past a limit: the process is
/// ended and collected then, and the check fails with the name of the step.
pub(crate) struct Started {
    role: &'static str,
    child: Child,
    /// Each byte of its standard output; the end of the channel is the end of that.
    said: Receiver<u8>,
    /// All of its standard error, once that has ended.
    errors: Receiver<Vec<u8>>,
    limit: Duration,
}

impl Started {
    /// Starts `command`, which plays `role`.
    pub(crate) fn new(role: &'static str, command: &mut Command) -> Self {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = child.stdout.take().unwrap();
        let (say, said) = channel();
        std::thread::spawn(move || {
            let mut byte = [0_u8; 1];
            while output.read_exact(&mut byte).is_ok() {
                let _ = say.send(byte[0]);
            }
        });
        let mut output = child.stderr.take().unwrap();
        let (tell, errors) = channel();
        std::thread::spawn(move || {
            let mut all = Vec::new();
            let _ = output.read_to_end(&mut all);
            let _ = tell.send(all);
        });
        Self {
            role,
            child,
            said,
            errors,
            limit: STEP,
        }
    }

    /// Its standard input, for the check to write to and to close.
    pub(crate) const fn input(&mut self) -> ChildStdin {
        self.child.stdin.take().unwrap()
    }

    /// Waits until the role says with one byte that it has come to `step`; `false` where it ended
    /// instead, and [`Started::ends`] tells how.
    pub(crate) fn reaches(&mut self, step: &str) -> bool {
        match self.said.recv_timeout(self.limit) {
            Ok(_) => true,
            Err(RecvTimeoutError::Disconnected) => false,
            Err(RecvTimeoutError::Timeout) => self.give_up(step),
        }
    }

    /// Waits for the role's end, by when `step` is done, and reads how it ended as [`role_ended`].
    pub(crate) fn ends(mut self, step: &str) {
        let start = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            if start.elapsed() > self.limit {
                self.give_up(step);
            }
            std::thread::sleep(Duration::from_millis(2));
        };
        let said = self.errors.recv_timeout(self.limit).unwrap();
        role_ended(self.role, status, &said);
    }

    fn give_up(&mut self, step: &str) -> ! {
        let _ = self.child.kill();
        let status = self.child.wait().unwrap();
        // A process that the role left may hold its standard error open.
        let said = (self.errors.recv_timeout(Duration::from_secs(5))).unwrap_or_default();
        panic!(
            "{}: {step}: not within {:?}, and ended: {status} {}",
            self.role,
            self.limit,
            String::from_utf8_lossy(&said)
        );
    }
}

/// A check that fails in between leaves no process behind.
impl Drop for Started {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The role that never says that it is ready, and the one that says so and never ends.
pub(crate) const STALLED: [&str; 2] = ["never-ready", "never-ends"];

/// The [`STALLED`] roles, which end by themselves only long after their check gave them up.
pub(crate) fn stalled_role(role: &str) {
    use std::io::Write;
    if role == STALLED[1] {
        std::io::stdout().write_all(b".").unwrap();
        std::io::stdout().flush().unwrap();
    }
    std::thread::sleep(STEP);
}

/// A role that does not come to a step, or does not end, fails its check within the limit, with the
/// step's name, and is gone by then. `command` gives what starts a role.
pub(crate) fn a_role_that_stalls_is_ended(command: fn(&str) -> Command) {
    let fails = |mut started: Started, wait: fn(Started)| {
        started.limit = Duration::from_millis(300);
        let number = started.child.id();
        let start = Instant::now();
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| wait(started)));
        assert!(start.elapsed() < STEP / 2);
        // Collected too: a process that ended and is not collected still takes signal 0.
        #[cfg(unix)]
        {
            let number = libc::pid_t::try_from(number).unwrap();
            // SAFETY: kill takes numbers; signal 0 only asks for the process.
            assert_eq!(unsafe { libc::kill(number, 0) }, -1);
            let gone = std::io::Error::last_os_error();
            assert_eq!(gone.raw_os_error(), Some(libc::ESRCH), "{gone}");
        }
        #[cfg(not(unix))]
        let _ = number;
        *failed.unwrap_err().downcast::<String>().unwrap()
    };
    let start = |role| Started::new(role, &mut command(role));
    let said = fails(start(STALLED[0]), |mut started| {
        started.reaches("the readiness");
    });
    assert!(
        said.contains("never-ready: the readiness: not within"),
        "{said}"
    );
    let mut ready = start(STALLED[1]);
    assert!(ready.reaches("the readiness"));
    let said = fails(ready, |started| started.ends("the end"));
    assert!(said.contains("never-ends: the end: not within"), "{said}");
}

/// The role that leaves parts of its check out, and the one that fails: with
/// [`a_role_tells_what_it_left_out`].
pub(crate) const PART_LEFT_OUT: &str = "part-left-out";
pub(crate) const FAILING: &str = "failing";
/// What the first of them leaves out, the first part twice.
const PARTS: [&str; 3] = ["a part not here", "another part", "a part not here"];

/// The [`PART_LEFT_OUT`] role.
pub(crate) fn part_left_out_role() {
    PARTS.into_iter().for_each(not_checked);
}

/// What the [`FAILING`] role says.
const FAILS: &str = "a role that fails, as asked";

/// The [`FAILING`] role.
pub(crate) fn failing_role() {
    panic!("{FAILS}");
}

/// What a role leaves out, by the same call as a check of the runner's own, and a failure of it
/// reach the check that started it, through a process of its own; a role that did all says
/// nothing. `start` runs a role to its end, `whole` is one that leaves nothing out.
pub(crate) fn a_role_tells_what_it_left_out(start: fn(&str) -> std::process::Output, whole: &str) {
    let read = |role: &str| {
        let output = start(role);
        role_ended(role, output.status, &output.stderr);
        MARK.lock().unwrap().take()
    };
    assert!(read(whole).is_none(), "a role that did all");
    assert!(
        matches!(read(PART_LEFT_OUT), Some(Mark::Part(parts)) if parts == PARTS[..2].join("; ")),
        "a role that left two parts out"
    );
    let failed = std::panic::catch_unwind(|| read(FAILING).is_some())
        .expect_err("a role that failed ends the check that started it");
    let said = failed.downcast_ref::<String>().unwrap();
    assert!(said.contains(FAILS), "{said}");
}

/// Runs `work` and tells how long it took, in microseconds that a thread adds up every 5 ms, from
/// when `work` last set them to 0. A pause of the whole test, as a thermal guard freezes it, or of
/// that thread adds 100 ms at most, so it is not taken for slow work. Without one the time is no
/// shorter than the clock's, but for less than a microsecond at each addition, and longer by an
/// addition or two. A `work` that panics ends the count as well, so that its panic, not a hang, is
/// what the test shows.
pub(crate) fn unpaused<T>(work: impl FnOnce(&AtomicU32) -> T) -> (T, Duration) {
    let counted = AtomicU32::new(0);
    counted_in(&counted, || work(&counted))
}

/// [`unpaused`] that adds the time up in `counted`, for a thread that goes on after `work` to set
/// it to 0: what that one does then is no part of the time.
pub(crate) fn counted_in<T>(counted: &AtomicU32, work: impl FnOnce() -> T) -> (T, Duration) {
    /// Marks the work done when dropped, after a return or during an unwind.
    struct Done<'a>(&'a AtomicBool);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    /// What one addition counts at most.
    const PAUSED: Duration = Duration::from_millis(100);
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
        work()
    });
    let counted = u64::from(counted.load(Ordering::Relaxed));
    (result, Duration::from_micros(counted))
}

/// A file of /proc as text. A name in it, a mapped file's path or a command's, need not be UTF-8
/// and reads with U+FFFD for what is not; the fields around it are ASCII and read as they are.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn proc_text(path: impl AsRef<std::path::Path>) -> std::io::Result<String> {
    std::fs::read(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// What `read` gave of a file of the system's; `None` where there is no such file, as on a kernel
/// built without what it tells of. Another failure tells nothing of that, and ends the check.
#[track_caller]
pub(crate) fn if_there<T>(read: std::io::Result<T>) -> Option<T> {
    match read {
        Ok(told) => Some(told),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("a file of the system's: {error}"),
    }
}

/// Where /proc shows the process this program knows as `id`; `None` where /proc is of another PID
/// namespace than this program, as in a container that mounted none of its own: `id` is then no
/// process there, or another one.
#[cfg(target_os = "linux")]
pub(crate) fn proc_of(id: u32) -> Option<std::path::PathBuf> {
    let own = std::fs::read_link("/proc/self").unwrap();
    let status = proc_text("/proc/self/status").unwrap();
    shows_own_numbers(&own.to_string_lossy(), &status, std::process::id())
        .then(|| format!("/proc/{id}").into())
}

/// Whether /proc names processes by the numbers of the namespace in which this one is `id`: where
/// it does, `link`, its own entry there, is that number, and `status`, where it lists the process's
/// numbers from /proc's namespace down to its own (since Linux 4.1), lists that one alone.
#[cfg(target_os = "linux")]
fn shows_own_numbers(link: &str, status: &str, id: u32) -> bool {
    let numbers = status.lines().find_map(|line| line.strip_prefix("NSpid:"));
    let id = id.to_string();
    link == id && numbers.is_none_or(|numbers| numbers.split_whitespace().eq([id.as_str()]))
}

/// Numbers that agree by chance, a namespace further down, are not the same ones.
#[cfg(target_os = "linux")]
pub(crate) fn numbers_of_another_namespace_are_told() {
    for (link, status, same) in [
        ("7", "Name:\tx\nNSpid:\t7\nNSpgid:\t7\n", true),
        ("7", "Name:\tx\n", true),
        ("7", "NSpid:\t7\t7\n", false),
        ("41", "NSpid:\t41\t7\n", false),
        ("41", "Name:\tx\n", false),
        ("", "", false),
    ] {
        assert_eq!(
            shows_own_numbers(link, status, 7),
            same,
            "{link} {status:?}"
        );
    }
}

/// The number that /proc gives the calling thread among those of its process, which `gettid` does
/// not give where /proc is of another PID namespace.
#[cfg(target_os = "linux")]
pub(crate) fn own_thread() -> String {
    let own = std::fs::read_link("/proc/thread-self").unwrap();
    own.file_name().unwrap().to_string_lossy().into_owned()
}

/// A tracer outside a nested Linux PID namespace is invisible to the process.
#[cfg(target_os = "linux")]
pub(crate) fn initial_pid_namespace() -> bool {
    if_there(std::fs::read_link("/proc/self/ns/pid"))
        .is_some_and(|link| link.as_os_str() == "pid:[4026531836]")
}

/// Whether Yama keeps the user's processes from attaching to processes they did not start.
#[cfg(target_os = "linux")]
pub(crate) fn attaching_restricted() -> bool {
    if_there(std::fs::read("/proc/sys/kernel/yama/ptrace_scope"))
        .is_some_and(|scope| matches!(scope.first(), Some(b'1'..=b'3')))
}

/// Whether CI signed this test program with the hardened runtime, as it does in a run of its own:
/// only then does macOS confirm `NoMemoryReading`.
#[cfg(target_os = "macos")]
pub(crate) fn hardened() -> bool {
    std::env::var_os("SECRET_PROTECTION_CORE_TEST_HARDENED").is_some()
}

/// Whether the program started in the first user namespace, where no process of its user outside
/// it holds the right to attach to it. Read once: main calls it before any isolation moves the
/// process into a namespace of its own.
#[cfg(target_os = "linux")]
pub(crate) fn first_user_namespace() -> bool {
    static FIRST: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FIRST.get_or_init(|| in_first_user_namespace() == Some(true))
}

/// Whether the calling thread holds the capability of this number in its user namespace; `None`
/// where /proc does not tell.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn holds_capability(number: u32) -> Option<bool> {
    capability_in(&proc_text("/proc/thread-self/status").ok()?, number)
}

/// The same, as this /proc status of a thread says it.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn capability_in(status: &str, number: u32) -> Option<bool> {
    let effective = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))?;
    let effective = u64::from_str_radix(effective.trim(), 16).ok()?;
    Some(effective & (1 << number) != 0)
}

/// Whether the process is in the first user namespace now; `None` where /proc does not tell.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn in_first_user_namespace() -> Option<bool> {
    let link = std::fs::read_link("/proc/self/ns/user").ok()?;
    Some(link.as_os_str() == "user:[4026531837]")
}

#[cfg(target_os = "linux")]
pub(crate) fn check_memory_reading(isolation: secret_protection_core::Isolation) {
    use secret_protection_core::{Outcome, Protection};
    let expected = if initial_pid_namespace() && first_user_namespace() {
        Outcome::Confirmed
    } else {
        Outcome::Unknown
    };
    assert_eq!(isolation.outcome(Protection::NoMemoryReading), expected);
}

/// The flags of this process's return-address policy as Windows answers them, `None` where it
/// does not: shadow stacks on x86-64, pointer authentication on ARM64.
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn windows_returns_flags() -> Option<u32> {
    #[cfg(target_arch = "aarch64")]
    use windows_sys::Win32::System::Threading::ProcessUserPointerAuthPolicy as POLICY;
    #[cfg(target_arch = "x86_64")]
    use windows_sys::Win32::System::Threading::ProcessUserShadowStackPolicy as POLICY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessMitigationPolicy};
    let mut flags = 0_u32;
    // SAFETY: the call writes four bytes of flags into `flags`, which lives for the call; the
    // pseudo handle of this process needs no closing.
    let read = unsafe {
        GetProcessMitigationPolicy(GetCurrentProcess(), POLICY, (&raw mut flags).cast(), 4)
    } != 0;
    read.then_some(flags)
}

/// Whether those flags guard return addresses, read here apart from the library: on x86-64
/// shadow stacks on (bit 0) and not in audit mode (bit 1), which only logs a broken return; on
/// ARM64 pointer authentication on (bit 0).
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn windows_returns_guarded(flags: u32) -> bool {
    if cfg!(target_arch = "x86_64") {
        flags & 0b11 == 0b01
    } else {
        flags & 1 == 1
    }
}
