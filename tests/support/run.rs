//! Reports each integration check, including why a whole check was skipped or a subcase
//! could not run. A partially exercised check prints its reason alongside the result.
#![allow(dead_code, reason = "each test program uses a part of the runner")]

use std::process::ExitStatus;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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

/// Runs one check unless a `--skip <part of its name>` argument leaves it out, as the standard
/// harness does. A sanitizer puts its own `mlock` in, which locks nothing, so the checks of
/// locked memory have to be left out under it. A failed check does not stop the next ones, as
/// in the standard harness: [`finish`] fails the program at the end.
pub(crate) fn run(name: &str, check: fn()) {
    RUNS_CHECKS.store(true, Ordering::Relaxed);
    #[cfg(unix)]
    RUNNER.get_or_init(std::process::id);
    let arguments: Vec<String> = std::env::args().collect();
    let left_out = arguments
        .windows(2)
        .any(|pair| pair[0] == "--skip" && name.contains(pair[1].as_str()));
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
    assert!(std::env::var_os("CI").is_none(), "on CI: {reason}");
    skip_role(reason)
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

/// The [`FAILING`] role.
pub(crate) fn failing_role() {
    panic!("a role that fails, as asked");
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
    let failing = std::panic::catch_unwind(|| read(FAILING).is_some());
    assert!(failing.is_err(), "a role that failed");
}

/// A file of /proc as text. A name in it, a mapped file's path or a command's, need not be UTF-8
/// and reads with U+FFFD for what is not; the fields around it are ASCII and read as they are.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn proc_text(path: impl AsRef<std::path::Path>) -> std::io::Result<String> {
    std::fs::read(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// A tracer outside a nested Linux PID namespace is invisible to the process.
#[cfg(target_os = "linux")]
pub(crate) fn initial_pid_namespace() -> bool {
    std::fs::read_link("/proc/self/ns/pid").is_ok_and(|link| link.as_os_str() == "pid:[4026531836]")
}

/// Whether Yama keeps the user's processes from attaching to processes they did not start.
#[cfg(target_os = "linux")]
pub(crate) fn attaching_restricted() -> bool {
    std::fs::read("/proc/sys/kernel/yama/ptrace_scope")
        .is_ok_and(|scope| matches!(scope.first(), Some(b'1'..=b'3')))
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

/// Whether the process is in the first user namespace now; `None` where /proc does not tell.
#[cfg(target_os = "linux")]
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
