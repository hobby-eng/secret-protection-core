//! Giving up a real controlling terminal, as `Options::leave_terminal` asks, by a session leader,
//! by a member of its session and by a leader that has none; a clearing of the main thread's stack
//! deeper than it is, with the least margin and a raised one; and a clearing in a child of `fork`
//! that another thread made.

use std::process::{Command, Stdio};

use secret_protection_core as protect;

/// Starts `role` again with `env` set, its standard input empty, and expects it to end well.
fn role_ends_well(role: &str, prepare: impl FnOnce(&mut Command)) {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .env(crate::ROLE, role)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    prepare(&mut command);
    let output = command.output().unwrap();
    crate::support::role_ended(role, output.status, &output.stderr);
}

/// Starts the `terminal-leader` role, which makes a pseudo-terminal its controlling terminal.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn a_session_leader_keeps_its_terminal_and_a_member_gives_it_up() {
    role_ends_well("terminal-none", |_| {});
    role_ends_well("terminal-leader", |_| {});
}

/// The `terminal-none` role: the leader of a session of its own that has no controlling terminal
/// keeps none, and both the call and the isolation say that it is without one.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn terminal_none_role() {
    use protect::{Isolation, Options, Outcome, Protection};
    // SAFETY: setsid takes nothing; this process leads no group.
    assert!(unsafe { libc::setsid() } > 0);
    assert_eq!(protect::leads_session(), Some(true));
    assert!(!controlling_terminal_opens(), "a new session has none");
    assert_eq!(protect::give_up_terminal(), Ok(()));
    let isolation = Isolation::enter_with(Options::new().leave_terminal());
    let outcome = isolation.outcome(Protection::NoControllingTerminal);
    assert_eq!(outcome, Outcome::Confirmed, "{isolation:?}");
}

/// The `terminal-leader` role: the leader of a session of its own with a controlling terminal
/// starts a member of that session, which gives the terminal up; then it asks the same and is
/// refused, as giving it up would hang the terminal up for the session.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn terminal_leader_role() {
    use protect::{Isolation, Options, Outcome, Protection};
    use std::os::fd::AsRawFd;
    let Some((_controller, terminal)) = crate::terminal::pseudo_terminal() else {
        crate::support::skip_role_off_ci("no pseudo-terminal");
    };
    // SAFETY: setsid, signal and ioctl take integers; the descriptor is this process's.
    unsafe {
        assert!(libc::setsid() > 0);
        // The session ends with a hangup once the controller closes, at the end of the role.
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        #[cfg(target_vendor = "apple")]
        let take = libc::c_ulong::from(libc::TIOCSCTTY);
        #[cfg(not(target_vendor = "apple"))]
        let take = libc::TIOCSCTTY;
        assert_eq!(libc::ioctl(terminal.as_raw_fd(), take, 0), 0);
    }
    assert!(controlling_terminal_opens(), "the role has its terminal");
    // The member first: once isolated, this process starts no program.
    role_ends_well("terminal-member", |_| {});
    assert_eq!(protect::leads_session(), Some(true));
    let kept = protect::give_up_terminal();
    assert_eq!(kept, Err(protect::TerminalKept::SessionLeader));
    let isolation = Isolation::enter_with(Options::new().leave_terminal());
    assert_eq!(
        isolation.outcome(Protection::NoControllingTerminal),
        Outcome::Refused,
        "{isolation:?}"
    );
    // macOS's sandbox opens no terminal that is not on a standard stream; there the outcome, read
    // back before the sandbox, stands for this.
    #[cfg(target_os = "linux")]
    assert!(controlling_terminal_opens(), "the leader kept its terminal");
}

/// The `terminal-member` role: a member of a session with a controlling terminal, not its
/// leader, gives the terminal up, and `/dev/tty` then opens no more.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn terminal_member_role() {
    use protect::{Isolation, Options, Outcome, Protection};
    assert!(controlling_terminal_opens(), "the member has the terminal");
    assert_eq!(protect::leads_session(), Some(false));
    let isolation = Isolation::enter_with(Options::new().leave_terminal());
    assert_eq!(
        isolation.outcome(Protection::NoControllingTerminal),
        Outcome::Confirmed,
        "{isolation:?}"
    );
    assert!(isolation.no_controlling_terminal);
    // As for the leader: on macOS the sandbox would refuse the open whatever happened.
    #[cfg(target_os = "linux")]
    assert!(
        !controlling_terminal_opens(),
        "the member gave the terminal up"
    );
}

/// Whether `/dev/tty`, the process's controlling terminal, opens; a descriptor that does is closed
/// at once.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn controlling_terminal_opens() -> bool {
    // SAFETY: open reads the NUL-terminated literal; a descriptor it gives is closed at once.
    unsafe {
        let descriptor = libc::open(c"/dev/tty".as_ptr(), libc::O_RDONLY | libc::O_NOCTTY);
        if descriptor >= 0 {
            libc::close(descriptor);
        }
        descriptor >= 0
    }
}

/// The stack limit the `deep-clearing` role starts with on Unix, and so its main thread's stack.
#[cfg(unix)]
const MAIN_STACK: usize = 32 << 20;

/// The stack limit of a role that starts under the hard limit `hard`: [`MAIN_STACK`], or all that
/// a lower hard limit allows.
#[cfg(unix)]
fn main_stack_under(hard: libc::rlim_t) -> libc::rlim_t {
    hard.min(MAIN_STACK as libc::rlim_t)
}

/// Whether a main stack that may grow to `limit` bytes holds work `deep` bytes down, with 1 MiB for
/// what is above it.
#[cfg(unix)]
const fn has_room(limit: usize, deep: usize) -> bool {
    limit >= deep + (1 << 20)
}

/// Ends the role where the main stack may not grow far enough for work `deep` bytes down.
#[cfg(unix)]
fn need_room(deep: usize) {
    let limit = stack_limit();
    if !has_room(limit, deep) {
        crate::support::skip_role(&format!(
            "the hard stack limit leaves the main stack {limit} bytes, too few for work {deep} \
             bytes down"
        ));
    }
}

/// What a role starts with, and which it can make its check with, under a hard limit lower than the
/// roles ask for, the usual ones and none.
#[cfg(unix)]
pub(crate) fn a_role_asks_no_more_stack_than_the_system_allows() {
    const MIB: usize = 1 << 20;
    for (hard, stack, clears, marks) in [
        (2 * MIB, 2 * MIB, false, false),
        (4 * MIB, 4 * MIB, true, false),
        (8 * MIB, 8 * MIB, true, true),
        (32 * MIB, 32 * MIB, true, true),
        (64 * MIB, 32 * MIB, true, true),
    ] {
        let given = main_stack_under(hard as libc::rlim_t);
        assert_eq!(given, stack as libc::rlim_t, "{hard}");
        let room = |deep| has_room(usize::try_from(given).unwrap(), deep);
        assert_eq!((room(CLEARED), room(MARKED)), (clears, marks), "{hard}");
    }
    let given = main_stack_under(libc::RLIM_INFINITY);
    assert_eq!(given, MAIN_STACK as libc::rlim_t);
}

/// How far down the `deep-clearing` role works at least, and the `stack-marks` role at most.
#[cfg(unix)]
const CLEARED: usize = 3 << 20;
#[cfg(unix)]
const MARKED: usize = 7 << 20;

/// Starts the `deep-clearing` role, on Unix with a main-thread stack of [`MAIN_STACK`].
pub(crate) fn a_clearing_of_the_main_stack_stops_above_its_end() {
    role_ends_well("deep-clearing", with_main_stack);
}

/// Gives the process that `command` starts a main-thread stack of [`MAIN_STACK`] on Unix, or as
/// much as a lower hard limit allows.
fn with_main_stack(command: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: between fork and exec the child calls only getrlimit and setrlimit, which may be
        // called there, on structs of its own stack.
        unsafe {
            command.pre_exec(|| {
                let mut limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                libc::getrlimit(libc::RLIMIT_STACK, &mut limit);
                limit.rlim_cur = main_stack_under(limit.rlim_max);
                libc::setrlimit(libc::RLIMIT_STACK, &limit);
                Ok(())
            });
        }
    }
    #[cfg(not(unix))]
    let _ = command;
}

/// The `deep-clearing` role. On Linux and Android, isolated and left no descriptor to open, so
/// that a clearing finds the main stack as isolation read it: a clearing deeper than the stack
/// has reached clears less than 1 MiB, also with no more than that of address space left; after
/// work took the stack 1 MiB short of its limit it reaches that far. Elsewhere it is cut short
/// above the stack's end. AddressSanitizer's larger frames clear less: that build leaves the role
/// out.
pub(crate) fn deep_clearing_role() {
    #[cfg(unix)]
    need_room(CLEARED);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _isolation = protect::Isolation::enter();
        let size = vm_size();
        let descriptors = limit_of(libc::RLIMIT_NOFILE);
        set_limit(
            libc::RLIMIT_NOFILE,
            libc::rlimit {
                rlim_cur: lowest_free(),
                ..descriptors
            },
        );
        let cleared = protect::clear_stack_bytes(usize::MAX);
        assert!(
            cleared < 1 << 20,
            "{cleared} bytes, past what the stack reached"
        );
        let room = limit_of(libc::RLIMIT_AS);
        let tight = libc::rlim_t::try_from(size + (1 << 20)).unwrap();
        set_limit(
            libc::RLIMIT_AS,
            libc::rlimit {
                rlim_cur: tight,
                ..room
            },
        );
        let cleared = protect::clear_stack_bytes(usize::MAX);
        set_limit(libc::RLIMIT_AS, room);
        assert!(
            cleared < 1 << 20,
            "{cleared} bytes, past what the stack reached"
        );
        let stack = stack_limit();
        deepen(stack - (1 << 20), 0);
        let cleared = protect::clear_stack_bytes(usize::MAX);
        set_limit(libc::RLIMIT_NOFILE, descriptors);
        assert!(
            cleared > stack - (2 << 20) && cleared < stack,
            "{cleared} of {stack}"
        );
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
    {
        let cleared = protect::clear_stack_bytes(usize::MAX);
        let stack = stack_limit();
        // Within 1 MiB of the whole: the frames' surplus over their 4 KiB, and what main used.
        assert!(
            cleared > stack.saturating_sub(1 << 20) && cleared < stack,
            "{cleared} of {stack}"
        );
    }
    #[cfg(not(unix))]
    {
        let cleared = protect::clear_stack_bytes(usize::MAX);
        assert!(cleared > 256 << 10, "{cleared}");
    }
    // The program goes on after the clearing, its stack whole.
    assert_eq!(protect::clear_stack_bytes(8 << 10), 8 << 10);
}

/// The mark the `stack-marks` role's work leaves on the stack.
#[cfg(any(target_os = "linux", target_os = "android"))]
const MARK: u8 = 0xA5;

/// Starts the `stack-marks` role, with a main-thread stack of [`MAIN_STACK`].
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn a_clearing_of_the_main_stack_leaves_none_of_its_work() {
    role_ends_well("stack-marks", with_main_stack);
}

/// The `stack-marks` role, on Linux and Android: work that took the main thread's stack 4 MiB
/// deep filled its frames with a mark, and a clearing deeper than that leaves none of it, in the
/// lowest page the stack reached too: in the short form, with a margin of 1 MiB, whose bound lies
/// far below what the work reached, and in steps of 16 KiB. Then shallow work at the deepest
/// point the stack has reached, whose floor lies a page or a step below that point: steps of
/// 16 KiB and of 8 KiB, and the short form right after the work, clear it too. AddressSanitizer's
/// redzones keep marks: that build leaves the role out.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn stack_marks_role() {
    use protect::{CLEARED_STACK_BYTES, CLEARING_CUSHION_BYTES, STACK_END_MARGIN_BYTES};
    need_room(MARKED);
    let anchor = 0_u8;
    let top = std::hint::black_box(&raw const anchor).addr();
    deepen(4 << 20, MARK);
    let seen = mark_below(top).unwrap();
    assert!(top - seen > 3 << 20, "control depth {}", top - seen);
    // Reading the mapping used stack space. Paint again before the first clearing.
    deepen(4 << 20, MARK);
    // Steps of 4 KiB in frames a little larger: the count stays under the depth it covers.
    let cleared = protect::clear_stack_bytes(usize::MAX);
    let here = std::hint::black_box(&raw const cleared).addr();
    assert!(cleared > 3 << 20, "{cleared}");
    no_marks_below(here, "the short form");
    deepen(4 << 20, MARK);
    let cleared = protect::clear_stack_steps::<protect::Step4K>(usize::MAX, 1 << 20);
    assert!(cleared > 3 << 20, "{cleared}");
    no_marks_below(here, "a margin of 1 MiB");
    deepen(4 << 20, MARK);
    let cleared =
        protect::clear_stack_steps::<protect::Step16K>(usize::MAX, STACK_END_MARGIN_BYTES);
    assert!(cleared > 3 << 20, "{cleared}");
    no_marks_below(here, "steps of 16 KiB");
    at_depth(5 << 20, &|| {
        let anchor = 0_u8;
        let top = std::hint::black_box(&raw const anchor).addr();
        let raw = marked::<{ 8 << 10 }>();
        let visible = mark_below(top);
        assert_eq!(raw, !MARK);
        assert!(visible.is_some(), "missing 8 KiB control at 5 MiB");
        let done = protect::with_cleared_stack_steps::<protect::Step16K, CLEARING_CUSHION_BYTES, _>(
            CLEARED_STACK_BYTES,
            STACK_END_MARGIN_BYTES,
            marked::<{ 8 << 10 }>,
        );
        let here = std::hint::black_box(&raw const done).addr();
        assert_eq!(done, !MARK);
        no_marks_below(here, "8 KiB of work at the deepest point, steps of 16 KiB");
    });
    at_depth(6 << 20, &|| {
        let anchor = 0_u8;
        let top = std::hint::black_box(&raw const anchor).addr();
        let raw = marked::<{ 2 << 10 }>();
        let visible = mark_below(top);
        assert_eq!(raw, !MARK);
        assert!(visible.is_some(), "missing 2 KiB control at 6 MiB");
        let done = protect::with_cleared_stack_steps::<protect::Step8K, CLEARING_CUSHION_BYTES, _>(
            CLEARED_STACK_BYTES,
            STACK_END_MARGIN_BYTES,
            marked::<{ 2 << 10 }>,
        );
        let here = std::hint::black_box(&raw const done).addr();
        assert_eq!(done, !MARK);
        no_marks_below(here, "2 KiB of work at the deepest point, steps of 8 KiB");
    });
    at_depth(MARKED, &|| {
        let anchor = 0_u8;
        let top = std::hint::black_box(&raw const anchor).addr();
        let raw = marked::<{ 2 << 10 }>();
        let visible = mark_below(top);
        assert_eq!(raw, !MARK);
        assert!(visible.is_some(), "missing 2 KiB control at 7 MiB");
        assert_eq!(marked::<{ 2 << 10 }>(), !MARK);
        let cleared = protect::clear_stack_bytes(usize::MAX);
        let here = std::hint::black_box(&raw const cleared).addr();
        assert!(cleared > 0);
        no_marks_below(
            here,
            "2 KiB of work at the deepest point, the short form after it",
        );
    });
}

/// Goes `bytes` deeper in frames of 64 KiB of zeros, and runs `work` at the bottom.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[inline(never)]
fn at_depth(bytes: usize, work: &dyn Fn()) {
    let mut frame = [0_u8; 64 << 10];
    std::hint::black_box(&mut frame);
    if bytes > 64 << 10 {
        at_depth(bytes - (64 << 10), work);
    } else {
        work();
    }
    std::hint::black_box(&mut frame);
}

/// Work that fills a frame of `N` bytes with the mark, and returns its complement.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[inline(never)]
fn marked<const N: usize>() -> u8 {
    let mut frame = [MARK; N];
    std::hint::black_box(&mut frame);
    !frame[N / 2]
}

/// Expects a `clearing` to have left none of the work's marks between the bottom of the
/// `[stack]` mapping and `here`, an address in the frame that called it.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[inline(never)]
fn no_marks_below(here: usize, clearing: &str) {
    assert_eq!(
        mark_below(here),
        None,
        "{clearing}: work's marks left on the stack"
    );
}

/// The first long run of the work's byte, in exactly the range used by both checks.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[inline(never)]
fn mark_below(here: usize) -> Option<usize> {
    use std::os::unix::fs::FileExt;
    let maps = std::fs::read("/proc/self/maps").unwrap();
    let bottom = String::from_utf8_lossy(&maps)
        .lines()
        .find(|line| line.ends_with("[stack]"))
        .and_then(|line| line.split('-').next())
        .and_then(|start| usize::from_str_radix(start, 16).ok())
        .unwrap();
    let mut below = vec![0_u8; here - bottom];
    let memory = std::fs::File::open("/proc/self/mem").unwrap();
    memory
        .read_exact_at(&mut below, u64::try_from(bottom).unwrap())
        .unwrap();
    let marked = below
        .windows(64)
        .position(|bytes| bytes.iter().all(|&byte| byte == MARK));
    marked.map(|offset| bottom + offset)
}

/// The stack limit, 32 MiB at most.
#[cfg(unix)]
fn stack_limit() -> usize {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the struct, which lives for the call.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_STACK, &mut limit) };
    assert_eq!(read, 0);
    usize::try_from(limit.rlim_cur)
        .unwrap_or(usize::MAX)
        .min(32 << 20)
}

/// The type of a limit's name, as each C library declares getrlimit's.
#[cfg(all(any(target_os = "linux", target_os = "android"), target_env = "gnu"))]
type Resource = libc::__rlimit_resource_t;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_env = "gnu")
))]
type Resource = libc::c_int;

/// The process's limit of `resource`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn limit_of(resource: Resource) -> libc::rlimit {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the struct, which lives for the call.
    let read = unsafe { libc::getrlimit(resource, &mut limit) };
    assert_eq!(read, 0);
    limit
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_limit(resource: Resource, limit: libc::rlimit) {
    // SAFETY: setrlimit reads the struct, which lives for the call.
    let set = unsafe { libc::setrlimit(resource, &limit) };
    assert_eq!(set, 0);
}

/// The lowest descriptor number free now: a limit at it leaves no descriptor to open.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn lowest_free() -> libc::rlim_t {
    // SAFETY: F_DUPFD makes a new descriptor of standard input at the lowest number free, which
    // is closed at once.
    let free = unsafe { libc::fcntl(0, libc::F_DUPFD, 0) };
    assert!(free >= 0);
    // SAFETY: closes the descriptor just made, which nothing else uses.
    unsafe { libc::close(free) };
    libc::rlim_t::try_from(free).unwrap()
}

/// The process's address space now, in bytes, as /proc/self/status gives it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn vm_size() -> usize {
    let status = crate::support::proc_text("/proc/self/status").unwrap();
    let size = status
        .lines()
        .find_map(|line| line.strip_prefix("VmSize:"))
        .unwrap();
    size.trim()
        .trim_end_matches("kB")
        .trim()
        .parse::<usize>()
        .unwrap()
        << 10
}

/// Work that takes the stack `bytes` deeper than its caller, in frames of 64 KiB it fills with
/// `mark`.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[inline(never)]
fn deepen(bytes: usize, mark: u8) {
    let mut frame = [mark; 64 << 10];
    std::hint::black_box(&mut frame);
    if bytes > 64 << 10 {
        deepen(bytes - (64 << 10), mark);
    }
    std::hint::black_box(&mut frame);
}

/// Starts the `thread-fork-clearing` role.
#[cfg(target_os = "linux")]
pub(crate) fn a_child_forked_by_a_thread_clears_that_threads_stack() {
    role_ends_well("thread-fork-clearing", |_| {});
}

/// The `thread-fork-clearing` role: isolated on its main thread, which notes that thread's stack,
/// it forks from a thread of 4 MiB. The child is the process's first thread but runs on the
/// forking thread's stack, and a clearing deeper than that stack takes most of it, which only that
/// thread's own end gives: the main stack's would clear nothing, the default depth 128 KiB. A child
/// made before the thread cleared anything looks for that end itself, one made after has it.
#[cfg(target_os = "linux")]
pub(crate) fn thread_fork_clearing_role() {
    let _isolation = protect::Isolation::enter();
    let forking = std::thread::Builder::new()
        .stack_size(4 << 20)
        .spawn(|| {
            let of_a_child = cleared_by_a_child();
            assert!(took_the_stack(protect::clear_stack_bytes(usize::MAX)));
            [of_a_child, cleared_by_a_child()]
        })
        .unwrap();
    for (made, status) in ["before", "after"].iter().zip(forking.join().unwrap()) {
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "a child made {made} the thread's own clearing did not take its stack: {status}"
        );
    }
}

/// Whether a clearing that wrote `cleared` bytes took most of a stack of 4 MiB.
#[cfg(target_os = "linux")]
fn took_the_stack(cleared: usize) -> bool {
    ((2 << 20)..(4 << 20)).contains(&cleared)
}

/// How a child of `fork` ended that cleared all of this thread's stack below it: with 0 where that
/// was the stack of 4 MiB.
#[cfg(target_os = "linux")]
fn cleared_by_a_child() -> libc::c_int {
    // SAFETY: glibc's fork takes malloc's locks before and resets them in the child, so the
    // clearing may allocate there; the child then only ends.
    let child = unsafe { libc::fork() };
    if child == 0 {
        let whole = took_the_stack(protect::clear_stack_bytes(usize::MAX));
        // SAFETY: _exit ends the child at once.
        unsafe { libc::_exit(i32::from(!whole)) };
    }
    assert!(child > 0);
    let mut status = 0;
    // SAFETY: waitpid writes the child's status into the int, which lives for the call.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    status
}
