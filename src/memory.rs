//! [`available_memory`]: how much memory a new allocation can have now, as the system and the
//! limits the process is in tell it, [`lockable_bytes`]: how much more the process may lock, and
//! [`unlocked_counts`]: how many of its secrets went into pages not locked.

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many buffers, work areas and protected stacks of the process have held a secret in pages
/// not locked, which can reach swap, including the baseline inherited at ordinary Unix fork
/// ([`unlocked_counts`]).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnlockedCounts {
    /// Buffers written to: `Secret`, `ClosedSecret` and `SecretVec`, those the crate makes for
    /// itself included, such as a reading's.
    pub buffers: usize,
    /// Work areas borrowed for writing.
    pub work_areas: usize,
    /// Stacks that work ran on (`run_on_protected_stack`).
    pub stacks: usize,
}

/// The kinds that [`UnlockedCounts`] counts apart.
pub(crate) enum Unlocked {
    Buffer,
    WorkArea,
    /// Not on WebAssembly, which runs no work on a stack of its own.
    #[cfg(any(unix, windows))]
    Stack,
}

static BUFFERS: AtomicUsize = AtomicUsize::new(0);
static WORK_AREAS: AtomicUsize = AtomicUsize::new(0);
static STACKS: AtomicUsize = AtomicUsize::new(0);

/// Counts one more of `kind` that holds a secret in pages not locked.
pub(crate) fn count_unlocked(kind: Unlocked) {
    let counter = match kind {
        Unlocked::Buffer => &BUFFERS,
        Unlocked::WorkArea => &WORK_AREAS,
        #[cfg(any(unix, windows))]
        Unlocked::Stack => &STACKS,
    };
    counter.fetch_add(1, Ordering::Relaxed);
}

/// How many buffers, work areas and protected stacks of the process have held a secret in pages not
/// locked, each counted once, from its first write: on Windows also a `ClosedSecret` whose closing
/// took its lock, and on WebAssembly, where nothing is locked, every one written. Lending a mutable
/// slice that is not empty counts as a write; reading into a buffer counts once a read brings bytes,
/// fails or unwinds out of the reader, as such a read may have written part of the secret, not at
/// an end of input nor at an unwind that comes later; the room it was lent is wiped at the drop
/// whatever came, an end of input, an error or an unwind. A job reads the counts
/// before and after: the difference includes other threads' buffers and leaves out buffers counted
/// before. Each field is read alone and wraps after `usize::MAX`; a child of an ordinary Unix fork
/// starts from its parent's counts.
pub fn unlocked_counts() -> UnlockedCounts {
    UnlockedCounts {
        buffers: BUFFERS.load(Ordering::Relaxed),
        work_areas: WORK_AREAS.load(Ordering::Relaxed),
        stacks: STACKS.load(Ordering::Relaxed),
    }
}

/// The bytes a new allocation can have now without the system swapping or ending the process: the
/// least of the system's free memory and the room left under each limit the process is in, as far
/// as the system tells them; `None` where it tells none, as on WebAssembly. An estimate of the
/// moment, as other processes take memory too; docs/API.md lists what each system counts. Read it
/// before isolation, which may refuse /proc and /sys.
pub fn available_memory() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let figures = {
        let read = |path| std::fs::read(path).unwrap_or_default();
        let [data, address, lock] = crate::os::soft_limits();
        let counted = crate::os::new_pages_are_locked() && lock_limit_lifted() != Some(true);
        linux_figures(
            &read("/proc/meminfo"),
            &read("/proc/self/status"),
            crate::swap::cgroup::memory_room(),
            [data, address, lock.filter(|_| counted)],
            [
                &read("/proc/sys/vm/overcommit_memory"),
                &read("/proc/sys/vm/admin_reserve_kbytes"),
                &read("/proc/sys/vm/user_reserve_kbytes"),
            ],
        )
    };
    #[cfg(target_vendor = "apple")]
    let figures = [crate::os::free_memory()];
    #[cfg(windows)]
    let figures = crate::os::memory_figures();
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows
    )))]
    let figures: [Option<u64>; 0] = [];
    least(figures)
}

/// What Linux and Android tell: the system's free memory from /proc/meminfo, the room `group` that
/// the process's groups leave, the room under its limits of data, of addresses and, where every new
/// mapping is locked, of locked memory, whose use /proc/self/status gives, and what the system still
/// promises where it promises no more than it has.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn linux_figures(
    meminfo: &[u8],
    status: &[u8],
    group: Option<u64>,
    [data, address, lock]: [Option<u64>; 3],
    overcommit: [&[u8]; 3],
) -> [Option<u64>; 6] {
    [
        kib_field(meminfo, b"MemAvailable:"),
        group,
        room(data, kib_field(status, b"VmData:")),
        room(address, kib_field(status, b"VmSize:")),
        room(lock, kib_field(status, b"VmLck:")),
        commit_room(meminfo, status, overcommit),
    ]
}

/// What a process may still have promised where vm.overcommit_memory, `mode`, is 2: the kernel then
/// refuses memory past `CommitLimit`, less what the two settings of vm.admin_reserve_kbytes and
/// vm.user_reserve_kbytes keep back, the second no more than a 32nd of the process's addresses
/// (`__vm_enough_memory` in mm/util.c). `None` in the other modes, which set no such limit. A
/// setting that cannot be read counts as the most the kernel sets by itself.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn commit_room(meminfo: &[u8], status: &[u8], [mode, admin, user]: [&[u8]; 3]) -> Option<u64> {
    if mode.trim_ascii() != b"2" {
        return None;
    }
    let setting = |text: &[u8], most_kib: u64| {
        let told = std::str::from_utf8(text).ok();
        let told = told.and_then(|text| text.trim_ascii().parse().ok());
        told.unwrap_or(most_kib).saturating_mul(1024)
    };
    let user = setting(user, 128 << 10);
    let of_process = kib_field(status, b"VmSize:").map_or(user, |size| user.min(size / 32));
    let kept = setting(admin, 8 << 10).saturating_add(of_process);
    let used = kib_field(meminfo, b"Committed_AS:").map(|used| used.saturating_add(kept));
    room(kib_field(meminfo, b"CommitLimit:"), used)
}

/// The least of the figures the system told: zero where a limit leaves no room.
fn least<const N: usize>(figures: [Option<u64>; N]) -> Option<u64> {
    figures.into_iter().flatten().min()
}

/// Estimates how many more bytes the process can lock. The crate first tries to return
/// cached pages. If the cache is busy, those pages still count as in use.
///
/// On Linux and Android the estimate subtracts `VmLck` from the soft `RLIMIT_MEMLOCK`,
/// after a one-time attempt to raise it to the hard limit. On macOS it subtracts wired memory.
/// Unknown usage with a known limit gives `Some(0)`. An unlimited `RLIMIT_MEMLOCK` gives `None`,
/// and so does Linux for a thread with `CAP_IPC_LOCK` in the initial user namespace: the limit does
/// not hold for it, and this call then leaves it as it is. Android always counts the limit.
///
/// Windows returns `None`. A new allocation can request a larger working set, which
/// Windows may refuse. iOS and WebAssembly also return `None` because the limit is unknown.
pub fn lockable_bytes() -> Option<u64> {
    #[cfg(any(unix, windows))]
    crate::os::give_back_kept();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let status = std::fs::read("/proc/self/status").unwrap_or_default();
        if lock_limit_lifted() == Some(true) {
            return None;
        }
        room(crate::os::lock_limit(), kib_field(&status, b"VmLck:"))
    }
    #[cfg(target_os = "macos")]
    {
        room(crate::os::lock_limit(), crate::os::wired_bytes())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        None
    }
}

/// Whether no limit holds what the calling thread locks: the kernel asks that thread's capability,
/// in the first user namespace. `None` where /proc does not tell.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn lock_limit_lifted() -> Option<bool> {
    let thread = std::fs::read("/proc/thread-self/status").ok()?;
    if locks_without_limit(&thread) {
        first_user_namespace()
    } else {
        Some(false)
    }
}

/// Whether the effective capabilities in `status`, a thread's /proc status, hold `CAP_IPC_LOCK`,
/// bit 14, which lets that thread lock past the limit in the first user namespace
/// ([`first_user_namespace`]); not where they cannot be read.
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn locks_without_limit(status: &[u8]) -> bool {
    const CAP_IPC_LOCK: u32 = 14;
    (status.split(|&byte| byte == b'\n'))
        .find_map(|line| line.strip_prefix(b"CapEff:"))
        .and_then(|caps| std::str::from_utf8(caps).ok())
        .and_then(|caps| u64::from_str_radix(caps.trim(), 16).ok())
        .is_some_and(|caps| caps >> CAP_IPC_LOCK & 1 == 1)
}

/// Whether the process is in the first user namespace, where alone `CAP_IPC_LOCK` lifts the
/// limit; `None` where that cannot be told, as on Android.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn first_user_namespace() -> Option<bool> {
    #[cfg(target_os = "linux")]
    return (std::fs::read_link("/proc/self/ns/user").ok())
        .map(|_| crate::os::in_first_user_namespace());
    #[cfg(target_os = "android")]
    None
}

/// The room under a process limit, from its use: `None` without a limit; a use that cannot be
/// read takes the whole limit.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    windows,
    test
))]
pub(crate) fn room(limit: Option<u64>, used: Option<u64>) -> Option<u64> {
    let limit = limit?;
    Some(limit.saturating_sub(used.unwrap_or(limit)))
}

/// The value of a /proc line "Name:   1234 kB", in bytes.
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(crate) fn kib_field(text: &[u8], name: &[u8]) -> Option<u64> {
    let line = text
        .split(|&byte| byte == b'\n')
        .find_map(|line| line.strip_prefix(name))?;
    let value = std::str::from_utf8(line).ok()?.trim().strip_suffix(" kB")?;
    value.trim_end().parse::<u64>().ok()?.checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A field is read in kibibytes, by its whole name, and nothing else counts.
    #[test]
    fn a_proc_field_is_read_in_kibibytes() {
        let meminfo = b"MemTotal:  16 kB\nMemAvailable:    5242880 kB\nVmData:\t 8 kB\n";
        assert_eq!(kib_field(meminfo, b"MemAvailable:"), Some(5 << 30));
        assert_eq!(kib_field(meminfo, b"VmData:"), Some(8 << 10));
        assert_eq!(kib_field(meminfo, b"MemFree:"), None);
        for refused in [&b"X: 12\n"[..], b"X: -1 kB\n", b"X: 1 MB\n", b"X: kB\n"] {
            assert_eq!(kib_field(refused, b"X:"), None, "{refused:?}");
        }
        assert_eq!(kib_field(b"X: 18014398509481984 kB\n", b"X:"), None);
    }

    /// A limit leaves what its use does not take, and no byte where the use cannot be read; where
    /// there is no limit, none is told.
    #[test]
    fn a_limit_leaves_what_its_use_does_not_take() {
        assert_eq!(room(Some(100), Some(30)), Some(70));
        assert_eq!(room(Some(100), Some(130)), Some(0));
        assert_eq!(room(Some(100), None), Some(0));
        assert_eq!(room(None, Some(30)), None);
    }

    /// `CAP_IPC_LOCK` is bit 14 of the effective set, read in hexadecimal; a set that cannot be
    /// read holds none.
    #[test]
    fn the_lock_capability_is_read_from_the_effective_set() {
        assert!(locks_without_limit(
            b"CapInh:\t0\nCapEff:\t0000000000004000\n"
        ));
        assert!(locks_without_limit(b"CapEff:\t000001ffffffffff\n"));
        assert!(!locks_without_limit(
            b"CapEff:\t0000000000003fff\nCapBnd:\t4000\n"
        ));
        assert!(!locks_without_limit(b"CapPrm:\t4000\n"));
        assert!(!locks_without_limit(b"CapEff:\tzz\n"));
    }

    /// The least figure told counts, a limit used up as zero, and nothing told is no figure.
    #[test]
    fn the_least_room_told_counts() {
        assert_eq!(least([]), None);
        assert_eq!(least([None, None]), None);
        assert_eq!(least([Some(7), None, Some(3), Some(5)]), Some(3));
        let spent = [room(Some(10), Some(12)), room(Some(10), None)];
        assert_eq!(spent, [Some(0); 2]);
        assert_eq!(least([Some(7), spent[0], None]), Some(0));
    }

    /// On Linux and Android the figure is the least of the free memory, the groups' room and what
    /// the process's use leaves of either limit, worked out here by hand from one set of files.
    #[test]
    fn the_figure_is_the_least_of_what_linux_tells() {
        const MIB: u64 = 1 << 20;
        let meminfo = b"MemTotal: 4194304 kB\nMemFree: 8 kB\nMemAvailable: 1048576 kB\n";
        let status = b"VmSize:\t  204800 kB\nVmLck:\t  10240 kB\nVmData:\t  102400 kB\n";
        let least_of = |group, limits| {
            least(linux_figures(
                meminfo,
                status,
                group,
                limits,
                [b"0\n", b"", b""],
            ))
        };
        assert_eq!(least_of(None, [None; 3]), Some(1024 * MIB));
        // Each limit is lower than the free memory only by what the process uses of it.
        let (data, address, lock) = (Some(1100 * MIB), Some(1200 * MIB), Some(1010 * MIB));
        assert_eq!(least_of(None, [data, None, None]), Some(1000 * MIB));
        assert_eq!(least_of(None, [None, address, None]), Some(1000 * MIB));
        assert_eq!(least_of(None, [None, None, lock]), Some(1000 * MIB));
        assert_eq!(
            least_of(Some(900 * MIB), [data, address, lock]),
            Some(900 * MIB)
        );
        assert_eq!(least_of(Some(2048 * MIB), [None; 3]), Some(1024 * MIB));
        // A use that is not told takes the whole limit; free memory not told leaves the others.
        let untold = linux_figures(b"", b"", Some(MIB), [data, None, lock], [b""; 3]);
        assert_eq!(untold, [None, Some(MIB), Some(0), None, Some(0), None]);
        // Where neither /proc nor a limit tells anything there is no figure.
        assert_eq!(
            least(linux_figures(b"", b"", None, [None; 3], [b""; 3])),
            None
        );
    }

    /// Where the system promises no more memory than it has, what it keeps back is no room either,
    /// and in the other modes of vm.overcommit_memory nothing is counted.
    #[test]
    fn a_system_that_promises_no_more_than_it_has_leaves_the_rest_of_that() {
        const MIB: u64 = 1 << 20;
        let meminfo = b"MemAvailable: 9 kB\nCommitLimit: 1048576 kB\nCommitted_AS: 524288 kB\n";
        // A 32nd of the process's addresses: 10 MiB and 1 GiB.
        let (small, large) = (b"VmSize: 327680 kB\n", b"VmSize: 33554432 kB\n");
        let (admin, user) = (b"8192\n", b"131072\n");
        let room = |status: &[u8], settings| commit_room(meminfo, status, settings);
        assert_eq!(
            room(small, [b"2\n", admin, user]),
            Some((512 - 8 - 10) * MIB)
        );
        assert_eq!(
            room(large, [b"2\n", admin, user]),
            Some((512 - 8 - 128) * MIB)
        );
        assert_eq!(room(large, [b"2\n", b"0\n", b"1024\n"]), Some(511 * MIB));
        // What is not told is taken as the most the kernel sets by itself.
        assert_eq!(room(b"", [b"2\n", b"", b""]), Some((512 - 8 - 128) * MIB));
        for other in [&b"0\n"[..], b"1\n", b"22\n", b""] {
            assert_eq!(room(small, [other, admin, user]), None, "{other:?}");
        }
        let two: [&[u8]; 3] = [b"2\n", b"", b""];
        assert_eq!(
            commit_room(b"CommitLimit: 1048576 kB\n", small, two),
            Some(0)
        );
        let spent = b"CommitLimit: 1024 kB\nCommitted_AS: 2048 kB\n";
        assert_eq!(commit_room(spent, small, two), Some(0));
        assert_eq!(commit_room(b"Committed_AS: 1 kB\n", small, two), None);
    }

    /// Runs the check below apart: it locks every later mapping of its process.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn once_all_memory_is_locked_the_lock_limit_counts() {
        crate::os::alone(module_path!(), "all_memory_locked_counts_alone");
    }

    /// Whether `figure`, told while every new mapping is locked, is the room `left` under the lock
    /// limit: `None` where it may not be told there. It is never more, and less only where another
    /// limit left about as little at the looks before and after that lock, `others`: where they
    /// tell none, as where a sandbox hides the free memory, nothing else is known that could.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn is_the_lock_room(figure: Option<u64>, left: u64, others: Option<u64>) -> Option<bool> {
        // What other programs may take between two looks.
        const BETWEEN: u64 = 1 << 20;
        let figure = figure.filter(|&figure| figure <= left)?;
        let less = || others.is_some_and(|others| others <= left + BETWEEN);
        (figure == left || less()).then_some(figure == left)
    }

    /// The figure has to be the lock limit's room to the byte, unless another limit leaves less.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_wrong_figure_under_the_lock_limit_is_told_from_a_right_one() {
        const KIB: u64 = 1 << 10;
        const LEFT: u64 = 64 * KIB;
        const AMPLE: Option<u64> = Some(1 << 30);
        for (figure, left, others, told) in [
            (Some(LEFT), LEFT, AMPLE, Some(true)),
            (Some(0), 0, AMPLE, Some(true)),
            // No figure before the lock, and one that was zero.
            (Some(LEFT), LEFT, None, Some(true)),
            (Some(0), LEFT, Some(0), Some(false)),
            (Some(4 * KIB), LEFT, Some(8 * KIB), Some(false)),
            // More than is left, by whatever little, and whatever else there is.
            (Some(LEFT + 1), LEFT, AMPLE, None),
            (Some(1), 0, AMPLE, None),
            (Some(LEFT + 1), LEFT, Some(0), None),
            (Some(LEFT + 1), LEFT, None, None),
            // Less, with nothing that leaves less.
            (Some(LEFT - 1), LEFT, AMPLE, None),
            (Some(0), LEFT, AMPLE, None),
            (Some(0), LEFT, None, None),
            (None, LEFT, AMPLE, None),
            (None, LEFT, None, None),
        ] {
            let found = is_the_lock_room(figure, left, others);
            assert_eq!(found, told, "{figure:?} of {left}, {others:?}");
        }
    }

    /// The bytes of a page.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[expect(unsafe_code, reason = "sysconf is a foreign function")]
    fn page() -> u64 {
        // SAFETY: sysconf takes a number and only reads.
        u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap()
    }

    /// What one look at a process whose new mappings are all locked shows.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    struct Look {
        /// Whether the library finds them locked.
        told: bool,
        /// What the limit leaves, by the count of the kernel.
        left: u64,
        figure: Option<u64>,
        /// Whether a mapping of a page more than that was had.
        more: bool,
        /// Whether one of just that was; `None` where nothing is left.
        whole: Option<bool>,
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    impl Look {
        /// A look under a lock limit of `limit`, as the kernel counts the same use before and after;
        /// `None` where that is not told, or never the same.
        #[expect(unsafe_code, reason = "mmap and munmap are foreign functions")]
        fn under(limit: u64) -> Option<Self> {
            let page = page();
            let maps = |bytes: u64| {
                let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
                let kind = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
                // SAFETY: a new mapping that nothing uses, given back at once.
                unsafe {
                    let new = libc::mmap(std::ptr::null_mut(), bytes, libc::PROT_READ, kind, -1, 0);
                    new != libc::MAP_FAILED && libc::munmap(new, bytes) == 0
                }
            };
            let used = || kib_field(&std::fs::read("/proc/self/status").ok()?, b"VmLck:");
            (0..100).find_map(|_| {
                let before = used()?;
                let left = limit.saturating_sub(before);
                let look = Self {
                    told: crate::os::new_pages_are_locked(),
                    left,
                    figure: available_memory(),
                    more: maps(left + page),
                    whole: (left > 0).then(|| maps(left)),
                };
                (used()? == before).then_some(look)
            })
        }
    }

    /// Once every new mapping is locked the figure is what the lock limit leaves, no matter who
    /// asked for that, and never more: a mapping of a page more is refused. Where no other limit
    /// leaves less, a mapping of as much is had. So it is under a limit of several megabytes, under
    /// the few pages that many systems give, and under none.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    #[ignore = "locks the memory of its process; run by once_all_memory_is_locked_the_lock_limit_counts"]
    #[expect(
        unsafe_code,
        reason = "mlockall, munlockall, getrlimit and setrlimit are foreign functions"
    )]
    fn all_memory_locked_counts_alone() {
        if lock_limit_lifted() != Some(false) {
            return crate::os::not_checked("the lock limit, which does not hold here");
        }
        assert!(!crate::os::new_pages_are_locked());
        let hard = crate::os::lock_limit().unwrap_or(u64::MAX);
        let mut limits = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes the struct, which lives for the call.
        let read = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut limits) };
        assert_eq!(read, 0);
        let page = page();
        for limit in [8 << 20, 64 << 10, 0].map(|limit: u64| limit.min(hard) / page * page) {
            let lowered = libc::rlimit {
                rlim_cur: libc::rlim_t::try_from(limit).unwrap(),
                ..limits
            };
            // What the looks allocate is there once one was made, before anything is locked: no
            // allocation of theirs asks for a new mapping then, which is refused past the limit.
            let _ = Look::under(limit);
            let before = available_memory();
            // SAFETY: mlockall takes flags; setrlimit reads the struct. The limit is lowered after
            // the lock, which the kernel refuses under a limit of zero.
            let locked = unsafe {
                libc::mlockall(libc::MCL_FUTURE | libc::MCL_ONFAULT) == 0
                    && libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const lowered) == 0
            };
            let look = locked.then(|| Look::under(limit));
            // Before an answer is given: Android's allocator ends the process where a mapping of
            // its own is refused past the limit, as one was that the harness needed after this.
            // SAFETY: setrlimit reads the struct; munlockall takes nothing.
            unsafe {
                assert_eq!(libc::munlockall(), 0);
                assert_eq!(libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const limits), 0);
            }
            let Some(look) = look else {
                return crate::os::not_checked("a lock of all memory, which the system refuses");
            };
            let look = look.expect("the count of what is locked never stays the same");
            let (left, figure) = (look.left, look.figure);
            let others = [before, available_memory()].into_iter().flatten().min();
            assert!(look.told, "{limit}: new mappings are locked");
            assert!(!look.more, "{limit}: a page more than {left} was had");
            let Some(lock_is_least) = is_the_lock_room(figure, left, others) else {
                panic!("{limit}: {figure:?} told, {left} left to lock, {others:?} beside");
            };
            if lock_is_least {
                assert_ne!(look.whole, Some(false), "{limit}: {left} were refused");
            } else {
                crate::os::not_checked(&format!(
                    "a lock limit of {limit} as the least of all: another leaves less"
                ));
            }
        }
    }

    /// Every system but WebAssembly gives a figure, Linux and Android where /proc/meminfo can be
    /// read, which a sandbox may refuse. How large it is changes from one moment to the next, so no
    /// second reading bounds it here.
    #[test]
    fn a_figure_is_told_where_the_system_has_one() {
        let figure = available_memory();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::io::ErrorKind::{NotFound, PermissionDenied};
            let told = match std::fs::read_to_string("/proc/meminfo") {
                Err(hidden) if [NotFound, PermissionDenied].contains(&hidden.kind()) => false,
                text => text.unwrap().contains("MemAvailable:"),
            };
            if !told {
                let what = "the system's free memory, which /proc/meminfo does not tell";
                return crate::os::not_checked(what);
            }
        }
        // Zero is an answer too, as where the job of a Windows process leaves it no room.
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            windows
        ))]
        assert!(figure.is_some());
        #[cfg(target_arch = "wasm32")]
        assert_eq!(figure, None);
    }
}
