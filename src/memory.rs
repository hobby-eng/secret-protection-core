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
    let figures = linux_figures(
        &std::fs::read("/proc/meminfo").unwrap_or_default(),
        &std::fs::read("/proc/self/status").unwrap_or_default(),
        crate::swap::cgroup::memory_room(),
        crate::os::data_and_address_limits(),
    );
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
/// the process's groups leave, and the room under its limits of data and of addresses, whose use
/// /proc/self/status gives.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn linux_figures(
    meminfo: &[u8],
    status: &[u8],
    group: Option<u64>,
    [data, address]: [Option<u64>; 2],
) -> [Option<u64>; 4] {
    [
        kib_field(meminfo, b"MemAvailable:"),
        group,
        room(data, kib_field(status, b"VmData:")),
        room(address, kib_field(status, b"VmSize:")),
    ]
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
        let status = b"VmPeak:\t 9 kB\nVmSize:\t  204800 kB\nVmData:\t  102400 kB\n";
        let least_of = |group, limits| least(linux_figures(meminfo, status, group, limits));
        assert_eq!(least_of(None, [None; 2]), Some(1024 * MIB));
        // Each limit is lower than the free memory only by what the process uses of it.
        let (data, address) = (Some(1100 * MIB), Some(1200 * MIB));
        assert_eq!(least_of(None, [data, None]), Some(1000 * MIB));
        assert_eq!(least_of(None, [None, address]), Some(1000 * MIB));
        assert_eq!(least_of(Some(900 * MIB), [data, address]), Some(900 * MIB));
        assert_eq!(least_of(Some(2048 * MIB), [None; 2]), Some(1024 * MIB));
        // A use that is not told takes the whole limit; free memory not told leaves the others.
        let untold = linux_figures(b"", b"", Some(MIB), [data, None]);
        assert_eq!(untold, [None, Some(MIB), Some(0), None]);
        // Where neither /proc nor a limit tells anything there is no figure.
        assert_eq!(least(linux_figures(b"", b"", None, [None; 2])), None);
    }

    /// Every system but WebAssembly gives a figure, Linux and Android where /proc/meminfo can be
    /// read, which a sandbox may refuse. How large it is changes from one moment to the next, so no
    /// second reading bounds it here.
    #[test]
    fn a_figure_is_told_where_the_system_has_one() {
        let figure = available_memory();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if !std::fs::read_to_string("/proc/meminfo")
            .is_ok_and(|text| text.contains("MemAvailable:"))
        {
            crate::os::not_checked("the system's free memory, which /proc/meminfo does not tell");
            return;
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
