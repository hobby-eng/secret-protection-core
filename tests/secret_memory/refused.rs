//! Secret memory that the kernel refuses beside other threads: what they are given meanwhile stays
//! theirs. This program puts `mmap` and `mremap` of its own before the C library's, which hand each
//! call on until a role asks for a refusal: a kernel that charges secret memory at the first touch
//! refuses neither.

use std::ops::Range;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use libc::{c_int, c_void};
use secret_protection_core::Secret;

use super::linux::{
    Mapping, first_in_secret_memory, in_secret_memory, lower_lock_limit, mappings,
    need_a_lock_limit,
};
use crate::patience::COMING;
use crate::secret_pages::gives;
use crate::support::{not_checked, skip_role, skip_role_off_ci};

/// The call that the stand-ins refuse now: none, the mapping of a file, or a mapping's move.
static REFUSED: AtomicU8 = AtomicU8::new(NOTHING);
const NOTHING: u8 = 0;
const FILE_MAPPED: u8 = 1;
const MAPPING_MOVED: u8 = 2;

/// What another thread was given at each refusal: where, and how many bytes, each [`THEIRS`].
static GIVEN: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());
const THEIRS: u8 = 0x5A;

/// Refuses a call as a system may that fails late: what was mapped at the `fixed` place is gone by
/// then (POSIX, mmap: "some of the mappings in the address range [...] may have been unmapped"),
/// and before the caller goes on, another thread is given `bytes` bytes, at that place where the
/// call named one.
fn refuse(fixed: *mut c_void, bytes: usize, error: c_int) -> *mut c_void {
    let place = if fixed.is_null() {
        0
    } else {
        libc::MAP_FIXED_NOREPLACE
    };
    // SAFETY: gives back the place that the refused call names, which its caller gave up with it,
    // then maps new memory where nothing is and fills it.
    unsafe {
        if !fixed.is_null() {
            assert_eq!(libc::munmap(fixed, bytes), 0);
        }
        let given = own_mmap(
            fixed,
            bytes,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | place,
            -1,
            0,
        );
        assert_ne!(given, libc::MAP_FAILED);
        given.cast::<u8>().write_bytes(THEIRS, bytes);
        GIVEN.lock().unwrap().push((given.addr(), bytes));
        *libc::__errno_location() = error;
    }
    libc::MAP_FAILED
}

/// The system's own `mmap`.
unsafe fn own_mmap(
    at: *mut c_void,
    bytes: usize,
    access: c_int,
    flags: c_int,
    file: c_int,
    offset: libc::off_t,
) -> *mut c_void {
    // SAFETY: as the caller of mmap promises.
    let mapped = unsafe { libc::syscall(libc::SYS_mmap, at, bytes, access, flags, file, offset) };
    std::ptr::with_exposed_provenance_mut(mapped as usize)
}

/// Before the C library's: refuses the shared mapping of a file where a role asks for it.
///
/// # Safety
///
/// As for `mmap`.
#[unsafe(no_mangle)]
unsafe extern "C" fn mmap(
    at: *mut c_void,
    bytes: usize,
    access: c_int,
    flags: c_int,
    file: c_int,
    offset: libc::off_t,
) -> *mut c_void {
    let shared = file >= 0 && flags & libc::MAP_SHARED != 0;
    if shared && REFUSED.load(Ordering::Acquire) == FILE_MAPPED {
        return refuse(at, bytes, libc::EAGAIN);
    }
    // SAFETY: as the caller promises.
    unsafe { own_mmap(at, bytes, access, flags, file, offset) }
}

/// The name under which a program built for large files calls [`mmap`].
///
/// # Safety
///
/// As for `mmap`.
#[unsafe(no_mangle)]
unsafe extern "C" fn mmap64(
    at: *mut c_void,
    bytes: usize,
    access: c_int,
    flags: c_int,
    file: c_int,
    offset: libc::off_t,
) -> *mut c_void {
    // SAFETY: as the caller promises.
    unsafe { mmap(at, bytes, access, flags, file, offset) }
}

/// Before the C library's: refuses the move of a mapping to a fixed place where a role asks for it.
/// In C the last parameter is a variable one, which these systems pass as they pass this.
///
/// # Safety
///
/// As for `mremap`.
#[unsafe(no_mangle)]
unsafe extern "C" fn mremap(
    from: *mut c_void,
    bytes: usize,
    wanted: usize,
    flags: c_int,
    to: *mut c_void,
) -> *mut c_void {
    let fixed = flags & libc::MREMAP_FIXED != 0;
    if fixed && REFUSED.load(Ordering::Acquire) == MAPPING_MOVED {
        return refuse(to, wanted, libc::ENOMEM);
    }
    // SAFETY: as the caller promises.
    let moved = unsafe { libc::syscall(libc::SYS_mremap, from, bytes, wanted, flags, to) };
    std::ptr::with_exposed_provenance_mut(moved as usize)
}

/// The `refused` role: where the kernel refuses to map secret memory, or to move it between its
/// guard pages, the secret takes ordinary pages, and what another thread was given at that moment
/// stays that thread's, with what it holds. Nothing of the refused mapping stays. A kernel that
/// charges secret memory when it is mapped comes to the move only where the lock limit has room
/// left beside the first secret: four pages of 4 KiB find it even under a limit of 64 KiB.
pub(super) fn a_refusal_takes_nothing_from_another_thread() {
    let bytes = 4 * super::page_size();
    // Made alone: from now on the process takes secret memory.
    let _first = first_in_secret_memory("a refusal of secret memory");
    for call in [FILE_MAPPED, MAPPING_MOVED] {
        if call == MAPPING_MOVED && refuses_at_mmap(bytes) != Some(false) {
            not_checked("a refused move of secret memory: the lock limit leaves no room to map it");
            continue;
        }
        let secret_before = places(Mapping::is_secret_memory);
        let refusing_before = places(Mapping::refuses_every_access);
        REFUSED.store(call, Ordering::Release);
        let secret = Secret::with_capacity(bytes);
        REFUSED.store(NOTHING, Ordering::Release);
        let given = std::mem::take(&mut *GIVEN.lock().unwrap());
        assert!(!given.is_empty(), "call {call} was not made");
        assert!(!in_secret_memory(secret.as_bytes().as_ptr().addr()));
        for (start, bytes) in given {
            let mapped = mappings();
            assert!(
                mapped.iter().any(|mapping| {
                    let range = mapping.range();
                    range.contains(&start) && range.contains(&(start + bytes - 1))
                }),
                "call {call}: the library gave back {bytes} bytes that another thread was given"
            );
            let theirs: *mut u8 = std::ptr::with_exposed_provenance_mut(start);
            // SAFETY: mapped, as just seen, filled by `refuse`, and given back once here.
            unsafe {
                let held = std::slice::from_raw_parts(theirs, bytes);
                assert!(
                    held.iter().all(|&byte| byte == THEIRS),
                    "call {call}: what another thread was given holds something else"
                );
                assert_eq!(libc::munmap(theirs.cast(), bytes), 0);
            }
        }
        drop(secret);
        assert_eq!(places(Mapping::is_secret_memory), secret_before);
        // By address and not by their sum: an allocator, as AddressSanitizer's, opens pages for
        // itself in what it reserved without access.
        let refusing = places(Mapping::refuses_every_access);
        for first in secret_before {
            let guards = vec![first.start - 1..first.start, first.end..first.end + 1];
            assert!(
                outside(guards, &refusing).is_empty(),
                "call {call}: a guard is gone"
            );
        }
        let stay = outside(refusing, &refusing_before);
        assert!(stay.is_empty(), "call {call}: guards stay at {stay:x?}");
        let gone = outside(refusing_before, &places(|_| true));
        assert!(gone.is_empty(), "call {call}: {gone:x?} was given back");
    }
}

/// Where the mappings lie now that `counts` takes.
fn places(counts: fn(&Mapping) -> bool) -> Vec<Range<usize>> {
    let mapped = mappings().into_iter().filter(counts);
    mapped.map(|mapping| mapping.range()).collect()
}

/// What of `ranges` lies in none of `others`.
fn outside(ranges: Vec<Range<usize>>, others: &[Range<usize>]) -> Vec<Range<usize>> {
    others.iter().fold(ranges, |left, other| {
        let beside = left.into_iter().flat_map(|range| {
            [
                range.start..range.end.min(other.start),
                range.start.max(other.end)..range.end,
            ]
        });
        beside.filter(|range| !range.is_empty()).collect()
    })
}

/// The `past-the-limit` role, on a kernel that refuses secret memory past the lock limit when it is
/// mapped, as Linux does up to 7.2: one thread makes secrets that the limit does not hold, while
/// this one is given memory, writes into it and gives it back. All of it stays its own. For a
/// second, and until each thread did its part a number of times beside the other.
pub(super) fn secrets_past_the_limit_leave_other_threads_memory() {
    const BYTES: usize = 256 << 10;
    const LEAST: u32 = 50;
    static DONE: AtomicBool = AtomicBool::new(false);
    static MADE: AtomicU32 = AtomicU32::new(0);
    need_a_lock_limit();
    drop(Secret::with_capacity(16));
    lower_lock_limit(64 << 10);
    match refuses_at_mmap(BYTES) {
        Some(true) => {}
        Some(false) => skip_role(
            "this kernel charges secret memory when it is touched, and refuses none when it is \
             mapped",
        ),
        None => skip_role("this system gives no secret memory"),
    }
    let maker = std::thread::spawn(|| {
        while !DONE.load(Ordering::Relaxed) {
            drop(Secret::with_capacity(BYTES));
            MADE.fetch_add(1, Ordering::Relaxed);
        }
    });
    let start = Instant::now();
    let mut compared = 0;
    while start.elapsed() < Duration::from_secs(1)
        || compared < LEAST
        || MADE.load(Ordering::Relaxed) < LEAST
    {
        let made = MADE.load(Ordering::Relaxed);
        assert!(
            start.elapsed() < COMING && !maker.is_finished(),
            "{compared} times compared beside {made} secrets"
        );
        // SAFETY: new memory at a place the kernel chooses, written, read and given back whole.
        unsafe {
            let access = libc::PROT_READ | libc::PROT_WRITE;
            let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
            let given = own_mmap(std::ptr::null_mut(), BYTES, access, flags, -1, 0);
            assert_ne!(given, libc::MAP_FAILED);
            given.cast::<u8>().write_bytes(THEIRS, BYTES);
            let held = std::slice::from_raw_parts(given.cast::<u8>(), BYTES);
            assert!(held.iter().all(|&byte| byte == THEIRS));
            assert_eq!(libc::munmap(given, BYTES), 0);
        }
        // Not one from before the other thread began.
        compared += u32::from(made > 0);
    }
    DONE.store(true, Ordering::Relaxed);
    maker.join().unwrap();
}

/// The `given` role: the first secret of a process of one thread, and those after it, lie in secret
/// memory wherever the kernel gives the process any.
pub(super) fn secrets_lie_in_the_secret_memory_there_is() {
    let lies_there = |secret: &Secret| in_secret_memory(secret.as_bytes().as_ptr().addr());
    if !gives(1) {
        skip_role_off_ci("the kernel gives this process no secret memory");
    }
    let first = Secret::with_capacity(16);
    assert!(lies_there(&first));
    // The first keeps its page, so that each of these asks the kernel for its own.
    for pages in [1, 2] {
        let room = gives(pages);
        let later = Secret::with_capacity(pages * super::page_size());
        // Newer kernels charge it to the user, whose other processes may take the room meanwhile.
        if !lies_there(&later) && !(room && gives(pages)) {
            not_checked("a later secret in secret memory: the kernel had no room left for one");
            continue;
        }
        assert!(
            lies_there(&later),
            "a secret of {pages} pages after the first"
        );
    }
}

/// Whether the kernel refuses secret memory of `bytes` bytes, past the lock limit, when it is
/// mapped; `None` where it has none.
fn refuses_at_mmap(bytes: usize) -> Option<bool> {
    // SAFETY: opens a descriptor of secret memory, sizes it, maps it where the kernel chooses and
    // gives both back.
    unsafe {
        let file = c_int::try_from(libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC));
        let file = file.ok().filter(|&file| file >= 0)?;
        assert_eq!(libc::ftruncate(file, bytes.try_into().unwrap()), 0);
        let access = libc::PROT_READ | libc::PROT_WRITE;
        let mapped = own_mmap(
            std::ptr::null_mut(),
            bytes,
            access,
            libc::MAP_SHARED,
            file,
            0,
        );
        libc::close(file);
        if mapped == libc::MAP_FAILED {
            return Some(true);
        }
        assert_eq!(libc::munmap(mapped, bytes), 0);
        Some(false)
    }
}
