//! SEC001 without the library: the order of calls of `secret_pages` (src/os/linux.rs) where `mmap` with
//! `MAP_FIXED` is refused, beside a thread that maps memory of its own. How long does that thread keep it?
//! The refusal comes at the step where the lock limit's comes on Linux 6.5 to 7.2: here a private mapping of
//! secret memory is asked for, which every kernel refuses with EINVAL after it has taken the old mapping away.
//!     rustc --edition 2024 -O fixed_gap_race.rs && ./fixed_gap_race 64 64 && ./fixed_gap_race 4 2
//! The numbers are pages of the secret and of the other thread. "lost: Some" is the other thread's mapping
//! gone while it held it. "lost: None" says that the moment is rare, not that it is closed: it depends on the
//! place the kernel offers next. Two threads, two seconds at most.
use std::ffi::{c_int, c_long, c_void};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Instant;
unsafe extern "C" {
    fn mmap(a: *mut c_void, l: usize, p: c_int, f: c_int, fd: c_int, o: c_long) -> *mut c_void;
    fn munmap(a: *mut c_void, l: usize) -> c_int;
    fn mincore(a: *mut c_void, l: usize, v: *mut u8) -> c_int;
    fn syscall(n: c_long, ...) -> c_long;
    fn ftruncate(fd: c_int, l: c_long) -> c_int;
    fn close(fd: c_int) -> c_int;
}
const PAGE: usize = 4096;
const FAILED: *mut c_void = usize::MAX as *mut c_void;
fn main() {
    let secret = std::env::args().nth(1).and_then(|n| n.parse().ok()).unwrap_or(64usize) * PAGE;
    let other = std::env::args().nth(2).and_then(|n| n.parse().ok()).unwrap_or(16usize) * PAGE;
    let stop = AtomicBool::new(false);
    let refused = AtomicU64::new(0);
    let made = AtomicU64::new(0);
    let start = Instant::now();
    let lost = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !stop.load(Relaxed) && start.elapsed().as_secs() < 2 {
                unsafe {
                    let fd = syscall(447, 0o2000000 as c_int) as c_int;
                    assert!(fd >= 0, "no secret memory here");
                    ftruncate(fd, secret as c_long);
                    let base = mmap(std::ptr::null_mut(), secret + 2 * PAGE, 0, 0x22, -1, 0);
                    let at = base.byte_add(PAGE);
                    // MAP_PRIVATE | MAP_FIXED: refused by the file's hook, after the old mapping went.
                    assert!(mmap(at, secret, 3, 0x12, fd, 0) == FAILED);
                    munmap(base, secret + 2 * PAGE);
                    close(fd);
                }
                refused.fetch_add(1, Relaxed);
            }
            stop.store(true, Relaxed);
        });
        // The other thread: maps, uses for a moment, gives back.
        let mut residents = vec![0u8; other / PAGE];
        let mut lost = None;
        let mut pause = 1u32;
        while !stop.load(Relaxed) {
            let mine = unsafe { mmap(std::ptr::null_mut(), other, 3, 0x22, -1, 0) };
            made.fetch_add(1, Relaxed);
            for _ in 0..200 { std::hint::spin_loop(); }
            if unsafe { mincore(mine, other, residents.as_mut_ptr()) } != 0 {
                lost = Some((start.elapsed(), mine));
                stop.store(true, Relaxed);
                break;
            }
            unsafe { munmap(mine, other) };
            // The time between two mappings of a thread that does other work too.
            for _ in 0..pause { std::hint::spin_loop(); }
            pause = (pause * 7 + 13) % 1009;
        }
        lost
    });
    println!("secret {secret}, other thread's mapping {other}: {} refusals, {} mappings; lost: {lost:?}",
        refused.load(Relaxed), made.load(Relaxed));
}
