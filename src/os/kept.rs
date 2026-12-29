//! Single pages of secrets, kept wiped for the next secret of a page or less. Pages of its own for
//! every secret (a mapping of secret memory, guard pages, a lock) cost a search that makes a
//! secret for each candidate it weighs many times the search itself.
#![allow(
    unsafe_code,
    reason = "a page given to be kept is wiped through a raw pointer, and the kept pages are \
              reached through a flag that lets one caller in (RUST-07: the os modules only)"
)]

use std::cell::UnsafeCell;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};

use super::Pages;

/// The most pages kept, all locked: 64 KiB of 4 KiB pages, the whole lock limit of Linux before
/// 5.16, which a refused lock takes back ([`clear`]).
const MOST: usize = 16;

static KEPT: Kept = Kept {
    held: AtomicBool::new(false),
    pages: UnsafeCell::new(Vec::new()),
};

/// The kept pages, and whether a caller has them now. A flag and no `Mutex`: nobody waits for
/// them, and on macOS and iOS a `Mutex` asks the heap for memory when it is first locked, and ends
/// the process where it gets none, also for a secret whose maker asked for an error then.
struct Kept {
    held: AtomicBool,
    pages: UnsafeCell<Vec<Pages>>,
}

// SAFETY: the pages, which are `Send`, are reached through `Held` alone, and the flag lets one
// exist at a time.
unsafe impl Sync for Kept {}

/// The kept pages while the caller alone has them.
struct Held(&'static Kept);

impl Deref for Held {
    type Target = Vec<Pages>;

    fn deref(&self) -> &Vec<Pages> {
        // SAFETY: this is the only `Held`, so nothing changes the pages while it is borrowed.
        unsafe { &*self.0.pages.get() }
    }
}

impl DerefMut for Held {
    fn deref_mut(&mut self) -> &mut Vec<Pages> {
        // SAFETY: this is the only `Held`, borrowed alone here.
        unsafe { &mut *self.0.pages.get() }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.0.held.store(false, Ordering::Release);
    }
}

/// The kept pages, unless another thread has them now, or had them at the `fork` that made this
/// process: the caller then goes without, and never waits.
fn kept() -> Option<Held> {
    // Made only where the flag was free: a `Held` that is dropped frees it.
    (!KEPT.held.swap(true, Ordering::Acquire)).then(|| Held(&KEPT))
}

/// Whether `pages` may serve the next secret: this process's, locked, and as protected as new
/// pages would be. On Linux, once the process got secret memory, ordinary pages are not.
fn fit(pages: &Pages) -> bool {
    #[cfg(target_os = "linux")]
    let best = pages.secret_memory || !super::linux::secret_memory_given();
    #[cfg(windows)]
    let best = pages.is_out_of_dumps();
    #[cfg(not(any(target_os = "linux", windows)))]
    let best = true;
    pages.here() && pages.locked && best
}

/// Kept pages for a secret of `bytes` bytes, a page or less, all zeros.
pub(super) fn take(bytes: usize) -> Option<Pages> {
    if bytes > super::page_size() {
        return None;
    }
    let mut kept = kept()?;
    while let Some(mut pages) = kept.pop() {
        if fit(&pages) {
            pages.bytes = bytes;
            return Some(pages);
        }
        // A parent's, which the drop leaves alone, or of a lesser kind, which it gives back.
        pages.keep = false;
        drop(pages);
    }
    None
}

/// Keeps `pages`, wiped whole, written or not, for the next secret, where they are a secret's
/// single page that [`fit`] takes and there is room; whether it did, and the caller then leaves
/// them mapped. Pages it does not keep it leaves untouched.
pub(super) fn give(pages: &Pages) -> bool {
    let page = super::page_size();
    if !pages.keep || pages.bytes > page || !fit(pages) {
        return false;
    }
    let Some(mut kept) = kept() else {
        return false;
    };
    let len = kept.len();
    if len >= MOST || kept.try_reserve_exact(MOST - len).is_err() {
        return false;
    }
    // SAFETY: the page is mapped for reading and writing, as `keep` says no protection changed,
    // and its owner is being dropped.
    unsafe { super::wipe_unwritten(pages.start.as_ptr(), page) };
    // The kept copy owns the pages from now on; the caller's drop leaves them alone.
    kept.push(Pages { ..*pages });
    true
}

/// Gives back every kept page, as a refused lock needs the room they hold; whether there was one.
pub(crate) fn clear() -> bool {
    let Some(mut kept) = kept() else {
        return false;
    };
    let given = std::mem::take(&mut *kept);
    drop(kept);
    let any = !given.is_empty();
    for mut pages in given {
        pages.keep = false;
        drop(pages);
    }
    any
}

/// Runs `lock`, and once more after `clear` gave back kept pages where the first was refused: a
/// single attempt where nothing was kept, two at most. Whether a lock held. Pages given back free
/// the room they held only where the lock counts against the same limit; secret memory that the
/// kernel charges apart from locked pages frees none of it.
pub(super) fn retried(mut lock: impl FnMut() -> bool, clear: impl FnOnce() -> bool) -> bool {
    lock() || clear() && lock()
}

/// In tests, the lock of a protected stack, refused here as a test asks, with every answer it
/// got: a test sees the retry on the very code that locks a stack.
#[cfg(test)]
pub(crate) mod stack_locks {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Mutex, PoisonError};

    static WATCHED: AtomicBool = AtomicBool::new(false);
    static REFUSALS: AtomicUsize = AtomicUsize::new(0);
    static ANSWERS: Mutex<Vec<bool>> = Mutex::new(Vec::new());

    /// The size of a protected stack whose lock is always refused here, whole pages everywhere, for a
    /// test that has to be refused one while other tests get theirs.
    pub(crate) const NEVER_LOCKED: usize = 37 << 16;

    /// Watches the next locks of protected stacks, the first `refusals` of them refused here.
    pub(in crate::os) fn watch(refusals: usize) {
        ANSWERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        REFUSALS.store(refusals, Ordering::SeqCst);
        WATCHED.store(true, Ordering::SeqCst);
    }

    /// The answers the watched locks got, in turn; the watch ends.
    pub(in crate::os) fn answers() -> Vec<bool> {
        WATCHED.store(false, Ordering::SeqCst);
        std::mem::take(&mut *ANSWERS.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The lock of a protected stack asked for with `bytes`: what `system` answers, unless it is of
    /// the size that gets none, or a watch has a refusal left.
    pub(in crate::os) fn lock(bytes: usize, system: impl FnOnce() -> bool) -> bool {
        if bytes == NEVER_LOCKED {
            return false;
        }
        if !WATCHED.load(Ordering::SeqCst) {
            return system();
        }
        let refused = REFUSALS
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok();
        let answer = !refused && system();
        ANSWERS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(answer);
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::{clear, kept, retried};
    use std::cell::Cell;

    /// One caller at a time has the kept pages, whichever thread asks, and the next one has them
    /// once it let go, also where it panicked. Other tests take them meanwhile, for a moment.
    #[test]
    fn one_caller_at_a_time_has_the_kept_pages() {
        let taken = || {
            loop {
                if let Some(kept) = kept() {
                    return kept;
                }
                std::thread::yield_now();
            }
        };
        let kept_here = taken();
        assert!(kept().is_none());
        assert!(std::thread::spawn(|| kept().is_none()).join().unwrap());
        drop(kept_here);
        let panicked = std::panic::catch_unwind(|| {
            let _kept_here = taken();
            std::panic::resume_unwind(Box::new("the holder's own"));
        });
        let own = panicked.unwrap_err();
        assert_eq!(own.downcast_ref::<&str>(), Some(&"the holder's own"));
        drop(taken());
    }

    /// The attempts a lock gets: one where it holds or nothing was kept; where kept pages went
    /// back after a refusal exactly one more, which holds or is refused again. A lock the limit
    /// cannot hold, which the caller does not ask for, makes none.
    #[test]
    fn a_refused_lock_is_tried_again_once_only_after_kept_pages_went_back() {
        for (answers, kept_any, held, attempts, clears) in [
            (&[true][..], true, true, 1, 0),
            (&[false][..], false, false, 1, 1),
            (&[false, true][..], true, true, 2, 1),
            (&[false, false][..], true, false, 2, 1),
        ] {
            let tried = Cell::new(0_usize);
            let cleared = Cell::new(0);
            let lock = || {
                let answer = answers.get(tried.get()).copied().unwrap_or(true);
                tried.set(tried.get() + 1);
                answer
            };
            let clear = || {
                cleared.set(cleared.get() + 1);
                kept_any
            };
            assert_eq!(retried(lock, clear), held, "{answers:?}");
            assert_eq!(
                (tried.get(), cleared.get()),
                (attempts, clears),
                "{answers:?}"
            );
        }
        let tried = Cell::new(0);
        let asked = false;
        let locked = asked
            && retried(
                || {
                    tried.set(tried.get() + 1);
                    true
                },
                || true,
            );
        assert!(!locked);
        assert_eq!(tried.get(), 0);
    }

    /// The variable that runs [`a_full_cache_gives_its_pages_back_for_a_refused_lock`] in a
    /// process of its own.
    const ALONE: &str = "SECRET_PROTECTION_CORE_KEPT_ALONE";

    /// The line by which that process tells how many pages its cache held.
    const HELD: &str = "kept pages: ";

    /// The line by which it tells how many pages the cache held as a stack's lock was refused, and
    /// how often that lock was tried.
    const STACK_SEEN: &str = "stack lock refused: ";

    /// The line by which it tells that the system has no figure of what it holds locked.
    const NO_FIGURE: &str = "no figure of the memory held locked";

    /// Whether the process holds as much locked as before the check, or less on macOS, whose figure
    /// also counts what the system wired for the process itself; `None` where a figure is missing,
    /// since two missing ones are equal and compare nothing.
    fn went_back(before: Option<usize>, after: Option<usize>) -> Option<bool> {
        let (before, after) = (before?, after?);
        Some(before == after || cfg!(target_os = "macos") && after < before)
    }

    #[test]
    fn a_missing_figure_of_locked_memory_is_no_comparison() {
        for (before, after, back) in [
            (Some(8), Some(8), Some(true)),
            (Some(8), Some(12), Some(false)),
            (Some(8), Some(4), Some(cfg!(target_os = "macos"))),
            (Some(8), None, None),
            (None, Some(8), None),
            (None, None, None),
        ] {
            assert_eq!(went_back(before, after), back, "{before:?} {after:?}");
        }
    }

    /// Whether a process that wrote `said` saw all there is to see: 16 pages kept as a lock is
    /// refused, a stack's lock refused with 16 kept, tried twice, and one with none, tried once.
    /// The cache is filled anew for the stack, so that count is its own.
    fn saw_a_full_and_an_empty_cache(said: &str) -> bool {
        let told = |mark| {
            said.lines()
                .filter_map(move |line| line.split_once(mark))
                .map(|(_, told)| told.trim())
        };
        told(HELD).eq([super::MOST.to_string()])
            && told(STACK_SEEN).eq([stack_line(super::MOST, 2), stack_line(0, 1)])
    }

    fn stack_line(held: usize, attempts: usize) -> String {
        format!("{held} pages kept, attempts {attempts}")
    }

    /// A second filling that kept fewer pages than the first is no full cache, whatever the first
    /// held, nor is a stack whose lock was never asked for.
    #[test]
    fn a_cache_filled_in_part_is_not_taken_for_a_full_one() {
        let said = |first: usize, stacks: &[(usize, usize)]| {
            let mut said = format!("running 1 test\n{HELD}{first}\n");
            for &(held, attempts) in stacks {
                said += &format!("{STACK_SEEN}{}\n", stack_line(held, attempts));
            }
            said
        };
        assert!(saw_a_full_and_an_empty_cache(&said(16, &[(16, 2), (0, 1)])));
        for (first, stacks) in [
            (16, &[(15, 2), (0, 1)][..]),
            (16, &[(1, 2), (0, 1)]),
            (16, &[(0, 1), (0, 1)]),
            (15, &[(16, 2), (0, 1)]),
            (16, &[(0, 1)]),
            (16, &[(16, 2)]),
            (16, &[]),
        ] {
            let said = said(first, stacks);
            assert!(!saw_a_full_and_an_empty_cache(&said), "{said}");
        }
    }

    /// Kept pages belong to the whole process, so the check with a full cache runs in a process
    /// of its own, where no other test takes or gives one meanwhile. Where the lock limit leaves
    /// room for them, it must have seen the cache full and empty; elsewhere what it saw is told,
    /// past `println!`, whose words libtest keeps to itself for a test that passed.
    #[test]
    fn a_full_cache_gives_its_pages_back_in_a_process_of_its_own() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "os::kept::tests::a_full_cache_gives_its_pages_back_for_a_refused_lock",
                "--exact",
                "--ignored",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(ALONE, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && said.contains("1 passed"),
            "{said}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let seen = saw_a_full_and_an_empty_cache(&said);
        assert!(seen || !room_for_all(), "{said}");
        if !seen {
            use std::io::Write;
            let what: Vec<&str> = [HELD, STACK_SEEN]
                .into_iter()
                .flat_map(|mark| {
                    said.lines()
                        .filter_map(move |line| line.find(mark).map(|at| &line[at..]))
                })
                .collect();
            let _ = writeln!(
                std::io::stderr(),
                "not checked here in full: a lock refused with {} pages kept and one with none; \
                 this lock limit gave: {}",
                super::MOST,
                what.join("; ")
            );
        }
        if said.contains(NO_FIGURE) {
            crate::os::not_checked(
                "the kept pages back with the system: it gives no figure of what a process holds \
                 locked",
            );
        }
    }

    /// Whether the lock limit leaves room for a full cache and a stack: the system locks a mebibyte
    /// of this process, or is Windows, which does once the process asks for a larger working set.
    /// Asked of the system, as the library's own figure would else decide what is checked.
    fn room_for_all() -> bool {
        // The library's first lock raises the soft limit to the hard one.
        drop(super::Pages::new(8));
        let bytes = vec![0_u8; 1 << 20];
        let locks = system_lock(&bytes);
        if locks {
            system_unlock(&bytes);
        }
        locks || cfg!(windows)
    }

    /// With the cache full, a first refusal, made here, gives the kept pages back, and the
    /// system's own lock that follows holds; with it empty, that refusal is the only attempt. The
    /// same holds for the lock of a protected stack, refused here on the code that locks it. The
    /// pages go back to the system, as what the process holds locked tells.
    #[test]
    #[ignore = "run in a process of its own by the check above"]
    #[expect(
        clippy::print_stdout,
        reason = "the parent reads what was kept from the output"
    )]
    fn a_full_cache_gives_its_pages_back_for_a_refused_lock() {
        if std::env::var_os(ALONE).is_none() {
            return;
        }
        let before = held_locked();
        let held = filled();
        println!("{HELD}{held}");
        // One whole page of a heap buffer: a page of the lock limit, and no more.
        let page = super::super::page_size();
        let buffer = vec![0_u8; 2 * page];
        let offset = buffer.as_ptr().align_offset(page);
        let one = &buffer[offset..offset + page];
        assert_eq!((one.as_ptr().addr() % page, one.len()), (0, page));
        if held > 0 {
            let tried = Cell::new(0);
            let lock = || {
                tried.set(tried.get() + 1);
                tried.get() > 1 && system_lock(one)
            };
            assert!(retried(lock, clear));
            assert_eq!(tried.get(), 2);
            assert_eq!(kept_now(), 0);
            system_unlock(one);
        }
        let tried = Cell::new(0);
        let refused = || {
            tried.set(tried.get() + 1);
            false
        };
        assert!(!retried(refused, clear));
        assert_eq!(tried.get(), 1);
        let held = filled();
        stack_refused_once(held);
        clear();
        stack_refused_once(0);
        let after = held_locked();
        match went_back(before, after) {
            Some(back) => assert!(back, "locked before: {before:?}, after: {after:?}"),
            // `held_locked` reads a figure here, so that one missing is one it could not read.
            None if cfg!(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                windows
            )) =>
            {
                panic!("what the process holds locked: before {before:?}, after {after:?}")
            }
            None => println!("{NO_FIGURE}"),
        }
    }

    /// Fills the cache from empty with the pages of 16 secrets let go: it then holds exactly
    /// those that `fit` takes, which it tells.
    fn filled() -> usize {
        clear();
        let pages: Vec<super::Pages> = (0..super::MOST).map(|_| super::Pages::new(8)).collect();
        let fitting = pages.iter().filter(|pages| super::fit(pages)).count();
        drop(pages);
        let held = kept_now();
        assert_eq!(held, fitting);
        held
    }

    fn kept_now() -> usize {
        kept().map_or(usize::MAX, |kept| kept.len())
    }

    /// A protected stack whose first lock is refused here. With `held` pages kept, they go back
    /// and the lock is tried once more, whose answer the stack reports; with none, the refusal is
    /// the only attempt, and the stack counts as unlocked.
    #[expect(
        clippy::print_stdout,
        reason = "the parent reads what was seen from the output"
    )]
    fn stack_refused_once(held: usize) {
        let stacks = crate::unlocked_counts().stacks;
        super::stack_locks::watch(1);
        let run = crate::run_on_protected_stack(64 << 10, crate::StackProperties::default(), || {});
        let answers = super::stack_locks::answers();
        let run = run.unwrap();
        // Only a stack the lock limit could not hold alone is not asked to be locked.
        if answers.is_empty() {
            return println!("no lock asked for a stack, {held} pages kept");
        }
        assert_eq!(answers.len(), if held > 0 { 2 } else { 1 }, "{answers:?}");
        assert!(!answers[0]);
        assert_eq!(Some(&run.properties.locked), answers.last());
        assert_eq!(kept_now(), 0);
        let unlocked = usize::from(!run.properties.locked);
        assert_eq!(
            crate::unlocked_counts().stacks,
            stacks.wrapping_add(unlocked)
        );
        println!("{STACK_SEEN}{}", stack_line(held, answers.len()));
    }

    /// What the process holds locked, as far as the system tells: `VmLck` on Linux and Android,
    /// the memory wired for it on macOS, which its locks are part of, and the working set's least
    /// size on Windows, which each locked buffer raises by its pages. iOS tells none.
    fn held_locked() -> Option<usize> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let status =
                String::from_utf8_lossy(&std::fs::read("/proc/self/status").ok()?).into_owned();
            let line = status
                .lines()
                .find_map(|line| line.strip_prefix("VmLck:"))?;
            line.trim().trim_end_matches("kB").trim().parse().ok()
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Threading::{
                GetCurrentProcess, GetProcessWorkingSetSize,
            };
            let (mut least, mut most) = (0, 0);
            // SAFETY: the pseudo handle needs no closing; the call writes the two locals.
            let read =
                unsafe { GetProcessWorkingSetSize(GetCurrentProcess(), &mut least, &mut most) };
            (read != 0).then_some(least)
        }
        #[cfg(target_os = "macos")]
        {
            usize::try_from(crate::os::wired_bytes()?).ok()
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            windows
        )))]
        None
    }

    /// The system's lock of the pages `bytes` lies on.
    fn system_lock(bytes: &[u8]) -> bool {
        #[cfg(unix)]
        // SAFETY: mlock only changes how the kernel keeps the pages of a buffer that lives for the
        // call; the buffer stays this test's.
        let locked = unsafe { libc::mlock(bytes.as_ptr().cast(), bytes.len()) } == 0;
        #[cfg(windows)]
        // SAFETY: as above, with VirtualLock.
        let locked = unsafe {
            windows_sys::Win32::System::Memory::VirtualLock(bytes.as_ptr().cast(), bytes.len())
        } != 0;
        locked
    }

    fn system_unlock(bytes: &[u8]) {
        #[cfg(unix)]
        // SAFETY: undoes the lock above on the same buffer.
        unsafe {
            libc::munlock(bytes.as_ptr().cast(), bytes.len());
        }
        #[cfg(windows)]
        // SAFETY: as above, with VirtualUnlock.
        unsafe {
            windows_sys::Win32::System::Memory::VirtualUnlock(bytes.as_ptr().cast(), bytes.len());
        }
    }
}
