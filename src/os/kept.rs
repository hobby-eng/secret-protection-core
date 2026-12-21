//! Single pages of secrets, kept wiped for the next secret of a page or less. Pages of its own for
//! every secret (a mapping of secret memory, guard pages, a lock) cost a search that makes a
//! secret for each candidate it weighs many times the search itself.
#![allow(
    unsafe_code,
    reason = "a page given to be kept is wiped through a raw pointer (RUST-07: the os modules only)"
)]

use std::sync::{Mutex, MutexGuard, TryLockError};

use super::Pages;

/// The most pages kept, all locked: 64 KiB of 4 KiB pages, the whole lock limit of Linux before
/// 5.16, which a refused lock takes back ([`clear`]).
const MOST: usize = 16;

static KEPT: Mutex<Vec<Pages>> = Mutex::new(Vec::new());

/// The kept pages, unless another thread has them now, or had them at the `fork` that made this
/// process: the caller then goes without, and never waits.
fn kept() -> Option<MutexGuard<'static, Vec<Pages>>> {
    match KEPT.try_lock() {
        Ok(kept) => Some(kept),
        Err(TryLockError::Poisoned(kept)) => Some(kept.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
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

#[cfg(test)]
mod tests {
    use super::{clear, kept, retried};
    use std::cell::Cell;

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

    /// Kept pages belong to the whole process, so the check with a full cache runs in a process
    /// of its own, where no other test takes or gives one meanwhile.
    #[test]
    fn a_full_cache_gives_its_pages_back_in_a_process_of_its_own() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "os::kept::tests::a_full_cache_gives_its_pages_back_for_a_refused_lock",
                "--exact",
                "--ignored",
                "--test-threads=1",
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
    }

    /// With the cache full, a first refusal, made here, gives the kept pages back, and the
    /// system's own lock that follows holds; with it empty, that refusal is the only attempt.
    #[test]
    #[ignore = "run in a process of its own by the check above"]
    fn a_full_cache_gives_its_pages_back_for_a_refused_lock() {
        if std::env::var_os(ALONE).is_none() {
            return;
        }
        let secrets: Vec<crate::Secret> = (0..16)
            .map(|_| {
                let mut secret = crate::Secret::with_capacity(8);
                secret.push(b"public").unwrap();
                secret
            })
            .collect();
        let locked = secrets.iter().filter(|secret| secret.is_locked()).count();
        drop(secrets);
        let held = kept().map_or(0, |kept| kept.len());
        assert!(held > 0 || locked == 0, "{locked} locked, none kept");
        if held == 0 {
            return;
        }
        let page = vec![0_u8; super::super::page_size()];
        let tried = Cell::new(0);
        let lock = || {
            tried.set(tried.get() + 1);
            tried.get() > 1 && system_lock(&page)
        };
        assert!(retried(lock, clear));
        assert_eq!(tried.get(), 2);
        assert_eq!(kept().map_or(usize::MAX, |kept| kept.len()), 0);
        system_unlock(&page);
        let tried = Cell::new(0);
        let refused = || {
            tried.set(tried.get() + 1);
            false
        };
        assert!(!retried(refused, clear));
        assert_eq!(tried.get(), 1);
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
