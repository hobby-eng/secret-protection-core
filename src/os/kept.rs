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
