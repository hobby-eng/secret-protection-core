//! [`Typed`]: values of one type placed in [`Pages`] of their own, for [`crate::SecretVec`]. They
//! are written into the pages in place, wiped and dropped there, and the pages are wiped whole,
//! the padding between the values included, before they are given back.

#![allow(
    unsafe_code,
    reason = "values are placed in and read from mapped pages through raw pointers (RUST-07: the \
              os modules only)"
)]

use std::marker::PhantomData;
use std::mem::{align_of, size_of};

use zeroize::Zeroize;

use super::Pages;

/// Room for `capacity` values of `T` in pages of their own, the first `len` of them written.
pub(crate) struct Typed<T: Zeroize> {
    pages: Pages,
    capacity: usize,
    len: usize,
    values: PhantomData<T>,
}

impl<T: Zeroize> Typed<T> {
    /// Room for `capacity` values, or `None` where their size overflows, the system gives no
    /// pages, or a value needs more alignment than a page's start.
    pub(crate) fn try_new(capacity: usize) -> Option<Self> {
        let bytes = capacity.checked_mul(size_of::<T>())?;
        let pages = Pages::try_new(bytes.max(1))?;
        if pages.start().as_ptr().addr() % align_of::<T>() != 0 {
            return None;
        }
        Some(Self {
            pages,
            capacity,
            len: 0,
            values: PhantomData,
        })
    }

    /// The first slot, aligned for `T` (`try_new`); a child of `fork` ends here (`Pages::start`).
    fn first(&self) -> *mut T {
        self.pages.start().as_ptr().cast::<T>()
    }

    /// Puts `value` after the others, or hands it back when the room is full.
    pub(crate) fn push(&mut self, value: T) -> Result<(), T> {
        if self.len == self.capacity {
            return Err(value);
        }
        // SAFETY: `len` is below `capacity`, so the slot lies within the pages, aligned and holding
        // no value; a zero-sized `T` takes no bytes.
        unsafe { self.first().add(self.len).write(value) };
        self.len += 1;
        Ok(())
    }

    /// The values written.
    pub(crate) fn as_slice(&self) -> &[T] {
        // SAFETY: the first `len` slots hold values `push` wrote, aligned, in pages that live as
        // long as `self`.
        unsafe { std::slice::from_raw_parts(self.first(), self.len) }
    }

    /// The values written, to change in place.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [T] {
        let first = self.first();
        // SAFETY: as for `as_slice`; the exclusive borrow of `self` rules out any other access.
        unsafe { std::slice::from_raw_parts_mut(first, self.len) }
    }

    /// Wipes and drops the values after the first `len`.
    pub(crate) fn truncate(&mut self, len: usize) {
        while self.len > len {
            self.len -= 1;
            let slot = self.first();
            // SAFETY: the slot at the new `len` held a value `push` wrote, which is no longer
            // counted; it is wiped, then dropped in place, once.
            unsafe {
                let slot = slot.add(self.len);
                (*slot).zeroize();
                std::ptr::drop_in_place(slot);
            }
        }
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) const fn capacity(&self) -> usize {
        self.capacity
    }

    pub(crate) fn is_locked(&self) -> bool {
        self.pages.is_locked()
    }

    pub(crate) fn is_out_of_dumps(&self) -> bool {
        self.pages.is_out_of_dumps()
    }

    pub(crate) fn is_out_of_children(&self) -> bool {
        self.pages.is_out_of_children()
    }
}

impl<T: Zeroize> Drop for Typed<T> {
    fn drop(&mut self) {
        // A child of `fork` leaves its parent's values alone: they are gone there, or zeros.
        if self.pages.here() {
            self.truncate(0);
            self.pages.wipe_any();
        }
    }
}
