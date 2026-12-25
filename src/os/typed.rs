//! [`Typed`]: values of one type placed in [`Pages`] of their own, for [`crate::SecretVec`]. They
//! are written into the pages in place, wiped and dropped there, and pages that ever held a value
//! are wiped whole, the padding between the values included, before they are given back.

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
    /// Whether a value was ever put in: pages that never held one are left untouched.
    used: bool,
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
            used: false,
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
        self.note_use();
        // SAFETY: `len` is below `capacity`, so the slot lies within the pages, aligned and holding
        // no value; a zero-sized `T` takes no bytes.
        unsafe { self.first().add(self.len).write(value) };
        self.len += 1;
        Ok(())
    }

    /// Moves `values` after the others, or leaves them all where the room lacks. Their bytes go
    /// from the vector straight into the pages, where a value moved by itself would pass through
    /// this thread's stack and leave a copy there; the registers that carried them are cleared
    /// (`clear_registers`), as a later call or a signal would save them there. The vector's
    /// allocation keeps them, as no values any more, for its owner to wipe.
    pub(crate) fn append(&mut self, values: &mut Vec<T>) {
        let count = values.len();
        if count == 0 || count > self.capacity - self.len {
            return;
        }
        self.note_use();
        let from = values.as_ptr();
        // SAFETY: the vector's first `count` slots hold values, which it counts no more from here
        // on, so that the pages alone own them; `count` more slots are free there, aligned, in
        // memory apart from the vector's; nothing between the two steps can unwind.
        unsafe {
            values.set_len(0);
            std::ptr::copy_nonoverlapping(from, self.first().add(self.len), count);
        }
        super::clear_registers();
        self.len += count;
    }

    /// Before the first value: pages the system did not lock count among the unlocked.
    fn note_use(&mut self) {
        if !self.used && !self.is_locked() && self.pages.here() {
            crate::memory::count_unlocked(crate::memory::Unlocked::Buffer);
        }
        self.used = true;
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

    /// Wipes and drops the values after the first `len`, the last first. A value is counted out
    /// only once wiped: one whose wipe panics stays, for a later cut or the drop.
    pub(crate) fn truncate(&mut self, len: usize) {
        while self.len > len {
            // SAFETY: the last value counted, which `push` wrote; wiped while counted, then counted
            // out and dropped in place, once.
            unsafe {
                let slot = self.first().add(self.len - 1);
                (*slot).zeroize();
                self.len -= 1;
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
        if !self.pages.here() {
            return;
        }
        // Every value is wiped in place before any is dropped, so that a drop that ends the
        // process, as a panic during another unwinding does, leaves none; a panic of either step
        // is caught so that the rest go on. The pages are wiped whole before any caught panic is
        // let go, as one's own drop may panic too; the first then goes on.
        let count = std::mem::replace(&mut self.len, 0);
        let first = self.first();
        let mut caught = Vec::new();
        for index in 0..count {
            // SAFETY: the slot of a value `push` wrote, counted no more, which nothing else reaches.
            let slot = unsafe { first.add(index) };
            // SAFETY: as above; a value a panic left is still a valid one.
            let wiped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
                (*slot).zeroize();
            }));
            caught.extend(wiped.err());
        }
        for index in (0..count).rev() {
            // SAFETY: as above; each value is dropped in place once.
            let slot = unsafe { first.add(index) };
            // SAFETY: as above.
            let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
                std::ptr::drop_in_place(slot);
            }));
            caught.extend(dropped.err());
        }
        if self.used {
            self.pages.wipe_any();
            #[cfg(test)]
            WIPED.with(|wiped| wiped.set(wiped.get() + 1));
        }
        crate::os::resume_first_panic(caught);
    }
}

/// How many stores this thread wiped whole on their drop, for the tests.
#[cfg(test)]
#[cfg_attr(
    target_os = "android",
    allow(
        clippy::missing_const_for_thread_local,
        reason = "the initializer is const; clippy reports Android's thread_local! expansion \
                  in one installation and not in another, so no expectation can hold"
    )
)]
mod wiped {
    thread_local! {
        pub(super) static WIPED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
}
#[cfg(test)]
use wiped::WIPED;

#[cfg(test)]
mod tests {
    use super::*;

    /// A value whose own drop panics, as a program's type may.
    struct Panicking(u64);

    impl Zeroize for Panicking {
        fn zeroize(&mut self) {
            self.0 = 0;
        }
    }

    impl Drop for Panicking {
        fn drop(&mut self) {
            panic!("a value's own drop panics");
        }
    }

    /// A value that counts its drops, and panics in its drop where told to.
    struct Counted<'a> {
        drops: &'a std::cell::Cell<usize>,
        panics: bool,
    }

    impl Zeroize for Counted<'_> {
        fn zeroize(&mut self) {}
    }

    impl Drop for Counted<'_> {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
            assert!(!self.panics, "a value's own drop panics");
        }
    }

    /// Pages that never held a value are left as the system gave them, and pages that held one
    /// are wiped whole, after a truncation too.
    #[test]
    fn only_pages_that_held_a_value_are_wiped() {
        let before = WIPED.with(std::cell::Cell::get);
        drop(Typed::<u64>::try_new(4).unwrap());
        assert_eq!(WIPED.with(std::cell::Cell::get), before);
        let mut values = Typed::<u64>::try_new(4).unwrap();
        assert!(values.push(7).is_ok());
        values.truncate(0);
        drop(values);
        assert_eq!(WIPED.with(std::cell::Cell::get), before + 1);
    }

    /// A value whose drop panics still leaves the pages wiped whole, the panic goes on, and the
    /// other values are dropped.
    #[test]
    fn a_panicking_value_still_leaves_the_pages_wiped() {
        let before = WIPED.with(std::cell::Cell::get);
        let mut values = Typed::try_new(4).unwrap();
        assert!(values.push(Panicking(7)).is_ok());
        assert!(values.push(Panicking(8)).is_ok());
        let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(values)));
        assert!(dropped.is_err());
        assert_eq!(WIPED.with(std::cell::Cell::get), before + 1);
        // The last value is dropped first: the two before it are dropped after its panic.
        let drops = std::cell::Cell::new(0);
        let mut counted = Typed::try_new(4).unwrap();
        for panics in [false, false, true] {
            let value = Counted {
                drops: &drops,
                panics,
            };
            assert!(counted.push(value).is_ok());
        }
        let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(counted)));
        assert!(dropped.is_err());
        assert_eq!(drops.get(), 3);
        assert_eq!(WIPED.with(std::cell::Cell::get), before + 2);
    }

    /// What a panic throws, whose own drop panics too.
    struct Bomb;

    impl Drop for Bomb {
        fn drop(&mut self) {
            panic!("a panic's payload panics as it goes");
        }
    }

    /// A value whose drop throws a [`Bomb`].
    struct Throwing<'a>(&'a std::cell::Cell<usize>);

    impl Zeroize for Throwing<'_> {
        fn zeroize(&mut self) {}
    }

    impl Drop for Throwing<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
            std::panic::panic_any(Bomb);
        }
    }

    /// A value that counts its drops, and whose wipe panics once where told to.
    struct Stubborn<'a> {
        drops: &'a std::cell::Cell<usize>,
        wipe_panics: bool,
    }

    impl Zeroize for Stubborn<'_> {
        fn zeroize(&mut self) {
            assert!(
                !std::mem::take(&mut self.wipe_panics),
                "a value's wipe panics"
            );
        }
    }

    impl Drop for Stubborn<'_> {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
        }
    }

    /// A value whose wipe panics as it is cut off stays counted, dropped by a later cut.
    #[test]
    fn a_value_whose_wipe_panics_in_a_cut_stays_counted() {
        let drops = std::cell::Cell::new(0);
        let mut values = Typed::try_new(2).unwrap();
        for wipe_panics in [false, true] {
            let value = Stubborn {
                drops: &drops,
                wipe_panics,
            };
            assert!(values.push(value).is_ok());
        }
        let cut = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| values.truncate(0)));
        assert!(cut.is_err());
        assert_eq!((values.len(), drops.get()), (2, 0));
        values.truncate(0);
        assert_eq!((values.len(), drops.get()), (0, 2));
    }

    /// Two drops that throw payloads which panic as they go: both values are dropped, the pages
    /// are wiped whole, and the first payload goes on to the caller.
    #[test]
    fn panics_whose_payloads_panic_still_leave_the_pages_wiped() {
        let before = WIPED.with(std::cell::Cell::get);
        let drops = std::cell::Cell::new(0);
        let mut values = Typed::try_new(2).unwrap();
        assert!(values.push(Throwing(&drops)).is_ok());
        assert!(values.push(Throwing(&drops)).is_ok());
        let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(values)));
        assert_eq!(drops.get(), 2);
        assert_eq!(WIPED.with(std::cell::Cell::get), before + 1);
        let payload = dropped.unwrap_err();
        assert!(payload.is::<Bomb>());
        std::mem::forget(payload);
    }
}
