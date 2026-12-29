//! [`SecretVec`]: secret values of a type, such as dates or the numbers of words, in pages of their
//! own, as a [`crate::Secret`]'s bytes are.

use std::alloc::Layout;
use std::fmt;
use std::ops::{Deref, DerefMut};

use zeroize::Zeroize;

use super::SecretError;

#[cfg(any(unix, windows))]
use crate::os::Typed as Storage;
#[cfg(not(any(unix, windows)))]
use heap::Typed as Storage;

/// Secret values of a type in pages of their own, as a [`crate::Secret`]'s bytes: locked, out of
/// core dumps and child processes where the system allows, between guard pages, never grown. On
/// drop each value is wiped and dropped in place, then the pages whole if they ever held a value, a
/// value's panic caught till then. Memory a value owns elsewhere, as a `String`'s, needs a
/// protected owner too. WebAssembly keeps the values on the heap, unlocked and without guard
/// pages, wiped on drop. A child of `fork` must leave them alone.
pub struct SecretVec<T: Zeroize>(Storage<T>);

impl<T: Zeroize> SecretVec<T> {
    /// Room for `capacity` values, none written yet. Like a `Vec`, it ends the process when the
    /// system has no memory for it.
    pub fn with_capacity(capacity: usize) -> Self {
        let values = Self::allocated(capacity);
        super::strict::admit_or_end(
            values.is_locked(),
            values.is_out_of_dumps(),
            values.is_out_of_children(),
        );
        values
    }

    /// Room for `capacity` values, not yet admitted by strict work; the process ends where the
    /// system has no memory for it.
    fn allocated(capacity: usize) -> Self {
        Storage::try_new(capacity).map(Self).unwrap_or_else(|| {
            std::alloc::handle_alloc_error(
                Layout::array::<T>(capacity).unwrap_or(Layout::new::<T>()),
            )
        })
    }

    /// Like [`SecretVec::with_capacity`], but refuses with [`SecretError::NoMemory`] where the
    /// system gives no pages, rather than ending the process.
    pub fn try_with_capacity(capacity: usize) -> Result<Self, SecretError> {
        let values = Storage::try_new(capacity)
            .map(Self)
            .ok_or(SecretError::NoMemory)?;
        super::strict::admit(
            values.is_locked(),
            values.is_out_of_dumps(),
            values.is_out_of_children(),
        )?;
        Ok(values)
    }

    /// Like [`SecretVec::with_capacity`], but refuses with [`SecretError::NotLocked`] when the
    /// system does not lock the pages, before any value is put in them; in strict work with
    /// `NotGuaranteed` first, where a guarantee lacks.
    pub fn locked(capacity: usize) -> Result<Self, SecretError> {
        let values = Self::allocated(capacity);
        super::strict::admit(
            values.is_locked(),
            values.is_out_of_dumps(),
            values.is_out_of_children(),
        )?;
        if values.is_locked() {
            Ok(values)
        } else {
            Err(SecretError::NotLocked)
        }
    }

    /// The values of `values`, moved into pages of their own, none of them by way of the stack;
    /// the vector's allocation is wiped before it is freed, its spare room included. Copies made
    /// before are the caller's.
    pub fn from_vec(values: Vec<T>) -> Self {
        // Wiped when dropped, its spare room included, also where making the room unwinds.
        let mut values = zeroize::Zeroizing::new(values);
        let mut kept = Self::with_capacity(values.len());
        // The room is made for them all.
        kept.0.append(&mut values);
        kept
    }

    /// Appends `value`, or refuses with [`SecretError::Full`] when the room is full; a refused
    /// value is wiped before it is dropped.
    pub fn push(&mut self, value: T) -> Result<(), SecretError> {
        self.0.push(value).map_err(|mut value| {
            value.zeroize();
            SecretError::Full {
                capacity: self.0.capacity(),
            }
        })
    }

    /// Wipes and drops the values after the first `len`; a longer `len` changes nothing.
    pub fn truncate(&mut self, len: usize) {
        self.0.truncate(len);
    }

    /// How many values it holds.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it holds no value.
    pub fn is_empty(&self) -> bool {
        self.0.len() == 0
    }

    /// The most values it holds.
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }

    /// Whether the system keeps the pages in memory, never in swap.
    pub fn is_locked(&self) -> bool {
        self.0.is_locked()
    }

    /// Whether the system leaves these pages out of the dumps it writes of the process.
    pub fn is_out_of_dumps(&self) -> bool {
        self.0.is_out_of_dumps()
    }

    /// Whether a child process gets none of the values, as for a [`crate::Secret`].
    pub fn is_out_of_children(&self) -> bool {
        self.0.is_out_of_children()
    }

    /// This buffer where its pages have every guarantee in `required`, else `NotGuaranteed` with
    /// the first one they lack, and the buffer dropped, nothing yet written; ask it of a new buffer,
    /// before any secret goes in.
    pub fn require(self, required: &[super::Guarantee]) -> Result<Self, SecretError> {
        super::guaranteed(self, required, |values, guarantee| match guarantee {
            super::Guarantee::Locked => values.is_locked(),
            super::Guarantee::OutOfDumps => values.is_out_of_dumps(),
            super::Guarantee::OutOfChildren => values.is_out_of_children(),
        })
    }
}

impl<T: Zeroize> Deref for SecretVec<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        self.0.as_slice()
    }
}

impl<T: Zeroize> DerefMut for SecretVec<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        self.0.as_mut_slice()
    }
}

impl<T: Zeroize> fmt::Debug for SecretVec<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SecretVec({} of {} values, hidden)",
            self.0.len(),
            self.0.capacity()
        )
    }
}

/// WebAssembly's values, on the heap: no pages of their own there. Built for the tests too.
#[cfg(any(test, not(any(unix, windows))))]
#[cfg_attr(
    all(test, any(unix, windows)),
    expect(dead_code, reason = "used on WebAssembly; here only its tests use it")
)]
mod heap {
    use zeroize::Zeroize;

    /// Room for `capacity` values, wiped on drop with the whole allocation.
    pub(super) struct Typed<T: Zeroize> {
        values: Vec<T>,
        capacity: usize,
        /// Whether a value was ever put in, which counts the room among the unlocked.
        used: bool,
    }

    impl<T: Zeroize> Typed<T> {
        pub(super) fn try_new(capacity: usize) -> Option<Self> {
            let mut values = Vec::new();
            values.try_reserve_exact(capacity).ok()?;
            Some(Self {
                values,
                capacity,
                used: false,
            })
        }

        pub(super) fn push(&mut self, value: T) -> Result<(), T> {
            if self.values.len() == self.capacity {
                return Err(value);
            }
            // The heap is never locked: the first value counts ([`crate::unlocked_counts`]).
            if !self.used {
                self.used = true;
                crate::memory::count_unlocked(crate::memory::Unlocked::Buffer);
            }
            self.values.push(value);
            Ok(())
        }

        /// Moves `values` after the others, or leaves them all where the room lacks.
        pub(super) fn append(&mut self, values: &mut Vec<T>) {
            if values.is_empty() || values.len() > self.capacity - self.values.len() {
                return;
            }
            if !self.used {
                self.used = true;
                crate::memory::count_unlocked(crate::memory::Unlocked::Buffer);
            }
            self.values.append(values);
        }

        pub(super) fn as_slice(&self) -> &[T] {
            &self.values
        }

        pub(super) fn as_mut_slice(&mut self) -> &mut [T] {
            &mut self.values
        }

        pub(super) fn truncate(&mut self, len: usize) {
            if len < self.values.len() {
                self.values[len..].iter_mut().for_each(Zeroize::zeroize);
                self.values.truncate(len);
            }
        }

        pub(super) fn len(&self) -> usize {
            self.values.len()
        }

        pub(super) const fn capacity(&self) -> usize {
            self.capacity
        }

        pub(super) const fn is_locked(&self) -> bool {
            false
        }

        pub(super) const fn is_out_of_dumps(&self) -> bool {
            false
        }

        pub(super) const fn is_out_of_children(&self) -> bool {
            false
        }
    }

    impl<T: Zeroize> Drop for Typed<T> {
        fn drop(&mut self) {
            // As in pages: every value is wiped before any is dropped, the last first, a panic of
            // either step caught so that the rest go on; then the room whole, before the first
            // panic goes on.
            let mut caught = Vec::new();
            for value in &mut self.values {
                let wiped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    value.zeroize();
                }));
                caught.extend(wiped.err());
            }
            // Dropped in place, the last first: a value whose wipe panicked is copied nowhere.
            while let Some(last) = self.values.len().checked_sub(1) {
                let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.values.truncate(last);
                }));
                caught.extend(dropped.err());
            }
            // The whole allocation, spare room included, also when no value was put in: heap
            // memory may still hold what lay there before.
            self.values.zeroize();
            crate::os::resume_first_panic(caught);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::panics::panic_of;

        /// What a value says whose wipe panics.
        const WIPE_PANICS: &str = "a value's wipe panics";

        /// A value that counts its wipes and drops, and whose wipe panics where told to.
        struct Stubborn<'a> {
            counts: &'a std::cell::Cell<(usize, usize)>,
            wipe_panics: bool,
        }

        impl Zeroize for Stubborn<'_> {
            fn zeroize(&mut self) {
                let (wipes, drops) = self.counts.get();
                self.counts.set((wipes + 1, drops));
                assert!(!self.wipe_panics, "{WIPE_PANICS}");
            }
        }

        impl Drop for Stubborn<'_> {
            fn drop(&mut self) {
                let (wipes, drops) = self.counts.get();
                self.counts.set((wipes, drops + 1));
            }
        }

        /// A wipe that panics leaves the other values wiped and every value dropped, and the
        /// panic goes on.
        #[test]
        fn a_panicking_wipe_leaves_the_others_wiped_and_all_dropped() {
            let counts = std::cell::Cell::new((0, 0));
            let mut values = Typed::try_new(3).unwrap();
            for wipe_panics in [true, false, false] {
                let value = Stubborn {
                    counts: &counts,
                    wipe_panics,
                };
                assert!(values.push(value).is_ok());
            }
            assert_eq!(panic_of(|| drop(values)).as_deref(), Some(WIPE_PANICS));
            assert_eq!(counts.get(), (3, 3));
        }

        /// A cut wipes and drops the values after it; one whose wipe panics stays counted.
        #[test]
        fn a_cut_wipes_what_it_drops_and_keeps_a_panicking_one() {
            let counts = std::cell::Cell::new((0, 0));
            let mut values = Typed::try_new(3).unwrap();
            for wipe_panics in [false, true, false] {
                let value = Stubborn {
                    counts: &counts,
                    wipe_panics,
                };
                assert!(values.push(value).is_ok());
            }
            values.truncate(2);
            assert_eq!((values.len(), counts.get()), (2, (1, 1)));
            let cut = panic_of(|| values.truncate(0));
            assert_eq!(cut.as_deref(), Some(WIPE_PANICS));
            assert_eq!(values.len(), 2);
            assert_eq!(panic_of(|| drop(values)).as_deref(), Some(WIPE_PANICS));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A value with memory of its own that says when it was wiped and dropped.
    struct Marked {
        value: u64,
        wiped: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl Zeroize for Marked {
        fn zeroize(&mut self) {
            self.value.zeroize();
            self.wiped.set(self.wiped.get() + 1);
        }
    }

    #[test]
    fn values_stay_within_the_room_and_a_refused_one_is_wiped() {
        let mut dates = SecretVec::with_capacity(2);
        dates.push(17_u16).unwrap();
        dates.push(23).unwrap();
        assert_eq!(dates.push(31), Err(SecretError::Full { capacity: 2 }));
        assert_eq!(&*dates, &[17, 23]);
        dates[1] = 29;
        assert_eq!(&*dates, &[17, 29]);
        dates.truncate(1);
        assert_eq!((dates.len(), dates.capacity()), (1, 2));
        assert_eq!(format!("{dates:?}"), "SecretVec(1 of 2 values, hidden)");
    }

    #[test]
    fn every_value_is_wiped_when_cut_or_dropped() {
        let wiped = std::rc::Rc::new(std::cell::Cell::new(0));
        let marked = |value| Marked {
            value,
            wiped: wiped.clone(),
        };
        let mut values = SecretVec::with_capacity(3);
        for value in [1, 2, 3] {
            values.push(marked(value)).unwrap();
        }
        assert!(values.push(marked(4)).is_err());
        assert_eq!(wiped.get(), 1, "the refused one");
        values.truncate(2);
        assert_eq!(wiped.get(), 2);
        drop(values);
        assert_eq!(wiped.get(), 4);
    }

    #[test]
    fn values_moved_from_a_vector_keep_their_order() {
        let values = SecretVec::from_vec(vec![0x532_u16, 0x7a3, 0x149]);
        assert_eq!(&*values, &[0x532, 0x7a3, 0x149]);
        assert_eq!(values.capacity(), 3);
        let empty = SecretVec::<u16>::from_vec(Vec::new());
        assert!(empty.is_empty());
    }

    #[test]
    fn values_lie_in_protected_pages_where_the_system_allows() {
        let values = SecretVec::<u64>::with_capacity(512);
        // Tests beside this one may use up a lock limit as low as 64 KiB.
        if !crate::os::tight_lock_limit() {
            assert_eq!(values.is_locked(), cfg!(any(unix, windows)));
        }
        assert_eq!(
            values.is_out_of_children(),
            crate::Secret::with_capacity(16).is_out_of_children()
        );
        assert_eq!(
            SecretVec::<u64>::try_with_capacity(usize::MAX).unwrap_err(),
            SecretError::NoMemory
        );
        // A type with stricter alignment than its size still fits a page's start.
        #[repr(align(64))]
        #[derive(Clone, Copy, Default)]
        struct Wide([u8; 8]);
        impl Zeroize for Wide {
            fn zeroize(&mut self) {
                self.0.zeroize();
            }
        }
        let mut wide = SecretVec::with_capacity(4);
        wide.push(Wide(*b"public!!")).unwrap();
        assert_eq!(&wide[0].0, b"public!!");
        assert_eq!((&raw const wide[0]).align_offset(64), 0);
    }
}
