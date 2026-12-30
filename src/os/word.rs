//! [`ThreadWord`]: a word that each thread has of its own and that takes nothing from the heap.
//!
//! `std::thread_local!` takes nothing either where a thread has its variables from its start: in a
//! program for Linux, and on Windows with Microsoft's tools. Elsewhere a thread's first use of one
//! asks the system's heap, and ends the process where that refuses: on Android and on Windows with
//! the GNU tools in the standard library, which makes them itself, and on Apple's systems in the
//! loader, which copies into what it was given unseen. Strict work, which runs on a new thread, all
//! but a nested one that asks for nothing new, would never answer on a full heap there. So there the
//! word itself lies under a key of the system's, with no memory behind it. A library that a program
//! for Linux loads while it runs gets its variables from the heap too, and keeps them all the same:
//! glibc ends the process then.
#![allow(
    unsafe_code,
    reason = "the keys for thread-local values are foreign functions"
)]

/// Declares a [`ThreadWord`], 0 on each thread until that thread sets it.
macro_rules! thread_word {
    ($(#[$about:meta])* static $name:ident;) => {
        $(#[$about])*
        #[cfg(not(any(target_os = "android", target_vendor = "apple", all(windows, target_env = "gnu"))))]
        static $name: $crate::os::ThreadWord = {
            std::thread_local! {
                static WORD: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
            }
            $crate::os::ThreadWord::of(&WORD)
        };
        $(#[$about])*
        #[cfg(any(target_os = "android", target_vendor = "apple", all(windows, target_env = "gnu")))]
        static $name: $crate::os::ThreadWord = $crate::os::ThreadWord::new();
    };
}
pub(crate) use thread_word;

#[cfg(any(
    target_os = "android",
    target_vendor = "apple",
    all(windows, target_env = "gnu")
))]
pub(crate) use keys::KeyWord as ThreadWord;

/// A word of each thread's own, made by [`thread_word`].
#[cfg(not(any(
    target_os = "android",
    target_vendor = "apple",
    all(windows, target_env = "gnu")
)))]
pub(crate) struct ThreadWord(&'static std::thread::LocalKey<std::cell::Cell<usize>>);

#[cfg(not(any(
    target_os = "android",
    target_vendor = "apple",
    all(windows, target_env = "gnu")
)))]
impl ThreadWord {
    pub(crate) const fn of(word: &'static std::thread::LocalKey<std::cell::Cell<usize>>) -> Self {
        Self(word)
    }

    /// This thread's word.
    #[inline(always)]
    pub(crate) fn get(&self) -> usize {
        self.0.get()
    }

    /// Sets this thread's word, and returns whether the system could keep it, as it can here.
    #[inline(always)]
    #[must_use]
    pub(crate) fn set(&self, word: usize) -> bool {
        self.0.set(word);
        true
    }
}

#[cfg(any(
    target_os = "android",
    target_vendor = "apple",
    all(windows, target_env = "gnu"),
    all(test, any(unix, windows))
))]
mod keys {
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A word of each thread's own under a key of the system's, which is made when a thread first
    /// sets the word and stays for the life of the process.
    pub(crate) struct KeyWord {
        /// The key and one; 0 before there is one.
        key: AtomicUsize,
    }

    impl KeyWord {
        pub(crate) const fn new() -> Self {
            Self {
                key: AtomicUsize::new(0),
            }
        }

        /// This thread's word.
        pub(crate) fn get(&self) -> usize {
            match self.key.load(Ordering::Acquire) {
                0 => 0,
                key => system::get(key - 1),
            }
        }

        /// Sets this thread's word, and returns whether the system could keep it. It cannot where
        /// it has no key left, and on Windows where its heap has no room for a thread's first
        /// word under a key past the 64th. Once a thread has set a word, it can set it again.
        #[must_use]
        pub(crate) fn set(&self, word: usize) -> bool {
            self.made().is_some_and(|key| system::set(key, word))
        }

        /// The key, made now where there is none.
        fn made(&self) -> Option<usize> {
            let kept = self.key.load(Ordering::Acquire);
            if kept != 0 {
                return Some(kept - 1);
            }
            let new = system::make()?;
            match self
                .key
                .compare_exchange(0, new + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => Some(new),
                Err(kept) => {
                    // Another thread made one meanwhile, and none has set a word under this one.
                    system::forget(new);
                    Some(kept - 1)
                }
            }
        }
    }

    #[cfg(unix)]
    mod system {
        #![allow(
            clippy::unnecessary_cast,
            reason = "a key is a number of another width, signed or not, on each system"
        )]

        pub(super) fn make() -> Option<usize> {
            let mut key = 0;
            // SAFETY: writes a new key into `key`. Its words are no pointers and need no destructor.
            let made = unsafe { libc::pthread_key_create(&raw mut key, None) };
            // Android's keys have the highest bit set, so that this one may be negative: the bits
            // are what `known` gives back.
            (made == 0).then_some(key as u32 as usize)
        }

        const fn known(key: usize) -> libc::pthread_key_t {
            key as u32 as libc::pthread_key_t
        }

        pub(super) fn get(key: usize) -> usize {
            // SAFETY: a key that `make` gave and that nothing deletes once a word has been set.
            unsafe { libc::pthread_getspecific(known(key)) }.addr()
        }

        pub(super) fn set(key: usize, word: usize) -> bool {
            // SAFETY: such a key. The word is no pointer that anything follows.
            unsafe {
                libc::pthread_setspecific(known(key), std::ptr::without_provenance(word)) == 0
            }
        }

        pub(super) fn forget(key: usize) {
            // SAFETY: a key that `make` gave and that no other code has seen.
            unsafe { libc::pthread_key_delete(known(key)) };
        }
    }

    #[cfg(windows)]
    mod system {
        use windows_sys::Win32::System::Threading::{
            TLS_OUT_OF_INDEXES, TlsAlloc, TlsFree, TlsGetValue, TlsSetValue,
        };

        pub(super) fn make() -> Option<usize> {
            // SAFETY: takes nothing and returns a new index, or that it has none.
            let key = unsafe { TlsAlloc() };
            (key != TLS_OUT_OF_INDEXES).then_some(key as usize)
        }

        pub(super) fn get(key: usize) -> usize {
            // SAFETY: an index that `make` gave and that nothing frees once a word has been set.
            unsafe { TlsGetValue(key as u32) }.addr()
        }

        pub(super) fn set(key: usize, word: usize) -> bool {
            // SAFETY: such an index. The word is no pointer that anything follows.
            unsafe { TlsSetValue(key as u32, std::ptr::without_provenance(word)) != 0 }
        }

        pub(super) fn forget(key: usize) {
            // SAFETY: an index that `make` gave and that no other code has seen.
            unsafe { TlsFree(key as u32) };
        }
    }
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    /// A word under a key of the system's is each thread's own, 0 where the thread set none, also
    /// where threads set it for the first time at once; the largest word comes back whole.
    #[test]
    fn a_word_under_a_key_is_each_threads_own() {
        for _ in 0..8 {
            let word = super::keys::KeyWord::new();
            assert_eq!(word.get(), 0);
            let start = std::sync::Barrier::new(4);
            // Asserted once each thread has ended: one that failed between the two meetings would
            // leave the others waiting for it.
            let seen = std::thread::scope(|scope| {
                let threads = [1, 2, 3, usize::MAX].map(|own| {
                    let (word, start) = (&word, &start);
                    scope.spawn(move || {
                        start.wait();
                        let set = word.set(own);
                        start.wait();
                        (set, word.get(), word.set(0), word.get())
                    })
                });
                threads.map(|thread| thread.join().unwrap())
            });
            assert_eq!(seen, [1, 2, 3, usize::MAX].map(|own| (true, own, true, 0)));
            assert_eq!(word.get(), 0);
        }
    }

    /// The word that the library uses here is each thread's own too.
    #[test]
    fn a_word_is_each_threads_own() {
        super::thread_word! { static WORD; }
        assert!(WORD.set(usize::MAX));
        std::thread::scope(|scope| {
            scope.spawn(|| assert_eq!(WORD.get(), 0));
        });
        assert_eq!(WORD.get(), usize::MAX);
    }
}
