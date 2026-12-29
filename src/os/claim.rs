//! [`Claim`]: who of this process has its terminal switched now, one at a time.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// The claim that a hidden reading, a hidden echo and a restore take before they switch anything
/// and give up once the settings are back.
pub(super) struct Claim {
    held: AtomicBool,
    /// How often it was taken, so that who reads settings without it sees one taken meanwhile.
    times: AtomicUsize,
}

impl Claim {
    pub(super) const fn new() -> Self {
        Self {
            held: AtomicBool::new(false),
            times: AtomicUsize::new(0),
        }
    }

    /// Takes the claim, before anything is switched, and says whether it was free.
    pub(super) fn take(&self) -> bool {
        let free = !self.held.swap(true, Ordering::SeqCst);
        if free {
            self.times.fetch_add(1, Ordering::SeqCst);
        }
        free
    }

    /// Gives the claim up, the settings being back.
    pub(super) fn give_up(&self) {
        self.held.store(false, Ordering::SeqCst);
    }

    pub(super) fn is_held(&self) -> bool {
        self.held.load(Ordering::SeqCst)
    }

    /// What `read` reads while nothing of this process has the terminal switched: the settings of a
    /// hidden reading or a hidden echo are none to put back later, so there is no answer while the
    /// claim is held, and they are read again where it was taken meanwhile. It is not taken here,
    /// so that saves on two threads do not refuse each other.
    pub(super) fn unswitched<T>(
        &self,
        mut read: impl FnMut() -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        loop {
            let times = self.times.load(Ordering::SeqCst);
            if self.is_held() {
                return Ok(None);
            }
            let settings = read()?;
            if self.times.load(Ordering::SeqCst) == times {
                return Ok(Some(settings));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// Settings switched as they are read are never the answer: none while they stay so, and those
    /// from before once they are back.
    #[test]
    fn settings_switched_as_they_are_read_are_no_answer() {
        let (claim, settings, reads) = (Claim::new(), Cell::new("own"), Cell::new(0));
        let read = |comes_back: bool| {
            let read = claim.unswitched(|| {
                reads.set(reads.get() + 1);
                if reads.get() == 1 {
                    assert!(claim.take());
                    settings.set("hidden");
                }
                let read = settings.get();
                if comes_back && claim.is_held() {
                    settings.set("own");
                    claim.give_up();
                }
                Ok(read)
            });
            read.unwrap()
        };
        assert_eq!((read(true), reads.get()), (Some("own"), 2));
        reads.set(0);
        assert_eq!((read(false), reads.get()), (None, 1));
        // Held before the first look: nothing is read at all.
        assert_eq!((read(false), reads.get()), (None, 1));
        assert!(!claim.take());
        claim.give_up();
        assert!(claim.take());
    }
}
