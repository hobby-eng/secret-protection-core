//! [`ClosedSecret`] requests page protection between uses and reports whether the OS granted it.

use std::fmt;

use super::{Secret, SecretError};
use crate::os::{Access, Region};

/// A [`Secret`] that asks the OS to deny access to its pages between uses. Check
/// [`ClosedSecret::is_closed`] after each use if closing is required. WebAssembly has no
/// per-buffer page permissions. On Windows a lock and a closure exclude each other, as Windows
/// unlocks a page it makes inaccessible: [`ClosedSecret::locked`] keeps the lock and leaves the
/// pages open, [`ClosedSecret::with_capacity`] closes them and gives the lock up, but in strict
/// work ([`crate::strict`]) that requires the lock, where it keeps the lock and the pages open. On
/// Unix a continuing child must leave pre-fork byte references unused. If the callback returns or
/// unwinds in that child, its guard skips the permission change.
pub struct ClosedSecret {
    secret: Secret,
    state: State,
}

/// Whether closing pages takes their lock away: Windows unlocks a page it makes inaccessible
/// (`STATUS_WAS_UNLOCKED`), and the page file may then take it.
const CLOSING_UNLOCKS: bool = cfg!(windows);

/// What the pages allow, and what closing them does.
struct State {
    /// What the pages allow now, as the system last confirmed.
    access: Access,
    /// Whether the pages close between uses: not those that would lose a lock asked for.
    closes: bool,
    /// Whether a closing took the lock of the pages away.
    unlocked: bool,
    /// Whether the pages were locked when made, and may have been written since.
    was_locked: bool,
    written: bool,
    /// Whether the buffer was counted among those that held a secret unlocked.
    counted: bool,
}

impl State {
    /// Asks the system to close the pages, where they close at all.
    fn close(&mut self, region: Region) {
        if self.closes {
            self.access = after(self.access, Access::Nothing, region.allow(Access::Nothing));
            let lost = CLOSING_UNLOCKS && self.access == Access::Nothing && !self.unlocked;
            self.unlocked |= lost;
            // Counted where the lock goes, not at a later use or the drop.
            if lost && self.was_locked && self.written && !self.counted {
                self.counted = true;
                crate::memory::count_unlocked(crate::memory::Unlocked::Buffer);
            }
        }
    }
}

impl ClosedSecret {
    /// Creates an empty [`Secret`] and asks the OS to close its pages. Check [`Self::is_closed`]
    /// if the application requires closure. On Windows the first closing takes the lock away
    /// ([`Self::is_locked`]); in strict work that requires the lock the pages stay locked and open.
    pub fn with_capacity(bytes: usize) -> Self {
        Self::closing(Secret::with_capacity(bytes), false)
    }

    /// As [`Secret::locked`]: refuses with [`SecretError::NotLocked`] when the system does not lock
    /// the pages. On Windows the pages stay open to keep the lock, and [`Self::is_closed`] is
    /// false.
    pub fn locked(bytes: usize) -> Result<Self, SecretError> {
        Self::try_closing(Secret::locked(bytes)?, true)
    }

    /// Like [`Self::with_capacity`], but refuses with [`SecretError::NoMemory`] where the system
    /// gives no pages, rather than ending the process, and in strict work with
    /// [`SecretError::NotGuaranteed`].
    pub fn try_with_capacity(bytes: usize) -> Result<Self, SecretError> {
        Self::try_closing(Secret::try_with_capacity(bytes)?, false)
    }

    /// Like [`Self::preferring_lock`], but refuses as [`Self::try_with_capacity`] does.
    pub fn try_preferring_lock(bytes: usize) -> Result<Self, SecretError> {
        let secret = Secret::try_with_capacity(bytes)?;
        let locked = secret.is_locked();
        Self::try_closing(secret, locked)
    }

    /// Locked where the system allows, as [`Self::with_capacity`] is on Unix, where the pages also
    /// close. On Windows, where a closing takes the lock away, pages that Windows locked stay
    /// open to keep it, as [`Self::locked`] leaves them, and pages it did not lock are closed: one
    /// allocation, which a refused [`Self::locked`] and then [`Self::with_capacity`] take two of.
    pub fn preferring_lock(bytes: usize) -> Self {
        let secret = Secret::with_capacity(bytes);
        let locked = secret.is_locked();
        Self::closing(secret, locked)
    }

    /// [`Self::closing`] for a constructor that answers an error.
    fn try_closing(secret: Secret, keeps_lock: bool) -> Result<Self, SecretError> {
        let closed = Self::closed(secret, keeps_lock);
        super::strict::admit(
            closed.is_locked(),
            closed.is_out_of_dumps(),
            closed.is_out_of_children(),
        )?;
        Ok(closed)
    }

    fn closing(secret: Secret, keeps_lock: bool) -> Self {
        let closed = Self::closed(secret, keeps_lock);
        // On Windows a closing takes the lock away: strict work asks again.
        super::strict::admit_or_end(
            closed.is_locked(),
            closed.is_out_of_dumps(),
            closed.is_out_of_children(),
        );
        closed
    }

    /// `secret` with its pages closed where the system agrees, not yet asked again by strict
    /// work.
    fn closed(mut secret: Secret, keeps_lock: bool) -> Self {
        // Strict work that requires a lock keeps it: no closing may take it away later.
        let keeps_lock = keeps_lock || super::strict::requires(super::Guarantee::Locked);
        // New pages allow reading and writing until the system agrees to close them.
        let mut state = State {
            access: Access::ReadWrite,
            closes: !(keeps_lock && CLOSING_UNLOCKS),
            unlocked: false,
            was_locked: secret.is_locked(),
            written: secret.written,
            counted: false,
        };
        state.close(secret.pages.region());
        Self { secret, state }
    }

    /// Appends `bytes`, as [`Secret::push`].
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), SecretError> {
        let pushed = {
            let guard = Open::new(
                self.secret.pages.region(),
                Access::ReadWrite,
                &mut self.state,
            );
            let result = self.secret.push(bytes);
            guard.state.written |= self.secret.written;
            result
        };
        self.count_if_unlocked();
        pushed
    }

    /// Shortens the contents to `len` bytes and wipes what it cuts, as [`Secret::truncate`].
    pub fn truncate(&mut self, len: usize) {
        let _open = Open::new(
            self.secret.pages.region(),
            Access::ReadWrite,
            &mut self.state,
        );
        self.secret.truncate(len);
    }

    /// Passes the stored bytes to `use_bytes` for reading and requests closure when it returns.
    pub fn read<R>(&mut self, use_bytes: impl FnOnce(&[u8]) -> R) -> R {
        let used = {
            let _open = Open::new(self.secret.pages.region(), Access::Read, &mut self.state);
            use_bytes(self.secret.as_bytes())
        };
        self.count_if_unlocked();
        used
    }

    /// Passes the stored bytes to `change` for writing and requests closure when it returns.
    pub fn write<R>(&mut self, change: impl FnOnce(&mut [u8]) -> R) -> R {
        let changed = {
            let guard = Open::new(
                self.secret.pages.region(),
                Access::ReadWrite,
                &mut self.state,
            );
            // Mark before the callback so that unwinding counts a lost lock too.
            guard.state.written |= self.secret.len != 0;
            change(self.secret.as_mut_bytes())
        };
        self.count_if_unlocked();
        changed
    }

    /// Counts the buffer once among those that held a secret in pages not locked, as after a
    /// closing that took the lock of pages written to, on Windows ([`crate::unlocked_counts`]).
    fn count_if_unlocked(&mut self) {
        if self.state.counted {
            self.secret.counted = true;
        }
        let locked = self.is_locked();
        self.secret.count_if_unlocked(locked);
        self.state.counted |= self.secret.counted;
    }

    /// How many bytes it holds.
    pub fn len(&self) -> usize {
        self.secret.len
    }

    /// Whether it holds no bytes.
    pub fn is_empty(&self) -> bool {
        self.secret.len == 0
    }

    /// The most bytes it holds.
    pub fn capacity(&self) -> usize {
        self.secret.capacity()
    }

    /// Whether the OS last confirmed that these pages deny access. An inherited owner reports
    /// false in a continuing child of ordinary Unix `fork`.
    pub fn is_closed(&self) -> bool {
        self.secret.pages.here() && self.state.access == Access::Nothing
    }

    /// As [`Secret::is_locked`], until a closing takes the lock away, as on Windows.
    pub fn is_locked(&self) -> bool {
        self.secret.is_locked() && !self.state.unlocked
    }

    /// As [`Secret::is_out_of_dumps`].
    pub fn is_out_of_dumps(&self) -> bool {
        self.secret.is_out_of_dumps()
    }

    /// As [`Secret::is_out_of_children`].
    pub fn is_out_of_children(&self) -> bool {
        self.secret.is_out_of_children()
    }

    /// This buffer where its pages have every guarantee in `required`, else `NotGuaranteed` with
    /// the first one they lack, and the buffer dropped, nothing yet written; ask it of a new buffer,
    /// before any secret goes in. A closing that takes the lock away, as on Windows,
    /// makes a later [`ClosedSecret::is_locked`] false.
    pub fn require(self, required: &[super::Guarantee]) -> Result<Self, super::SecretError> {
        super::guaranteed(self, required, |secret, guarantee| match guarantee {
            super::Guarantee::Locked => secret.is_locked(),
            super::Guarantee::OutOfDumps => secret.is_out_of_dumps(),
            super::Guarantee::OutOfChildren => secret.is_out_of_children(),
        })
    }
}

impl Drop for ClosedSecret {
    fn drop(&mut self) {
        // A use that unwound skipped its count.
        self.count_if_unlocked();
        // Pages whose lock a closing took are not unlocked again.
        #[cfg(windows)]
        if self.state.unlocked {
            self.secret.pages.lock_lost();
        }
        // Open for the wipe in the drop of the secret that follows; pages that stay closed to
        // writing end the process rather than keep the bytes unwiped. A child of `fork` leaves
        // its parent's pages alone, and pages never written need no wipe.
        if self.secret.written && self.secret.pages.here() {
            open(
                self.secret.pages.region(),
                Access::ReadWrite,
                &mut self.state,
            );
            #[cfg(test)]
            REOPENED.with(|reopened| reopened.set(reopened.get() + 1));
        }
    }
}

impl fmt::Debug for ClosedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClosedSecret(hidden)")
    }
}

/// What the pages allow after the system was asked to change `current` to `wanted`: `wanted` when
/// it agreed, else what they allowed before.
fn after(current: Access, wanted: Access, agreed: bool) -> Access {
    if agreed { wanted } else { current }
}

/// Whether pages that allow `has` can serve a use that needs `needs`.
fn serves(has: Access, needs: Access) -> bool {
    match needs {
        Access::Nothing => true,
        Access::Read => has != Access::Nothing,
        Access::ReadWrite => has == Access::ReadWrite,
    }
}

/// Opens `region` for `needs` and records what it allows now; pages that never close stay open
/// for reading and writing. When the system refuses and what the pages allow does not serve the
/// use, the process ends here: a reference to them would be undefined behaviour, and the access a
/// fault.
fn open(region: Region, needs: Access, state: &mut State) {
    if !state.closes {
        return;
    }
    state.access = after(state.access, needs, region.allow(needs));
    if !serves(state.access, needs) {
        std::process::abort();
    }
}

/// Pages opened for one use, closed again when it ends, by its return or by a panic.
struct Open<'a> {
    region: Region,
    state: &'a mut State,
}

impl<'a> Open<'a> {
    fn new(region: Region, needs: Access, state: &'a mut State) -> Self {
        open(region, needs, state);
        Self { region, state }
    }
}

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.state.close(self.region);
    }
}

/// How many drops on this thread opened their pages again for the wipe, for the tests.
#[cfg(test)]
#[cfg_attr(
    target_os = "android",
    allow(
        clippy::missing_const_for_thread_local,
        reason = "the initializer is const; clippy reports Android's thread_local! expansion \
                  in one installation and not in another, so no expectation can hold"
    )
)]
mod reopened {
    std::thread_local! {
        pub(super) static REOPENED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
}
#[cfg(test)]
use reopened::REOPENED;

#[cfg(test)]
mod tests {
    use super::*;

    /// On Windows, where a closing takes the lock away, a buffer made in strict work that requires
    /// the lock keeps its pages open and locked, so that no later closing takes the lock.
    #[cfg(windows)]
    #[test]
    fn strict_work_that_requires_the_lock_keeps_it() {
        let kept = crate::strict(&[crate::Guarantee::Locked], 1 << 20, || {
            let mut secret = ClosedSecret::with_capacity(16);
            secret.push(b"public words").unwrap();
            secret.read(|_| ());
            (secret.is_locked(), secret.is_closed())
        });
        match kept {
            Ok(held) => assert_eq!(held, (true, false)),
            // A system that locks nothing here refuses the work, never runs it unlocked.
            Err(error) => assert!(matches!(error, crate::StrictError::NotGuaranteed(_))),
        }
    }

    /// A buffer that prefers the lock is closed on Unix, and on Windows closed exactly where it is
    /// not locked.
    #[test]
    fn a_buffer_that_prefers_the_lock_closes_where_it_keeps_it() {
        closed_unless_the_lock_holds_it_open(&ClosedSecret::preferring_lock(16));
    }

    /// `preferring` is closed, but for one whose own pages Windows locked.
    fn closed_unless_the_lock_holds_it_open(preferring: &ClosedSecret) {
        let open = cfg!(windows) && preferring.is_locked();
        assert_eq!(preferring.is_closed(), !open, "{preferring:?}");
    }

    /// The constructors that answer an error refuse where the system has no pages to give, or
    /// strict work lacks a guarantee, and else make a buffer closed as the others are.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_closed_buffer_that_cannot_be_made_is_an_error() {
        use crate::Guarantee;
        type Make = fn(usize) -> Result<ClosedSecret, SecretError>;
        type Look = fn(&ClosedSecret);
        let makers: [(Make, Look); 2] = [
            (ClosedSecret::try_with_capacity, |made| {
                assert!(made.is_closed());
            }),
            (
                ClosedSecret::try_preferring_lock,
                closed_unless_the_lock_holds_it_open,
            ),
        ];
        for (make, look) in makers {
            assert_eq!(make(usize::MAX).err(), Some(SecretError::NoMemory));
            let refused = crate::protect::refusing(Guarantee::Locked, || make(16).err());
            assert_eq!(refused, Some(SecretError::NotGuaranteed(Guarantee::Locked)));
            let mut made = make(16).unwrap();
            look(&made);
            made.push(b"public words").unwrap();
            assert_eq!(made.read(<[u8]>::to_vec), b"public words");
        }
    }

    /// On Windows the closing took the lock of the pages: a secret written there counts among
    /// those held unlocked.
    #[cfg(windows)]
    #[test]
    fn a_closed_secret_written_on_windows_counts_as_unlocked() {
        let before = crate::unlocked_counts().buffers;
        let mut closed = ClosedSecret::with_capacity(16);
        assert!(closed.is_closed() && !closed.is_locked());
        closed.push(b"public").unwrap();
        assert!(crate::unlocked_counts().buffers > before);
    }

    /// A closed secret never written to is given back closed, with no opening for a wipe it does
    /// not need; one written to is opened and wiped.
    #[test]
    fn only_a_closed_secret_written_to_is_opened_for_its_wipe() {
        let before = REOPENED.with(std::cell::Cell::get);
        drop(ClosedSecret::with_capacity(16));
        assert_eq!(REOPENED.with(std::cell::Cell::get), before);
        let mut written = ClosedSecret::with_capacity(16);
        written.push(b"public").unwrap();
        drop(written);
        assert_eq!(REOPENED.with(std::cell::Cell::get), before + 1);
    }

    /// What a use may rely on after every answer of the system, from every state of the pages.
    #[test]
    fn a_refused_change_keeps_what_the_pages_allowed() {
        let all = [Access::Nothing, Access::Read, Access::ReadWrite];
        for current in all {
            for wanted in all {
                assert_eq!(after(current, wanted, true), wanted);
                assert_eq!(after(current, wanted, false), current);
            }
        }
        // Pages left open for reading by a refused close do not serve a write.
        assert!(serves(Access::Read, Access::Read));
        assert!(!serves(Access::Read, Access::ReadWrite));
        assert!(!serves(Access::Nothing, Access::Read));
        assert!(
            serves(Access::ReadWrite, Access::Read) && serves(Access::Nothing, Access::Nothing)
        );
    }

    /// Fault: the system refuses a change of access, as it does under a policy or without
    /// memory. When it refuses to close the pages after a read, the secret says it is open and
    /// remembers that it is open for reading only; later uses work, and the next close counts.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_refused_close_is_remembered() {
        let mut secret = ClosedSecret::with_capacity(8);
        secret.push(b"public").unwrap();
        assert!(secret.is_closed());
        let length = secret.read(|bytes| {
            crate::os::refuse_changes(1);
            bytes.len()
        });
        assert_eq!((length, secret.state.access), (6, Access::Read));
        assert!(!secret.is_closed());
        // A refused opening for reading does not matter: the pages already allow it.
        crate::os::refuse_changes(1);
        assert_eq!(secret.read(<[u8]>::to_vec), b"public");
        assert!(secret.is_closed());
        secret.write(|bytes| bytes[0] = b'P');
        assert_eq!(secret.read(<[u8]>::to_vec), b"Public");
        // A use that panics still closes the pages.
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            secret.write(|_| panic!("a use that fails"));
        }));
        assert!(panicked.is_err() && secret.is_closed());
    }
}
