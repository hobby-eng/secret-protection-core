//! What a drive says of the changes made on it: known here for each volume, to all of the process
//! that asks of it.
//!
//! A system tells once that a write failed, and answers the next flush that all is well, though the
//! drive holds what was there before. Whose flush is told is not in anyone's hands: that of the
//! same folder, also where another thread asked for it, or, as ntfs-3g writes a whole volume
//! through one descriptor, that of any file or folder on it. So a refusal told to anyone here counts
//! for the volume: what was changed there counts as taken by the drive only where that refused no
//! flush of this process since. What another program was told is not known, but for what Linux tells
//! each descriptor of a folder by itself ([`super::removal::Watched`]).
#![allow(unsafe_code, reason = "fsync is a foreign function")]

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

#[cfg(test)]
use super::MOUNT;
use super::place::Identity;
#[cfg(test)]
use super::place::identity_of;
use super::removal::unanswered;

/// The flushes that a volume refused.
#[derive(Debug, Default)]
struct Refusals {
    count: AtomicUsize,
    /// Shared by all that ask the volume, each until its refusal is counted: who has it alone knows
    /// of every refusal told before.
    asking: RwLock<()>,
}

/// The volumes that something here asks about, by the number that the system gives each, and for
/// good those that refused anything.
static VOLUMES: Mutex<Vec<(u64, Arc<Refusals>)>> = Mutex::new(Vec::new());

/// Drops what is known of the volumes numbered `numbers`, which a test made up.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn forget(numbers: &[u64]) {
    let mut volumes = VOLUMES.lock().unwrap_or_else(PoisonError::into_inner);
    volumes.retain(|(number, _)| !numbers.contains(number));
}

/// The drive that something is made on, as it stood at one moment: before that was made, or before
/// it is removed.
#[derive(Clone, Debug)]
pub(crate) struct Drive {
    refusals: Arc<Refusals>,
    /// How many there were by then.
    before: usize,
}

impl Drive {
    /// That of `object`, as it stands now.
    #[cfg(test)]
    pub(super) fn of(object: &File) -> Self {
        Self::numbered(object.metadata().ok().map(|found| identity_of(&found)))
    }

    /// That of what bears the numbers `identity`, as it stands now; where nothing told them, one
    /// that only what it is asked itself is known of.
    pub(crate) fn numbered(identity: Option<Identity>) -> Self {
        let Some(identity) = identity else {
            return Self {
                refusals: Arc::default(),
                before: 0,
            };
        };
        #[cfg(test)]
        let volume = super::mount::drive_of(identity);
        #[cfg(not(test))]
        let (volume, _) = identity;
        let mut volumes = VOLUMES.lock().unwrap_or_else(PoisonError::into_inner);
        volumes.retain(|(_, refusals)| {
            Arc::strong_count(refusals) > 1 || refusals.count.load(Ordering::SeqCst) > 0
        });
        let known = volumes.iter().find(|(number, _)| *number == volume);
        let refusals = known.map(|(_, refusals)| Arc::clone(refusals));
        let refusals = refusals.unwrap_or_else(|| {
            let refusals = Arc::default();
            volumes.push((volume, Arc::clone(&refusals)));
            refusals
        });
        Self {
            refusals,
            before: 0,
        }
        .now()
    }

    /// The same one as it stands now.
    pub(super) fn now(&self) -> Self {
        Self {
            refusals: Arc::clone(&self.refusals),
            before: self.refusals.count.load(Ordering::SeqCst),
        }
    }

    /// Whether it refused a flush since, as far as is known yet.
    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn has_refused(&self) -> bool {
        self.now().before != self.before
    }

    /// How many flushes it refused by now, those told before this call among them: each is counted
    /// before who was told lets go.
    fn refused(&self) -> usize {
        drop((self.refusals.asking.write()).unwrap_or_else(PoisonError::into_inner));
        self.now().before
    }

    /// An error where it refused a flush since.
    pub(super) fn unrefused(&self) -> io::Result<()> {
        if self.refused() == self.before {
            Ok(())
        } else {
            Err(unanswered())
        }
    }

    /// An error where it ever refused a flush.
    pub(super) fn never_refused(&self) -> io::Result<()> {
        if self.refused() == 0 {
            Ok(())
        } else {
            Err(unanswered())
        }
    }

    /// Has the drive take what `flush` asks it to, and counts a refusal, but one that is its `own`
    /// alone, before anyone else can take the next flush, which goes well, for an answer about what
    /// this one lost.
    fn asked(
        &self,
        own: impl FnOnce(&io::Error) -> bool,
        flush: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let _asking = (self.refusals.asking.read()).unwrap_or_else(PoisonError::into_inner);
        flush().inspect_err(|error| {
            if own(error) {
                return;
            }
            #[cfg(test)]
            if let Some(happens) = super::mount::ONCE_REFUSED.take() {
                happens();
            }
            self.refusals.count.fetch_add(1, Ordering::SeqCst);
        })
    }

    /// Has `change` change `file`, and the drive take what that holds then: an error where it does
    /// not, where nothing says so, or where the drive refused any flush meanwhile, as that may have
    /// been told of this file.
    pub(crate) fn takes(
        &self,
        file: &File,
        change: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.takes_by(file, change, written_out)
    }

    /// [`Drive::takes`], and no error where the volume flushes no file at all.
    pub(crate) fn takes_where_it_flushes(
        &self,
        file: &File,
        change: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.takes_by(file, change, flushed)
    }

    fn takes_by(
        &self,
        file: &File,
        change: impl FnOnce() -> io::Result<()>,
        flush: impl FnOnce(&File) -> io::Result<()>,
    ) -> io::Result<()> {
        use io::ErrorKind::{QuotaExceeded, StorageFull};
        // A file that did not fit says nothing of what else lies there.
        let own = |error: &io::Error| {
            not_this_way(error) || [StorageFull, QuotaExceeded].contains(&error.kind())
        };
        let before = self.now();
        change()?;
        before.asked(own, || flush(file))?;
        before.unrefused()
    }

    /// Has the drive take what was removed from `folder`.
    pub(super) fn took_from(&self, folder: &File) -> io::Result<()> {
        #[cfg(test)]
        super::mount::BEFORE_FLUSH.with_borrow(|happens| {
            if let Some(happens) = happens {
                happens(folder);
            }
        });
        self.asked(|_| false, || flushed(folder))
    }
}

/// Has the drive take what `file` holds: an error where it does not, or where nothing says so.
/// Apple's `sync_all` asks for a full flush alone (`F_FULLFSYNC`), which a volume may not know, as
/// an SMB share whose server does not offer it: a plain one counts there. Elsewhere `sync_all` is
/// that already, and asked again answers the same.
fn written_out(file: &File) -> io::Result<()> {
    match fully_flushed(file) {
        Err(error) if not_this_way(&error) => plainly_flushed(file),
        flushed => flushed,
    }
}

fn fully_flushed(file: &File) -> io::Result<()> {
    #[cfg(test)]
    if super::mount::flush_refused() {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    #[cfg(test)]
    if MOUNT.get().unflushed {
        return Ok(());
    }
    #[cfg(test)]
    if let Some(answer) = MOUNT.get().no_full_flush {
        return Err(io::Error::from_raw_os_error(answer));
    }
    #[cfg(test)]
    if MOUNT.get().unwritten {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    file.sync_all()
}

fn plainly_flushed(file: &File) -> io::Result<()> {
    #[cfg(test)]
    if MOUNT.get().unwritten {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    loop {
        // SAFETY: takes a descriptor, held for the call.
        if unsafe { libc::fsync(file.as_raw_fd()) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Whether `error` says that the file system knows no such flush, not that one failed.
fn not_this_way(error: &io::Error) -> bool {
    let codes = [libc::EINVAL, libc::ENOTSUP, libc::ENOTTY, libc::ENOSYS];
    error
        .raw_os_error()
        .is_some_and(|code| codes.contains(&code))
}

/// Has the drive take what was changed in `object`, a file or a folder: an error where it does not,
/// but on a file system that flushes none of its kind.
fn flushed(object: &File) -> io::Result<()> {
    match written_out(object) {
        Err(error) if not_this_way(&error) => Ok(()),
        flushed => flushed,
    }
}

#[cfg(test)]
mod tests {
    use super::super::mount::REFUSES_AFTER;
    use super::super::{Mount, place::Identity};
    use super::*;

    /// A file that does not fit on its drive says nothing of what else was changed there, and
    /// neither does one that its file system flushes in no way; every other failure does.
    #[test]
    fn a_file_that_did_not_fit_is_no_refusal_of_its_drive() {
        let root = crate::fixture_root("drive-full");
        let file = File::create(root.join("file")).unwrap();
        for (code, counts) in [
            (libc::ENOSPC, false),
            (libc::EDQUOT, false),
            (libc::EIO, true),
            (libc::EROFS, true),
        ] {
            let before = Drive::of(&file);
            MOUNT.set(Mount {
                no_full_flush: Some(code),
                ..Mount::default()
            });
            let taken = before.takes(&file, || Ok(()));
            MOUNT.set(Mount::default());
            assert_eq!(taken.unwrap_err().raw_os_error(), Some(code));
            assert_eq!(before.unrefused().is_err(), counts, "{code}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// What the drive lost of a file while that was written can have been told to a flush of
    /// another one: the file does not count as taken then, though its own flush goes well.
    #[test]
    fn a_refusal_told_as_a_file_was_written_is_one_of_that_file() {
        let root = crate::fixture_root("drive-told-elsewhere");
        let file = |name| File::create(root.join(name)).unwrap();
        let (file, another) = (file("file"), file("another"));
        let drive = Drive::of(&file);
        let written = drive.takes(&file, || {
            REFUSES_AFTER.set(Some(0));
            assert!(drive.takes(&another, || Ok(())).is_err());
            Ok(())
        });
        assert_eq!(written.unwrap_err().to_string(), unanswered().to_string());
        // One written after that is not.
        drive.takes(&file, || Ok(())).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A volume is known by its number: another that nothing asked about before was refused nothing,
    /// one that refused something is known for that as long as the process runs, also while nothing
    /// holds it, and one that has no number is known to who asked it alone.
    #[test]
    fn a_volume_that_refused_something_is_remembered() {
        let numbers: [Identity; 2] = [(u64::from(u32::MAX), 1), (u64::from(u32::MAX) - 1, 1)];
        let drive = |at: usize| Drive::numbered(Some(numbers[at]));
        let refuses = |drive: &Drive| {
            let refused = drive.asked(|_| false, || Err(io::ErrorKind::Other.into()));
            assert!(refused.is_err());
        };
        refuses(&drive(0));
        assert!(drive(0).never_refused().is_err() && drive(0).unrefused().is_ok());
        drive(1).never_refused().unwrap();
        let unnumbered = Drive::numbered(None);
        refuses(&unnumbered);
        assert!(unnumbered.never_refused().is_err());
        Drive::numbered(None).never_refused().unwrap();
    }
}
