//! What fills a folder that is at its name already ([`crate::WritableFolder::fill`]): its writer
//! makes files and folders at the names they keep, each recorded as made, so that a failure takes
//! those away again and nothing else.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use super::{PublishError, StagedFolder, stopped};
use crate::os::{MadeAs, Within};

/// A file or folder the writer made: its path from the folder filled, and what it was made as.
struct Made {
    name: PathBuf,
    made: MadeAs,
    folder: bool,
}

/// What the writer has made so far, in the order it made it, as each folder of it records that.
#[derive(Default)]
pub(super) struct Record {
    /// This folder's path from the folder filled, empty for that one.
    at: PathBuf,
    all: Arc<Mutex<Vec<Made>>>,
}

impl Record {
    pub(super) fn add(&self, name: &OsStr, made: MadeAs, folder: bool) {
        self.all
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Made {
                name: self.at.join(name),
                made,
                folder,
            });
    }

    /// The record as the folder `name`, made in this one, goes on with it.
    pub(super) fn beneath(&self, name: &OsStr) -> Self {
        Self {
            at: self.at.join(name),
            all: Arc::clone(&self.all),
        }
    }
}

/// Has `write` fill the folder held as `within`, which lies at `path` and stays there whatever
/// comes; `still_there` looks whether that path still leads to it, once the writer is done.
pub(crate) fn fill<T>(
    within: Within,
    path: &Path,
    still_there: impl Fn() -> bool,
    write: impl FnOnce(&StagedFolder) -> io::Result<T>,
) -> Result<T, PublishError> {
    let record = Record::default();
    let all = Arc::clone(&record.all);
    let folder = StagedFolder {
        within,
        record: Some(record),
    };
    // A panic of `write` closes what it holds and then unwinds past the removal below.
    let guard = Unwinding(&folder, &all);
    // What the writer returned goes before anything is removed: it may hold a file open, which
    // Windows then removes.
    let filled = write(&folder)
        .map_err(PublishError::Io)
        .and_then(|value| stopped().map(|()| value))
        .and_then(|value| {
            if still_there() {
                Ok(value)
            } else {
                Err(PublishError::Replaced(path.to_owned()))
            }
        });
    std::mem::forget(guard);
    filled.map_err(|failure| match take_away(&folder, &all) {
        Ok(()) => failure,
        Err(_) => PublishError::LeftCopy {
            staging: path.to_owned(),
            cause: Box::new(failure),
        },
    })
}

/// Removes what the writer made, the last first, so that a folder comes after what was made in
/// it: every one is tried, and the first that stays is the error.
fn take_away(folder: &StagedFolder, all: &Mutex<Vec<Made>>) -> io::Result<()> {
    let all = std::mem::take(&mut *all.lock().unwrap_or_else(PoisonError::into_inner));
    let mut outcome = Ok(());
    for made in all.iter().rev() {
        let removed = folder.within.take_away(&made.name, made.made, made.folder);
        outcome = outcome.and(removed);
    }
    outcome
}

/// Removes what the writer made where it unwinds; forgotten once it returned.
struct Unwinding<'a>(&'a StagedFolder, &'a Mutex<Vec<Made>>);

impl Drop for Unwinding<'_> {
    fn drop(&mut self) {
        let _ = take_away(self.0, self.1);
    }
}

#[cfg(test)]
#[cfg(any(unix, windows))]
mod tests {
    use super::*;
    use crate::WritableFolder;
    use std::fs;
    use std::io::Write;

    fn granted(name: &str) -> (PathBuf, WritableFolder) {
        let place = crate::fixture_root(&format!("filling-{name}"));
        let folder = WritableFolder::create(place.join("results")).unwrap();
        (place, folder)
    }

    fn names(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Two files, one of them two folders deep.
    fn two_files(folder: &StagedFolder) -> io::Result<()> {
        folder.new_file("first")?.write_all(b"public words")?;
        let inner = folder.new_folder("inner")?.new_folder("deeper")?;
        inner.new_file("second")?.write_all(b"more of them")
    }

    /// A folder filled keeps what the writer made, private, and is neither filled again nor
    /// removed; what the writer returns may hold a file open.
    #[test]
    fn a_granted_folder_is_filled_once() {
        let (place, mut folder) = granted("once");
        let path = place.join("results");
        let mut open = folder
            .fill(|folder| {
                two_files(folder)?;
                folder.new_file("open")
            })
            .unwrap();
        open.write_all(b"written later").unwrap();
        drop(open);
        assert_eq!(names(&path), ["first", "inner", "open"]);
        let second = path.join("inner").join("deeper").join("second");
        assert_eq!(fs::read(&second).unwrap(), b"more of them");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&second), mode(&path.join("inner"))), (0o600, 0o700));
        }
        let again = folder.fill(|_| Ok(()));
        assert!(matches!(again, Err(PublishError::Taken(_))), "{again:?}");
        folder.remove().unwrap();
        assert_eq!(names(&path), ["first", "inner", "open"]);
        fs::remove_dir_all(&place).unwrap();
    }

    /// A writer that fails or panics leaves nothing it made, whatever it holds open, and what
    /// someone else put in stays; the folder can be filled after.
    #[test]
    fn a_failed_writer_leaves_what_others_put_in() {
        let (place, mut folder) = granted("failed");
        let path = place.join("results");
        let failed = folder.fill(|folder| {
            two_files(folder)?;
            fs::write(path.join("theirs"), b"theirs")?;
            let _open = folder.new_file("open")?;
            // A name taken already is refused, and not taken away as the writer's.
            folder.new_file("theirs").map(|_| ())
        });
        assert!(
            matches!(failed, Err(PublishError::Io(ref error))
                if error.kind() == io::ErrorKind::AlreadyExists),
            "{failed:?}"
        );
        assert_eq!(names(&path), ["theirs"]);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = folder.fill(|folder| -> io::Result<()> {
                let _open = folder.new_file("open")?;
                two_files(folder)?;
                panic!("the caller's own")
            });
        }));
        assert!(panicked.is_err());
        assert_eq!(names(&path), ["theirs"]);
        assert_eq!(fs::read(path.join("theirs")).unwrap(), b"theirs");
        folder.fill(two_files).unwrap();
        assert_eq!(names(&path), ["first", "inner", "theirs"]);
        drop(folder);
        fs::remove_dir_all(&place).unwrap();
    }

    /// Where another file lies at a name the writer made, or a folder it made holds someone
    /// else's, those stay, the rest goes, and the answer says that something stays.
    #[test]
    fn what_became_someone_elses_stays() {
        let (place, mut folder) = granted("others");
        let path = place.join("results");
        let failed = folder.fill(|folder| {
            two_files(folder)?;
            let theirs = place.join("theirs");
            fs::write(&theirs, b"theirs")?;
            fs::rename(&theirs, path.join("first"))?;
            fs::write(path.join("inner").join("put in"), b"theirs")?;
            Err::<(), _>(io::Error::other("the disk is full"))
        });
        match failed {
            Err(PublishError::LeftCopy { staging, cause }) => {
                assert_eq!(staging, path);
                assert!(matches!(*cause, PublishError::Io(_)), "{cause:?}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(names(&path), ["first", "inner"]);
        assert_eq!(fs::read(path.join("first")).unwrap(), b"theirs");
        assert_eq!(names(&path.join("inner")), ["put in"]);
        // It holds something, so it is not removed.
        let kept = folder.remove().map_err(|error| error.kind());
        assert_eq!(kept, Err(io::ErrorKind::DirectoryNotEmpty));
        fs::remove_dir_all(&place).unwrap();
    }

    /// What the writer itself took away again is no failure of the removal.
    #[test]
    fn what_is_gone_already_counts_as_removed() {
        let (place, mut folder) = granted("gone");
        let path = place.join("results");
        let failed = folder.fill(|folder| {
            two_files(folder)?;
            fs::remove_dir_all(path.join("inner"))?;
            fs::remove_file(path.join("first"))?;
            Err::<(), _>(io::Error::other("the disk is full"))
        });
        assert!(matches!(failed, Err(PublishError::Io(_))), "{failed:?}");
        folder.remove().unwrap();
        assert!(!path.exists());
        fs::remove_dir_all(&place).unwrap();
    }

    /// A folder whose path leads elsewhere, before the writing or after it, keeps nothing the
    /// writer made, and what took its path stays as it is.
    #[cfg(unix)]
    #[test]
    fn a_folder_no_longer_at_its_path_keeps_nothing() {
        let (place, mut folder) = granted("moved");
        let (path, moved) = (place.join("results"), place.join("moved"));
        let during = folder.fill(|folder| {
            two_files(folder)?;
            fs::rename(&path, &moved)?;
            fs::create_dir(&path)?;
            fs::write(path.join("first"), b"theirs")
        });
        assert!(
            matches!(during, Err(PublishError::Replaced(_))),
            "{during:?}"
        );
        assert_eq!(names(&moved), [""; 0]);
        let before = folder.fill(two_files);
        assert!(
            matches!(before, Err(PublishError::Replaced(_))),
            "{before:?}"
        );
        folder.remove().unwrap_err();
        assert_eq!(names(&path), ["first"]);
        assert_eq!(names(&moved), [""; 0]);
        fs::remove_dir_all(&place).unwrap();
    }

    /// On Windows no one can move or remove the folder while it is filled.
    #[cfg(windows)]
    #[test]
    fn a_folder_is_held_while_it_is_filled() {
        let (place, mut folder) = granted("held");
        let path = place.join("results");
        folder
            .fill(|folder| {
                assert!(fs::rename(&path, place.join("moved")).is_err());
                assert!(fs::remove_dir(&path).is_err());
                two_files(folder)
            })
            .unwrap();
        fs::rename(&path, place.join("moved")).unwrap();
        drop(folder);
        // Another folder at its path is not filled, nor removed.
        let mut folder = WritableFolder::create(&path).unwrap();
        fs::rename(&path, place.join("away")).unwrap();
        fs::create_dir(&path).unwrap();
        let replaced = folder.fill(two_files);
        assert!(
            matches!(replaced, Err(PublishError::Replaced(_))),
            "{replaced:?}"
        );
        folder.remove().unwrap_err();
        assert!(path.exists());
        fs::remove_dir_all(&place).unwrap();
    }
}
