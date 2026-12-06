//! [`publish_new_file`] and [`publish_new_folder`]: what a program saves, written as a new file
//! or folder that only its user may open, that never replaces anything and that appears whole or
//! not at all.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::os::{Given, Left, Place, Staged, Within};

/// Why a save published nothing, or what it left behind.
#[non_exhaustive]
#[derive(Debug)]
pub enum PublishError {
    /// Something is at the name already, or took it meanwhile; nothing was replaced.
    Taken(PathBuf),
    /// A stop signal had come when the writing ended, where the save looks for one
    /// ([`crate::stop_signal`]); nothing was published.
    Stopped,
    /// The system refused, or the writing failed; nothing was published.
    Io(io::Error),
    /// The save failed, and its staged copy, which may hold what was written, could not be
    /// removed: it lies at `staging`, which [`remove_left`] tries again.
    LeftCopy {
        /// Where the copy lies.
        staging: PathBuf,
        /// Why the save failed.
        cause: Box<PublishError>,
    },
    /// What took the name is not what the save made: someone who can change the folder's entries
    /// put something else at the staged name before it was given, or at the name since. It stays
    /// there, as nothing of another is removed; what the save wrote, private, may lie elsewhere in
    /// the folder.
    Replaced(PathBuf),
    /// The file was published, whole, but the second name it was staged under, a link to the
    /// same file, could not be removed.
    LeftStagingLink {
        /// The file saved.
        saved: PathBuf,
        /// Its second name.
        staging: PathBuf,
    },
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Taken(path) => {
                write!(f, "{} exists already; nothing was replaced", path.display())
            }
            Self::Stopped => f.write_str("a stop signal came; nothing was saved"),
            Self::Replaced(path) => write!(
                f,
                "{} leads to something else than what the save made",
                path.display()
            ),
            Self::Io(error) => write!(f, "nothing was saved: {error}"),
            Self::LeftCopy { staging, cause } => {
                write!(f, "{cause}; its staged copy stays at {}", staging.display())
            }
            Self::LeftStagingLink { saved, staging } => write!(
                f,
                "{} was saved, and a second name of it stays at {}",
                saved.display(),
                staging.display()
            ),
        }
    }
}

impl std::error::Error for PublishError {}

impl From<io::Error> for PublishError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Staged files and folders not yet removed, for [`remove_left`], each with what it was made as
/// and, on Unix, the folder it lies in, held open.
static STAGED: Mutex<Vec<Left>> = Mutex::new(Vec::new());

/// Records what was staged for [`remove_left`], before the save goes on with it: a save whose
/// record cannot be held does not go on.
fn note(place: &Place, staged: &Staged) -> io::Result<()> {
    let left = place.left(staged)?;
    STAGED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(left);
    Ok(())
}

fn forget(path: &Path) {
    STAGED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|noted| noted.path() != path);
}

/// The folder a save stages, which [`publish_new_folder`]'s writer fills: each file and folder it
/// makes is made new and private in this folder. On Unix through the folder itself, held open,
/// never through a path that another process could point elsewhere; on Windows in the path
/// Windows gives the folder held, which with the folders above it no one may move meanwhile, and
/// whose access list allows this user alone.
pub struct StagedFolder(Within);

impl StagedFolder {
    /// A new file named `name` in the folder, open for writing, that only this user may open, as
    /// [`new_private_file`] makes one. `name` is one name, not a path: `InvalidInput` otherwise.
    pub fn new_file(&self, name: impl AsRef<OsStr>) -> io::Result<File> {
        self.0.new_file(one_name(name.as_ref())?)
    }

    /// A new folder named `name` in the folder, that only this user may open, held in turn.
    pub fn new_folder(&self, name: impl AsRef<OsStr>) -> io::Result<Self> {
        self.0.new_folder(one_name(name.as_ref())?).map(Self)
    }

    /// Where the folder lies, for messages: the writer makes what it makes through the folder.
    pub fn path(&self) -> &Path {
        self.0.path()
    }
}

impl std::fmt::Debug for StagedFolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("StagedFolder").field(&self.path()).finish()
    }
}

/// `name` where it is one name of a file or folder: not empty, `.` or `..`, with no separator
/// and no NUL.
fn one_name(name: &OsStr) -> io::Result<&OsStr> {
    let mut parts = Path::new(name).components();
    let single = matches!(
        (parts.next(), parts.next()),
        (Some(std::path::Component::Normal(part)), None) if part == name
    );
    if single && !name.as_encoded_bytes().contains(&0) {
        Ok(name)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a name of one file or folder, not a path",
        ))
    }
}

/// A new file at `path`, for writing, that only this user may open: mode 0600 on Unix, on
/// Windows an access list that allows this user alone. `AlreadyExists` where something is there,
/// a link included.
pub fn new_private_file(path: &Path) -> io::Result<File> {
    crate::os::private_file(path)
}

/// A new folder at `path` that only this user may open, as [`new_private_file`].
pub fn new_private_folder(path: &Path) -> io::Result<()> {
    crate::os::private_folder(path)
}

/// Renames `from` to `to` only where nothing is at `to`: `AlreadyExists` otherwise, and
/// `Unsupported` where the file system cannot refuse a taken name in the same call (Linux before
/// 3.15 or a file system without `RENAME_NOREPLACE`, Apple's file systems without
/// `RENAME_EXCL`).
pub fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    crate::os::rename_new(from, to)
}

/// Writes a new private file at `path` that `write` fills, and nothing at `path` unless all of it
/// went through: `write` fills a file staged beside it, made new and private and flushed to the
/// disk, which then takes the name without replacing anything, or the save is refused. The
/// folder of `path` is held open throughout, and every step goes through it, never a path looked
/// up again: the folders above need not be trusted. Where others may change that folder's
/// entries, the name is checked once given: [`PublishError::Replaced`] where it leads to something
/// else. The docs (Save files) tell each step.
pub fn publish_new_file(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), PublishError> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(PublishError::Taken(path.to_owned()));
    }
    let (place, name) = Place::of(path)?;
    let (file, staged) = staged_file(&place, &name)?;
    // A panic of `write` closes the file and then unwinds past the cleanup below: the guard
    // removes the copy then.
    let guard = Unwinding(&place, &staged);
    // The file is closed at the end of this block, before what failed is removed.
    let published = {
        let (file, written) = filled(file, write);
        std::mem::forget(guard);
        written.and_then(|()| stopped()).and_then(|()| {
            place
                .give_file(&staged, &file, &name)
                .map_err(|error| taken_or(error, path))
        })
    };
    match published {
        Err(failure) => Err(after_failure(&place, &staged, failure)),
        Ok(Given::Renamed) => {
            forget(&place.path_of(&staged));
            Ok(())
        }
        // Nothing is removed: what is at either name is not this save's.
        Ok(Given::Replaced) => {
            forget(&place.path_of(&staged));
            Err(PublishError::Replaced(path.to_owned()))
        }
        Ok(Given::Linked) => match remove_staged(&place, &staged) {
            Ok(()) => Ok(()),
            Err(_) => Err(PublishError::LeftStagingLink {
                saved: path.to_owned(),
                staging: place.path_of(&staged),
            }),
        },
    }
}

/// Fills a new private folder at `target` with what `write` makes in it, and publishes it whole:
/// `write` fills a [`StagedFolder`] staged beside it, made new and private, through the folder
/// itself, which then takes the name in one step that replaces nothing, or the save is refused.
/// Its folder is held as [`publish_new_file`] says.
pub fn publish_new_folder<T>(
    target: &Path,
    write: impl FnOnce(&StagedFolder) -> io::Result<T>,
) -> Result<T, PublishError> {
    if fs::symlink_metadata(target).is_ok() {
        return Err(PublishError::Taken(target.to_owned()));
    }
    let (place, name) = Place::of(target)?;
    let staged = staged_folder(&place, &name)?;
    let guard = Unwinding(&place, &staged);
    // The writer fills the folder held, which it lets go of before the folder is named.
    let written = place
        .within(&staged)
        .and_then(|within| write(&StagedFolder(within)));
    std::mem::forget(guard);
    let given = written
        .map_err(PublishError::Io)
        .and_then(|value| stopped().map(|()| value))
        .and_then(|value| {
            place
                .give_folder(&staged, &name)
                .map(|given| (value, given))
                .map_err(|error| taken_or(error, target))
        });
    match given {
        Err(failure) => Err(after_failure(&place, &staged, failure)),
        Ok((value, Given::Renamed | Given::Linked)) => {
            forget(&place.path_of(&staged));
            Ok(value)
        }
        // Nothing is removed: what is at the name is not this save's.
        Ok((_, Given::Replaced)) => {
            forget(&place.path_of(&staged));
            Err(PublishError::Replaced(target.to_owned()))
        }
    }
}

/// Removes every staged file and folder that a save has not removed, for a process about to end
/// after a stop signal, and returns those that stay. A name that leads to something else than
/// what was staged there is left alone and returned, as the copy may lie elsewhere now; one whose
/// removal failed stays recorded, for a later call.
pub fn remove_left() -> Vec<PathBuf> {
    let held = || {
        STAGED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let staged = std::mem::take(&mut *held());
    let (left, again) = remove_listed(staged);
    held().extend(again);
    left
}

/// Removes each of `staged` whose name still leads to what was staged: the paths that stay, and
/// the records to try again, those whose removal failed.
fn remove_listed(staged: Vec<Left>) -> (Vec<PathBuf>, Vec<Left>) {
    let (mut left, mut again) = (Vec::new(), Vec::new());
    for record in staged {
        match record.remove() {
            Ok(true) => {}
            // Something else is there now: not this save's to remove.
            Ok(false) => left.push(record.path().to_owned()),
            Err(_) => {
                left.push(record.path().to_owned());
                again.push(record);
            }
        }
    }
    (left, again)
}

/// What `write` makes of `file`, flushed to the disk, and the file, still open.
fn filled(
    mut file: File,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> (File, Result<(), PublishError>) {
    let written = write(&mut file)
        .and_then(|()| file.sync_all())
        .map_err(PublishError::Io);
    (file, written)
}

fn stopped() -> Result<(), PublishError> {
    if crate::stop_signal().is_some() {
        Err(PublishError::Stopped)
    } else {
        Ok(())
    }
}

fn taken_or(error: io::Error, path: &Path) -> PublishError {
    if error.kind() == io::ErrorKind::AlreadyExists {
        PublishError::Taken(path.to_owned())
    } else {
        PublishError::Io(error)
    }
}

/// Removes a staged copy when the caller's writing unwinds; forgotten once it returned.
struct Unwinding<'a>(&'a Place, &'a Staged);

impl Drop for Unwinding<'_> {
    fn drop(&mut self) {
        let _ = remove_staged(self.0, self.1);
    }
}

/// Removes what was staged after `failure`; where it stays, the failure says so.
fn after_failure(place: &Place, staged: &Staged, failure: PublishError) -> PublishError {
    match remove_staged(place, staged) {
        Ok(()) => failure,
        Err(_) => PublishError::LeftCopy {
            staging: place.path_of(staged),
            cause: Box::new(failure),
        },
    }
}

fn remove_staged(place: &Place, staged: &Staged) -> io::Result<()> {
    match place.remove(staged) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => {
            forget(&place.path_of(staged));
            Ok(())
        }
    }
}

/// A name beside `name`, in its folder: `.` and the name, then 16 random hexadecimal digits.
/// In the same folder, so that giving the name moves nothing between folders.
fn staged_name(name: &OsStr) -> OsString {
    let mut hasher = std::hash::RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    let mut staged = OsString::from(".");
    staged.push(name);
    staged.push(format!(".{:016x}", hasher.finish()));
    staged
}

/// Closes `file`, before what was staged is removed.
fn close(_file: File) {}

/// A new private file staged beside `name` in `place`, recorded until it is removed.
fn staged_file(place: &Place, name: &OsStr) -> Result<(File, Staged), PublishError> {
    loop {
        match place.new_file(&staged_name(name)) {
            Ok((file, staged)) => {
                if let Err(error) = note(place, &staged) {
                    close(file);
                    return Err(after_failure(place, &staged, PublishError::Io(error)));
                }
                return Ok((file, staged));
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(PublishError::Io(error)),
        }
    }
}

/// A new private folder staged beside `name` in `place`, recorded until it is removed.
fn staged_folder(place: &Place, name: &OsStr) -> Result<Staged, PublishError> {
    loop {
        match place.new_folder(&staged_name(name)) {
            Ok(staged) => {
                if let Err(error) = note(place, &staged) {
                    return Err(after_failure(place, &staged, PublishError::Io(error)));
                }
                return Ok(staged);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(PublishError::Io(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn scratch(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("spc-files-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    /// A file saved appears whole, private, with no staged copy beside it; a second save at the
    /// same name is refused and changes nothing.
    #[test]
    fn a_file_appears_whole_and_replaces_nothing() {
        let folder = scratch("file");
        let path = folder.join("saved");
        publish_new_file(&path, |file| file.write_all(b"public words")).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"public words");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let again = publish_new_file(&path, |file| file.write_all(b"other"));
        assert!(matches!(again, Err(PublishError::Taken(_))));
        assert_eq!(fs::read(&path).unwrap(), b"public words");
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A writing that panics leaves no staged copy either, of a file or of a folder.
    #[test]
    fn a_panicking_writing_leaves_nothing() {
        let folder = scratch("panic");
        let file = std::panic::catch_unwind(|| {
            let _ = publish_new_file(&folder.join("saved"), |file| {
                file.write_all(b"half")?;
                panic!("the caller's own")
            });
        });
        assert!(file.is_err());
        let staged = std::panic::catch_unwind(|| {
            let _ = publish_new_folder(&folder.join("export"), |staging| -> io::Result<()> {
                staging.new_file("a")?.write_all(b"one")?;
                panic!("the caller's own")
            });
        });
        assert!(staged.is_err());
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A writing that fails leaves nothing at the name and no staged copy.
    #[test]
    fn a_failed_writing_leaves_nothing() {
        let folder = scratch("failed");
        let path = folder.join("saved");
        let failed = publish_new_file(&path, |file| {
            file.write_all(b"half")?;
            Err(io::Error::other("the disk is full"))
        });
        assert!(matches!(failed, Err(PublishError::Io(_))));
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A folder saved appears with all its files, private; a second at the name is refused, and
    /// a failing one leaves nothing.
    #[test]
    fn a_folder_appears_whole_and_replaces_nothing() {
        let folder = scratch("folder");
        let target = folder.join("export");
        let count = publish_new_folder(&target, |staging| {
            staging.new_file("a")?.write_all(b"one")?;
            staging.new_file("b")?.write_all(b"two")?;
            staging
                .new_folder("c")?
                .new_file("d")?
                .write_all(b"three")?;
            Ok(2)
        })
        .unwrap();
        assert_eq!(fs::read(target.join("c").join("d")).unwrap(), b"three");
        assert_eq!(count, 2);
        assert_eq!(fs::read(target.join("b")).unwrap(), b"two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        let again = publish_new_folder(&target, |_| Ok(()));
        assert!(matches!(again, Err(PublishError::Taken(_))));
        let failed = publish_new_folder(&folder.join("other"), |staging| {
            staging
                .new_folder("c")?
                .new_file("d")?
                .write_all(b"three")?;
            Err::<(), _>(io::Error::other("failed"))
        });
        assert!(matches!(failed, Err(PublishError::Io(_))));
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// On macOS a file made beneath an access list that lets everyone read what is made there
    /// is refused, and removed again.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_access_list_that_lets_others_in_refuses_a_private_file() {
        let folder = scratch("listed");
        let listed = std::process::Command::new("chmod")
            .args(["+a", "everyone allow read,file_inherit,directory_inherit"])
            .arg(&folder)
            .status()
            .unwrap();
        assert!(listed.success());
        let refused = new_private_file(&folder.join("saved")).map(|_| ());
        assert_eq!(
            refused.map_err(|error| error.kind()),
            Err(io::ErrorKind::PermissionDenied)
        );
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 0);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A rename refuses a taken name where the file system can.
    #[test]
    fn a_rename_refuses_a_taken_name() {
        let folder = scratch("rename");
        let (from, to) = (folder.join("from"), folder.join("to"));
        fs::write(&from, b"a").unwrap();
        fs::write(&to, b"b").unwrap();
        match rename_new(&from, &to) {
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {}
            other => assert_eq!(
                other.map_err(|error| error.kind()),
                Err(io::ErrorKind::AlreadyExists)
            ),
        }
        assert_eq!(fs::read(&to).unwrap(), b"b");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A save in a folder that others may write in stays private: what it writes is made through
    /// the folders it holds, never through a path that they could point elsewhere.
    #[cfg(unix)]
    #[test]
    fn a_save_in_a_folder_others_may_change_stays_private() {
        use std::os::unix::fs::PermissionsExt;
        let folder = scratch("shared");
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o777)).unwrap();
        publish_new_file(&folder.join("saved"), |file| {
            file.write_all(b"public words")
        })
        .unwrap();
        publish_new_folder(&folder.join("export"), |staging| {
            staging.new_file("a")?.write_all(b"one")
        })
        .unwrap();
        for made in [folder.join("saved"), folder.join("export").join("a")] {
            let mode = fs::metadata(&made).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", made.display());
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A writer names one file or folder at a time: a path, `.`, `..` or an empty name is
    /// refused, and nothing is made for it.
    #[test]
    fn a_writer_names_one_file_at_a_time() {
        let folder = scratch("names");
        let target = folder.join("export");
        publish_new_folder(&target, |staging| {
            #[cfg(windows)]
            let names = [
                "a/b", "..", ".", "", "/x", "a\0b", "CON", "nul.txt", "a:b", "a\\b",
            ];
            #[cfg(not(windows))]
            let names = ["a/b", "..", ".", "", "/x", "a\0b"];
            for name in names {
                let refused = staging.new_file(name).map(|_| ());
                assert_eq!(
                    refused.map_err(|error| error.kind()),
                    Err(io::ErrorKind::InvalidInput),
                    "{name:?}"
                );
                assert!(staging.new_folder(name).is_err(), "{name:?}");
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A staged name that no longer leads to what was staged is neither given the name nor
    /// removed.
    #[cfg(unix)]
    #[test]
    fn a_staged_name_swapped_is_neither_given_nor_removed() {
        let folder = scratch("swapped");
        let (place, name) = Place::of(&folder.join("export")).unwrap();
        let staged = place.new_folder(OsStr::new(".export.staged")).unwrap();
        let staging = place.path_of(&staged);
        fs::rename(&staging, folder.join("moved")).unwrap();
        fs::create_dir(&staging).unwrap();
        assert!(place.give_folder(&staged, &name).is_err());
        assert!(place.remove(&staged).is_err());
        assert!(staging.is_dir());
        assert!(!folder.join("export").exists());
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A deferred cleanup removes a staged copy whose name still leads to it, leaves alone a name
    /// that leads to something else, and keeps for a later try one it could not remove.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_deferred_cleanup_removes_only_what_was_staged() {
        let folder = scratch("deferred");
        let (place, _) = Place::of(&folder.join("saved")).unwrap();
        let (file, ours) = place.new_file(OsStr::new(".ours")).unwrap();
        drop(file);
        let (file, theirs) = place.new_file(OsStr::new(".theirs")).unwrap();
        drop(file);
        let records = vec![place.left(&ours).unwrap(), place.left(&theirs).unwrap()];
        // Another file takes the second name while both exist, so that it is another object.
        fs::write(folder.join("other"), b"someone else's").unwrap();
        fs::rename(folder.join("other"), folder.join(".theirs")).unwrap();
        let (left, again) = remove_listed(records);
        assert!(!folder.join(".ours").exists() && folder.join(".theirs").exists());
        assert_eq!(left, vec![place.path_of(&theirs)]);
        assert!(again.is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked = folder.join("locked");
            fs::create_dir(&locked).unwrap();
            let (inner, _) = Place::of(&locked.join("saved")).unwrap();
            let copy = inner.new_folder(OsStr::new(".copy")).unwrap();
            // Something in it, which the cleanup removes through the folder too.
            drop(
                inner
                    .within(&copy)
                    .unwrap()
                    .new_file(OsStr::new("x"))
                    .unwrap(),
            );
            let records = vec![inner.left(&copy).unwrap()];
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
            let (left, again) = remove_listed(records);
            assert_eq!((left, again.len()), (vec![inner.path_of(&copy)], 1));
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
            let (left, again) = remove_listed(again);
            assert!(left.is_empty() && again.is_empty());
            assert!(!locked.join(".copy").exists());
        }
        // The place held keeps its folder: on Windows it cannot be removed meanwhile.
        drop(place);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// On Windows a save makes its names in the path Windows gives its folder, not through a
    /// junction on the path it was given.
    #[cfg(windows)]
    #[test]
    fn a_save_works_in_its_folders_real_path() {
        let folder = scratch("alias");
        let (real, alias) = (folder.join("real"), folder.join("alias"));
        fs::create_dir(&real).unwrap();
        let linked = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&alias)
            .arg(&real)
            .status()
            .unwrap();
        assert!(linked.success());
        let (place, _) = Place::of(&alias.join("export")).unwrap();
        let staged = place.new_folder(OsStr::new(".export.staged")).unwrap();
        let staging = place.path_of(&staged);
        assert_eq!(
            staging.parent().and_then(Path::file_name),
            Some(OsStr::new("real"))
        );
        drop((staged, place));
        fs::remove_dir(&alias).unwrap();
        fs::remove_dir_all(&folder).unwrap();
    }

    /// On Windows a staged folder, and the folder it is staged in, are held: no one may move
    /// them until the save gives the name.
    #[cfg(windows)]
    #[test]
    fn a_staged_folder_and_its_place_are_held() {
        let folder = scratch("held");
        let (place, name) = Place::of(&folder.join("export")).unwrap();
        // Held by itself, before anything is open beneath it.
        assert!(fs::rename(&folder, folder.with_extension("moved")).is_err());
        let staged = place.new_folder(OsStr::new(".export.staged")).unwrap();
        let staging = place.path_of(&staged);
        assert!(fs::rename(&staging, folder.join("moved")).is_err());
        assert!(fs::rename(&folder, folder.with_extension("moved")).is_err());
        place.give_folder(&staged, &name).unwrap();
        drop((staged, place));
        assert!(folder.join("export").is_dir());
        assert!(!staging.exists());
        fs::remove_dir_all(&folder).unwrap();
    }
}
