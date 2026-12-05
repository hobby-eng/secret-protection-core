//! [`publish_new_file`] and [`publish_new_folder`]: what a program saves, written as a new file
//! or folder that only its user may open, that never replaces anything and that appears whole or
//! not at all.

use std::fs::{self, File};
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Why a save published nothing, or what it left behind.
#[non_exhaustive]
#[derive(Debug)]
pub enum PublishError {
    /// Something is at the name already, or took it meanwhile; nothing was replaced.
    Taken(PathBuf),
    /// A stop signal came ([`crate::stop_signal`]); nothing was published.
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
    /// The save failed, and the empty name it took could not be removed.
    LeftReservation {
        /// The name taken.
        path: PathBuf,
        /// Why the save failed.
        cause: Box<PublishError>,
    },
    /// The file was published, but the second name it was staged under, a link to the same file,
    /// could not be removed.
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
            Self::Io(error) => write!(f, "nothing was saved: {error}"),
            Self::LeftCopy { staging, cause } => {
                write!(f, "{cause}; its staged copy stays at {}", staging.display())
            }
            Self::LeftReservation { path, cause } => {
                write!(f, "{cause}; the name it took stays at {}", path.display())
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

/// Staged files and folders not yet removed, for [`remove_left`].
static STAGED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

fn note(path: &Path) {
    if let Ok(mut staged) = STAGED.lock() {
        staged.push(path.to_owned());
    }
}

fn forget(path: &Path) {
    if let Ok(mut staged) = STAGED.lock() {
        staged.retain(|noted| noted != path);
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
/// went through: `write` fills a staged file beside it, made new and private, which is flushed
/// to the disk and then given the name by a hard link, which a taken name refuses; without hard
/// links, as on FAT or exFAT, by [`rename_new`], and where that cannot refuse a taken name either,
/// over an empty private file made at the name first. A stop signal before the name is given
/// stops it. The staged file is removed on every way out; [`remove_left`] removes one a stop of
/// the process cut short.
pub fn publish_new_file(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), PublishError> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(PublishError::Taken(path.to_owned()));
    }
    let (staged, file) = staged_file(path)?;
    // The file is closed when `filled` returns, before the name is given.
    let written = filled(file, write);
    let published = written
        .and_then(|()| stopped())
        .and_then(|()| give_name(&staged, path));
    if let Err(failure) = published {
        return Err(after_failure(&staged, failure));
    }
    match remove_staged(&staged) {
        Ok(()) => Ok(()),
        Err(_) => Err(PublishError::LeftStagingLink {
            saved: path.to_owned(),
            staging: staged,
        }),
    }
}

/// Fills a new private folder at `target` with what `write` makes in it, and publishes it whole:
/// `write` fills a staged folder beside it, made new and private, which then takes the name by
/// [`rename_new`]; where that cannot refuse a taken name, an empty private folder is made at the
/// name and the files are moved into it. Nothing is replaced, and a stop signal before the name
/// is taken stops it. The staged folder is removed on every way out.
pub fn publish_new_folder<T>(
    target: &Path,
    write: impl FnOnce(&Path) -> io::Result<T>,
) -> Result<T, PublishError> {
    if fs::symlink_metadata(target).is_ok() {
        return Err(PublishError::Taken(target.to_owned()));
    }
    let staging = staged_folder(target)?;
    let mut reserved = false;
    let result = write(&staging)
        .map_err(PublishError::Io)
        .and_then(|value| stopped().map(|()| value))
        .and_then(|value| match rename_new(&staging, target) {
            Ok(()) => {
                forget(&staging);
                Ok(value)
            }
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                match new_private_folder(target) {
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        Err(PublishError::Taken(target.to_owned()))
                    }
                    Err(error) => Err(PublishError::Io(error)),
                    Ok(()) => {
                        reserved = true;
                        move_into(&staging, target).map(|()| value)
                    }
                }
            }
            Err(error) => Err(taken_or(error, target)),
        });
    let Err(failure) = result else {
        return result;
    };
    let failure = after_failure(&staging, failure);
    if reserved && fs::remove_dir_all(target).is_err() {
        return Err(PublishError::LeftReservation {
            path: target.to_owned(),
            cause: Box::new(failure),
        });
    }
    Err(failure)
}

/// Removes every staged file and folder that a save has not removed, for a process about to end
/// after a stop signal, and returns those that stay.
pub fn remove_left() -> Vec<PathBuf> {
    let staged = STAGED.lock().map(|mut staged| std::mem::take(&mut *staged));
    let mut left = Vec::new();
    for path in staged.unwrap_or_default() {
        if remove_any(&path).is_err() && fs::symlink_metadata(&path).is_ok() {
            left.push(path);
        }
    }
    left
}

/// What `write` makes of `file`, flushed to the disk; the file is closed after.
fn filled(
    mut file: File,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), PublishError> {
    write(&mut file)
        .and_then(|()| file.sync_all())
        .map_err(PublishError::Io)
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

/// Gives the staged file `staged` the name `path`, as [`publish_new_file`] says.
fn give_name(staged: &Path, path: &Path) -> Result<(), PublishError> {
    match fs::hard_link(staged, path) {
        Ok(()) => Ok(()),
        Err(error) if no_hard_links(&error) => match rename_new(staged, path) {
            Ok(()) => {
                forget(staged);
                Ok(())
            }
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                over_reservation(staged, path)
            }
            Err(error) => Err(taken_or(error, path)),
        },
        Err(error) => Err(taken_or(error, path)),
    }
}

/// Whether a link failed because the file system has no hard links, such as FAT and exFAT, or a
/// sandbox refuses them, as macOS's isolation does.
fn no_hard_links(error: &io::Error) -> bool {
    #[cfg(unix)]
    let codes = [
        libc::EPERM,
        libc::EACCES,
        libc::ENOTSUP,
        libc::EOPNOTSUPP,
        libc::ENOSYS,
    ];
    // ERROR_INVALID_FUNCTION and ERROR_NOT_SUPPORTED.
    #[cfg(not(unix))]
    let codes = [1, 50];
    error
        .raw_os_error()
        .is_some_and(|code| codes.contains(&code))
}

/// Moves `staged` to `path` over an empty private file made there first, while it is still that
/// file; a failed move removes it again, only then.
fn over_reservation(staged: &Path, path: &Path) -> Result<(), PublishError> {
    // Closed at the end of the statement, before the rename.
    new_private_file(path).map_err(|error| taken_or(error, path))?;
    let made = identity_of(path);
    let still_own = || made.is_some() && identity_of(path) == made;
    if !still_own() {
        return Err(PublishError::Taken(path.to_owned()));
    }
    match fs::rename(staged, path) {
        Ok(()) => {
            forget(staged);
            Ok(())
        }
        Err(error) => {
            let failure = PublishError::Io(error);
            if !still_own() || fs::remove_file(path).is_ok() {
                Err(failure)
            } else {
                Err(PublishError::LeftReservation {
                    path: path.to_owned(),
                    cause: Box::new(failure),
                })
            }
        }
    }
}

/// What tells a file from another one made at its path since.
fn identity_of(path: &Path) -> Option<(u64, u64)> {
    let metadata = fs::symlink_metadata(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((metadata.dev(), metadata.ino()))
    }
    #[cfg(not(unix))]
    {
        let since = metadata
            .created()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        Some((since.as_secs(), u64::from(since.subsec_nanos())))
    }
}

/// Moves every entry of `staging` into `target`, then removes `staging`, which must be empty.
fn move_into(staging: &Path, target: &Path) -> Result<(), PublishError> {
    for entry in fs::read_dir(staging)? {
        let name = entry?.file_name();
        fs::rename(staging.join(&name), target.join(&name))?;
    }
    fs::remove_dir(staging)?;
    forget(staging);
    Ok(())
}

/// Removes `staged` after `failure`; where it stays, the failure says so.
fn after_failure(staged: &Path, failure: PublishError) -> PublishError {
    match remove_staged(staged) {
        Ok(()) => failure,
        Err(_) => PublishError::LeftCopy {
            staging: staged.to_owned(),
            cause: Box::new(failure),
        },
    }
}

fn remove_staged(staged: &Path) -> io::Result<()> {
    match remove_any(staged) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => {
            forget(staged);
            Ok(())
        }
    }
}

fn remove_any(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path)?.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

/// A name beside `path`, in its folder: `.` and its name, then 16 random hexadecimal digits.
/// In the same folder, so that giving the name moves nothing between folders.
fn staged_name(path: &Path) -> PathBuf {
    let mut hasher = std::hash::RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let parent = path.parent().unwrap_or(Path::new(""));
    parent.join(format!(".{name}.{:016x}", hasher.finish()))
}

/// A new private file staged beside `path`, recorded until it is removed.
fn staged_file(path: &Path) -> Result<(PathBuf, File), PublishError> {
    loop {
        let staged = staged_name(path);
        match new_private_file(&staged) {
            Ok(file) => {
                note(&staged);
                return Ok((staged, file));
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(PublishError::Io(error)),
        }
    }
}

/// A new private folder staged beside `target`, recorded until it is removed.
fn staged_folder(target: &Path) -> Result<PathBuf, PublishError> {
    loop {
        let staged = staged_name(target);
        match new_private_folder(&staged) {
            Ok(()) => {
                note(&staged);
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
            fs::write(staging.join("a"), b"one")?;
            fs::write(staging.join("b"), b"two")?;
            Ok(2)
        })
        .unwrap();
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
            fs::write(staging.join("a"), b"one")?;
            Err::<(), _>(io::Error::other("failed"))
        });
        assert!(matches!(failed, Err(PublishError::Io(_))));
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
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
}
