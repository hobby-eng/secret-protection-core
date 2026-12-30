//! [`publish_new_file`] and [`publish_new_folder`]: what a program saves, written as a new file
//! or folder that only its user may open, that never replaces anything and that appears whole or
//! not at all.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::os::{
    Allowed, Drive, Given, Left, LeftAtName, Leftover, Opened, Parent, Place, Staged, Within,
};

#[cfg_attr(
    not(any(unix, windows)),
    allow(dead_code, reason = "no folder is granted, so none is filled")
)]
mod filling;
mod located;
mod opened;
mod options;
mod reserved;
#[cfg(test)]
#[cfg(target_os = "linux")]
mod states;
#[cfg(test)]
#[cfg(unix)]
mod under_another_name;

use filling::As;
#[cfg(any(unix, windows))]
pub(crate) use filling::fill;
pub use located::{PathPlace, path_place};
pub use opened::{OpenFileError, open_regular_file};
pub use options::{SaveOptions, Saved};
pub use reserved::ReservedFile;

/// Why a save published nothing, or what it left behind.
#[non_exhaustive]
#[derive(Debug)]
pub enum PublishError {
    /// Something is at the name already, or took it meanwhile; nothing was replaced. Also what a
    /// second [`ReservedFile::fill`] or `WritableFolder::fill` answers, which writes nothing,
    /// wherever what the first one saved lies by then.
    Taken(PathBuf),
    /// A stop signal had come when the writing ended, where the save looks for one
    /// ([`crate::stop_signal`]); nothing was published.
    Stopped,
    /// The system refused, or the writing failed; nothing was published. On a network file system
    /// look at the name before saving again: where the server's answer to the naming was lost, and
    /// no look could tell what lies there, the name can have been given, and so with
    /// [`PublishError::Taken`].
    Io(io::Error),
    /// The save failed, and its staged copy, which may hold what was written, may stay, as it could
    /// not be removed or its drive did not confirm that, as one taken out does not: it lies in the
    /// private folder at `staging`, or on Unix at `staging` itself where it was staged beside the
    /// name ([`SaveOptions::stage_beside`]), or in that folder under the name that the file system
    /// keeps a removed file by while it is open; Windows never does so. Or it is empty: that folder
    /// or file, made and then refused, the file of [`SaveOptions::try_folder`] or the one that
    /// shows on Unix what the volume keeps, for [`SaveOptions::allow_open_volume`] and
    /// `WritableFolder::fill`. [`remove_left`] tries again. It does not know of the other two:
    /// `staging` is a [`ReservedFile`] that could not be emptied, of which [`ReservedFile::fill`]
    /// says more, or a `WritableFolder` that was being filled, in which something of what the
    /// writer made may stay, also under another name, or something else lies at a name it gave.
    LeftCopy {
        /// Where the copy lies.
        staging: PathBuf,
        /// Why the save failed: [`PublishError::LeftReservation`] where the empty file or folder
        /// that held the name may stay too, as on a drive taken out.
        cause: Box<PublishError>,
    },
    /// The save gave the name what it made, and the look at the name just after did not find it
    /// there: the name leads to something else, as when someone who may change the folder's entries
    /// moved what was published and put something else there, or the look failed, as when the name
    /// is gone or the system refused the look, and what the save made may still lie at the name.
    /// Nothing that holds data of anyone else's is removed; what the save wrote, private but on a
    /// volume that keeps no access rights, may lie at the name or wherever it was moved. Its
    /// private staging folder is removed, as on success, where it can be, on Unix by its name, so
    /// that an empty folder someone put at that name just then goes instead where the place's
    /// permissions allow, a limit accepted; else it stays for [`remove_left`], and so does another
    /// name of the file, in that folder or beside the name, that the save made to learn how the
    /// mount numbers names and could not remove: call it after this answer. A save gives this on
    /// Unix only: on Windows it holds what it named until then and reads no name back. Nor does it
    /// come from a mount that gives each name of a file a number of its own, as sshfs does, for a
    /// file put at the name just then: the save cannot tell it from its own there.
    ///
    /// The `fill` of a [`ReservedFile`] or a `WritableFolder` gives it where the path does not lead
    /// to that file or folder: at the start, before anything was written, the folder's on Windows
    /// too, and on Unix once more after a writer that succeeded and with no stop signal come, where
    /// what was written is taken away again; where it may stay, this is the `cause` of a
    /// [`PublishError::LeftCopy`].
    Replaced(PathBuf),
    /// The file or folder was published, whole, but the private folder it was staged in, which
    /// may hold a second name of the same file, or on Unix that second name alone where it was
    /// staged beside the first ([`SaveOptions::stage_beside`]), may stay, as its removal failed:
    /// [`remove_left`] tries again.
    LeftStagingLink {
        /// What was saved.
        saved: PathBuf,
        /// Where the private folder it was staged in lies, or on Unix its second name beside the
        /// first.
        staging: PathBuf,
    },
    /// The save failed after it took its name with an empty file or folder
    /// ([`SaveOptions::reserve_name`]), which could not be removed, whose removal the drive did not
    /// confirm, or of which a look at the name could not tell whether it is there still. It may
    /// stay at `reserved`, empty, or be gone; on a network file system whose answer to the naming
    /// was lost, what was saved may lie there instead, whole. Where the staged copy may stay too,
    /// as on a drive taken out, this is the `cause` of a [`PublishError::LeftCopy`]. The save
    /// removes nothing it cannot tell for its own: compare what lies there with what was to be
    /// saved, which can itself be empty, before removing it.
    LeftReservation {
        /// The name, with the empty file or folder, or what was saved.
        reserved: PathBuf,
        /// Why the save failed.
        cause: Box<PublishError>,
    },
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Taken(path) => {
                let path = path.display();
                write!(
                    f,
                    "{path} exists already, or was saved there before; nothing was replaced"
                )
            }
            Self::Stopped => f.write_str("a stop signal ended the save"),
            Self::Replaced(path) => {
                write!(f, "could not verify the saved object at {}", path.display())
            }
            Self::Io(error) => write!(f, "the save failed: {error}"),
            Self::LeftCopy { staging, cause } => write!(
                f,
                "{cause}; what the save made, whole or in part, may stay at {}",
                staging.display()
            ),
            Self::LeftStagingLink { saved, staging } => write!(
                f,
                "{} was saved, and a leftover of the save may stay at {}",
                saved.display(),
                staging.display()
            ),
            Self::LeftReservation { reserved, cause } => {
                write!(
                    f,
                    "{cause}; what the save made may stay at {}, empty or whole",
                    reserved.display()
                )
            }
        }
    }
}

impl std::error::Error for PublishError {}

impl From<io::Error> for PublishError {
    fn from(error: io::Error) -> Self {
        match error.downcast::<Leftover>() {
            Ok(left) => Self::LeftCopy {
                staging: left.path,
                cause: Box::new(Self::Io(left.error)),
            },
            Err(error) => Self::Io(error),
        }
    }
}

/// Staged files and folders not yet removed, for [`remove_left`], each with what it was made as
/// and, on Unix, the folder it lies in, held open.
static STAGED: Mutex<Vec<Arc<Listed>>> = Mutex::new(Vec::new());

/// What a save staged, on the list of a cleanup, which may come from another thread at any moment.
/// Once the writer is done, one at a time works on it, holding `state`: the save, from the name it
/// gives to the end of what it staged, or a cleanup. So none empties what was named, nor tells of
/// what the other is about to remove.
struct Listed {
    left: Left,
    state: Mutex<State>,
}

/// What became of what a save staged.
#[derive(Clone, Copy, PartialEq)]
enum State {
    /// The save goes on with it, or left it.
    Kept,
    /// A cleanup tried to remove it: it may lack anything, and is given no name.
    Taken,
    /// Nothing of it is left.
    Gone,
}

impl Listed {
    /// Has `remove` take away what is left of it: whether nothing is.
    fn removed(&self, remove: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let mut state = locked(&self.state);
        if *state != State::Gone {
            *state = State::Taken;
            remove()?;
            *state = State::Gone;
        }
        Ok(())
    }

    /// Has `give` give it its name, unless a cleanup took it: nothing else is done to it until the
    /// save lets go of the state.
    fn named<T>(&self, give: impl FnOnce() -> io::Result<T>) -> io::Result<Named<'_, T>> {
        let state = locked(&self.state);
        if *state != State::Kept {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "remove_left took what the save had staged",
            ));
        }
        give().map(|given| (given, state))
    }
}

/// What the step that gave a name answered, with what keeps a cleanup away until the save's end.
type Named<'a, T> = (T, MutexGuard<'a, State>);

/// The empty files and folders that could not be removed, for [`remove_left`]: the files of a
/// trial, those of [`SaveOptions::try_folder`] and those that show what a volume keeps, and what a
/// save made to stage something and refused.
static EMPTY: Mutex<Vec<Empty>> = Mutex::new(Vec::new());

/// Held for a whole call of [`remove_left`], so that another waits, rather than try the same or say
/// that nothing stays.
static CLEANING: Mutex<()> = Mutex::new(());

/// An empty file or folder at a path whose last name, with 16 random digits, the save made up, and
/// the folder it was made in, or found in by a later call: that alone tells that it is gone, as its
/// path may lead to another drive by then.
#[derive(Clone, Debug)]
struct Empty {
    path: PathBuf,
    folder: bool,
    made_in: Parent,
}

/// Records the empty file or `folder` at `path`, under a name of its own in the folder `made_in`,
/// that could not be removed, and gives the path whole, so that a later change of directory has no
/// say. A folder is held once here, however much is left in it under one path to it, but for entries
/// recorded at the same moment, each of which may hold it; [`STAGED`] holds it once more.
pub(crate) fn note_empty(path: PathBuf, folder: bool, made_in: Parent) -> PathBuf {
    let path = std::path::absolute(&path).unwrap_or(path);
    let known = locked(&EMPTY).clone();
    let held = (known.iter())
        .filter(|known| known.path.parent() == path.parent() && known.made_in.is(&made_in))
        .find(|known| known.made_in.holds(&path) == made_in.holds(&path));
    let made_in = match held {
        Some(known) => made_in.through(&known.made_in),
        None => made_in,
    };
    locked(&EMPTY).push(Empty {
        path: path.clone(),
        folder,
        made_in,
    });
    path
}

/// Records what was staged for [`remove_left`], before the save goes on with it, or where a step
/// that failed could not take it away.
#[cfg(any(unix, windows))]
pub(crate) fn note(left: Left) {
    listed(left);
}

/// [`note`], and the record. Two saves that record at the same moment do not see each other's, and
/// each then holds the folder.
fn listed(left: Left) -> Arc<Listed> {
    #[cfg(unix)]
    let left = {
        let noted = locked(&STAGED);
        let places: Vec<_> = (noted.iter())
            .filter_map(|noted| noted.left.place_with(&left))
            .collect();
        // Free again before a drive is asked.
        drop(noted);
        left.sharing(&places)
    };
    let listed = Arc::new(Listed {
        left,
        state: Mutex::new(State::Kept),
    });
    locked(&STAGED).push(Arc::clone(&listed));
    listed
}

/// What `lock` holds. That of a list is held for a moment alone: every save records what it stages
/// there, and is not to wait until a drive answers someone else.
fn locked<T>(list: &Mutex<T>) -> MutexGuard<'_, T> {
    list.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Takes the record of what was staged at `path` out, for a test.
#[cfg(all(test, any(unix, windows)))]
pub(crate) fn noted(path: &Path) -> Option<Left> {
    let _alone = locked(&CLEANING);
    let mut staged = locked(&STAGED);
    let at = staged
        .iter()
        .position(|listed| listed.left.path() == path)?;
    Arc::into_inner(staged.remove(at)).map(|listed| listed.left)
}

/// Takes the records of what was staged in `folder` out, for a test: each holds descriptors of the
/// save open, also once the folder is gone.
#[cfg(all(test, unix))]
pub(crate) fn noted_in(folder: &Path) -> Vec<Left> {
    let _alone = locked(&CLEANING);
    let mut staged = locked(&STAGED);
    let lies_there = |listed: &mut Arc<Listed>| listed.left.path().parent() == Some(folder);
    let there = staged.extract_if(.., lies_there);
    let there = there.filter_map(Arc::into_inner);
    there.map(|listed| listed.left).collect()
}

/// Has a cleanup try all that stayed in `folder` again, as [`remove_left`] does for every folder,
/// also those of other tests, and gives what it names.
#[cfg(all(test, unix))]
pub(crate) fn remove_left_in(folder: &Path) -> Vec<PathBuf> {
    let (mut left, again) = remove_listed(noted_in(folder));
    again.into_iter().for_each(note);
    let within = |empty: &mut Empty| empty.path.parent() == Some(folder);
    let noted: Vec<_> = with_empty(|noted| noted.extract_if(.., within).collect());
    let (stay, again) = remove_noted(noted);
    with_empty(|noted| noted.extend(again));
    left.extend(stay);
    left
}

/// Does `work` with the records of empty files and folders, for a test, while no cleanup has them.
#[cfg(all(test, any(unix, windows)))]
fn with_empty<T>(work: impl FnOnce(&mut Vec<Empty>) -> T) -> T {
    let _alone = locked(&CLEANING);
    work(&mut locked(&EMPTY))
}

fn forget(gone: &Arc<Listed>) {
    locked(&STAGED).retain(|listed| !Arc::ptr_eq(listed, gone));
}

/// The folder passed to a writer by [`publish_new_folder`], [`crate::SaveOptions::publish_folder`]
/// or a writable folder's `fill`. Each entry is new. On volumes that enforce access rights,
/// only the user can open it. On an open volume the mount determines who can access it.
///
/// Unix creates entries through the open folder descriptor. Windows uses the path of the
/// held folder and prevents moves of the folder and its ancestors during the write.
pub struct StagedFolder {
    within: Within,
    /// Where what is made lies at the name it keeps, so that a failure takes that away alone;
    /// `None` in a folder staged, which goes whole.
    record: Option<filling::Record>,
}

impl StagedFolder {
    /// Creates a file for writing with the access rules of [`StagedFolder`].
    /// `name` must be a single name and, on Windows, one that [`publish_new_file`]
    /// accepts. An invalid name returns `InvalidInput`. A file made and then refused, as where the
    /// volume does not keep its access rules, is removed again; where that fails it stays in the
    /// folder, empty, and a writer that goes on after the error saves it too.
    pub fn new_file(&self, name: impl AsRef<OsStr>) -> io::Result<File> {
        let name = one_name(name.as_ref())?;
        let (file, made) = self
            .within
            .new_file(name)
            .map_err(|error| self.refused(name, error))?;
        if let Some(record) = &self.record {
            record.add(name, As::Made(made), false);
        }
        Ok(file)
    }

    /// Creates a subfolder and holds it open. The same access and naming rules apply
    /// as for [`StagedFolder::new_file`].
    pub fn new_folder(&self, name: impl AsRef<OsStr>) -> io::Result<Self> {
        let name = one_name(name.as_ref())?;
        let (within, made) = self
            .within
            .new_folder(name)
            .map_err(|error| self.refused(name, error))?;
        let record = self.record.as_ref().map(|record| {
            record.add(name, As::Made(made), true);
            record.beneath(name)
        });
        Ok(Self { within, record })
    }

    /// The `error` that refused what was made at `name`: where that may stay, the answer of the
    /// `fill` tells of it. A folder staged goes whole, with whatever stayed in it.
    fn refused(&self, name: &OsStr, error: io::Error) -> io::Error {
        if let Some(record) = &self.record
            && tells_of_a_leftover(&error)
        {
            record.add(name, As::Refused, false);
        }
        LeftAtName::untold(error)
    }

    /// Where the folder lies, for messages: the writer makes what it makes through the folder.
    pub fn path(&self) -> &Path {
        self.within.path()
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
/// a link included. On Windows a path is `InvalidInput`, before anything is made, that holds a
/// device's name or a `:`, whose last name ends with a dot or a space, which Windows drops but for
/// a `\\?\` path, or that ends as a folder's, with a separator, `.` or `..`. On Unix its descriptor
/// is moved above standard error as soon as it is open, and the file returned holds it there, so
/// that a standard stream the caller closed stays closed and nothing written there after goes into
/// the file. Until the move it can hold a closed stream's number: a program that closed one and
/// writes to it from another thread meanwhile opens `/dev/null` in its place first. A file that
/// does not read back as this user's alone is refused (`PermissionDenied`) and removed again, on
/// Windows through its handle, which has the right to rename and remove the file and is shared with
/// no one, on Unix only while `path` still leads to it: what someone who may change the folder's
/// entries puts there between that look and the removal, which Unix does by name alone, goes
/// instead. Where the removal fails, it stays, empty, and the error does not say so.
pub fn new_private_file(path: &Path) -> io::Result<File> {
    crate::os::private_file(path)
}

/// A new folder at `path` that only this user may open, as [`new_private_file`]; `path` may end
/// with a separator or `.`, and the name is the one before it. A folder refused is removed only
/// where it is empty. On Unix an empty one that someone puts at `path` in the instant after the
/// making is taken for it, and anything else put there is refused and stays.
pub fn new_private_folder(path: &Path) -> io::Result<()> {
    crate::os::private_folder(path)
}

/// Renames `from` to `to` only where nothing is at `to`: `AlreadyExists` otherwise, and
/// `Unsupported` where the file system cannot refuse a taken name in the same call (Linux before
/// 3.15 or a file system without `RENAME_NOREPLACE`, Apple's file systems without
/// `RENAME_EXCL`). `InvalidInput` where a folder would go into itself, and on Windows where
/// [`new_private_file`] refuses `to` so, or for a folder [`new_private_folder`].
pub fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    crate::os::rename_new(from, to).map_err(|error| {
        // The systems answer such a move as they answer a call they do not know, or a file in use.
        if error.kind() != io::ErrorKind::AlreadyExists && goes_into_itself(from, to) {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "a folder cannot be moved into itself",
            )
        } else {
            error
        }
    })
}

/// Whether `to` lies in `from`, a folder and no link to one, as their paths lead now. Unix tells
/// the folder by device and inode, as a file system may take its name in other letters too.
fn goes_into_itself(from: &Path, to: &Path) -> bool {
    // Without a final `/`, after which the look would follow a link.
    let from = from.components().as_path();
    let folder = to
        .file_name()
        .and_then(|_| folder_of(to).canonicalize().ok());
    let (Ok(found), Some(folder)) = (std::fs::symlink_metadata(from), folder) else {
        return false;
    };
    #[cfg(unix)]
    let same = |above: &Path| {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(above)
            .is_ok_and(|above| (above.dev(), above.ino()) == (found.dev(), found.ino()))
    };
    #[cfg(not(unix))]
    let same = |above: &Path| from.canonicalize().is_ok_and(|from| from == above);
    found.is_dir() && folder.ancestors().any(same)
}

/// Writes a new private file at `path` that `write` fills, and nothing at `path` unless all of it
/// went through: `write` fills a file staged in a private folder of the save beside it, made new
/// and private and flushed to the disk, which then takes the name without replacing anything, or
/// the save is refused. The folder of `path` is held open throughout: on Unix every step goes
/// through it, never a path looked up again; on Windows, where it is held so that no one may move
/// it, each step takes the path Windows gives the folder held. As only the user may change the
/// private folder, the name selects what the save made. `path` ends with the file's name: one
/// that ends as a folder's path may, with a separator, `.` or `..`, is refused (`InvalidInput`),
/// as is on Windows a name of a device, one with a `:`, and one that ends with a dot or a space,
/// which Windows drops from a path. On Windows the save holds the file, shared with no one, until
/// its private folder is marked for removal. Where a policy refuses every move between folders, as
/// a Landlock layer of ABI 1 (Linux 5.13 to 5.18) does even beneath a granted folder, the save is
/// refused (`Unsupported`), nothing published; so it is on a volume that keeps no access rights
/// (`PermissionDenied`). [`SaveOptions`] is for a program that saves there all the same.
/// [`PublishError`] tells what each answer leaves at the name; the docs (Save files) tell each
/// step. `write` gets a copy of the file's handle, so that it takes one descriptor more meanwhile:
/// the file staged is flushed and named, also where `write` puts another in its place there.
pub fn publish_new_file(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), PublishError> {
    SaveOptions::new().publish_file(path, write).map(|_| ())
}

/// [`publish_new_file`] with what its caller allows.
fn save_file(
    path: &Path,
    allowed: Allowed,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<Saved, PublishError> {
    save_file_in(file_place(path, allowed)?, path, write)
}

/// The folder that a save of a file at `path` goes into, held, and the name it gives there.
fn file_place(path: &Path, allowed: Allowed) -> Result<(Place, OsString), PublishError> {
    file_shaped(path)?;
    free_name(path)?;
    Ok(Place::of(path, allowed)?)
}

/// [`save_file`] in the place, and under the name, that [`file_place`] gave for `path`.
fn save_file_in(
    (place, name): (Place, OsString),
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<Saved, PublishError> {
    let (file, staged, listed) = staged_file(&place, &name)?;
    // A panic of `write` closes the file and then unwinds past the cleanup below: the guard
    // removes the copy then.
    let guard = Unwinding(&place, &staged, &listed);
    let (file, written) = filled(&place.drive(), file, write);
    std::mem::forget(guard);
    let published = written.and_then(|()| stopped()).and_then(|()| {
        listed
            .named(|| place.give_file(&staged, &file, &name))
            .map_err(|error| taken_or(error, path))
    });
    match published {
        Err(failure) => {
            // Closed before what failed is removed.
            close(file);
            Err(after_failure(&place, &staged, &listed, failure))
        }
        Ok(named) => {
            // On Windows no one else may open the file until its private folder is marked for
            // removal. Elsewhere it is closed first: NFS and many FUSE file systems keep a file
            // that is still open in its folder, under another name, and the folder could not go.
            let held = cfg!(windows).then_some(file);
            let done = finished(&place, &staged, &listed, named, path);
            if let Some(file) = held {
                close(file);
            }
            done.map(|()| Saved::in_place(&place))
        }
    }
}

/// Whether something is at the name that a save at `path` gives, a link included: the name as
/// [`Place::of`] takes it, without the separator or `.` that a folder's path may end with, after
/// which a look finds no file and follows a link.
fn is_taken(path: &Path) -> bool {
    fs::symlink_metadata(path.components().as_path()).is_ok()
}

/// Refuses the name that a save at `path` gives where it is taken. On Windows a name that no save
/// gives is refused before that look, which would find a device at one, and at one that ends with a
/// dot or a space the file without that end.
fn free_name(path: &Path) -> Result<(), PublishError> {
    #[cfg(windows)]
    if let Some(name) = path.file_name() {
        crate::os::plain(name)?;
    }
    if is_taken(path) {
        return Err(PublishError::Taken(path.to_owned()));
    }
    Ok(())
}

/// Refuses a name that is taken, on Unix, before anything is made in its folder: where that takes
/// no new file, the empty one that shows what the volume keeps would be refused first, and the
/// answer for a taken name would turn on the options. What makes the name new refuses a taken one
/// all the same.
fn not_there(path: &Path) -> io::Result<()> {
    if cfg!(unix) && is_taken(path) {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    Ok(())
}

/// `path` where its last part is a file's name: not empty, `.` or `..`, which `Path` would
/// pass over to the name before, nor ending with a separator, which `Path` drops.
pub(crate) fn file_shaped(path: &Path) -> io::Result<()> {
    let bytes = path.as_os_str().as_encoded_bytes();
    let last = bytes
        .rsplit(|&byte| std::path::is_separator(char::from(byte)))
        .next()
        .unwrap_or_default();
    if last.is_empty() || last == b"." || last == b".." {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a file's path ends with its name, not as a folder's path",
        ));
    }
    Ok(())
}

/// Fills a new private folder at `target` with what `write` makes in it, and publishes it whole:
/// `write` fills a [`StagedFolder`] staged in a private folder of the save beside it, made new and
/// private, on Unix through the folder itself and on Windows in the path Windows gives the folder
/// held; the staged folder then takes the name in one step that replaces nothing, or the save is
/// refused, as is on Windows a name [`publish_new_file`] refuses. `target` may end as a folder's
/// path may, with a separator or `.`: the name is the one before it. Its folders are held as
/// [`publish_new_file`] says, and on Windows the folder that took the name stays held until the
/// private folder is marked for removal. On Windows, which renames no folder while a
/// file in it is open, `T` holds no file or [`StagedFolder`] the writer made: the save then
/// publishes nothing (`Io`), and lets `T` go before it removes what was staged.
pub fn publish_new_folder<T>(
    target: &Path,
    write: impl FnOnce(&StagedFolder) -> io::Result<T>,
) -> Result<T, PublishError> {
    let saved = SaveOptions::new().publish_folder(target, write);
    saved.map(|(value, _)| value)
}

/// [`publish_new_folder`] with what its caller allows.
fn save_folder<T>(
    target: &Path,
    allowed: Allowed,
    write: impl FnOnce(&StagedFolder) -> io::Result<T>,
) -> Result<(T, Saved), PublishError> {
    free_name(target)?;
    let (place, name) = Place::of(target, allowed)?;
    let (staged, listed) = staged_folder(&place, &name)?;
    let guard = Unwinding(&place, &staged, &listed);
    // The writer fills the folder held, which it lets go of before the folder is named.
    let written = place.within(&staged).and_then(|within| {
        write(&StagedFolder {
            within,
            record: None,
        })
    });
    std::mem::forget(guard);
    let named = written
        .map_err(PublishError::Io)
        .and_then(|value| stopped().map(|()| value))
        .and_then(|value| {
            listed
                .named(|| place.give_folder(&staged, &name))
                .map(|named| (value, named))
                .map_err(|error| taken_or(error, target))
        });
    match named {
        Err(failure) => Err(after_failure(&place, &staged, &listed, failure)),
        Ok((value, named)) => {
            let done = finished(&place, &staged, &listed, named, target);
            done.map(|()| (value, Saved::in_place(&place)))
        }
    }
}

/// Ends a save that gave its name: its private folder removed, with the staged name a hard link
/// left in it; where that fails, `LeftStagingLink`, the record kept for [`remove_left`]. Where the
/// name leads to something else, or to nothing that can be read, `Replaced`.
fn finished(
    place: &Place,
    staged: &Staged,
    listed: &Arc<Listed>,
    (given, mut state): Named<'_, Given>,
    saved: &Path,
) -> Result<(), PublishError> {
    let removed = place.finish(staged);
    if removed.is_ok() {
        *state = State::Gone;
        forget(listed);
    }
    drop(state);
    match (given, removed) {
        (Given::Replaced, _) => Err(PublishError::Replaced(saved.to_owned())),
        (_, Ok(())) => Ok(()),
        (_, Err(_)) => Err(PublishError::LeftStagingLink {
            saved: saved.to_owned(),
            staging: place.path_of(staged),
        }),
    }
}

/// Removes every private folder a save left, with what was staged in it, for a process about to end
/// after a stop signal, and returns those that stay, or whose removal the drive did not confirm.
/// One rule holds for each path: it is forgotten only once nothing is at that name in the folder it
/// was made in, what was removed there lies in that folder under no other name, and the drive
/// confirmed that, and it is returned at every call until then, whatever keeps it there. One whose
/// staged name now leads to something else is left alone, whole; in one that also holds anything
/// else, what was staged is removed and the folder stays with the rest, which can be the copy
/// itself: NFS and many FUSE file systems keep a removed file that a program has open in its
/// folder, under another name, until it is closed. What was staged beside the name
/// ([`SaveOptions::stage_beside`]) is looked for by the number that the volume gave it, whatever
/// its name. That tells nothing on a mount that numbers each name by itself, as sshfs does, or in a
/// folder that this user may not list; a later file that got the number of one that is gone is told
/// apart by when it was made, or by its length and when it was last written, and is returned as the
/// copy that it may be where these tell nothing. The empty files and folders named below, which
/// hold nothing of a save, are looked for at their own names alone.
///
/// On a Unix volume that keeps no access rights, or numbers a file by its name, as an SMB share set
/// up for Macs does on macOS, the name alone tells what was staged, and whatever lies at it goes.
/// What a save staged on a drive taken out stays: on Windows a call removes it
/// once the drive is back under its letter, and one whose folder was moved meanwhile once that is
/// back too; on Unix, where a drive put back is mounted anew, no call does. The empty files
/// of a trial ([`SaveOptions::try_folder`], [`SaveOptions::allow_open_volume`]) that could not be
/// removed, and the empty folder to stage in or file to stage that a save made and refused, are
/// tried again by their paths and returned in the same way. One that is not found there is gone
/// only where the folder it was made in says so: while its drive is away, or another one has its
/// place, it is returned each time, and a call removes it once the drive is back under that path,
/// on Unix too; a copy of the drive that holds it as well is taken for the drive.
///
/// On Unix a drive tells of a failed write once, to whoever asks next, whatever on it that is
/// about: a refusal that this library was told counts for the whole drive, and what was removed
/// there, or found missing, since it was last known to be there is returned until a call finds it
/// again and removes it. Its folder stays open until then, which keeps the drive in use, and one
/// that something else removed from a drive put back, before a call found it there, is returned to
/// the end of the program. What was removed from a folder that this user may not list, through
/// which no drive can be asked, counts as gone unless its drive ever refused anything. On Windows
/// no drive is asked, what is marked for removal counts as gone, and what lay in a folder that
/// something else moved or removed is returned until its path leads to that folder again.
///
/// What the server of a network file system made though it answered with a failure is not known
/// here. Until it is gone, each private folder that stays keeps a descriptor open, or a handle on
/// Windows; on Unix each file or folder staged beside a name, whose removal is refused, keeps one
/// too, and each folder saved to one more, however much stays in it, or two where an empty file or
/// folder of a trial stays there beside what a save staged, but where saves to one folder began at
/// the same moment, or the folder did not answer when what stays there was recorded, one for each of
/// those. It takes what saves still running on other threads staged too: call it once no save is
/// under way. Such a save gives no name and fails, with the error of its writer or of the flush
/// after it where one of these fails, as [`PublishError::Stopped`] where a stop was recorded before
/// the naming, else with `Io`, or had given its name before, and what it saved is whole then. Calls
/// at the same time wait for each other.
///
/// If a program dies during a save, as when it is killed or the power is cut, a file or folder named
/// `.staging-` and 16 hexadecimal digits can stay beside the name, with what was written by then,
/// and a call in a later process does not know of it: before you delete it by hand, make sure that
/// it belongs to that save and that no running save uses it.
pub fn remove_left() -> Vec<PathBuf> {
    let _alone = locked(&CLEANING);
    // Each list is free meanwhile, for the saves on other threads, and keeps what is tried until
    // that is gone.
    let tried = locked(&STAGED).clone();
    let mut left = Vec::new();
    for listed in &tried {
        match listed.removed(|| listed.left.remove()) {
            Ok(()) => forget(listed),
            Err(_) => left.push(listed.left.path().to_owned()),
        }
    }
    let tried = locked(&EMPTY).clone();
    let count = tried.len();
    let (paths, stay) = remove_noted(tried);
    // Saves only add to it meanwhile, at its end.
    drop(locked(&EMPTY).splice(..count, stay));
    left.extend(paths);
    left
}

/// Removes the empty file or folder at its path, whose name holds 16 random digits, so that nothing
/// is lost with it, on whatever drive lies there now: whether it is gone, `false` where something
/// else is there, or something in it, not this crate's to remove. The path may lead to another
/// drive at any moment, so it is followed once: the folder opened then is looked in, has it removed
/// and says that it is gone. Where that shows nothing, it is gone only where the folder it was made
/// in says so, as the other one never held it. One found in another folder, as on its drive mounted
/// anew, has that for its own from then on, as the old mount may show it for ever: the one that a
/// record of `others` holds already, where that is it.
fn remove_empty(empty: &mut Empty, others: &[Empty]) -> io::Result<bool> {
    use io::ErrorKind::{DirectoryNotEmpty, NotADirectory, NotFound};
    #[cfg(all(test, any(unix, windows)))]
    if let Some(kind) = crate::os::trial_stays() {
        #[cfg(unix)]
        crate::os::stays_as(false);
        return Err(kind.into());
    }
    let Empty {
        path,
        folder,
        made_in,
    } = empty;
    let folder = *folder;
    let looked = Opened::at(folder_of(path)).and_then(|found_in| {
        let empty = found_in.shows_empty(path, folder)?;
        Ok((found_in, empty))
    });
    let found_in = match looked {
        // Nothing there, or a file at the path of its folder.
        Err(error) if [NotFound, NotADirectory].contains(&error.kind()) => {
            return made_in.holds_no_more(path).map(|()| true);
        }
        looked => match looked? {
            (found_in, true) => found_in,
            (_, false) => return Ok(false),
        },
    };
    let there = found_in.as_parent();
    let held = (others.iter().map(|other| &other.made_in))
        .chain([&*made_in])
        .find(|held| held.is(&there) && held.holds(path) == Some(true));
    let there = match held {
        Some(held) => there.through(held),
        None => there,
    };
    let removed = found_in.remove(path, folder);
    *made_in = there;
    match removed {
        Err(error) if folder && error.kind() == DirectoryNotEmpty => Ok(false),
        removed => removed.map(|()| true),
    }
}

/// The folder that `path` lies in: the current one for a name alone.
pub(crate) fn folder_of(path: &Path) -> &Path {
    path.parent()
        .filter(|folder| !folder.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Removes each of `noted` that is still empty: the paths that stay, with their records.
fn remove_noted(noted: Vec<Empty>) -> (Vec<PathBuf>, Vec<Empty>) {
    let (mut left, mut again) = (Vec::new(), Vec::new());
    for mut empty in noted {
        if !matches!(remove_empty(&mut empty, &again), Ok(true)) {
            left.push(empty.path.clone());
            again.push(empty);
        }
    }
    (left, again)
}

/// Removes each of `staged` for a test, as [`remove_left`] does: the paths that stay, with their
/// records.
#[cfg(all(test, any(unix, windows)))]
fn remove_listed(mut staged: Vec<Left>) -> (Vec<PathBuf>, Vec<Left>) {
    staged.retain(|left| left.remove().is_err());
    let paths = staged.iter().map(|left| left.path().to_owned());
    (paths.collect(), staged)
}

/// What `write` makes of `file`, taken by the `drive` it lies on, and the file, still open.
fn filled(
    drive: &Drive,
    file: File,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> (File, Result<(), PublishError>) {
    let written = written_by(drive, &file, write).map_err(PublishError::Io);
    (file, written)
}

/// Has `write` fill `file`, through a copy of its handle, and its `drive` take that. A writer can
/// put another file in the handle it is given: the one flushed here, and named or emptied after, is
/// `file`.
fn written_by(
    drive: &Drive,
    file: &File,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    // What it leaves there is closed with this statement, before the flush.
    drive.takes(file, || write(&mut file.try_clone()?))
}

fn stopped() -> Result<(), PublishError> {
    if crate::stop_signal().is_some() {
        Err(PublishError::Stopped)
    } else {
        Ok(())
    }
}

fn taken_or(error: io::Error, path: &Path) -> PublishError {
    match error.downcast::<LeftAtName>() {
        Ok(left) => PublishError::LeftReservation {
            reserved: path.to_owned(),
            cause: Box::new(PublishError::Io(left.error)),
        },
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            PublishError::Taken(path.to_owned())
        }
        Err(error) => PublishError::Io(error),
    }
}

/// Removes a staged copy when the caller's writing unwinds; forgotten once it returned.
struct Unwinding<'a>(&'a Place, &'a Staged, &'a Arc<Listed>);

impl Drop for Unwinding<'_> {
    fn drop(&mut self) {
        let _ = remove_staged(self.0, self.1, self.2);
    }
}

/// Removes what was staged after `failure`; where it stays, the failure says so.
fn after_failure(
    place: &Place,
    staged: &Staged,
    listed: &Arc<Listed>,
    failure: PublishError,
) -> PublishError {
    match remove_staged(place, staged, listed) {
        Ok(()) => failure,
        Err(_) => PublishError::LeftCopy {
            staging: place.path_of(staged),
            cause: Box::new(failure),
        },
    }
}

/// Removes what was staged, and its record with it; where it may stay, the record does too.
fn remove_staged(place: &Place, staged: &Staged, listed: &Arc<Listed>) -> io::Result<()> {
    listed.removed(|| place.remove(staged))?;
    forget(listed);
    Ok(())
}

/// The name of a save's private folder in the place: `.staging-` and 16 random hexadecimal
/// digits, of one length whatever the name the save gives, so that a name as long as the file
/// system takes is saved too.
pub(crate) fn staged_name() -> OsString {
    let mut hasher = std::hash::RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    OsString::from(format!(".staging-{:016x}", hasher.finish()))
}

/// Closes `file`, before what was staged is removed.
fn close(_file: File) {}

/// Whether `error` tells of something that the step it stopped made and could not remove.
fn tells_of_a_leftover(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<Leftover>() || inner.is::<LeftAtName>())
}

/// Whether `error` says that a name the save made up was taken, so that another will do; an error
/// that tells of a leftover does not, whatever stopped the step.
pub(crate) fn name_taken(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::AlreadyExists && !tells_of_a_leftover(error)
}

/// Makes a new private file named `name`, staged for the save in `place`, and records it for
/// cleanup, whether it has its own staging folder or a temporary name in the destination folder.
fn staged_file(place: &Place, name: &OsStr) -> Result<(File, Staged, Arc<Listed>), PublishError> {
    loop {
        match place.new_file(&staged_name(), name) {
            Ok((file, staged)) => {
                let listed = listed(place.left(&staged));
                return Ok((file, staged, listed));
            }
            Err(error) if name_taken(&error) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

/// Makes a new private folder named `name`, staged for the save in `place`, and records it as
/// [`staged_file`] records a file.
fn staged_folder(place: &Place, name: &OsStr) -> Result<(Staged, Arc<Listed>), PublishError> {
    loop {
        match place.new_folder(&staged_name(), name) {
            Ok(staged) => {
                let listed = listed(place.left(&staged));
                return Ok((staged, listed));
            }
            Err(error) if name_taken(&error) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::os::renames_to_new_names;
    use crate::panics::panic_of;
    use crate::saves::{NO_NAMES, failed_by_its_writer, names_in, writer_fails};
    #[cfg(any(unix, windows))]
    use crate::there::is_there;
    use std::io::Write;

    fn scratch(name: &str) -> PathBuf {
        crate::fixture_root(&format!("files-{name}"))
    }

    /// Does `work` in `folder` on a thread of its own beneath a Landlock layer of ABI 1, whose rule
    /// allows all it knows there: every move between folders is refused. `None`, and said, where
    /// the kernel has no Landlock; one that has it and enforces no such layer fails the test.
    #[cfg(target_os = "linux")]
    pub(super) fn beneath_landlock_abi_1<T: Send + 'static>(
        folder: &Path,
        work: impl FnOnce(&Path) -> T + Send + 'static,
    ) -> Option<T> {
        use landlock::{
            ABI, Access, AccessFs, PathBeneath, Ruleset, RulesetAttr, RulesetCreatedAttr,
            RulesetStatus,
        };
        if crate::os::landlock_abi() < 1 {
            crate::os::not_checked("a save beneath a Landlock layer: the kernel has no Landlock");
            return None;
        }
        let folder = folder.to_owned();
        let worked = std::thread::spawn(move || {
            let rights = AccessFs::from_all(ABI::V1);
            let held = File::open(&folder).unwrap();
            let status = Ruleset::default()
                .handle_access(rights)
                .and_then(Ruleset::create)
                .and_then(|ruleset| ruleset.add_rule(PathBeneath::new(&held, rights)))
                .and_then(|ruleset| ruleset.restrict_self())
                .unwrap();
            assert_eq!(status.ruleset, RulesetStatus::FullyEnforced);
            work(&folder)
        });
        Some(worked.join().unwrap())
    }

    /// Another name is tried where the first is taken, and not where a step left something, whose
    /// path the save then tells.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_leftover_is_told_and_not_tried_again() {
        let taken = || io::Error::from(io::ErrorKind::AlreadyExists);
        assert!(name_taken(&taken()));
        assert!(!name_taken(&io::ErrorKind::PermissionDenied.into()));
        let left = Leftover::of(PathBuf::from("left"), taken());
        assert_eq!(left.kind(), io::ErrorKind::AlreadyExists);
        assert!(!name_taken(&left));
        assert!(!name_taken(&LeftAtName::by(taken(), true)));
        assert!(matches!(
            left.into(),
            PublishError::LeftCopy { staging, .. } if staging == Path::new("left")
        ));
    }

    /// What a save says where something of it may lie at a path names that path, and nothing in the
    /// words of its cause says that there is nothing: a stop signal ends a save, and what is left
    /// then is for the words around it.
    #[test]
    fn no_failed_save_says_both_that_something_stays_and_that_nothing_does() {
        let stopped = || Box::new(PublishError::Stopped);
        let kept = PathBuf::from("kept");
        assert_eq!(stopped().to_string(), "a stop signal ended the save");
        let copy = PublishError::LeftCopy {
            staging: kept.clone(),
            cause: stopped(),
        };
        assert_eq!(
            copy.to_string(),
            "a stop signal ended the save; what the save made, whole or in part, may stay at kept"
        );
        let reservation = PublishError::LeftReservation {
            reserved: kept,
            cause: stopped(),
        };
        assert_eq!(
            reservation.to_string(),
            "a stop signal ended the save; what the save made may stay at kept, empty or whole"
        );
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
        assert_eq!(names_in(&folder), ["saved"]);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// The file is closed before its private folder goes: NFS and many FUSE file systems keep a
    /// file that is still open in its folder, under another name, and the folder then holds that.
    #[cfg(unix)]
    #[test]
    fn a_file_is_closed_before_its_private_folder_goes() {
        use crate::os::{MOUNT, Mount, REMOVALS};
        let folder = scratch("closed");
        let (file, link) = (folder.join("file"), folder.join("link"));
        fs::write(&file, b"").unwrap();
        // Without a hard link the name staged is renamed, and none is there to be removed.
        if let Err(error) = fs::hard_link(&file, &link) {
            fs::remove_dir_all(&folder).unwrap();
            assert!(crate::os::no_hard_links(&error), "{error}");
            crate::os::not_checked(&format!("a file open in its private folder: {error}"));
            return;
        }
        for made in [file, link] {
            fs::remove_file(made).unwrap();
        }
        MOUNT.set(Mount {
            keeps_open: true,
            ..Mount::default()
        });
        let saved = publish_new_file(&folder.join("saved"), |file| {
            file.write_all(b"public words")
        });
        MOUNT.set(Mount::default());
        assert!(saved.is_ok(), "{saved:?}");
        assert_eq!(names_in(&folder), ["saved"]);
        assert_eq!(REMOVALS.get(), 1, "the name staged was not removed there");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A save has no end at 2 GiB, as a file opened by a 32-bit system's plain calls has: a file
    /// with a hole there is saved whole, alone and in a folder.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_file_past_2_gib_is_saved_whole() {
        use std::os::unix::fs::FileExt;
        const END: u64 = 1 << 31;
        let folder = scratch("large");
        let past = |file: &mut File| file.write_all_at(b"end", END - 1);
        publish_new_file(&folder.join("saved"), past).unwrap();
        publish_new_folder(&folder.join("export"), |staging| {
            past(&mut staging.new_file("saved")?)
        })
        .unwrap();
        for saved in ["saved", "export/saved"] {
            let file = File::open(folder.join(saved)).unwrap();
            assert_eq!(file.metadata().unwrap().len(), END + 2);
            let mut end = [0; 3];
            file.read_exact_at(&mut end, END - 1).unwrap();
            assert_eq!(&end, b"end");
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A writing that panics leaves no staged copy either, of a file or of a folder.
    #[test]
    fn a_panicking_writing_leaves_nothing() {
        let folder = scratch("panic");
        let file = panic_of(|| {
            publish_new_file(&folder.join("saved"), |file| {
                file.write_all(b"half")?;
                panic!("the caller's own")
            })
        });
        assert_eq!(file.as_deref(), Some("the caller's own"));
        let staged = panic_of(|| {
            publish_new_folder(&folder.join("export"), |staging| -> io::Result<()> {
                staging.new_file("a")?.write_all(b"one")?;
                panic!("the caller's own")
            })
        });
        assert_eq!(staged.as_deref(), Some("the caller's own"));
        assert_eq!(names_in(&folder), NO_NAMES);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A writing that fails leaves nothing at the name and no staged copy.
    #[test]
    fn a_failed_writing_leaves_nothing() {
        let folder = scratch("failed");
        let path = folder.join("saved");
        let failed = publish_new_file(&path, |file| {
            file.write_all(b"half")?;
            Err(writer_fails())
        });
        assert!(failed_by_its_writer(&failed), "{failed:?}");
        assert_eq!(names_in(&folder), NO_NAMES);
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
        assert_eq!(names_in(&target), ["a", "b", "c"]);
        assert_eq!(fs::read(target.join("b")).unwrap(), b"two");
        let failed = publish_new_folder(&folder.join("other"), |staging| {
            staging
                .new_folder("c")?
                .new_file("d")?
                .write_all(b"three")?;
            Err::<(), _>(writer_fails())
        });
        assert!(failed_by_its_writer(&failed), "{failed:?}");
        assert_eq!(names_in(&folder), ["export"]);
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
        assert_eq!(names_in(&folder), NO_NAMES);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// The rename that the crate asks of Windows always refuses a taken name; WebAssembly has none.
    #[cfg(not(unix))]
    fn renames_to_new_names(_folder: &Path) -> bool {
        cfg!(windows)
    }

    /// Checks that a move in `folder` was refused as `expected`. A system without the rename that
    /// refuses a taken name may answer before it looks at either path: where it has none, as it
    /// tells itself, says that `what` is not checked.
    fn refused_as(expected: io::ErrorKind, moved: io::Result<()>, folder: &Path, what: &str) {
        use io::ErrorKind::{InvalidInput, Unsupported};
        let refused = moved.map_err(|error| error.kind());
        if refused == Err(expected) {
            return;
        }
        // `Unsupported`, of which `rename_new` makes `InvalidInput` for a folder into itself.
        assert!(
            matches!(refused, Err(Unsupported | InvalidInput)) && !renames_to_new_names(folder),
            "{what}: {refused:?}"
        );
        crate::os::not_checked(&format!("{what}: no rename here refuses a taken name"));
    }

    /// A rename refuses a taken name where the file system can.
    #[test]
    fn a_rename_refuses_a_taken_name() {
        let folder = scratch("rename");
        let (from, to) = (folder.join("from"), folder.join("to"));
        fs::write(&from, b"a").unwrap();
        fs::write(&to, b"b").unwrap();
        let taken = rename_new(&from, &to);
        refused_as(
            io::ErrorKind::AlreadyExists,
            taken,
            &folder,
            "a rename to a taken name",
        );
        assert_eq!(fs::read(&to).unwrap(), b"b");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A folder moved into itself is refused as such, not as a rename that the file system lacks:
    /// the same folder then takes a new name. A link to a folder does go into it.
    #[test]
    fn a_folder_moved_into_itself_is_invalid() {
        let folder = scratch("into-itself");
        let from = folder.join("from");
        fs::create_dir_all(from.join("deep")).unwrap();
        for to in ["to", "deep/to", "../from/to"] {
            let refused = rename_new(&from, &from.join(to)).map_err(|error| error.kind());
            assert_eq!(refused, Err(io::ErrorKind::InvalidInput), "{to}");
        }
        // A file system that takes a name in other letters too, as most on macOS and Windows.
        let other = folder.join("FROM");
        if other.is_dir() {
            let refused = rename_new(&from, &other.join("to")).map_err(|error| error.kind());
            assert_eq!(refused, Err(io::ErrorKind::InvalidInput));
        }
        // Asked directly, as a move that goes through asks nothing.
        let file = folder.join("file");
        fs::write(&file, b"").unwrap();
        fs::create_dir(folder.join("from-beside")).unwrap();
        assert!(!goes_into_itself(&from, &folder.join("from-beside/to")));
        assert!(!goes_into_itself(&file, &file.join("to")));
        assert!(!goes_into_itself(Path::new(".."), Path::new("/")));
        assert!(!goes_into_itself(Path::new("."), Path::new("")));
        // A path that ends with no name of its own names no place in a folder.
        for (from, to) in [(".", ".."), (".", "."), ("..", ".."), ("..", ".")] {
            assert!(
                !goes_into_itself(Path::new(from), Path::new(to)),
                "{from} {to}"
            );
        }
        let missing = rename_new(&folder.join("none"), &folder.join("to"));
        refused_as(
            io::ErrorKind::NotFound,
            missing,
            &folder,
            "a move from nowhere",
        );
        #[cfg(target_os = "linux")]
        refused_as(
            io::ErrorKind::AlreadyExists,
            rename_new(&from, &from.join("deep")),
            &folder,
            "a move of a folder to a taken name inside it",
        );
        let renames = renames_to_new_names(&folder);
        if renames {
            // A name beside it that starts as its own does lies outside.
            let beside = folder.join("from-moved");
            rename_new(&from, &beside).unwrap();
            rename_new(&beside, &from).unwrap();
        } else {
            crate::os::not_checked(
                "a folder moved beside itself: no rename here refuses a taken name",
            );
        }
        #[cfg(unix)]
        {
            let link = folder.join("link");
            std::os::unix::fs::symlink(&from, &link).unwrap();
            assert!(!goes_into_itself(&link, &from.join("link")));
            assert!(!goes_into_itself(&folder.join("link/"), &from.join("link")));
            if renames {
                rename_new(&link, &from.join("link")).unwrap();
            }
        }
        assert!(from.join("deep").is_dir());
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

    /// In a folder with the set-group-ID bit, which Linux passes on to every folder made in it, a
    /// private folder and both saves are made, private, as in the same folder without the bit.
    #[cfg(unix)]
    #[test]
    fn a_folder_with_the_set_group_id_bit_takes_private_folders_and_saves() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("set-group-id");
        for parent_mode in [0o2700, 0o700] {
            let parent = root.join(format!("{parent_mode:o}"));
            fs::create_dir(&parent).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(parent_mode)).unwrap();
            let folder = parent.join("folder");
            new_private_folder(&folder).unwrap();
            assert_eq!(
                fs::metadata(&folder).unwrap().permissions().mode() & 0o777,
                0o700
            );
            publish_new_file(&parent.join("saved"), |file| file.write_all(b"public")).unwrap();
            publish_new_folder(&parent.join("export"), |staging| {
                staging.new_folder("inner")?;
                staging.new_file("a")?.write_all(b"one")
            })
            .unwrap();
            for made in [parent.join("saved"), parent.join("export").join("a")] {
                let mode = fs::metadata(&made).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "{}", made.display());
            }
        }
        fs::remove_dir_all(&root).unwrap();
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
                "a/b", "..", ".", "", "/x", "a\0b", "CON", "nul.txt", "a:b", "a\\b", "a.", "a ",
                "a.. ",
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
                let refused = staging.new_folder(name).map(|_| ());
                assert_eq!(
                    refused.map_err(|error| error.kind()),
                    Err(io::ErrorKind::InvalidInput),
                    "a folder {name:?}"
                );
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(names_in(&target), NO_NAMES);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A name that ends with a dot or a space is refused and nothing is made: Windows drops both
    /// from an ordinary path, so what was saved would not be found at the path given. So is a
    /// device's. The name is refused as one no save gives, not as a taken one, also where the file
    /// lies there that Windows finds at it.
    #[cfg(windows)]
    #[test]
    fn a_name_windows_would_shorten_is_refused() {
        let folder = scratch("shortened");
        for there in ["taken", "taken.txt"] {
            fs::write(folder.join(there), b"theirs").unwrap();
        }
        let names = [
            "backup.",
            "backup ",
            "backup.txt. ",
            "taken.",
            "taken ",
            "taken.txt. ",
            "nul",
            "nul.",
            "COM1 ",
        ];
        for name in names {
            let path = folder.join(name);
            let file = publish_new_file(&path, |written| written.write_all(b"x"));
            let made = publish_new_folder(&path, |_| Ok(()));
            for refused in [file, made] {
                assert!(
                    matches!(&refused, Err(PublishError::Io(error))
                        if error.kind() == io::ErrorKind::InvalidInput),
                    "{name:?}: {refused:?}"
                );
            }
        }
        // What gives a new name without a save refuses it too, whatever is there.
        for name in names {
            let path = folder.join(name);
            for refused in [
                new_private_file(&path).map(drop),
                new_private_folder(&path),
                rename_new(&folder.join("taken"), &path),
                crate::WritableFolder::create(&path).map(drop),
            ] {
                let kind = refused.map_err(|error| error.kind());
                assert_eq!(kind, Err(io::ErrorKind::InvalidInput), "{name:?}");
            }
        }
        assert_eq!(names_in(&folder), ["taken", "taken.txt"]);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A file is neither made nor moved to a path that ends as a folder's: Windows drops a final
    /// `.`, so it would lie at the name before. A folder may be moved to one.
    #[cfg(windows)]
    #[test]
    fn a_file_is_never_put_at_a_folders_path() {
        let folder = scratch("folders-path");
        let file = folder.join("file");
        fs::write(&file, b"theirs").unwrap();
        for end in ["\\.", "/.", "\\", "\\.."] {
            let mut path = folder.join("backup").into_os_string();
            path.push(end);
            let path = Path::new(&path);
            for refused in [new_private_file(path).map(drop), rename_new(&file, path)] {
                let kind = refused.map_err(|error| error.kind());
                assert_eq!(kind, Err(io::ErrorKind::InvalidInput), "{end}");
            }
        }
        assert_eq!(names_in(&folder), ["file"]);
        fs::create_dir(folder.join("inner")).unwrap();
        rename_new(&folder.join("inner"), &folder.join("moved\\.")).unwrap();
        assert!(folder.join("moved").is_dir());
        // What is not there is told so, and a link to a folder is moved as one, its target gone
        // too.
        for end in ["\\.", "\\"] {
            let mut path = folder.join("other").into_os_string();
            path.push(end);
            let missing = rename_new(&folder.join("none"), Path::new(&path));
            let kind = missing.map_err(|error| error.kind());
            assert_eq!(kind, Err(io::ErrorKind::NotFound), "{end}");
        }
        let link = folder.join("link");
        let made = std::os::windows::fs::symlink_dir(folder.join("gone"), &link);
        if let Some(refused) = no_right_to_link(made) {
            crate::os::not_checked(&format!("the move of a link to a folder: {refused}"));
        } else {
            rename_new(&link, &folder.join("link-moved\\.")).unwrap();
            assert!(fs::symlink_metadata(folder.join("link-moved")).is_ok());
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// The refusal of a link that the test asked for, with `made` for an answer, to a user without
    /// the right to make links: only then may what needs the link be left out, and the one that
    /// asked says so. `None` where the link was made; any other error is the test's own.
    #[cfg(windows)]
    fn no_right_to_link(made: io::Result<()>) -> Option<io::Error> {
        use windows_sys::Win32::Foundation::ERROR_PRIVILEGE_NOT_HELD;
        match made {
            Err(error) if error.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD.cast_signed()) => {
                Some(error)
            }
            made => {
                made.unwrap();
                None
            }
        }
    }

    /// Only a user without the right to make links goes without the check of one. No case here is
    /// said to be left out: each is made up, or its answer is all that is looked at.
    #[cfg(windows)]
    #[test]
    fn a_link_that_failed_for_another_reason_is_not_left_out() {
        use windows_sys::Win32::Foundation::{ERROR_PATH_NOT_FOUND, ERROR_PRIVILEGE_NOT_HELD};
        let failed = |code: u32| io::Error::from_raw_os_error(code.cast_signed());
        assert!(no_right_to_link(Ok(())).is_none());
        assert!(no_right_to_link(Err(failed(ERROR_PRIVILEGE_NOT_HELD))).is_some());
        let other = Err(failed(ERROR_PATH_NOT_FOUND));
        let other = crate::panics::panic_of(|| no_right_to_link(other));
        let its_own = format!("{:?}", failed(ERROR_PATH_NOT_FOUND));
        assert!(
            other.as_deref().is_some_and(|said| said.contains(&its_own)),
            "{other:?}"
        );
        // The system's own answers: a folder that is not there takes no link.
        let folder = scratch("unlinked");
        let nowhere = folder.join("missing").join("link");
        let made = std::os::windows::fs::symlink_dir(&folder, nowhere);
        let answers = [ERROR_PATH_NOT_FOUND, ERROR_PRIVILEGE_NOT_HELD].map(u32::cast_signed);
        let answer = made.unwrap_err().raw_os_error().unwrap();
        assert!(answers.contains(&answer), "{answer}");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A name as long as the file system takes, 255 bytes, is saved as a file and as a folder:
    /// the private folder of the save has a name of its own length.
    #[test]
    fn a_name_as_long_as_the_system_takes_is_saved() {
        let folder = scratch("long-name");
        let (file, inner) = ("f".repeat(255), "d".repeat(255));
        publish_new_file(&folder.join(&file), |written| written.write_all(b"long")).unwrap();
        publish_new_folder(&folder.join(&inner), |staging| {
            staging.new_file("a")?.write_all(b"one")
        })
        .unwrap();
        assert_eq!(fs::read(folder.join(&file)).unwrap(), b"long");
        assert_eq!(fs::read(folder.join(&inner).join("a")).unwrap(), b"one");
        assert_eq!(names_in(&folder), [inner, file]);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A file's path ends with its name: one that ends as a folder's path may is refused, and
    /// nothing is made for it.
    #[test]
    fn a_file_path_ends_with_its_name() {
        let folder = scratch("file-shaped");
        let given = folder.display().to_string();
        let separator = std::path::MAIN_SEPARATOR;
        for path in [
            format!("{given}{separator}saved{separator}"),
            format!("{given}{separator}saved{separator}."),
            format!("{given}{separator}saved{separator}.."),
        ] {
            let refused = publish_new_file(Path::new(&path), |file| file.write_all(b"x"));
            assert!(
                matches!(
                    refused,
                    Err(PublishError::Io(ref error)) if error.kind() == io::ErrorKind::InvalidInput
                ),
                "{path}: {refused:?}"
            );
        }
        assert_eq!(names_in(&folder), NO_NAMES);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A Landlock layer that does not handle `Refer`, as one of ABI 1, refuses every move between
    /// folders, beneath its rule too: a save there answers `Unsupported` and leaves nothing. The
    /// layer holds for the thread that takes it alone.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_save_under_landlock_abi_1_is_unsupported() {
        let folder = scratch("landlock-v1");
        let saved = beneath_landlock_abi_1(&folder, |inside| {
            [
                publish_new_file(&inside.join("saved"), |file| file.write_all(b"saved")),
                publish_new_folder(&inside.join("export"), |_| Ok(())),
            ]
        });
        for answer in saved.into_iter().flatten() {
            assert!(
                answer
                    .as_ref()
                    .is_err_and(crate::saves::moves_no_name_between_folders),
                "{answer:?}"
            );
        }
        assert_eq!(names_in(&folder), NO_NAMES);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// On Windows, which renames no folder while a file in it is open, a writer that keeps a
    /// file it made publishes nothing, and nothing of the save stays. The same writer publishes the
    /// folder once it closes the file.
    #[cfg(windows)]
    #[test]
    fn a_folder_writer_that_keeps_its_file_publishes_nothing() {
        let folder = scratch("kept-open");
        let target = folder.join("export");
        let mut made = false;
        let kept = publish_new_folder(&target, |staging| {
            let file = staging.new_file("inner")?;
            made = true;
            // Open until the folder was to be named: the save keeps it that long.
            Ok(file)
        });
        assert!(made, "no file to keep: {kept:?}");
        // The writer went well, so that the system's error is the one of the naming.
        assert!(
            matches!(&kept, Err(PublishError::Io(error)) if error.raw_os_error().is_some()),
            "{kept:?}"
        );
        assert_eq!(names_in(&folder), NO_NAMES);
        publish_new_folder(&target, |staging| staging.new_file("inner").map(drop)).unwrap();
        assert_eq!(fs::read(target.join("inner")).unwrap(), b"");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A name given that leads to something else than what was staged is told as replaced, and
    /// nothing of that other is removed.
    #[cfg(unix)]
    #[test]
    fn a_name_that_leads_elsewhere_is_replaced() {
        let folder = scratch("swapped");
        let (place, name) = Place::of(&folder.join("export"), Allowed::default()).unwrap();
        let staged = place
            .new_folder(OsStr::new(".export.staged"), &name)
            .unwrap();
        let container = place.path_of(&staged);
        // The user's own process swaps what lies in the private folder.
        fs::rename(container.join("export"), folder.join("moved")).unwrap();
        fs::create_dir(container.join("export")).unwrap();
        assert!(matches!(
            place.give_folder(&staged, &name).unwrap(),
            Given::Replaced
        ));
        place.finish(&staged).unwrap();
        assert!(folder.join("export").is_dir() && folder.join("moved").is_dir());
        assert!(!is_there(&container));
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A deferred cleanup removes a staged copy whose name still leads to it, and its private
    /// folder, and leaves alone what took a name meanwhile or was put beside it. Whatever stays,
    /// for whichever reason, it names each time, and removes once it can.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_deferred_cleanup_removes_only_what_was_staged() {
        let folder = scratch("deferred");
        let (place, name) = Place::of(&folder.join("saved"), Allowed::default()).unwrap();
        let (file, ours) = place.new_file(OsStr::new(".ours"), &name).unwrap();
        drop(file);
        let (file, theirs) = place.new_file(OsStr::new(".theirs"), &name).unwrap();
        drop(file);
        let records = vec![place.left(&ours), place.left(&theirs)];
        // Another file takes the second staged name while both exist, so that it is another.
        let inner = place.path_of(&theirs).join("saved");
        fs::write(folder.join("other"), b"someone else's").unwrap();
        fs::rename(folder.join("other"), &inner).unwrap();
        let mut records = records;
        for _ in 0..2 {
            let left;
            (left, records) = remove_listed(records);
            assert_eq!(left, vec![place.path_of(&theirs)]);
            assert_eq!(records.len(), 1);
            assert_eq!(fs::read(&inner).unwrap(), b"someone else's");
        }
        let gone = place.path_of(&ours);
        // Gone from there, it no longer keeps the private folder.
        fs::remove_file(&inner).unwrap();
        assert_eq!(remove_listed(records).0, Vec::<PathBuf>::new());
        let theirs_gone = place.path_of(&theirs);
        // On Windows the private folder goes once every handle of it is closed.
        drop((ours, theirs));
        assert!(!is_there(&gone) && !is_there(&theirs_gone));
        // A private folder that holds more than what was staged is left, with what it holds.
        let (file, more) = place.new_file(OsStr::new(".more"), &name).unwrap();
        drop(file);
        let stray = place.path_of(&more).join("stray");
        fs::write(&stray, b"more").unwrap();
        let mut records = vec![place.left(&more)];
        for _ in 0..2 {
            let left;
            (left, records) = remove_listed(records);
            assert_eq!((left, records.len()), (vec![place.path_of(&more)], 1));
            assert_eq!(fs::read(&stray).unwrap(), b"more");
            assert!(!is_there(place.path_of(&more).join("saved")));
        }
        fs::remove_file(&stray).unwrap();
        assert_eq!(remove_listed(records).0, Vec::<PathBuf>::new());
        let more_gone = place.path_of(&more);
        drop(more);
        assert!(!is_there(&more_gone));
        #[cfg(unix)]
        if crate::os::modes_refuse("a staged folder that cannot go yet") {
            use std::os::unix::fs::PermissionsExt;
            let locked = folder.join("locked");
            fs::create_dir(&locked).unwrap();
            let (inner, inner_name) = Place::of(&locked.join("saved"), Allowed::default()).unwrap();
            let copy = inner.new_folder(OsStr::new(".copy"), &inner_name).unwrap();
            // Something in it, which the cleanup removes through the folder too.
            drop(
                inner
                    .within(&copy)
                    .unwrap()
                    .new_file(OsStr::new("x"))
                    .unwrap(),
            );
            let records = vec![inner.left(&copy)];
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
            let (left, again) = remove_listed(records);
            assert_eq!((left, again.len()), (vec![inner.path_of(&copy)], 1));
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
            let (left, again) = remove_listed(again);
            assert!(left.is_empty() && again.is_empty());
            assert!(!is_there(locked.join(".copy")));
        }
        // The place held keeps its folder: on Windows it cannot be removed meanwhile.
        drop(place);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Of cleanups at the same time each names all that stays: none takes for gone what another one
    /// is about to remove.
    #[cfg(unix)]
    #[test]
    fn cleanups_at_the_same_time_each_name_what_stays() {
        crate::os::alone(module_path!(), "two_cleanups_at_a_time");
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "run in a process of its own by the check above"]
    fn two_cleanups_at_a_time() {
        let folder = scratch("two-cleanups");
        let filled = folder.join("filled");
        for _ in 0..8 {
            fs::create_dir(&filled).unwrap();
            // It is not empty while the cleanups run, and no record of it ends for that: the look
            // that would find it so fails.
            note_empty(
                filled.join("within"),
                false,
                Opened::at(&filled).unwrap().as_parent(),
            );
            fs::write(filled.join("within"), b"").unwrap();
            fs::rename(&filled, folder.join("away")).unwrap();
            fs::create_dir(&filled).unwrap();
            let start = std::sync::Barrier::new(4);
            let told = std::thread::scope(|scope| {
                let cleanups: Vec<_> = (0..4)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            (0..20).map(|_| remove_left().len()).collect::<Vec<_>>()
                        })
                    })
                    .collect();
                let told = cleanups.into_iter().map(|cleanup| cleanup.join().unwrap());
                told.collect::<Vec<_>>()
            });
            assert!(told.iter().flatten().all(|&named| named == 1), "{told:?}");
            fs::remove_dir(&filled).unwrap();
            fs::rename(folder.join("away"), &filled).unwrap();
            assert_eq!(remove_left(), Vec::<PathBuf>::new());
            fs::remove_dir(&filled).unwrap();
        }
        fs::remove_dir(&folder).unwrap();
    }

    /// An empty file or folder that could not be removed goes at a later try, one gone meanwhile is
    /// forgotten, on Unix also with the folder it lay in, and what took its name since, or was put
    /// into the folder, stays and is named each time.
    #[test]
    fn an_empty_file_or_folder_that_stayed_is_removed_later() {
        let folder = scratch("tried");
        let (empty, filled) = (folder.join("empty"), folder.join("filled"));
        let (made, put_in) = (folder.join("made"), folder.join("put-in"));
        let noted = |path: &Path, folder| Empty {
            path: path.to_owned(),
            folder,
            made_in: Opened::at(folder_of(path)).unwrap().as_parent(),
        };
        #[cfg(unix)]
        let file = |path: &Path| vec![noted(path, false)];
        #[cfg(unix)]
        let paths = |again: &[Empty]| -> Vec<PathBuf> {
            again.iter().map(|empty| empty.path.clone()).collect()
        };
        fs::write(&empty, b"").unwrap();
        fs::write(&filled, b"public words").unwrap();
        fs::create_dir(&made).unwrap();
        fs::create_dir_all(put_in.join("theirs")).unwrap();
        // The last two as another kind of thing than what was recorded there.
        let others = [&filled, &put_in, &filled, &put_in].map(PathBuf::clone);
        let all = vec![
            noted(&empty, false),
            noted(&folder.join("gone"), false),
            noted(&made, true),
            noted(&folder.join("gone"), true),
            noted(&filled, false),
            noted(&put_in, true),
            noted(&filled, true),
            noted(&put_in, false),
        ];
        let mut records = all;
        for _ in 0..2 {
            let left;
            (left, records) = remove_noted(records);
            assert_eq!((left, records.len()), (others.to_vec(), 4));
            assert_eq!(names_in(&folder), ["filled", "put-in"]);
            assert_eq!(fs::read(&filled).unwrap(), b"public words");
            assert!(put_in.join("theirs").is_dir());
        }
        drop(records);
        #[cfg(unix)]
        for of_folder in [false, true] {
            let inner = folder.join("inner");
            fs::create_dir(&inner).unwrap();
            let went = vec![noted(&inner.join("empty"), of_folder)];
            fs::remove_dir(&inner).unwrap();
            let (left, again) = remove_noted(went);
            assert!(left.is_empty() && again.is_empty(), "{left:?}");
        }
        // None is gone that a drive taken out may hold still, whether a look finds it or not.
        #[cfg(unix)]
        for unwritten in [true, false] {
            use crate::os::{MOUNT, Mount};
            fs::write(&empty, b"").unwrap();
            for path in [empty.clone(), folder.join("gone")] {
                MOUNT.set(Mount {
                    unwritten,
                    unread: !unwritten,
                    ..Mount::default()
                });
                let (left, again) = remove_noted(file(&path));
                MOUNT.set(Mount::default());
                assert_eq!(left, [path], "{unwritten}");
                assert_eq!(paths(&again), left, "{unwritten}");
            }
        }
        #[cfg(unix)]
        if crate::os::modes_refuse("an empty file of a trial that cannot go yet") {
            use std::os::unix::fs::PermissionsExt;
            fs::write(&empty, b"").unwrap();
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
            let (left, again) = remove_noted(file(&empty));
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(left, [&*empty]);
            assert_eq!(paths(&again), left);
            let (left, again) = remove_noted(again);
            assert!(left.is_empty() && again.is_empty(), "{left:?}");
            assert!(!is_there(&empty));
        }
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
        let (place, name) = Place::of(&alias.join("export"), Allowed::default()).unwrap();
        let staged = place
            .new_folder(OsStr::new(".export.staged"), &name)
            .unwrap();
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
        use crate::saves::move_refused_as_held;
        let folder = scratch("held");
        let (place, name) = Place::of(&folder.join("export"), Allowed::default()).unwrap();
        let away = folder.with_extension("moved");
        // Held by itself, before anything is open beneath it.
        assert!(move_refused_as_held(&folder, &away));
        let staged = place
            .new_folder(OsStr::new(".export.staged"), &name)
            .unwrap();
        let staging = place.path_of(&staged);
        assert!(move_refused_as_held(&staging, &folder.join("moved")));
        assert!(move_refused_as_held(&folder, &away));
        place.give_folder(&staged, &name).unwrap();
        // Named, and still held until its private folder is marked for removal.
        let (named, taken) = (folder.join("export"), folder.join("taken"));
        assert!(move_refused_as_held(&named, &taken));
        place.finish(&staged).unwrap();
        drop((staged, place));
        assert!(folder.join("export").is_dir());
        assert!(!is_there(&staging));
        fs::remove_dir_all(&folder).unwrap();
    }
}
