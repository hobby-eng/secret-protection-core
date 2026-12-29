//! Unix saves hold the destination folder open and work relative to its descriptor.
//! By default the save stages data in a private subfolder, even when other users can
//! change the destination folder. With `stage_beside` it uses a temporary name in the
//! destination folder itself. That requires a private folder unless the caller accepts
//! a volume that cannot enforce access rights.
#![allow(
    unsafe_code,
    reason = "openat, mkdirat, fchmod, linkat, renameat and fstatat are foreign functions"
)]

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::super::unix::wide;
use super::drive::Drive;
use super::mark::Mark;
#[cfg(test)]
use super::mount::{MOUNT, Unanswered, as_mounted, broken, number_shown, renumber_where_asked};
use super::removal::{Parent, entries, is_moved, moved, remove_found, remove_made, settled, still};
use super::{
    Allowed, Given, LeftAtName, Leftover, c_name, c_path, no_hard_links, not_private, own_alone,
    past_the_mode, renameat_new,
};

mod left;
#[cfg(test)]
#[cfg(target_os = "linux")]
mod states;
mod within;

/// What an object was made as: its device and inode.
pub(crate) type Identity = (u64, u128);

/// What something was made as: `None` on an open volume, where nothing tells it but its name.
pub(crate) type MadeAs = Option<Identity>;

/// The folder a save goes into, held open from the save's start to its end.
pub(crate) struct Place {
    folder: Parent,
    path: PathBuf,
    /// The volume keeps no access rights, and the caller allows that: what is made reads back with
    /// the mount's owner and mode, and may change its number, so neither tells it from another's.
    open: bool,
    /// The caller allows [`Place::over_reservation`].
    reserve: bool,
    /// What is staged lies in the place itself, whose entries only this user may change.
    beside: bool,
}

/// What a save staged: the private folder it made in the place, held open, and in it the file or
/// folder staged, by its name there and the object made, `None` on a volume where nothing tells
/// it. Where it is staged beside the name, the place itself holds it and `container` is `None`.
pub(crate) struct Staged {
    holder: Parent,
    container: Option<Container>,
    name: CString,
    identity: Option<Identity>,
    known: Arc<Mutex<Known>>,
}

/// What is known of what was staged, to the save and to every record of it alike, so that what one
/// of them was told of a removal counts for the others.
struct Known {
    /// The names in the place under which it is no other than known: the staged one, and the one
    /// that the save gave it or was to give.
    apart: Vec<CString>,
    /// Of the staged name, and of the private folder.
    first: Since,
    container: Since,
    /// Beside the destination on an open volume, the name alone can lead to a replacement.
    /// Keep the original mark across removal attempts, even if a directory listing fails.
    original: Option<Mark>,
    /// What the place held under another name than the save gave it, and the drive as it stood
    /// before it was last found there. Empty with a private folder, which tells by itself.
    elsewhere: Option<(Drive, Vec<Mark>)>,
    /// The save gave it its name: whatever else someone calls it from then on is the saved file.
    given: bool,
    second: Option<Second>,
    /// The step that was to make something at the staged name failed, and no look has told since
    /// whether anything is there: the file system may refuse the very name to a look too, as one
    /// too long for it or not in its encoding.
    untold: bool,
}

/// What was last known to be at a name. `None` once nothing is at the name, nor in the folder under
/// another one, and the drive took that, until something is found there again.
type Since = Option<Seen>;

struct Seen {
    /// The drive as it stood before it was found there, or made: a refusal from then on may be of
    /// its removal.
    drive: Drive,
    /// What tells it, where that is known: as it was made, or as it was last found, which on an
    /// open volume may be with another number.
    mark: Option<Mark>,
    /// Held, where it lies beside the name and that worked: Linux forgets a name no one holds, and
    /// on a FAT volume whose drive was taken out finds it no more. Until right before its removal,
    /// as NFS keeps a removed file for whoever holds it.
    _held: Option<File>,
}

/// The second name that [`Place::names_are_numbered`] gave a file in the save's private folder and
/// could not remove, and what it leads to, `None` where nothing tells it but its name: the folder
/// goes only after it.
struct Second {
    name: CString,
    identity: Option<Identity>,
    since: Since,
}

impl Known {
    /// Of what is made from now on, on the `drive` as it stands.
    fn made_on(drive: &Drive) -> Self {
        let seen = || {
            Some(Seen {
                drive: drive.clone(),
                mark: None,
                _held: None,
            })
        };
        Self {
            apart: Vec::new(),
            first: seen(),
            original: None,
            elsewhere: None,
            given: false,
            container: seen(),
            second: None,
            untold: false,
        }
    }
}

/// The private folder of a save: its name in the place, and what it was made as.
#[derive(Clone)]
struct Container {
    name: CString,
    identity: Option<Identity>,
}

/// A folder a save staged, or one made in it, held open: what is made in it is made relative to
/// it, never through a path.
pub(crate) struct Within {
    folder: Parent,
    path: PathBuf,
    open: bool,
    /// What was made in it and beneath it, as it was made and as it was taken away again, for
    /// [`Within::taking_away`] to look for.
    marks: Arc<Mutex<Vec<Mark>>>,
}

/// What the writer of a [`Within`] made, for [`Within::take_away`]: as what, and the place of what
/// tells it among the marks of all that was made.
#[derive(Clone, Copy)]
pub(crate) struct Noted {
    made: MadeAs,
    mark: Option<usize>,
}

/// What a save staged, for a cleanup after the save itself has ended: the place and the private
/// folder, held through the save's own descriptors, so that no record can fail for want of
/// another, and what each was made as.
pub(crate) struct Left {
    place: Parent,
    holder: Parent,
    container: Option<Container>,
    name: CString,
    identity: Option<Identity>,
    known: Arc<Mutex<Known>>,
    path: PathBuf,
}

/// Opens `name` in the folder `dir` with `flags`, closed on `exec`, at a number above standard
/// error, so that a standard stream the caller closed stays closed and nothing written there goes
/// into what the save makes; a new file gets mode 0600. A file this call made, with `O_EXCL`,
/// is taken back ([`take_back`]) where its descriptor cannot be moved.
pub(super) fn open_at(dir: libc::c_int, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    #[cfg(test)]
    super::mount::not_found(dir, name)?;
    let mode: libc::c_uint = 0o600;
    // SAFETY: a C string that lives for the call; the mode is read only with O_CREAT.
    let raw = unsafe { wide::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC, mode) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a descriptor the call just opened, which nothing else owns.
    let opened = unsafe { OwnedFd::from_raw_fd(raw) };
    let made = libc::O_CREAT | libc::O_EXCL;
    if flags & made == made {
        above_or_taken_back(opened.into(), dir, name)
    } else {
        super::super::above_streams(opened).map(File::from)
    }
}

/// `file`, which this process just made as `name` in the folder `dir`, at a number above standard
/// error, or taken back where no such number is free. It is held until then, so that no other file
/// takes its inode.
pub(super) fn above_or_taken_back(file: File, dir: libc::c_int, name: &CStr) -> io::Result<File> {
    if file.as_raw_fd() > 2 {
        return Ok(file);
    }
    super::super::unix::copy_above_streams(&file)
        .map(File::from)
        .map_err(|error| take_back(error, dir, name, made_as_file(&file), false))
}

/// What `file`, held, was made as; `None` where it does not tell.
pub(super) fn made_as_file(file: &File) -> Option<Identity> {
    file.metadata().ok().map(|made| identity_of(&made))
}

/// The `error` for which this process refuses the file or `folder` that it just made as `name` in
/// the folder `dir`, once that is removed again; where it may stay, a [`LeftAtName`]. It is removed
/// only where the name still leads to what was `made`: another at the name stays, and so does all
/// where nothing tells; nothing at it counts as removed by someone else, once the folder shows that
/// its drive is there. Unix removes by the name alone, so that what someone puts there between the
/// look and the removal goes instead, a folder only where it is empty. The first look at a new
/// folder is by its name too: a folder put there before it is taken for the one made, and goes
/// where it is empty, or is told as one that stays. Both limits are accepted, as only who may
/// change the folder's entries can put it there. The look takes no descriptor, as there may be none
/// left.
pub(super) fn take_back(
    error: io::Error,
    dir: libc::c_int,
    name: &CStr,
    made: Option<Identity>,
    folder: bool,
) -> io::Error {
    #[cfg(test)]
    tests::swap_where_asked(dir, name, folder);
    #[cfg(test)]
    tests::tell_if_held(dir, name);
    let gone = match (made, identity_at(dir, name)) {
        (Some(made), Ok(found)) if made == found => match remove_refused(dir, name, folder) {
            Ok(()) => true,
            // No folder, so not the one made, whose name someone else took before the first look.
            Err(kept) => folder && kept.kind() == io::ErrorKind::NotADirectory,
        },
        // Someone else put this one there, so what was made is not at its name any more.
        (Some(_), Ok(_)) => true,
        (_, Err(found)) if found.kind() == io::ErrorKind::NotFound => {
            nothing_stays(dir, name).is_ok()
        }
        // Nothing tells what lies there, or whether anything does.
        _ => false,
    };
    if gone {
        error
    } else {
        LeftAtName::by(error, folder)
    }
}

/// Whether the folder that `name`, a name in the folder `dir` or a path, lies in shows that what was
/// just made there, and is not found, is gone from its drive too, as [`settled`] tells. What the
/// drive refuses counts from here on: the very step that is taken back made it.
fn nothing_stays(dir: libc::c_int, name: &CStr) -> io::Result<()> {
    let folder = match Path::new(OsStr::from_bytes(name.to_bytes())).parent() {
        Some(folder) if !folder.as_os_str().is_empty() => c_path(&folder.join("."))?,
        _ => c".".to_owned(),
    };
    let drive = Drive::numbered(identity_at(dir, &folder).ok());
    settled(dir, &folder, None, None, &drive).map(drop)
}

/// Removes the file or `folder` that [`take_back`] found at its name still.
fn remove_refused(dir: libc::c_int, name: &CStr, folder: bool) -> io::Result<()> {
    #[cfg(test)]
    if MOUNT.get().refused_stays {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    remove_found(dir, name, folder)
}

/// What `name` in the folder `dir` leads to now, a link not followed, read without a descriptor.
pub(super) fn identity_at(dir: libc::c_int, name: &CStr) -> io::Result<Identity> {
    shown_at(dir, name).map(|found| identity_in(&found))
}

/// Whether `name` in the folder `dir` is an empty file, or with `folder` a folder, whatever that
/// holds; a link is neither.
pub(super) fn is_empty_at(dir: libc::c_int, name: &CStr, folder: bool) -> io::Result<bool> {
    let found = shown_at(dir, name)?;
    Ok(match found.st_mode & libc::S_IFMT {
        libc::S_IFDIR => folder,
        libc::S_IFREG => !folder && found.st_size == 0,
        _ => false,
    })
}

/// What `name` in the folder `dir` shows of itself, a link not followed.
pub(super) fn shown_at(dir: libc::c_int, name: &CStr) -> io::Result<wide::stat> {
    let mut found = std::mem::MaybeUninit::<wide::stat>::uninit();
    let flags = libc::AT_SYMLINK_NOFOLLOW;
    // SAFETY: a C string that lives for the call, which fills the struct where it succeeds.
    if unsafe { wide::fstatat(dir, name.as_ptr(), found.as_mut_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: filled by the call that just succeeded.
    Ok(unsafe { found.assume_init() })
}

#[allow(
    clippy::cast_sign_loss,
    clippy::unnecessary_cast,
    reason = "the types of st_dev and st_ino differ between systems; MetadataExt casts the same way"
)]
pub(super) fn identity_in(found: &wide::stat) -> Identity {
    let number = u128::from(found.st_ino);
    #[cfg(test)]
    let number = number_shown(number);
    (found.st_dev as u64, number)
}

/// How many names the file `name` in the folder `dir` has, as its file system tells now: what Linux
/// remembers of it counts one that was removed though a FUSE file system only renamed it.
fn names_of(dir: libc::c_int, name: &CStr) -> io::Result<u64> {
    #[cfg(target_os = "linux")]
    {
        let mut found = std::mem::MaybeUninit::<libc::statx>::uninit();
        let flags = libc::AT_SYMLINK_NOFOLLOW | libc::AT_STATX_FORCE_SYNC;
        let (call, asked) = (libc::SYS_statx, libc::STATX_NLINK);
        // SAFETY: a C string and a struct that live for the call, which fills the struct where it
        // succeeds.
        let told =
            unsafe { libc::syscall(call, dir, name.as_ptr(), flags, asked, found.as_mut_ptr()) };
        if told != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: filled by the call that just succeeded.
        Ok(unsafe { found.assume_init() }.stx_nlink.into())
    }
    #[cfg(not(target_os = "linux"))]
    #[allow(
        clippy::useless_conversion,
        clippy::unnecessary_cast,
        clippy::cast_lossless,
        reason = "the type of st_nlink differs between systems"
    )]
    shown_at(dir, name).map(|found| found.st_nlink as u64)
}

pub(super) fn is_folder(found: &wide::stat) -> bool {
    found.st_mode & libc::S_IFMT == libc::S_IFDIR
}

#[cfg(test)]
pub(super) use tests::kept_while_open;

/// How a name is held to be looked at: on Linux by its place alone, which reads nothing.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) const LOOK: libc::c_int = libc::O_PATH | libc::O_NOFOLLOW;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) const LOOK: libc::c_int = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;

/// A new file, opened for writing, never one that is there.
const NEW_FILE: libc::c_int = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;

/// A folder opened to make things in and to read what it holds, a link not followed.
pub(super) const FOLDER: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;

pub(super) fn identity_of(found: &std::fs::Metadata) -> Identity {
    let number = u128::from(found.ino());
    #[cfg(test)]
    let number = number_shown(number);
    (found.dev(), number)
}

/// A new private file named `name` in the folder `dir`, as `private_file` makes one: taken back
/// and refused where it does not read back as this user's alone, but on an `open` volume, where
/// nothing is told by its number.
fn new_file_at(dir: libc::c_int, name: &CStr, open: bool) -> io::Result<(File, Option<Identity>)> {
    let file = open_at(dir, name, NEW_FILE)?;
    #[cfg(test)]
    as_mounted(&file);
    // Also as its inode may be that of a file removed since, whose number it would show.
    #[cfg(test)]
    renumber_where_asked(dir, name);
    if open {
        return Ok((file, None));
    }
    match file.metadata() {
        Ok(made) if own_alone(&made, 0o600) && !past_the_mode(&file) => {
            Ok((file, Some(identity_of(&made))))
        }
        made => {
            let refused = made.err().unwrap_or_else(not_private);
            Err(take_back(refused, dir, name, made_as_file(&file), false))
        }
    }
}

/// A new private folder named `name` in the folder `dir`, held open, as `private_folder` makes
/// one: taken only where it reads back as this user's alone, but on an `open` volume, and empty,
/// as one just made is; else taken back, where it is empty ([`take_back`]), and refused. Where it
/// was opened, it is held until then: a volume may number anew what nothing holds, and another
/// could take its inode.
pub(super) fn new_folder_at(
    dir: libc::c_int,
    name: &CStr,
    open: bool,
) -> io::Result<(File, Option<Identity>)> {
    #[cfg(test)]
    super::mount::name_refused(dir, name)?;
    // SAFETY: a C string that lives for the call.
    if unsafe { libc::mkdirat(dir, name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(test)]
    tests::put_where_asked(dir, name);
    #[cfg(test)]
    renumber_where_asked(dir, name);
    // As its folder lists it now: what is taken back, also where it cannot be opened.
    let listed = identity_at(dir, name).ok();
    let taken = |folder: &File| {
        #[cfg(test)]
        as_mounted(folder);
        let found = folder.metadata()?;
        let alone = found.is_dir()
            && (open || own_alone(&found, 0o700) && !past_the_mode(folder))
            && entries(folder)?.is_empty();
        if alone {
            Ok((!open).then(|| identity_of(&found)))
        } else {
            Err(not_private())
        }
    };
    let refused = match open_at(dir, name, FOLDER) {
        Ok(folder) => match taken(&folder) {
            Ok(made) => return Ok((folder, made)),
            Err(refused) => take_back(refused, dir, name, listed, true),
        },
        Err(refused) => take_back(refused, dir, name, listed, true),
    };
    Err(refused)
}

/// Whether the volume of `folder`, which lies at `path`, keeps owners and modes, as a new empty
/// file in it shows, which only this call knows and holds: it has this user and its mode only
/// there. It is removed again; where it stays, it is recorded and the error tells its path.
fn keeps_rights(folder: &Parent, path: &Path) -> io::Result<bool> {
    let lies = |name: &CStr| (beneath(path, name), folder.as_parent());
    let dir = folder.dir();
    let (file, name) = loop {
        let name = c_name(&crate::files::staged_name())?;
        match open_at(dir, &name, NEW_FILE) {
            Ok(file) => break (file, name),
            Err(error) if crate::files::name_taken(&error) => {}
            Err(error) => return Err(LeftAtName::recorded(error, || lies(&name))),
        }
    };
    // SAFETY: a descriptor this call holds and a mode, set against a umask that took one of the
    // owner's bits; a volume without modes refuses it or passes it over.
    unsafe { libc::fchmod(file.as_raw_fd(), 0o600) };
    #[cfg(test)]
    as_mounted(&file);
    let found = file.metadata();
    #[cfg(target_os = "macos")]
    let ignored = super::super::owners_ignored(file.as_raw_fd());
    #[cfg(not(target_os = "macos"))]
    let ignored = false;
    if let Err(error) = remove_trial(dir, &name) {
        let left = LeftAtName::by(error, false);
        return Err(LeftAtName::recorded(left, || lies(&name)));
    }
    Ok(own_alone(&found?, 0o600) && !ignored)
}

/// The path of `name` in the folder at `path`.
fn beneath(path: &Path, name: &CStr) -> PathBuf {
    path.join(OsStr::from_bytes(name.to_bytes()))
}

/// Removes what a trial of the volume made, by its name, which that trial made up: the empty file
/// of [`keeps_rights`], or the second name of [`Place::names_are_numbered`].
fn remove_trial(dir: libc::c_int, name: &CStr) -> io::Result<()> {
    #[cfg(test)]
    if let Some(kind) = MOUNT.get().trial_stays {
        super::mount::stays_as(true);
        return Err(kind.into());
    }
    remove_found(dir, name, false)
}

/// `EXDEV` from a link or rename between two folders of one file system: a policy refuses the
/// move, as a Landlock layer of ABI 1 (Linux 5.13 to 5.18) does even beneath a granted folder.
/// `Unsupported`, as the save cannot name what it made from its private folder there.
fn between_folders(error: io::Error) -> io::Error {
    if error.raw_os_error() == Some(libc::EXDEV) {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "the system refuses to move a name from one folder to another here, as Landlock \
             ABI 1 does; SaveOptions::stage_beside saves without such a move",
        )
    } else {
        error
    }
}

impl Place {
    /// Holds the folder of `target`, and gives the name that `target` takes in it; `allowed` is
    /// what the save may do without. Refused where what is staged would lie beside the name in a
    /// folder whose entries someone else may change.
    pub(crate) fn of(target: &Path, allowed: Allowed) -> io::Result<(Self, OsString)> {
        let name = target
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path names no file"))?;
        let parent = crate::files::folder_of(target);
        // The path, resolved, names what the save made in messages; every step goes through the
        // folder held.
        let path = std::fs::canonicalize(parent)?;
        let folder = open_at(libc::AT_FDCWD, &c_path(&path)?, LOOK | libc::O_DIRECTORY)?;
        let mut place = Self {
            folder: Parent::held(folder),
            path,
            open: false,
            reserve: allowed.reserved_name,
            beside: allowed.beside,
        };
        place.open = allowed.open_volume && !keeps_rights(&place.folder, &place.path)?;
        if place.beside && !place.open {
            let folder = place.folder.as_file();
            if !own_alone(&folder.metadata()?, 0o700) || past_the_mode(folder) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the folder was not found to be this user's alone, with mode 0700: a save \
                     cannot stage beside the name there",
                ));
            }
        }
        Ok((place, name.to_owned()))
    }

    /// The folder's path, resolved.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The folder, for the record of what is made in it and stays.
    pub(crate) fn as_parent(&self) -> Parent {
        self.folder.as_parent()
    }

    /// Its drive, as it stood when the save began.
    pub(crate) fn drive(&self) -> Drive {
        self.folder.drive().clone()
    }

    /// Whether what is made here is this user's alone: not on a volume that keeps no access
    /// rights.
    pub(crate) const fn is_private(&self) -> bool {
        !self.open
    }

    /// A new file named `name` in the place itself, private where the volume keeps that.
    pub(crate) fn make_file(&self, name: &OsStr) -> io::Result<File> {
        new_file_at(self.dir(), &c_name(name)?, self.open).map(|(file, _)| file)
    }

    /// A new folder named `name` in the place itself, private where the volume keeps that.
    pub(crate) fn make_folder(&self, name: &OsStr) -> io::Result<MadeAs> {
        new_folder_at(self.dir(), &c_name(name)?, self.open).map(|(_, made)| made)
    }

    /// Removes the folder that [`Place::make_folder`] made at `name`, where it is empty and the
    /// name still leads to it.
    pub(crate) fn unmake_folder(&self, name: &OsStr, made: MadeAs) -> io::Result<()> {
        let name = c_name(name)?;
        #[cfg(test)]
        tests::swap_where_asked(self.dir(), &name, true);
        remove_made(self.dir(), &name, made, true)
    }

    fn dir(&self) -> libc::c_int {
        self.folder.dir()
    }

    /// The path of the private folder a save staged in, or of what it staged beside the name, for
    /// messages.
    pub(crate) fn path_of(&self, staged: &Staged) -> PathBuf {
        let name = match &staged.container {
            Some(container) => &container.name,
            None => &staged.name,
        };
        beneath(&self.path, name)
    }

    /// `error`, or where it tells that something stays at `name` in the place, which the save made
    /// up, the error that tells its path, recorded.
    fn told(&self, error: io::Error, name: &CStr) -> io::Error {
        LeftAtName::recorded(error, || (beneath(&self.path, name), self.as_parent()))
    }

    /// What holds the file or folder a save stages, and the name it has there: a new private
    /// folder of the save named `container`, the user's, mode 0700, empty, so that its entries only
    /// this user may change, and `name`; or the place itself, and `container`. A folder that was
    /// refused and stays is recorded, and the error tells its path.
    fn new_holder(
        &self,
        container: &OsStr,
        name: &OsStr,
    ) -> io::Result<(Parent, Option<Container>, CString)> {
        let own = c_name(container)?;
        if self.beside {
            return Ok((self.as_parent(), None, own));
        }
        let name = c_name(name)?;
        let (holder, identity) =
            new_folder_at(self.dir(), &own, self.open).map_err(|error| self.told(error, &own))?;
        let container = Container {
            name: own,
            identity,
        };
        Ok((Parent::held(holder), Some(container), name))
    }

    /// Stages what `make` makes in the folder and under the name it is given, in a new private
    /// folder of the save named `container` or beside the name. Where `make` fails the private
    /// folder goes again, with what `make` made; what stays, that folder or beside the name what
    /// `make` could not remove itself, is recorded, and the error tells its path.
    fn stage<T>(
        &self,
        container: &OsStr,
        name: &OsStr,
        make: impl FnOnce(libc::c_int, &CStr) -> io::Result<(T, Option<Identity>)>,
    ) -> io::Result<(T, Staged)> {
        let mut known = Known::made_on(&self.folder.drive().now());
        let (holder, container, name) = self.new_holder(container, name)?;
        match make(holder.dir(), &name) {
            Ok((made, identity)) => {
                let mark = match container {
                    Some(_) => None,
                    None => Mark::at(holder.dir(), &name).ok(),
                };
                if identity.is_none() {
                    known.original = mark;
                }
                known.first = Some(Seen {
                    drive: self.folder.drive().clone(),
                    mark,
                    _held: match container {
                        Some(_) => None,
                        None => open_at(holder.dir(), &name, LOOK).ok(),
                    },
                });
                known.apart.push(name.clone());
                Ok((
                    made,
                    Staged {
                        holder,
                        container,
                        name,
                        identity,
                        known: Arc::new(Mutex::new(known)),
                    },
                ))
            }
            Err(error) if container.is_none() => Err(self.told(error, &name)),
            Err(error) => {
                // Asked before that is taken off: a LeftAtName says that something was made and may
                // have stayed.
                known.untold = !LeftAtName::is(&error);
                let error = LeftAtName::untold(error);
                // Only the save makes anything in its private folder, so the name tells it.
                let staged = Staged {
                    holder,
                    container,
                    name,
                    identity: None,
                    known: Arc::new(Mutex::new(known)),
                };
                let record = self.left(&staged);
                if record.remove().is_ok() {
                    return Err(error);
                }
                crate::files::note(record);
                Err(Leftover::of(self.path_of(&staged), error))
            }
        }
    }

    /// A new private file staged in a new private folder of the save named `container`, named
    /// `name` there.
    pub(crate) fn new_file(&self, container: &OsStr, name: &OsStr) -> io::Result<(File, Staged)> {
        self.stage(container, name, |dir, name| {
            new_file_at(dir, name, self.open)
        })
    }

    /// A new private folder staged as [`Place::new_file`] stages a file.
    pub(crate) fn new_folder(&self, container: &OsStr, name: &OsStr) -> io::Result<Staged> {
        self.stage(container, name, |dir, name| {
            new_folder_at(dir, name, self.open)
        })
        .map(|(_, staged)| staged)
    }

    /// The staged folder, held open for a writer to fill.
    pub(crate) fn within(&self, staged: &Staged) -> io::Result<Within> {
        let folder = open_at(staged.holder.dir(), &staged.name, FOLDER)?;
        let found = identity_of(&folder.metadata()?);
        if staged.identity.is_some_and(|made| made != found) {
            return Err(moved());
        }
        let mut path = self.path_of(staged);
        if staged.container.is_some() {
            path.push(OsStr::from_bytes(staged.name.to_bytes()));
        }
        Ok(Within {
            folder: Parent::held(folder),
            path,
            open: self.open,
            marks: Arc::default(),
        })
    }

    /// Gives the staged file the name `name` in the place by a hard link from where it is staged,
    /// which a taken name refuses; where the file system has no hard links, or a sandbox refuses
    /// them, by a rename that refuses a taken name, or as the caller allows
    /// ([`Place::over_reservation`]). The name is looked at then: `Replaced` where it leads to
    /// something else already, or to nothing that can be read.
    pub(crate) fn give_file(
        &self,
        staged: &Staged,
        file: &File,
        name: &OsStr,
    ) -> io::Result<Given> {
        let to = staged.to_be(name)?;
        let record = record_kept(staged, file);
        let given = match link_new(staged.holder.dir(), &staged.name, self.dir(), &to) {
            Ok(()) => Given::Linked,
            Err(error) if no_hard_links(&error) => {
                self.rename_new(staged, &to, false)
                    .or_else(|error| self.given_unanswered(staged, file, &to, error))?;
                Given::Renamed
            }
            Err(error) => {
                self.given_unanswered(staged, file, &to, between_folders(error))?;
                Given::Linked
            }
        };
        #[cfg(test)]
        tests::swap_where_asked(self.dir(), &to, false);
        Ok(self.checked(staged, record, file, &to, given))
    }

    /// Gives the staged folder the name `name` in the place by a rename from where it is staged,
    /// refused where it is taken; `Replaced` where the name leads to something else already, or
    /// to nothing that can be read.
    pub(crate) fn give_folder(&self, staged: &Staged, name: &OsStr) -> io::Result<Given> {
        let to = staged.to_be(name)?;
        // Held over the rename: an open volume may number again what nothing holds.
        let held = open_at(staged.holder.dir(), &staged.name, LOOK)?;
        let record = record_kept(staged, &held);
        self.rename_new(staged, &to, true)
            .or_else(|error| self.given_unanswered(staged, &held, &to, error))?;
        Ok(self.checked(staged, record, &held, &to, Given::Renamed))
    }

    /// The `error` of a step that was to give what was staged, held as `held`, the name `to`, or
    /// nothing where the name leads to it all the same: the server of a network file system gave
    /// it and its answer was lost, or it refused the call sent a second time as one for a taken
    /// name. A look that fails, or a number of the name's own, leaves the error, and so does a
    /// server that shows the folder it is staged in by the same number, which tells nothing apart.
    fn given_unanswered(
        &self,
        staged: &Staged,
        held: &File,
        to: &CStr,
        error: io::Error,
    ) -> io::Result<()> {
        let given = staged.identity.map_or_else(|| shown(held), Ok);
        let given = given.and_then(|made| {
            if made == identity_of(&staged.holder.as_file().metadata()?) {
                return Err(moved());
            }
            still(self.dir(), to, Some(made))
        });
        given.map_or(Err(error), |_| Ok(()))
    }

    /// Renames what is staged, a `folder` or a file, to `to` in the place, refused where that is
    /// taken.
    fn rename_new(&self, staged: &Staged, to: &CStr, folder: bool) -> io::Result<()> {
        #[cfg(test)]
        let renameat_new = |from, name: &CStr, dir, to: &CStr| match MOUNT.get().plain_renames {
            true => Err(io::ErrorKind::Unsupported.into()),
            false => {
                renameat_new(from, name, dir, to).and_then(|()| match MOUNT.get().link_unanswered {
                    Some(_) => Err(broken()),
                    None => Ok(()),
                })
            }
        };
        let renamed = renameat_new(staged.holder.dir(), &staged.name, self.dir(), to);
        #[cfg(test)]
        let renamed = renamed.inspect(|()| renumber_where_asked(self.dir(), to));
        match renamed {
            Err(error) if error.kind() == io::ErrorKind::Unsupported && self.reserve => {
                self.over_reservation(staged, to, folder)
            }
            renamed => renamed.map_err(between_folders),
        }
    }

    /// Renames what is staged to `to` where no call refuses a taken name: a new empty file or
    /// folder of the save takes the name first, which a taken one refuses, and the rename goes over
    /// it only while the name still leads to it. A file someone puts at the name between that look
    /// and the rename is lost, a limit the caller accepts; a folder is not, as a rename goes over
    /// an empty one alone. Where the rename fails, the empty one is removed again, by its name,
    /// after one more look. A look that fails tells nothing: nothing is removed then, and the error
    /// says that what the save made may stay there, empty or whole, as it does where the drive does
    /// not confirm the removal, though the name may be gone by then.
    fn over_reservation(&self, staged: &Staged, to: &CStr, folder: bool) -> io::Result<()> {
        let (held, _) = if folder {
            new_folder_at(self.dir(), to, self.open)?
        } else {
            new_file_at(self.dir(), to, self.open)?
        };
        match self.leads_to(to, &held, 0) {
            // A file that holds something is another's, also where it shows the same number, as on
            // a share that numbers by the name ([`Place::named`]).
            Ok(Some(found)) if is_folder(&found) || found.st_size == 0 => {}
            Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
            Err(error) => return Err(LeftAtName::by(error, folder)),
        }
        let (from, name) = (staged.holder.dir(), staged.name.as_ptr());
        #[cfg(test)]
        let from = if MOUNT.get().stuck { -1 } else { from };
        // SAFETY: C strings that live for the call, relative to folders held open.
        let renamed = match unsafe { libc::renameat(from, name, self.dir(), to.as_ptr()) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        };
        #[cfg(test)]
        let renamed = renamed.and_then(|()| match MOUNT.get().link_unanswered {
            Some(_) => Err(broken()),
            None => Ok(()),
        });
        let Err(error) = renamed else {
            #[cfg(test)]
            renumber_where_asked(self.dir(), to);
            return Ok(());
        };
        match self.leads_to(to, &held, 1) {
            Ok(Some(_)) => {}
            Ok(None) => return Err(error),
            Err(_) => return Err(LeftAtName::by(error, folder)),
        }
        let before = self.folder.watched();
        let removed = remove_found(self.dir(), to, folder);
        match removed.and_then(|()| before.confirmed()) {
            Ok(()) => Err(error),
            Err(_) => Err(LeftAtName::by(error, folder)),
        }
    }

    /// What the name `to` in the place leads to, where that is `held`; `None` where it leads to
    /// something else or nothing, and an error where the look cannot tell, nor whether what it
    /// does not find is gone. The `turn` says to a test which look it is.
    #[cfg_attr(not(test), expect(unused_variables, reason = "for a test alone"))]
    fn leads_to(&self, to: &CStr, held: &File, turn: u8) -> io::Result<Option<wide::stat>> {
        #[cfg(test)]
        {
            let mount = MOUNT.get();
            if mount.taken_over == Some(turn) {
                let name = self.path.join(OsStr::from_bytes(to.to_bytes()));
                let _ = std::fs::remove_file(&name).or_else(|_| std::fs::remove_dir(&name));
                std::fs::write(&name, b"theirs").unwrap();
                renumber_where_asked(self.dir(), to);
            }
            if mount.unseen == Some(turn) {
                return Err(io::Error::from_raw_os_error(libc::EMFILE));
            }
        }
        match still(self.dir(), to, Some(shown(held)?)) {
            Ok(found) => Ok(Some(found)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.folder.watched().unfound().map(|()| None)
            }
            Err(error) if is_moved(&error) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// `given` where the name `to` leads to what was staged, else `Replaced`: the name leads to
    /// something else, as when someone who may change the place's entries moved what was named
    /// and put something else there, or the look failed, gone or refused, and what was named may
    /// still lie there. On a mount that numbers each name of a file by itself another number says
    /// nothing: the link refused a taken name, and who took the name since goes unseen there. So
    /// does one who renamed a file over what was named on a share that numbers by the name
    /// ([`Place::named`]).
    fn checked(
        &self,
        staged: &Staged,
        record: Option<Identity>,
        held: &File,
        to: &CStr,
        given: Given,
    ) -> Given {
        match self.named(staged, record, held, to) {
            Ok(()) => given,
            Err(error)
                if matches!(given, Given::Linked)
                    && is_moved(&error)
                    && self.names_are_numbered(staged).unwrap_or(false) =>
            {
                given
            }
            Err(_) => Given::Replaced,
        }
    }

    /// Whether the name `to` leads to what was staged, or an error: by its `record`, where
    /// [`record_kept`] keeps that, else by the number that `held`, a handle of it, shows now, after
    /// the look at the name. An open volume may number it again as it is written and as it is
    /// renamed, and macOS does so at a rename on an SMB share whose server gives no numbers, as a
    /// Samba server set up for Macs: it numbers there by the name, and shows who holds a file the
    /// number of the name it has now, or had when another took it.
    fn named(
        &self,
        staged: &Staged,
        record: Option<Identity>,
        held: &File,
        to: &CStr,
    ) -> io::Result<()> {
        let found = identity_in(&still(self.dir(), to, record)?);
        if record.is_none() {
            // Where the handle no longer answers, the record tells what it told.
            let made = shown(held).or_else(|error| staged.identity.ok_or(error))?;
            if made != found {
                return Err(moved());
            }
        }
        Ok(())
    }

    /// Whether the mount gives each name of a file a number of its own, as sshfs does, and any FUSE
    /// file system that leaves the numbers to its library: seen on a second name of what was
    /// staged, beside the first, where no one else changes a name but on an open volume. An error
    /// where that cannot be told, or where the second name stays, which is kept for a cleanup then.
    fn names_are_numbered(&self, staged: &Staged) -> io::Result<bool> {
        let dir = staged.holder.dir();
        let second = c_name(&crate::files::staged_name())?;
        let linked = link_new(dir, &staged.name, dir, &second);
        let numbers = [&staged.name, &second].map(|name| identity_at(dir, name));
        #[cfg(test)]
        let numbers = match (MOUNT.get().link_unanswered, numbers) {
            (Some(Unanswered::Unseen), [first, _]) => [first, Err(broken())],
            (_, numbers) => numbers,
        };
        if let Err(error) = linked {
            let none = matches!(&numbers[1], Err(look) if look.kind() == io::ErrorKind::NotFound);
            // Someone else's name, or none; one that a server made though its answer was lost, as
            // where the connection broke meanwhile, is or may be there and is removed below.
            if error.kind() == io::ErrorKind::AlreadyExists || none {
                return Err(error);
            }
        }
        if let Err(error) = remove_trial(dir, &second) {
            let [_, identity] = numbers;
            // Its name alone tells it on an open volume, as it does what was staged, and where the
            // look failed: the save made the name up, where no one else changes one.
            self.keep_second(staged, second, staged.identity.and(identity.ok()));
            return Err(error);
        }
        let [first, second] = numbers;
        Ok(first? != second?)
    }

    /// Records the second name `name` of what was staged, which leads to `identity`, for a cleanup:
    /// in the private folder with the record of that, else in a record of its own, as the one of
    /// what was staged beside the name ends once that is removed.
    fn keep_second(&self, staged: &Staged, name: CString, identity: Option<Identity>) {
        let mut known = staged.known();
        if staged.container.is_some() {
            // Empty until now: a save looks how names are numbered once, after its name was given.
            known.second = Some(Second {
                name,
                identity,
                since: Some(Seen {
                    drive: self.drive(),
                    mark: None,
                    _held: None,
                }),
            });
            return;
        }
        let holder = staged.holder.as_parent();
        let mut seconds = Known::made_on(self.folder.drive());
        seconds.first = Some(Seen {
            drive: self.drive(),
            mark: Mark::at(holder.dir(), &name).ok(),
            _held: open_at(holder.dir(), &name, LOOK).ok(),
        });
        // A save looks how names are numbered once its own name was given.
        seconds.given = true;
        seconds.apart.clone_from(&known.apart);
        seconds.apart.push(name.clone());
        drop(known);
        crate::files::note(self.left(&Staged {
            holder,
            container: None,
            name,
            identity,
            known: Arc::new(Mutex::new(seconds)),
        }));
    }

    /// Removes the private folder, where the save has one, once a name was given
    /// ([`Left::finish`]).
    pub(crate) fn finish(&self, staged: &Staged) -> io::Result<()> {
        self.left(staged).finish()
    }

    /// Removes what was staged, which may hold what was written, and its private folder, as its
    /// record does ([`Left::remove`]); an error where either may stay.
    pub(crate) fn remove(&self, staged: &Staged) -> io::Result<()> {
        self.left(staged).remove()
    }

    /// What was staged, for a cleanup after the save, holding the place and the private folder
    /// with it.
    pub(crate) fn left(&self, staged: &Staged) -> Left {
        Left {
            place: self.as_parent(),
            holder: staged.holder.as_parent(),
            container: staged.container.clone(),
            name: staged.name.clone(),
            identity: staged.identity,
            known: Arc::clone(&staged.known),
            path: self.path_of(staged),
        }
    }
}

impl Staged {
    fn known(&self) -> MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The name `name` that the save is to give it, which from now on tells nothing of the one
    /// staged.
    fn to_be(&self, name: &OsStr) -> io::Result<CString> {
        let name = c_name(name)?;
        self.known().apart.push(name.clone());
        Ok(name)
    }
}

/// The record of what was staged as `staged`, where that alone tells it: before the save gives it
/// a name, `held` shows something else or nothing, as where someone put another folder at the
/// staged name. Else `None`: `held` tells it.
fn record_kept(staged: &Staged, held: &File) -> Option<Identity> {
    let now = shown(held).ok();
    staged.identity.filter(|made| Some(*made) != now)
}

/// What `held` shows itself to be now.
fn shown(held: &File) -> io::Result<Identity> {
    held.metadata().map(|now| identity_of(&now))
}

/// A hard link `to` in `to_dir` to the file `from` in `from_dir`, refused where `to` is taken.
fn link_new(from_dir: libc::c_int, from: &CStr, to_dir: libc::c_int, to: &CStr) -> io::Result<()> {
    #[cfg(test)]
    if MOUNT.get().plain_renames {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    #[cfg(test)]
    if MOUNT.get().own_numbers {
        let mut linked = open_at(from_dir, from, libc::O_RDONLY)?;
        io::copy(&mut linked, &mut open_at(to_dir, to, NEW_FILE)?)?;
        let second = to.to_bytes().starts_with(b".staging-");
        return match MOUNT.get().link_unanswered.is_some() && second {
            true => Err(broken()),
            false => Ok(()),
        };
    }
    // SAFETY: C strings that live for the call; flags 0 follow no link.
    if unsafe { libc::linkat(from_dir, from.as_ptr(), to_dir, to.as_ptr(), 0) } == 0 {
        #[cfg(test)]
        if MOUNT.get().link_unanswered.is_some() {
            return Err(broken());
        }
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::super::mount::{BEFORE_FLUSH, Mount, Put, REFUSES_AFTER, REMOVALS, on_this_drive};
    use super::super::removal::unanswered;
    use super::*;
    use crate::saves::{NO_NAMES, names_in};
    use crate::there::is_there;

    fn scratch(name: &str) -> PathBuf {
        crate::fixture_root(&format!("place-{name}"))
    }

    /// Where a test asks for it, does what another program may at that moment: moves what `name`
    /// in the folder `dir` leads to away, to `moved`, and puts its own there, a file that holds
    /// something or an empty folder.
    pub(super) fn swap_where_asked(dir: libc::c_int, name: &CStr, folder: bool) {
        use std::io::Write;
        if !MOUNT.get().swapped {
            return;
        }
        // Beside it, also where `name` is a path.
        let name = OsStr::from_bytes(name.to_bytes());
        let moved = c_path(&Path::new(name).with_file_name("moved")).unwrap();
        let name = c_name(name).unwrap();
        // SAFETY: C strings that live for the call.
        let done = unsafe { libc::renameat(dir, name.as_ptr(), dir, moved.as_ptr()) };
        assert_eq!(done, 0, "{}", io::Error::last_os_error());
        renumber_where_asked(dir, &moved);
        if folder {
            // SAFETY: as above.
            assert_eq!(unsafe { libc::mkdirat(dir, name.as_ptr(), 0o700) }, 0);
        } else {
            let mut theirs = open_at(dir, &name, NEW_FILE).unwrap();
            theirs.write_all(b"theirs").unwrap();
        }
        renumber_where_asked(dir, &name);
    }

    /// Where a test asks for it, does what another program may at the moment a folder is made: puts
    /// its own at the folder's name.
    pub(super) fn put_where_asked(dir: libc::c_int, name: &CStr) {
        let Some(put) = MOUNT.get().put else { return };
        // SAFETY: C strings that live for the call.
        unsafe {
            assert_eq!(libc::unlinkat(dir, name.as_ptr(), libc::AT_REMOVEDIR), 0);
            match put {
                // By the path whole, as Android has no such call relative to a folder.
                Put::Pipe => assert_eq!(libc::mkfifo(name.as_ptr(), 0o600), 0),
                Put::Filled => assert_eq!(libc::mkdirat(dir, name.as_ptr(), 0o700), 0),
                Put::Nothing => {}
            }
        }
        if put == Put::Filled {
            let theirs = open_at(dir, name, FOLDER).unwrap();
            open_at(theirs.as_raw_fd(), c"theirs", NEW_FILE).unwrap();
        }
    }

    thread_local! {
        /// Whether what was refused was still held as its name was looked at again; told where a
        /// test sets it.
        static HELD: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    }

    /// Where a test asks for it, tells whether a descriptor leads to what `name` leads to.
    pub(super) fn tell_if_held(dir: libc::c_int, name: &CStr) {
        if HELD.get().is_some() {
            let refused = identity_at(dir, name).unwrap();
            let open = crate::os::listed_descriptors().unwrap();
            HELD.set(Some(
                open.into_iter().any(|number| leads_to(number, refused)),
            ));
        }
    }

    /// Where a test asks for it, keeps `name` in the folder `dir` under another name rather than
    /// have it removed, where a descriptor of this process still leads to it. `false` says that the
    /// file is closed. A mode that refuses this refuses the removal; whatever else keeps it from
    /// telling or from doing so ends the test.
    pub(in super::super) fn kept_while_open(dir: libc::c_int, name: &CStr) -> io::Result<bool> {
        if !MOUNT.get().keeps_open {
            return Ok(false);
        }
        REMOVALS.set(REMOVALS.get() + 1);
        let removed = identity_at(dir, name).unwrap();
        let open = crate::os::listed_descriptors().unwrap();
        if !open.into_iter().any(|number| leads_to(number, removed)) {
            return Ok(false);
        }
        let kept = if MOUNT.get().unknown_driver {
            Mount::UNKNOWN_KEPT
        } else {
            Mount::KEPT
        };
        if name == kept {
            return Ok(true);
        }
        // A rename to another name of the same file would leave both.
        // SAFETY: C strings that live for the calls.
        let renamed = unsafe {
            (libc::unlinkat(dir, kept.as_ptr(), 0) == 0 || identity_at(dir, kept).is_err())
                && libc::renameat(dir, name.as_ptr(), dir, kept.as_ptr()) == 0
        };
        if !renamed {
            let refused = io::Error::last_os_error();
            assert_eq!(refused.raw_os_error(), Some(libc::EACCES), "{refused}");
            return Err(refused);
        }
        Ok(true)
    }

    /// Whether the descriptor `number` leads to the file `sought`; one closed since it was listed,
    /// as the listing's own and those of other tests, leads nowhere, nor does one of a file that is
    /// gone, on a file system that goes by paths.
    fn leads_to(number: libc::c_int, sought: Identity) -> bool {
        let mut found = std::mem::MaybeUninit::<wide::stat>::uninit();
        // SAFETY: the call fills the struct where it succeeds.
        if unsafe { wide::fstat(number, found.as_mut_ptr()) } != 0 {
            let error = io::Error::last_os_error();
            let gone = [Some(libc::EBADF), Some(libc::ENOENT)];
            assert!(gone.contains(&error.raw_os_error()), "{number}: {error}");
            return false;
        }
        // SAFETY: filled by the call that just succeeded.
        identity_in(&unsafe { found.assume_init() }) == sought
    }

    /// In a process of its own, as a number past 1023 takes a higher limit than most have.
    #[test]
    fn a_file_counts_as_open_whatever_its_number() {
        crate::os::alone(
            module_path!(),
            "a_file_is_kept_while_a_descriptor_leads_to_it",
        );
    }

    /// The stand-in for a file system that keeps an open file does so while a descriptor of any
    /// number leads to the file, and leaves a closed one to be removed. Where it cannot keep an
    /// open one, the test that asked for it ends: the removal would show the file closed.
    #[test]
    #[ignore = "run in a process of its own by the check above"]
    fn a_file_is_kept_while_a_descriptor_leads_to_it() {
        if !crate::os::is_alone() {
            return;
        }
        let folder = scratch("kept-open");
        let (path, other) = (folder.join("file"), folder.join(".nfs-kept"));
        let dir = File::open(&folder).unwrap();
        let kept = || kept_while_open(dir.as_raw_fd(), c"file").unwrap();
        let file = File::create(&path).unwrap();
        assert!(!kept(), "no test asked for it");
        MOUNT.set(Mount {
            keeps_open: true,
            ..Mount::default()
        });
        assert!(kept());
        assert_eq!(names_in(&folder), [".nfs-kept"]);
        std::fs::rename(&other, &path).unwrap();
        // SAFETY: the calls read and write the one struct.
        let most = unsafe {
            let mut limit: libc::rlimit = std::mem::zeroed();
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
            limit.rlim_cur = limit.rlim_max.min(2048);
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
            limit.rlim_cur
        };
        if most > 1024 {
            // SAFETY: fcntl takes a descriptor held here and an integer.
            let high = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 1024) };
            assert!(high >= 1024, "{}", io::Error::last_os_error());
            // SAFETY: the copy just made, owned by nothing else.
            let high = unsafe { File::from_raw_fd(high) };
            drop(file);
            assert!(kept(), "open as number {}", high.as_raw_fd());
            std::fs::rename(&other, &path).unwrap();
        } else {
            drop(file);
            crate::os::not_checked(&format!(
                "a file open under a number past 1023: no more than {most} may be open"
            ));
        }
        assert!(!kept(), "closed by now");
        assert_eq!(names_in(&folder), ["file"]);
        // A folder at the other name takes no file in its place.
        std::fs::create_dir(&other).unwrap();
        let held = File::open(&path).unwrap();
        let said = crate::panics::panic_of(kept).expect("an open file left to be removed");
        let refused = if cfg!(target_vendor = "apple") {
            libc::EPERM
        } else {
            libc::EISDIR
        };
        let refused = io::Error::from_raw_os_error(refused).to_string();
        assert!(said.contains(&refused), "{said}");
        drop(held);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// What another program puts at the name of a new folder, before the first look at it, is not
    /// taken for the folder, nor waited at: a named pipe and a private folder that holds something
    /// are refused, and stay.
    #[test]
    fn what_takes_the_name_of_a_new_folder_at_once_is_refused_and_stays() {
        use std::os::unix::fs::FileTypeExt;
        let folder = scratch("put");
        let pipes = crate::os::pipe_at(&folder.join("tried"), "a pipe put at a new folder's name");
        let put = [
            ("pipe", Put::Pipe, io::ErrorKind::NotADirectory),
            // Taken for the folder made, which stays then, as far as the call can tell.
            ("filled", Put::Filled, io::ErrorKind::PermissionDenied),
        ];
        for (name, put, kind) in put {
            if put == Put::Pipe && !pipes {
                continue;
            }
            let (at, within) = (folder.join(name), folder.join(format!("{name}-within")));
            let (tell, told) = std::sync::mpsc::channel();
            let (path, step) = (at.clone(), c_path(&within).unwrap());
            // In a thread of its own, as a call that waits at the pipe would never end.
            std::thread::spawn(move || {
                MOUNT.set(Mount {
                    put: Some(put),
                    ..Mount::default()
                });
                let made = crate::files::new_private_folder(&path);
                let step = new_folder_at(libc::AT_FDCWD, &step, false).map(drop);
                let _ = tell.send((made, step));
            });
            let (made, step) = told
                .recv_timeout(std::time::Duration::from_secs(20))
                .expect("it waits at the pipe");
            assert_eq!(made.map_err(|error| error.kind()), Err(kind));
            let refused = step.unwrap_err();
            assert_eq!(refused.kind(), kind);
            assert_eq!(tells_that_it_stays(&refused), put == Put::Filled);
            for at in [at, within] {
                if put == Put::Pipe {
                    assert!(std::fs::metadata(&at).unwrap().file_type().is_fifo());
                } else {
                    assert!(is_there(at.join("theirs")));
                }
            }
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A new folder that is refused is held until its name was looked at again, on every volume:
    /// one that numbers anew what nothing holds would else show another folder there, and the one
    /// that stays would be told to no one.
    #[test]
    fn a_new_folder_refused_is_held_until_its_name_was_looked_at() {
        let folder = scratch("refused-held");
        let held = File::open(&folder).unwrap();
        for open in [false, true] {
            MOUNT.set(Mount {
                put: Some(Put::Filled),
                ..Mount::default()
            });
            HELD.set(Some(false));
            let made = new_folder_at(held.as_raw_fd(), c"made", open);
            MOUNT.set(Mount::default());
            assert_eq!(HELD.take(), Some(true));
            let refused = made.expect_err("a folder that holds something is taken for a new one");
            assert!(tells_that_it_stays(&refused), "{refused:?}");
            std::fs::remove_dir_all(folder.join("made")).unwrap();
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    fn tells_that_it_stays(refused: &io::Error) -> bool {
        refused
            .get_ref()
            .is_some_and(|inner| inner.is::<LeftAtName>())
    }

    /// What someone removed as soon as it was made is refused, and not told as something that
    /// stays, but where the drive it was made on no longer says so.
    #[test]
    fn what_another_removed_at_once_is_told_to_stay_only_where_the_drive_is_silent() {
        let folder = scratch("removed-at-once");
        let held = File::open(&folder).unwrap();
        let by_path = c_path(&folder.join("made")).unwrap();
        for (dir, name) in [
            (held.as_raw_fd(), c"made"),
            (libc::AT_FDCWD, by_path.as_c_str()),
        ] {
            for (unwritten, unread) in [(false, false), (true, false), (false, true)] {
                MOUNT.set(Mount {
                    put: Some(Put::Nothing),
                    unwritten,
                    unread,
                    ..Mount::default()
                });
                let made = new_folder_at(dir, name, false);
                MOUNT.set(Mount::default());
                let refused = made.expect_err("a folder that is not there is taken for a new one");
                assert_eq!(refused.kind(), io::ErrorKind::NotFound);
                assert_eq!(tells_that_it_stays(&refused), unwritten || unread);
            }
        }
        // Nor where it refuses that to another right then; what it refused before says nothing.
        let another_asks = |folder: &Path, refuses: bool| {
            let asked = folder.to_owned();
            let asks = on_this_drive(move || {
                REFUSES_AFTER.set(refuses.then_some(0));
                Parent::at(&asked).unwrap().watched().confirmed().is_err()
            });
            assert_eq!(std::thread::spawn(asks).join().unwrap(), refuses);
        };
        another_asks(&folder, true);
        for refuses in [false, true] {
            let asked = folder.clone();
            BEFORE_FLUSH.set(Some(Box::new(move |_| another_asks(&asked, refuses))));
            for (dir, name) in [
                (held.as_raw_fd(), c"made"),
                (libc::AT_FDCWD, by_path.as_c_str()),
            ] {
                MOUNT.set(Mount {
                    put: Some(Put::Nothing),
                    ..Mount::default()
                });
                let made = new_folder_at(dir, name, false);
                MOUNT.set(Mount::default());
                assert_eq!(tells_that_it_stays(&made.unwrap_err()), refuses);
            }
        }
        BEFORE_FLUSH.set(None);
        assert_eq!(names_in(&folder), NO_NAMES);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// What a call made and then refused is taken away again only while its name still leads to it:
    /// what another program put there meanwhile stays, by whichever call and in both ways, through
    /// a folder held and by a path.
    #[test]
    fn a_refusal_takes_back_what_was_made_and_nothing_else() {
        use crate::SaveOptions;
        use crate::files::{new_private_file, new_private_folder};
        let folder = scratch("taken-back");
        let name = folder.join("made");
        let calls: [(bool, &dyn Fn() -> io::Result<()>); 4] = [
            (false, &|| new_private_file(&name).map(drop)),
            (false, &|| SaveOptions::new().reserve_file(&name).map(drop)),
            (true, &|| new_private_folder(&name)),
            (true, &|| {
                let (place, name) = Place::of(&name, Allowed::default())?;
                place.make_folder(&name).map(drop)
            }),
        ];
        for (at, (is_folder, call)) in calls.iter().enumerate() {
            for swapped in [false, true] {
                // Each file gets rights for everyone, which every one of the calls refuses.
                MOUNT.set(Mount {
                    without_modes: true,
                    swapped,
                    ..Mount::default()
                });
                let refused = call();
                MOUNT.set(Mount::default());
                let kind = refused.map_err(|error| error.kind());
                assert_eq!(kind, Err(io::ErrorKind::PermissionDenied), "call {at}");
                let moved = folder.join("moved");
                assert_eq!(
                    (is_there(&name), is_there(&moved)),
                    (swapped, swapped),
                    "{at}"
                );
                if !swapped {
                    continue;
                }
                if *is_folder {
                    std::fs::remove_dir(&name).unwrap();
                    std::fs::remove_dir(&moved).unwrap();
                } else {
                    assert_eq!(std::fs::read(&name).unwrap(), b"theirs", "call {at}");
                    std::fs::remove_file(&name).unwrap();
                    std::fs::remove_file(&moved).unwrap();
                }
            }
        }
        assert_eq!(names_in(&folder), NO_NAMES);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// Folders made before one that cannot be are removed again, but for one that another program
    /// put at the name of one of them.
    #[test]
    fn folders_made_before_a_failure_are_removed_and_no_others() {
        let folder = scratch("folders-back");
        let (first, moved) = (folder.join("first"), folder.join("moved"));
        for swapped in [false, true] {
            MOUNT.set(Mount {
                swapped,
                ..Mount::default()
            });
            let made = crate::SaveOptions::new().make_folders(&first.join("n".repeat(300)));
            MOUNT.set(Mount::default());
            assert_eq!(made.unwrap_err().kind(), io::ErrorKind::InvalidFilename);
            assert_eq!((is_there(&first), is_there(&moved)), (swapped, swapped));
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// Where what a save was to stage has a name the file system does not take, and the private
    /// folder could not go at once, the record of it lets a later cleanup remove the folder: also
    /// after a drive refused a removal once, as nothing was made there that it could hold.
    #[test]
    fn a_private_folder_left_for_a_name_too_long_goes_later() {
        use std::os::unix::fs::PermissionsExt;
        let folder = scratch("long-name");
        let long = "n".repeat(300);
        let (place, name) = Place::of(&folder.join(long), Allowed::default()).unwrap();
        MOUNT.set(Mount {
            unwritten: true,
            ..Mount::default()
        });
        let failed = place.stage(OsStr::new(".staging"), &name, |dir, name| {
            new_file_at(dir, name, false)
        });
        MOUNT.set(Mount::default());
        let failed = failed.map(drop).unwrap_err().to_string();
        let too_long = io::Error::from_raw_os_error(libc::ENAMETOOLONG).to_string();
        assert!(failed.starts_with(&too_long), "{failed}");
        let left = place.path().join(".staging");
        let record = crate::files::noted(&left).expect("no record");
        record.remove().unwrap();
        assert!(!is_there(&left));
        if crate::os::modes_refuse("a private folder that goes later") {
            let mode = |mode| {
                std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
            };
            let failed = place.stage(OsStr::new(".staging"), &name, |dir, name| {
                mode(0o500);
                new_file_at(dir, name, false)
            });
            let failed = failed.map(drop).unwrap_err();
            assert_eq!(failed.kind(), io::ErrorKind::InvalidFilename);
            assert!(failed.to_string().contains(&*left.to_string_lossy()));
            let record = crate::files::noted(&left).expect("no record");
            // Still refused, and the record stays good.
            let again = record.remove().unwrap_err();
            assert_eq!(again.kind(), io::ErrorKind::PermissionDenied);
            assert!(left.is_dir());
            mode(0o700);
            // Moved away, it is no longer this save's to remove, and another one at its name stays;
            // back at its name it goes.
            let away = folder.join("away");
            std::fs::rename(&left, &away).unwrap();
            record.remove().unwrap();
            std::fs::create_dir(&left).unwrap();
            assert!(is_moved(&record.remove().unwrap_err()));
            std::fs::remove_dir(&left).unwrap();
            std::fs::rename(&away, &left).unwrap();
            record.remove().unwrap();
            assert!(!is_there(&left));
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// So it is with every other error by which a file system says that it takes no such name, in a
    /// look at it too: the save gives the plain error and leaves nothing. What someone else put
    /// into the private folder meanwhile stays there, and the folder is named until it goes.
    #[test]
    fn a_name_that_the_file_system_refuses_leaves_nothing() {
        let folder = std::fs::canonicalize(scratch("refused-name")).unwrap();
        let name = OsStr::from_bytes(b"n\xff");
        let (place, _) = Place::of(&folder.join("saved"), Allowed::default()).unwrap();
        for code in [libc::EINVAL, libc::EILSEQ] {
            MOUNT.set(Mount {
                refuses_name: Some(code),
                ..Mount::default()
            });
            for of_folder in [false, true] {
                let make = |dir, name: &CStr| {
                    if of_folder {
                        new_folder_at(dir, name, false)
                    } else {
                        new_file_at(dir, name, false)
                    }
                };
                let container = OsStr::new(".staging");
                let failed = place.stage(container, name, make).map(drop).unwrap_err();
                assert_eq!(failed.raw_os_error(), Some(code), "{failed}");
                assert_eq!(names_in(&folder), NO_NAMES);
                let theirs = folder.join(".staging").join("theirs");
                let failed = place.stage(container, name, |dir, name| {
                    std::fs::write(&theirs, b"theirs").unwrap();
                    make(dir, name)
                });
                let failed = failed.map(drop).unwrap_err().to_string();
                let left = folder.join(".staging");
                assert!(failed.contains(&*left.to_string_lossy()), "{failed}");
                let record = crate::files::noted(&left).expect("no record");
                for _ in 0..2 {
                    let stays = record.remove().unwrap_err().kind();
                    assert_eq!(
                        stays,
                        io::ErrorKind::DirectoryNotEmpty,
                        "{code}, {of_folder}"
                    );
                    assert_eq!(std::fs::read(&theirs).unwrap(), b"theirs");
                }
                std::fs::remove_file(&theirs).unwrap();
                record.remove().unwrap();
                assert!(!is_there(&left));
            }
        }
        MOUNT.set(Mount::default());
        std::fs::remove_dir(folder).unwrap();
    }

    /// Where the file system keeps the removed copy under another name, as while a program has it
    /// open, each cleanup says that it stays, also beside what someone else put there. Once it is
    /// closed the private folder goes, or stays with theirs, and is named until that goes too.
    #[test]
    fn a_removed_copy_that_is_open_still_is_named_until_it_is_closed() {
        for theirs in [false, true] {
            for of_folder in [false, true] {
                let folder = std::fs::canonicalize(scratch("open-still")).unwrap();
                let (place, name) = Place::of(&folder.join("saved"), Allowed::default()).unwrap();
                let private = folder.join(".staging");
                let container = OsStr::new(".staging");
                let (staged, kept) = if of_folder {
                    let staged = place.new_folder(container, &name).unwrap();
                    (staged, private.join("saved").join(".nfs-kept"))
                } else {
                    let (_, staged) = place.new_file(container, &name).unwrap();
                    (staged, private.join(".nfs-kept"))
                };
                let copy = if of_folder {
                    private.join("saved").join("copy")
                } else {
                    private.join("saved")
                };
                std::fs::write(&copy, b"public").unwrap();
                if theirs {
                    std::fs::write(private.join("theirs"), b"theirs").unwrap();
                }
                let open = File::open(&copy).unwrap();
                let record = place.left(&staged);
                MOUNT.set(Mount {
                    keeps_open: true,
                    ..Mount::default()
                });
                for call in 1..4 {
                    let removed = record.remove();
                    let case = format!("theirs: {theirs}, {of_folder}, call {call}: {removed:?}");
                    assert!(removed.is_err(), "{case}");
                    assert!(is_there(&kept), "{case}");
                }
                MOUNT.set(Mount::default());
                // As the file system does once the last one closes it.
                drop(open);
                std::fs::remove_file(&kept).unwrap();
                if theirs {
                    let stays = record.remove().unwrap_err().kind();
                    assert_eq!(stays, io::ErrorKind::DirectoryNotEmpty);
                    std::fs::remove_file(private.join("theirs")).unwrap();
                }
                record.remove().unwrap();
                assert!(!is_there(&private));
                std::fs::remove_dir_all(&folder).unwrap();
            }
        }
    }

    /// A name error after creation does not excuse the cleanup of a file already made.
    #[test]
    fn a_name_error_after_creation_still_requires_removing_the_file() {
        let folder = scratch("name-after-creation");
        let (place, name) = Place::of(&folder.join("saved"), Allowed::default()).unwrap();
        let result = place.stage(OsStr::new(".staging"), &name, |dir, name| {
            drop(new_file_at(dir, name, false).unwrap());
            let error = io::Error::from_raw_os_error(libc::ENAMETOOLONG);
            Err::<((), _), _>(LeftAtName::by(error, false))
        });
        let error = result.map(drop).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENAMETOOLONG));
        assert_eq!(names_in(&folder), NO_NAMES);
        std::fs::remove_dir(folder).unwrap();
    }

    /// What is staged and refused, where a look in the private folder finds it no more and the
    /// drive did not confirm that, stays recorded, though the drive takes every flush after that.
    #[test]
    fn what_was_staged_and_not_confirmed_stays_recorded() {
        let folder = std::fs::canonicalize(scratch("staged-unconfirmed")).unwrap();
        let (place, name) = Place::of(&folder.join("saved"), Allowed::default()).unwrap();
        let staged = place.stage(OsStr::new(".staging"), &name, |dir, name| {
            MOUNT.set(Mount {
                put: Some(Put::Nothing),
                ..Mount::default()
            });
            REFUSES_AFTER.set(Some(0));
            let made = new_folder_at(dir, name, false);
            MOUNT.set(Mount::default());
            assert_eq!(REFUSES_AFTER.take(), None);
            made
        });
        let failed = staged.map(drop).unwrap_err().to_string();
        let left = place.path().join(".staging");
        assert!(failed.contains(&*left.to_string_lossy()), "{failed}");
        let record = crate::files::noted(&left).expect("no record");
        for _ in 0..2 {
            assert_eq!(
                record.remove().unwrap_err().to_string(),
                unanswered().to_string()
            );
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A drive that no one could ask, as no descriptor was left, refused nothing: what a save made,
    /// and someone removed before its first look, is gone once the next cleanup asks.
    #[test]
    fn what_no_descriptor_was_left_to_ask_about_is_gone_once_one_is() {
        crate::os::alone(module_path!(), "what_no_descriptor_was_left_to_ask_about");
    }

    #[test]
    #[ignore = "run in a process of its own by the check above"]
    fn what_no_descriptor_was_left_to_ask_about() {
        let folder = std::fs::canonicalize(scratch("starved")).unwrap();
        let (place, name) = Place::of(&folder.join("saved"), Allowed::default()).unwrap();
        let removed_at_once = |dir, name: &CStr| {
            MOUNT.set(Mount {
                put: Some(Put::Nothing),
                ..Mount::default()
            });
            let made = crate::os::with_no_descriptor_left(|| new_folder_at(dir, name, false));
            MOUNT.set(Mount::default());
            made
        };
        let container = OsStr::new(".staging");
        let left = place.path().join(container);
        // The private folder itself, and what is staged in one that stays until the cleanup.
        let own = removed_at_once(place.dir(), &c_name(container).unwrap());
        let own = place.told(own.map(drop).unwrap_err(), &c_name(container).unwrap());
        let staged = place.stage(container, &name, removed_at_once);
        let starved = io::Error::from_raw_os_error(libc::EMFILE).to_string();
        for failed in [own, staged.map(drop).unwrap_err()] {
            assert!(failed.to_string().starts_with(&starved), "{failed}");
        }
        assert_eq!(crate::remove_left(), Vec::<PathBuf>::new());
        assert!(!is_there(&left));
        std::fs::remove_dir(&folder).unwrap();
    }

    /// An earlier cleanup confirmed both names, but the private folder had to stay. Each
    /// reappearing name needs a fresh confirmation, independent of the other one's.
    #[test]
    fn a_name_that_returns_needs_a_new_confirmation() {
        use std::os::unix::fs::PermissionsExt;
        if !crate::os::modes_refuse("an unconfirmed second removal") {
            return;
        }
        let folder = std::fs::canonicalize(scratch("confirmed-twice")).unwrap();
        let (place, name) = Place::of(&folder.join("saved"), Allowed::default()).unwrap();
        let (_, staged) = place.new_file(OsStr::new(".staging"), &name).unwrap();
        let private = folder.join(".staging");
        let first = private.join("saved");
        let second = private.join("second");
        std::fs::write(&second, b"public").unwrap();
        place.keep_second(&staged, c"second".to_owned(), None);
        // As on a volume where only the name identifies the object.
        let record = Left {
            identity: None,
            ..place.left(&staged)
        };
        let mode = |bits| {
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(bits)).unwrap();
        };
        mode(0o500);
        let refused = record.remove().unwrap_err();
        mode(0o700);
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(names_in(&private), NO_NAMES);

        // The second time the first name is in doubt already, which is told before the refusal.
        let refusal = io::Error::from_raw_os_error(libc::EIO);
        for (path, told) in [(&first, refusal), (&second, unanswered())] {
            std::fs::write(path, b"again").unwrap();
            REFUSES_AFTER.set(Some(0));
            let refused = record.remove().unwrap_err();
            assert_eq!(REFUSES_AFTER.take(), None);
            assert_eq!(refused.to_string(), told.to_string());
            assert_eq!(names_in(&private), NO_NAMES);
            let error = record.remove().unwrap_err();
            assert_eq!(error.to_string(), unanswered().to_string());
            assert!(private.is_dir());
        }
        // The names can return on different calls. Each successful removal counts for its
        // own name, even while the other remains unconfirmed.
        std::fs::write(&first, b"first").unwrap();
        let error = record.remove().unwrap_err();
        assert_eq!(error.to_string(), unanswered().to_string());
        assert!(!is_there(&first));
        std::fs::write(&second, b"second").unwrap();
        record.remove().unwrap();
        assert!(!is_there(&private));
        std::fs::remove_dir(folder).unwrap();
    }

    /// Once it is found again and removed, only its private folder is left to go, though that may
    /// be refused as well.
    #[test]
    fn a_private_folder_emptied_after_a_refusal_goes_later() {
        use std::os::unix::fs::PermissionsExt;
        if !crate::os::modes_refuse("a private folder emptied after a refusal") {
            return;
        }
        let folder = std::fs::canonicalize(scratch("emptied")).unwrap();
        let mode = |mode| {
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let (place, name) = Place::of(&folder.join("saved"), Allowed::default()).unwrap();
        let staged = place.new_folder(OsStr::new(".staging"), &name).unwrap();
        let record = place.left(&staged);
        REFUSES_AFTER.set(Some(0));
        assert_eq!(record.remove().unwrap_err().raw_os_error(), Some(libc::EIO));
        let gone = record.remove().unwrap_err().to_string();
        assert_eq!(gone, unanswered().to_string());
        // As the drive put back shows it: what its number tells is another's here.
        std::fs::create_dir(folder.join(".staging").join("saved")).unwrap();
        let record = Left {
            identity: None,
            ..record
        };
        mode(0o500);
        let refused = record.remove().unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(names_in(&folder.join(".staging")), NO_NAMES);
        mode(0o700);
        record.remove().unwrap();
        std::fs::remove_dir(&folder).unwrap();
    }

    /// So does what is staged where the drive did not confirm that a reservation beside it went:
    /// what a look finds no more there is not gone for that, in a private folder or beside the
    /// name.
    #[test]
    fn what_is_staged_beside_a_reservation_not_confirmed_stays_recorded() {
        for (refuses, beside) in [(false, false), (true, false), (false, true), (true, true)] {
            let folder = std::fs::canonicalize(scratch("reservation-unconfirmed")).unwrap();
            let allowed = Allowed {
                beside,
                ..Allowed::default()
            };
            let (place, name) = Place::of(&folder.join("saved"), allowed).unwrap();
            let staged = place.new_folder(OsStr::new(".staging"), &name).unwrap();
            let record = place.left(&staged);
            MOUNT.set(Mount {
                put: Some(Put::Nothing),
                ..Mount::default()
            });
            REFUSES_AFTER.set(refuses.then_some(0));
            let to = c_name(&name).unwrap();
            let reserved = place.over_reservation(&staged, &to, true);
            MOUNT.set(Mount::default());
            assert_eq!(REFUSES_AFTER.take(), None);
            assert_eq!(tells_that_it_stays(&reserved.unwrap_err()), refuses);
            std::fs::remove_dir_all(folder.join(".staging")).unwrap();
            for _ in 0..2 {
                let removed = record.remove().map_err(|error| error.to_string());
                let expected = if refuses {
                    Err(unanswered().to_string())
                } else {
                    Ok(())
                };
                assert_eq!(removed, expected, "beside: {beside}");
            }
            std::fs::remove_dir(&folder).unwrap();
        }
    }

    /// Once one record of what was staged told that it is gone, so does another: what the drive
    /// refuses after that says nothing of it.
    #[test]
    fn what_one_record_told_as_gone_is_gone_for_every_other() {
        let folder = std::fs::canonicalize(scratch("gone-for-all")).unwrap();
        for beside in [false, true] {
            let allowed = Allowed {
                beside,
                ..Allowed::default()
            };
            let (place, name) = Place::of(&folder.join("saved"), allowed).unwrap();
            let staged = place.new_folder(OsStr::new(".staging"), &name).unwrap();
            let (one, other) = (place.left(&staged), place.left(&staged));
            one.remove().unwrap();
            REFUSES_AFTER.set(Some(0));
            assert!(place.folder.watched().confirmed().is_err());
            other.remove().unwrap();
        }
        std::fs::remove_dir(&folder).unwrap();
    }

    /// A drive tells once that it refused a removal, and what it told one of all that hold the
    /// folder counts for the others: what another save left there and no look finds is not gone.
    #[test]
    fn a_refusal_told_to_one_save_counts_for_what_another_left_in_the_folder() {
        for beside in [false, true] {
            for who in ["a cleanup", "a reserved file", "a granted folder"] {
                let folder = std::fs::canonicalize(scratch("refused-to-another")).unwrap();
                let allowed = Allowed {
                    beside,
                    ..Allowed::default()
                };
                let stays = |container: &str| {
                    let (place, name) = Place::of(&folder.join("saved"), allowed).unwrap();
                    let staged = place.new_folder(OsStr::new(container), &name).unwrap();
                    place.left(&staged)
                };
                let (one, other) = (stays(".staging-1"), stays(".staging-2"));
                let reserved = crate::SaveOptions::new()
                    .reserve_file(&folder.join("reserved"))
                    .unwrap();
                let granted = crate::WritableFolder::create(folder.join("granted")).unwrap();
                std::fs::remove_dir_all(folder.join(".staging-2")).unwrap();
                // The first flush of a private folder is of itself.
                REFUSES_AFTER.set(Some(usize::from(who == "a cleanup" && !beside)));
                let refused = match who {
                    "a cleanup" => one.remove(),
                    "a reserved file" => reserved.remove(),
                    _ => granted.remove(),
                };
                assert_eq!(REFUSES_AFTER.take(), None);
                assert_eq!(
                    refused.unwrap_err().raw_os_error(),
                    Some(libc::EIO),
                    "{who}"
                );
                for _ in 0..2 {
                    let removed = other.remove().map_err(|error| error.to_string());
                    let expected = Err(unanswered().to_string());
                    assert_eq!(removed, expected, "{who}, beside: {beside}");
                }
                drop((one, other));
                std::fs::remove_dir_all(&folder).unwrap();
            }
        }
    }

    /// So it does where every folder shows one number, as from a server that knows none, though
    /// another save there took all of its own away since.
    #[test]
    fn a_refusal_counts_though_another_folder_with_its_number_was_emptied() {
        crate::os::alone(module_path!(), "a_refusal_beside_folders_of_one_number");
    }

    #[test]
    #[ignore = "run in a process of its own by the check above"]
    fn a_refusal_beside_folders_of_one_number() {
        let folder = std::fs::canonicalize(scratch("one-number")).unwrap();
        MOUNT.set(Mount {
            one_number: true,
            ..Mount::default()
        });
        let (place, name) = Place::of(&folder.join("saved"), Allowed::default()).unwrap();
        let [one, other] = [".staging-1", ".staging-2"].map(|container| {
            let staged = place.new_folder(OsStr::new(container), &name).unwrap();
            place.left(&staged)
        });
        std::fs::remove_dir_all(folder.join(".staging-2")).unwrap();
        REFUSES_AFTER.set(Some(0));
        assert!(place.folder.watched().confirmed().is_err());
        one.remove().unwrap();
        let removed = other.remove().map_err(|error| error.to_string());
        assert_eq!(removed, Err(unanswered().to_string()));
        // It says nothing of what a save makes from then on: one that cannot make what it stages
        // leaves nothing.
        let made = place.stage(OsStr::new(".staging-3"), &name, |_, _| {
            Err::<((), _), _>(io::ErrorKind::StorageFull.into())
        });
        assert_eq!(made.err().unwrap().kind(), io::ErrorKind::StorageFull);
        assert_eq!(names_in(&folder), NO_NAMES);
        // Nor does what is made and removed there since say more of what was there before.
        let made = place.new_folder(OsStr::new(".staging-4"), &name).unwrap();
        place.left(&made).remove().unwrap();
        assert!(other.remove().is_err());
        MOUNT.set(Mount::default());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A second name is recorded only after a link was tried. Even a name error and an empty
    /// listing together cannot tell whether that link was made.
    #[test]
    fn a_failed_lookup_of_a_second_name_is_not_a_removal() {
        let folder = scratch("second-lookup");
        let (place, name) = Place::of(&folder.join("saved"), Allowed::default()).unwrap();
        let (_, staged) = place.new_file(OsStr::new(".staging"), &name).unwrap();
        let second = c_name(OsStr::new(&"n".repeat(300))).unwrap();
        place.keep_second(&staged, second, None);
        let record = place.left(&staged);
        let failed = record.remove().unwrap_err();
        assert_eq!(failed.raw_os_error(), Some(libc::ENAMETOOLONG));
        assert!(record.path().is_dir());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// The second name of a copy, which leads to what was saved too, is told to stay as the copy is
    /// where a look no longer finds it after a refusal, though the copy itself was found.
    #[test]
    fn a_second_name_not_found_after_a_refusal_is_told_to_stay() {
        for refuses in [false, true] {
            let folder = std::fs::canonicalize(scratch("second-unfound")).unwrap();
            let (place, name) = Place::of(&folder.join("saved"), Allowed::default()).unwrap();
            let staged = place.new_folder(OsStr::new(".staging"), &name).unwrap();
            let second = folder.join(".staging").join("second");
            std::fs::write(&second, b"").unwrap();
            let made = identity_at(staged.holder.dir(), c"second").unwrap();
            place.keep_second(&staged, c"second".to_owned(), Some(made));
            std::fs::remove_file(second).unwrap();
            REFUSES_AFTER.set(refuses.then_some(0));
            assert_eq!(staged.holder.watched().confirmed().is_err(), refuses);
            let removed = place.left(&staged).remove();
            assert_eq!(removed.is_err(), refuses, "{removed:?}");
            std::fs::remove_dir_all(&folder).unwrap();
        }
    }

    /// So it does where the drive tells it to another right after this one looked for it, before
    /// this one's own flush.
    #[test]
    fn a_refusal_told_to_another_just_before_the_flush_counts() {
        for refuses in [false, true] {
            let folder = std::fs::canonicalize(scratch("refused-between")).unwrap();
            let told_to_another = |of: &Path| {
                let (of, asked) = (Parent::at(of).unwrap(), of.to_owned());
                let happens = move |flushed: &File| {
                    if made_as_file(flushed) != made_as_file(of.as_file()) {
                        return;
                    }
                    let asked = asked.clone();
                    let another = std::thread::spawn(on_this_drive(move || {
                        REFUSES_AFTER.set(refuses.then_some(0));
                        Parent::at(&asked).unwrap().watched().confirmed().is_err()
                    }));
                    assert_eq!(another.join().unwrap(), refuses);
                };
                BEFORE_FLUSH.set(Some(Box::new(happens)));
            };
            let (place, name) = Place::of(&folder.join("saved"), Allowed::default()).unwrap();
            for all in [true, false] {
                let staged = place.new_folder(OsStr::new(".staging"), &name).unwrap();
                let (record, private) = (place.left(&staged), folder.join(".staging"));
                if all {
                    std::fs::remove_dir_all(&private).unwrap();
                    told_to_another(&folder);
                } else {
                    std::fs::remove_dir(private.join("saved")).unwrap();
                    told_to_another(&private);
                }
                let removed = record.remove();
                BEFORE_FLUSH.set(None);
                assert_eq!(removed.is_err(), refuses, "all: {all}, {removed:?}");
                let _ = std::fs::remove_dir(&private);
            }
            drop(place);
            let reserved = crate::SaveOptions::new()
                .reserve_file(&folder.join("reserved"))
                .unwrap();
            std::fs::remove_file(folder.join("reserved")).unwrap();
            told_to_another(&folder);
            let removed = reserved.remove();
            BEFORE_FLUSH.set(None);
            assert_eq!(removed.is_err(), refuses, "{removed:?}");
            let results = folder.join("results");
            let mut granted = crate::WritableFolder::create(&results).unwrap();
            let filled = granted.fill(|within| {
                within.new_file("made")?;
                std::fs::remove_file(results.join("made"))?;
                told_to_another(&results);
                Err::<(), _>(crate::saves::writer_fails())
            });
            BEFORE_FLUSH.set(None);
            let stays = matches!(filled, Err(crate::PublishError::LeftCopy { .. }));
            assert_eq!(stays, refuses, "{filled:?}");
            std::fs::remove_dir_all(&folder).unwrap();
        }
    }

    /// So does one told right after this one removed what it had made there: the drive may have lost
    /// that very removal.
    #[test]
    fn a_refusal_told_to_another_right_after_a_removal_counts() {
        for refuses in [false, true] {
            let folder = std::fs::canonicalize(scratch("refused-after")).unwrap();
            let told_to_another = |of: &Path| {
                let (numbers, asked) = (Parent::at(of).unwrap(), of.to_owned());
                let told = std::cell::Cell::new(false);
                let happens = move |flushed: &File| {
                    let of = numbers.as_file();
                    if told.get() || made_as_file(flushed) != made_as_file(of) {
                        return;
                    }
                    told.set(true);
                    let asked = asked.clone();
                    let another = std::thread::spawn(on_this_drive(move || {
                        REFUSES_AFTER.set(refuses.then_some(0));
                        Parent::at(&asked).unwrap().watched().confirmed().is_err()
                    }));
                    assert_eq!(another.join().unwrap(), refuses);
                };
                BEFORE_FLUSH.set(Some(Box::new(happens)));
            };
            let options = crate::SaveOptions::new();
            let mut lost = Vec::new();
            for what in ["the copy", "its folder", "beside the name"] {
                let allowed = Allowed {
                    beside: what == "beside the name",
                    ..Allowed::default()
                };
                let (place, name) = Place::of(&folder.join("saved"), allowed).unwrap();
                let (_, staged) = place.new_file(OsStr::new(".staging"), &name).unwrap();
                let private = folder.join(".staging");
                told_to_another(if what == "the copy" {
                    &private
                } else {
                    &folder
                });
                lost.push((what, place.left(&staged).remove().is_err()));
                BEFORE_FLUSH.set(None);
                let _ = std::fs::remove_dir(&private);
            }
            let reserved = options.reserve_file(&folder.join("reserved")).unwrap();
            told_to_another(&folder);
            lost.push(("a reserved file", reserved.remove().is_err()));
            let granted = crate::WritableFolder::create(folder.join("granted")).unwrap();
            told_to_another(&folder);
            lost.push(("a granted folder", granted.remove().is_err()));
            told_to_another(&folder);
            lost.push(("a trial's file", options.try_folder(&folder).is_err()));
            BEFORE_FLUSH.set(None);
            let left = crate::files::remove_left_in(&folder);
            assert_eq!(left.len(), usize::from(refuses), "{left:?}");
            let results = folder.join("results");
            let mut granted = crate::WritableFolder::create(&results).unwrap();
            told_to_another(&results);
            let filled = granted.fill(|within| {
                within.new_file("made")?;
                Err::<(), _>(crate::saves::writer_fails())
            });
            BEFORE_FLUSH.set(None);
            let stays = matches!(filled, Err(crate::PublishError::LeftCopy { .. }));
            lost.push(("what a writer made", stays));
            let wrong = lost.iter().filter(|(_, told)| *told != refuses);
            assert_eq!(wrong.count(), 0, "refuses: {refuses}, {lost:?}");
            std::fs::remove_dir_all(&folder).unwrap();
        }
    }

    /// Through a folder that this user may not list no drive can be asked: what is removed there is
    /// gone where the drive never refused anything, and named where it did, whatever it refused.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn what_goes_from_an_unlisted_folder_is_gone_only_from_a_drive_that_never_refused() {
        use std::os::unix::fs::PermissionsExt;
        if !crate::os::modes_refuse("a removal from a folder that this user may not list") {
            return;
        }
        let root = std::fs::canonicalize(scratch("unlisted")).unwrap();
        let (elsewhere, options) = (root.join("elsewhere"), crate::SaveOptions::new());
        std::fs::create_dir(&elsewhere).unwrap();
        // Once refused, for good.
        for refused in [false, true] {
            if refused {
                REFUSES_AFTER.set(Some(0));
                let asked = Parent::at(&elsewhere).unwrap();
                assert!(asked.watched().confirmed().is_err());
            }
            let folder = root.join("folder");
            std::fs::create_dir(&folder).unwrap();
            let mode = |mode| {
                let bits = std::fs::Permissions::from_mode(mode);
                std::fs::set_permissions(&folder, bits).unwrap();
            };
            let reserved = options.reserve_file(&folder.join("reserved")).unwrap();
            let granted = crate::WritableFolder::create(folder.join("granted")).unwrap();
            mode(0o300);
            let failed =
                options.publish_file(&folder.join("saved"), |_| Err(crate::saves::writer_fails()));
            let mut told = Vec::from([
                (
                    "a save",
                    matches!(failed, Err(crate::PublishError::LeftCopy { .. })),
                ),
                ("a trial", options.try_folder(&folder).is_err()),
                ("a reserved file", reserved.remove().is_err()),
                ("a granted folder", granted.remove().is_err()),
            ]);
            mode(0o700);
            assert_eq!(names_in(&folder), NO_NAMES);
            told.retain(|(_, stays)| *stays != refused);
            assert_eq!(told, [], "refused: {refused}");
            // Each is gone once the drive can be asked, as it refused nothing since.
            let noted = crate::files::noted_in(&folder);
            assert_eq!(noted.len(), usize::from(refused));
            assert!(noted.iter().all(|left| left.remove().is_ok()));
            drop(noted);
            assert_eq!(crate::files::remove_left_in(&folder), Vec::<PathBuf>::new());
            std::fs::remove_dir(&folder).unwrap();
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// macOS opens no folder that this user may not list: nothing is saved there, and a folder made
    /// there before stays, which its removal says.
    #[cfg(target_vendor = "apple")]
    #[test]
    fn a_folder_that_this_user_may_not_list_takes_no_save() {
        use std::os::unix::fs::PermissionsExt;
        if !crate::os::modes_refuse("a save into a folder that this user may not list") {
            return;
        }
        let folder = std::fs::canonicalize(scratch("unlisted")).unwrap();
        let options = crate::SaveOptions::new();
        let mode = |mode| {
            let bits = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(&folder, bits).unwrap();
        };
        let reserved = options.reserve_file(&folder.join("reserved")).unwrap();
        let granted = crate::WritableFolder::create(folder.join("granted")).unwrap();
        mode(0o300);
        let failed = options.publish_file(&folder.join("saved"), |_| panic!("a writer called"));
        let tried = options.try_folder(&folder);
        let (reserved, granted) = (reserved.remove(), granted.remove());
        mode(0o700);
        let refused = io::ErrorKind::PermissionDenied;
        for (what, answer) in [("a save", failed.map(drop)), ("a trial", tried.map(drop))] {
            let kind = match &answer {
                Err(crate::PublishError::Io(error)) => Some(error.kind()),
                _ => None,
            };
            assert_eq!(kind, Some(refused), "{what}: {answer:?}");
        }
        assert!(reserved.is_ok(), "{reserved:?}");
        assert_eq!(granted.map_err(|error| error.kind()), Err(refused));
        assert_eq!(names_in(&folder), ["granted"]);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A refusal counts for the whole volume, whichever folder it was told of: a program that
    /// serves a volume through one descriptor, as ntfs-3g does, is told once for all of it.
    #[test]
    fn a_refusal_told_of_one_folder_counts_for_every_other_on_the_volume() {
        let folder = std::fs::canonicalize(scratch("refused-elsewhere")).unwrap();
        let (into, elsewhere) = (folder.join("into"), folder.join("elsewhere"));
        for made in [&into, &elsewhere] {
            std::fs::create_dir(made).unwrap();
        }
        let refused_elsewhere = || {
            REFUSES_AFTER.set(Some(0));
            let asked = Parent::at(&elsewhere).unwrap();
            assert!(asked.watched().confirmed().is_err());
        };
        let (place, name) = Place::of(&into.join("saved"), Allowed::default()).unwrap();
        let staged = place.new_folder(OsStr::new(".staging"), &name).unwrap();
        let reserved = crate::SaveOptions::new()
            .reserve_file(&into.join("reserved"))
            .unwrap();
        let mut granted = crate::WritableFolder::create(into.join("granted")).unwrap();
        // What its writer made goes as the drive refuses something of another folder.
        let filled = granted.fill(|within| {
            within.new_file("made")?;
            std::fs::remove_file(within.path().join("made"))?;
            refused_elsewhere();
            Err::<(), _>(crate::saves::writer_fails())
        });
        assert!(matches!(filled, Err(crate::PublishError::LeftCopy { .. })));
        std::fs::remove_dir_all(into.join(".staging")).unwrap();
        std::fs::remove_file(into.join("reserved")).unwrap();
        std::fs::remove_dir(into.join("granted")).unwrap();
        refused_elsewhere();
        let told = [
            place.left(&staged).remove(),
            reserved.remove(),
            granted.remove(),
        ];
        let untold = unanswered().to_string();
        let told = told.map(|removed| removed.unwrap_err().to_string());
        assert_eq!(told, [&*untold, &*untold, &*untold]);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// Nor is a reserved file, a granted folder or what its writer made, where someone removed it
    /// before the drive refused that to a save in the same folder.
    #[test]
    fn what_someone_removed_before_a_refusal_told_to_a_save_is_not_said_to_be_gone() {
        for refuses in [false, true] {
            let folder = std::fs::canonicalize(scratch("refused-to-a-save")).unwrap();
            let options = crate::SaveOptions::new();
            let reserved = options.reserve_file(&folder.join("reserved")).unwrap();
            let granted = crate::WritableFolder::create(folder.join("granted")).unwrap();
            let refused_in = |folder: &Path| {
                let (place, _) = Place::of(&folder.join("saved"), Allowed::default()).unwrap();
                REFUSES_AFTER.set(refuses.then_some(0));
                assert_eq!(place.folder.watched().confirmed().is_err(), refuses);
                place
            };
            std::fs::remove_file(folder.join("reserved")).unwrap();
            std::fs::remove_dir(folder.join("granted")).unwrap();
            let held = refused_in(&folder);
            assert_eq!(reserved.remove().is_err(), refuses);
            let expected = if refuses {
                io::ErrorKind::Other
            } else {
                io::ErrorKind::NotFound
            };
            assert_eq!(granted.remove().unwrap_err().kind(), expected);
            drop(held);
            for (refused, inner) in [(false, false), (true, false), (false, true), (true, true)] {
                let results = folder.join("results");
                let mut granted = crate::WritableFolder::create(&results).unwrap();
                let mut held = None;
                let filled = granted.fill(|within| {
                    let made_in = inner.then(|| within.new_folder("inner")).transpose()?;
                    let within = made_in.as_ref().unwrap_or(within);
                    let results = within.path().to_owned();
                    if refused {
                        crate::os::refuse_what_is_made(true);
                        within.new_file("made").unwrap_err();
                        crate::os::refuse_what_is_made(false);
                    } else {
                        within.new_file("made")?;
                    }
                    std::fs::remove_file(results.join("made"))?;
                    held = Some(refused_in(&results));
                    Err::<(), _>(crate::saves::writer_fails())
                });
                let stays = matches!(filled, Err(crate::PublishError::LeftCopy { .. }));
                assert_eq!(stays, refuses, "{refused}, inner: {inner}, {filled:?}");
                std::fs::remove_dir(&results).unwrap();
            }
            std::fs::remove_dir(&folder).unwrap();
        }
    }

    /// A staged file whose removal is refused stays recorded, however often it is tried, and goes
    /// once it may: each time its folder is listed from the start.
    #[test]
    fn a_staged_file_that_cannot_go_yet_stays_recorded() {
        use std::os::unix::fs::PermissionsExt;
        let folder = scratch("refused-removal");
        if crate::os::modes_refuse("a staged file that cannot go yet") {
            let mode = |of: &Path, mode| {
                std::fs::set_permissions(of, std::fs::Permissions::from_mode(mode)).unwrap();
            };
            for with_another in [false, true] {
                let mut left = PathBuf::new();
                let saved = crate::publish_new_file(&folder.join("saved"), |_| {
                    left = std::fs::read_dir(&folder)?.next().unwrap()?.path();
                    if with_another {
                        std::fs::write(left.join("another"), b"theirs")?;
                    }
                    mode(&left, 0o500);
                    Err(io::ErrorKind::StorageFull.into())
                });
                assert!(
                    matches!(&saved, Err(crate::PublishError::LeftCopy { .. })),
                    "{saved:?}"
                );
                let record = crate::files::noted(&std::fs::canonicalize(&left).unwrap());
                let record = record.expect("no record");
                for _ in 0..3 {
                    let refused = record.remove().unwrap_err();
                    assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
                    assert!(is_there(left.join("saved")));
                }
                mode(&left, 0o700);
                if with_another {
                    let another = left.join("another");
                    let stays = record.remove().unwrap_err().kind();
                    assert_eq!(stays, io::ErrorKind::DirectoryNotEmpty);
                    assert!(!is_there(left.join("saved")));
                    assert_eq!(std::fs::read(&another).unwrap(), b"theirs");
                    std::fs::remove_file(another).unwrap();
                }
                record.remove().unwrap();
                assert!(!is_there(&left));
            }
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// What is staged lies in a private folder of the save, which only the user may change; a
    /// name given leads to it, and one that leads to something else is told as replaced.
    #[test]
    fn a_save_stages_in_a_private_folder_and_names_what_it_made() {
        use std::os::unix::fs::PermissionsExt;
        let folder = scratch("staged");
        let (place, name) = Place::of(&folder.join("export"), Allowed::default()).unwrap();
        let staged = place
            .new_folder(OsStr::new(".export.staged"), &name)
            .unwrap();
        let container = place.path_of(&staged);
        let mode = std::fs::metadata(&container).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert!(container.join("export").is_dir());
        assert!(matches!(
            place.give_folder(&staged, &name).unwrap(),
            Given::Renamed
        ));
        place.finish(&staged).unwrap();
        assert!(folder.join("export").is_dir() && !is_there(&container));
        // Something else at a name is told as replaced.
        let other = c_name(OsStr::new("export")).unwrap();
        let held = open_at(place.dir(), &other, FOLDER).unwrap();
        assert!(matches!(
            place.checked(&staged, Some((0, 0)), &held, &other, Given::Renamed),
            Given::Replaced
        ));
        drop(place);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A rename over a reservation that fails takes the reservation away again, and one whose
    /// name is taken changes nothing.
    #[test]
    fn a_failed_rename_leaves_no_reservation() {
        let folder = scratch("reservation");
        let allowed = Allowed {
            reserved_name: true,
            ..Allowed::default()
        };
        for of_folder in [false, true] {
            let (place, name) = Place::of(&folder.join("saved"), allowed).unwrap();
            let staged = if of_folder {
                place.new_folder(OsStr::new(".staged"), &name).unwrap()
            } else {
                place.new_file(OsStr::new(".staged"), &name).unwrap().1
            };
            // What was staged goes, so that the rename has nothing to name.
            let gone = folder.join(".staged").join("saved");
            std::fs::remove_file(&gone)
                .or_else(|_| std::fs::remove_dir(&gone))
                .unwrap();
            let failed = place.over_reservation(&staged, c"saved", of_folder);
            assert_eq!(
                failed.map_err(|error| error.kind()),
                Err(io::ErrorKind::NotFound)
            );
            assert!(!is_there(folder.join("saved")));
            // On a drive taken out it is gone from the system's memory alone.
            MOUNT.set(Mount {
                unwritten: true,
                ..Mount::default()
            });
            let failed = place.over_reservation(&staged, c"saved", of_folder);
            MOUNT.set(Mount::default());
            let failed = failed.unwrap_err();
            assert_eq!(failed.kind(), io::ErrorKind::NotFound);
            assert!(tells_that_it_stays(&failed), "{failed:?}");
            // The drive tells that once: from then on nothing at the name says that it is gone to
            // the save that had it there, and to one begun since it does.
            let opened = || Place::of(&folder.join("saved"), allowed).unwrap().0;
            let another = opened();
            let made = another.make_file(OsStr::new("saved")).unwrap();
            std::fs::remove_file(folder.join("saved")).unwrap();
            let looked = place.leads_to(c"saved", &made, 0);
            assert_eq!(looked.unwrap_err().to_string(), unanswered().to_string());
            assert!(another.leads_to(c"saved", &made, 0).unwrap().is_none());
            let place = another;
            // Nor does a look tell that finds nothing on a volume that finds nothing at all.
            let made = place.make_file(OsStr::new("saved")).unwrap();
            for mount in [
                Mount {
                    unread: true,
                    ..Mount::default()
                },
                Mount {
                    finds_nothing: true,
                    ..Mount::default()
                },
            ] {
                MOUNT.set(mount);
                let looked = place.leads_to(c"saved", &made, 0);
                MOUNT.set(Mount::default());
                let refused = looked.unwrap_err().to_string();
                assert_eq!(refused, unanswered().to_string(), "{mount:?}");
            }
            assert!(place.leads_to(c"saved", &made, 0).unwrap().is_some());
            std::fs::remove_file(folder.join("saved")).unwrap();
            assert!(place.leads_to(c"saved", &made, 0).unwrap().is_none());
            std::fs::write(folder.join("saved"), b"theirs").unwrap();
            let taken = place.over_reservation(&staged, c"saved", of_folder);
            assert_eq!(
                taken.map_err(|error| error.kind()),
                Err(io::ErrorKind::AlreadyExists)
            );
            assert_eq!(std::fs::read(folder.join("saved")).unwrap(), b"theirs");
            std::fs::remove_file(folder.join("saved")).unwrap();
            place.finish(&staged).unwrap();
        }
        assert_eq!(names_in(&folder), NO_NAMES);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A step that fails takes the save's private folder away again; where that stays too, the
    /// error tells its path and the record of it lets a later cleanup remove it.
    #[test]
    fn a_private_folder_that_stays_after_a_failure_is_recorded() {
        use std::os::unix::fs::PermissionsExt;
        let folder = scratch("container");
        let (place, name) = Place::of(&folder.join("saved"), Allowed::default()).unwrap();
        let mode = |mode| {
            std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let full = || io::Error::from(io::ErrorKind::StorageFull);
        let failed = place.stage::<()>(OsStr::new(".staging"), &name, |_, _| Err(full()));
        assert_eq!(failed.map(drop).unwrap_err().kind(), full().kind());
        assert_eq!(names_in(&folder), NO_NAMES);
        if crate::os::modes_refuse("a private folder that stays after a failure") {
            let failed = place.stage::<()>(OsStr::new(".staging"), &name, |_, _| {
                mode(0o500);
                Err(full())
            });
            mode(0o700);
            let failed = failed.map(drop).unwrap_err();
            assert_eq!(failed.kind(), full().kind());
            let left = place.path().join(".staging");
            assert!(left.is_dir() && failed.to_string().contains(&*left.to_string_lossy()));
            let record = crate::files::noted(&left).expect("no record");
            record.remove().unwrap();
            assert!(!is_there(&left));
        }
        drop(place);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
