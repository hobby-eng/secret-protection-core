//! Unix saves hold the destination folder open and work relative to its descriptor.
//! By default the save stages data in a private subfolder, even when other users can
//! change the destination folder. With `stage_beside` it uses a temporary name in the
//! destination folder itself. That requires a private folder unless the caller accepts
//! a volume that cannot enforce access rights.
#![allow(
    unsafe_code,
    reason = "openat, mkdirat, linkat, unlinkat, renameat and fstatat are foreign functions"
)]

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use super::super::unix::wide;
use super::removal::{
    Unstaged, entries, flushed, gone, is_moved, moved, remove_found, remove_made, settled, still,
    unanswered, unstage,
};
use super::{
    Allowed, Given, Leftover, ReservationLeft, c_name, c_path, no_hard_links, not_private,
    own_alone, past_the_mode, renameat_new,
};

/// What an object was made as: its device and inode.
pub(crate) type Identity = (u64, u128);

/// What the writer of a [`Within`] made: `None` on an open volume, where nothing tells it but its
/// name.
pub(crate) type MadeAs = Option<Identity>;

/// The folder a save goes into, held open from the save's start to its end.
pub(crate) struct Place {
    folder: Arc<File>,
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
    holder: Arc<File>,
    container: Option<Container>,
    name: CString,
    identity: Option<Identity>,
    /// What is staged beside the name, held, where that worked: Linux forgets a name no one holds,
    /// and on a FAT volume whose drive was taken out finds it no more.
    beside: Option<Arc<File>>,
    refused: Refused,
    second: Second,
}

/// Whether the drive refused to take the last removal of what was staged, known to the save and to
/// its record alike. A later look finds nothing then, though the drive may hold it still, and the
/// next flush, with nothing left to write, succeeds: a system tells once that a write failed.
type Refused = Arc<AtomicBool>;

/// The second name that [`Place::names_are_numbered`] gave a file in the save's private folder and
/// could not remove, and what it leads to, `None` where nothing tells it but its name: known to the
/// save and to its record alike, as the folder goes only after it.
type Second = Arc<OnceLock<(CString, Option<Identity>)>>;

/// The private folder of a save: its name in the place, and what it was made as.
#[derive(Clone)]
struct Container {
    name: CString,
    identity: Option<Identity>,
}

/// A folder a save staged, or one made in it, held open: what is made in it is made relative to
/// it, never through a path.
pub(crate) struct Within {
    folder: File,
    path: PathBuf,
    open: bool,
}

/// What a save staged, for a cleanup after the save itself has ended: the place and the private
/// folder, held through the save's own descriptors, so that no record can fail for want of
/// another, and what each was made as.
pub(crate) struct Left {
    parent: Arc<File>,
    holder: Arc<File>,
    container: Option<Container>,
    name: CString,
    identity: Option<Identity>,
    /// Never read: held as [`Staged::beside`] is.
    _beside: Option<Arc<File>>,
    refused: Refused,
    second: Second,
    path: PathBuf,
}

/// Opens `name` in the folder `dir` with `flags`, closed on `exec`, at a number above standard
/// error, so that a standard stream the caller closed stays closed and nothing written there goes
/// into what the save makes; a new file gets mode 0600. A file this call made, with `O_EXCL`,
/// is taken back where its descriptor cannot be moved.
pub(super) fn open_at(dir: libc::c_int, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    #[cfg(test)]
    if MOUNT.get().finds_nothing {
        return Err(io::Error::from_raw_os_error(libc::ENOENT));
    }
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
        .inspect_err(|_| take_back(dir, name, made_as_file(&file), false))
}

/// What `file`, held, was made as; `None` where it does not tell.
pub(super) fn made_as_file(file: &File) -> Option<Identity> {
    file.metadata().ok().map(|made| identity_of(&made))
}

/// Removes the file or `folder` that this process just made as `name` in the folder `dir` and then
/// refused, only where the name still leads to what was `made`: another at the name stays, and so
/// does all where nothing tells. Unix removes by the name alone, so that what someone puts there
/// between the look and the removal goes instead, a folder only where it is empty, and so does an
/// empty folder put there before the first look at a new one, which is by its name too: a limit
/// accepted, as only who may change the folder's entries can put it there. The look takes no
/// descriptor, as there may be none left.
pub(super) fn take_back(dir: libc::c_int, name: &CStr, made: Option<Identity>, folder: bool) {
    #[cfg(test)]
    tests::swap_where_asked(dir, name, folder);
    if made.is_none() || identity_at(dir, name).ok() != made {
        return;
    }
    let flags = if folder { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: a C string that lives for the call.
    unsafe { libc::unlinkat(dir, name.as_ptr(), flags) };
}

/// What `name` in the folder `dir` leads to now, a link not followed, read without a descriptor.
pub(super) fn identity_at(dir: libc::c_int, name: &CStr) -> io::Result<Identity> {
    let mut found = std::mem::MaybeUninit::<wide::stat>::uninit();
    let flags = libc::AT_SYMLINK_NOFOLLOW;
    // SAFETY: a C string that lives for the call, which fills the struct where it succeeds.
    if unsafe { wide::fstatat(dir, name.as_ptr(), found.as_mut_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: filled by the call that just succeeded.
    Ok(identity_in(&unsafe { found.assume_init() }))
}

#[allow(
    clippy::cast_sign_loss,
    clippy::unnecessary_cast,
    reason = "the types of st_dev and st_ino differ between systems; MetadataExt casts the same way"
)]
fn identity_in(found: &wide::stat) -> Identity {
    let number = u128::from(found.st_ino);
    #[cfg(test)]
    let number = number_shown(number);
    (found.st_dev as u64, number)
}

/// Gives `made` the rights that a test's mount gives everything on it, whatever it was made with
/// and whatever umask the process has.
#[cfg(test)]
pub(super) fn as_mounted(made: &File) {
    use std::os::unix::fs::PermissionsExt;
    if MOUNT.get().without_modes {
        let folder = made.metadata().unwrap().is_dir();
        let mode = if folder { 0o755 } else { 0o644 };
        made.set_permissions(std::fs::Permissions::from_mode(mode))
            .unwrap();
    }
}

/// What a test has this thread's saves meet, as on a volume that is not there to be mounted.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Mount {
    /// Every file gets rights for everyone, whatever mode it is made with.
    pub(crate) without_modes: bool,
    /// Neither a hard link nor a rename that refuses a taken name.
    pub(crate) plain_renames: bool,
    /// Another program removes a name reserved and puts a file of its own there: just after it was
    /// reserved (0), or once the rename over it failed (1).
    pub(crate) taken_over: Option<u8>,
    /// The look at a name reserved fails, the first (0) or the one after a failed rename (1).
    pub(crate) unseen: Option<u8>,
    /// The rename over a name reserved fails.
    pub(crate) stuck: bool,
    /// The empty file that shows what the volume keeps cannot be removed, for this reason.
    pub(crate) trial_stays: Option<io::ErrorKind>,
    /// Another program moves what the save made and refuses to `moved`, and puts its own at the
    /// name, just before the save takes it back.
    pub(crate) swapped: bool,
    /// The drive was taken out and its folders cannot be read, as Linux shows a FAT one: no name is
    /// found but that of what the save holds open, no removal finds one, and a folder lists
    /// nothing.
    pub(crate) unread: bool,
    /// The drive was taken out while its folders are in the system's memory: a removal changes them
    /// there, and nothing more reaches the drive.
    pub(crate) unwritten: bool,
    /// Whatever is opened is not found, a folder held itself neither: on macOS as on a volume that
    /// is gone, elsewhere as a FUSE file system that goes by paths answers once the folder it shows
    /// is gone.
    pub(crate) finds_nothing: bool,
    /// Another program puts its own at the name of a folder just made, before the first look at it.
    pub(crate) put: Option<Put>,
    /// The removal of a file that is still open gives it another name in its folder, as on NFS and
    /// many FUSE file systems, which remove that once the file is closed.
    pub(crate) keeps_open: bool,
    /// Each name of a file shows a number of its own, as with sshfs: what a hard link would name is
    /// a file of its own here.
    pub(crate) own_numbers: bool,
    /// A number is one of a name, as macOS makes them up on an SMB share set up for Macs: what is
    /// renamed shows that of its new name from then on, by the name and to who holds it, and what
    /// is put at the name later shows the same.
    pub(crate) renumbers: bool,
    /// The server gives a name, and its answer is lost: any name, but with `own_numbers` a file's
    /// second one alone, which shows how the mount numbers names.
    pub(crate) link_unanswered: Option<Unanswered>,
    /// Everything shows one number, as from a server that knows none.
    pub(crate) one_number: bool,
    /// A file cannot be cut to a length, as macOS's sandbox says of one open since before it.
    pub(crate) uncut: bool,
    /// The volume knows no full flush, all that Apple's `sync_all` asks for, and answers it so.
    pub(crate) no_full_flush: Option<libc::c_int>,
}

/// What the save finds out itself about a file's second name whose answer was lost.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unanswered {
    /// A look finds it.
    Seen,
    /// The look fails too, as the connection is still broken.
    Unseen,
}

/// What a call answers whose connection to the server broke.
#[cfg(test)]
fn broken() -> io::Error {
    io::Error::from_raw_os_error(libc::EIO)
}

/// What another program puts at a folder's name.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Put {
    /// A named pipe, which an open that takes any file waits at.
    Pipe,
    /// A folder of the user's, private, that holds a file.
    Filled,
}

#[cfg(test)]
impl Mount {
    const NONE: Self = Self {
        without_modes: false,
        plain_renames: false,
        taken_over: None,
        unseen: None,
        stuck: false,
        trial_stays: None,
        swapped: false,
        unread: false,
        unwritten: false,
        finds_nothing: false,
        put: None,
        keeps_open: false,
        own_numbers: false,
        renumbers: false,
        link_unanswered: None,
        one_number: false,
        uncut: false,
        no_full_flush: None,
    };
}

#[cfg(test)]
pub(super) use tests::kept_while_open;

#[cfg(test)]
thread_local! {
    pub(crate) static MOUNT: std::cell::Cell<Mount> = const { std::cell::Cell::new(Mount::NONE) };
    /// The numbers of what got a name on a mount that `renumbers`, by inode.
    static NUMBERS: std::cell::RefCell<std::collections::BTreeMap<u128, u128>> =
        const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
}

/// The number that a test's mount shows for `inode`.
#[cfg(test)]
fn number_shown(inode: u128) -> u128 {
    match MOUNT.get() {
        Mount {
            one_number: true, ..
        } => 1,
        Mount {
            renumbers: true, ..
        } => NUMBERS.with_borrow(|numbers| numbers.get(&inode).copied().unwrap_or(inode)),
        _ => inode,
    }
}

/// Gives what just got the name `name` in the folder `dir`, made or renamed, the number of that
/// name in that folder, where a test's mount does so.
#[cfg(test)]
fn renumber_where_asked(dir: libc::c_int, name: &CStr) {
    use std::hash::{DefaultHasher, Hash, Hasher};
    if MOUNT.get().renumbers {
        let named = open_at(dir, name, LOOK).unwrap().metadata().unwrap();
        let path = Path::new(OsStr::from_bytes(name.to_bytes()));
        // The folder counts too: what is staged in a private folder has its last name there.
        let folder = c_path(&Path::new(".").join(path.parent().unwrap())).unwrap();
        let folder = open_at(dir, &folder, LOOK).unwrap().metadata().unwrap();
        let mut number = DefaultHasher::new();
        (folder.ino(), path.file_name()).hash(&mut number);
        // Past every inode.
        let number = u128::from(number.finish()) << 64;
        NUMBERS.with_borrow_mut(|numbers| numbers.insert(u128::from(named.ino()), number));
    }
}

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
            take_back(dir, name, made_as_file(&file), false);
            Err(made.err().unwrap_or_else(not_private))
        }
    }
}

/// A new private folder named `name` in the folder `dir`, held open, as `private_folder` makes
/// one: taken only where it reads back as this user's alone, but on an `open` volume, and empty,
/// as one just made is; else taken back, where it is empty, and refused.
pub(super) fn new_folder_at(
    dir: libc::c_int,
    name: &CStr,
    open: bool,
) -> io::Result<(File, Option<Identity>)> {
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
    let made = open_at(dir, name, FOLDER).and_then(|folder| {
        #[cfg(test)]
        as_mounted(&folder);
        let found = folder.metadata()?;
        let alone = found.is_dir()
            && (open || own_alone(&found, 0o700) && !past_the_mode(&folder))
            && entries(&folder)?.is_empty();
        Ok((folder, found, alone))
    });
    match made {
        Ok((folder, found, true)) => Ok((folder, (!open).then(|| identity_of(&found)))),
        made => {
            take_back(dir, name, listed, true);
            Err(made.err().unwrap_or_else(not_private))
        }
    }
}

/// Whether the volume of `folder`, which lies at `path`, keeps owners and modes, as a new empty
/// file in it shows, which only this call knows and holds: it has this user and its mode only
/// there. It is removed again; where it stays, it is recorded and the error tells its path.
fn keeps_rights(folder: &File, path: &Path) -> io::Result<bool> {
    let dir = folder.as_raw_fd();
    let (file, name) = loop {
        let name = c_name(&crate::files::staged_name())?;
        match open_at(dir, &name, NEW_FILE) {
            Ok(file) => break (file, name),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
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
        let left = path.join(OsStr::from_bytes(name.to_bytes()));
        return Err(Leftover::of(crate::files::note_tried(left), error));
    }
    Ok(own_alone(&found?, 0o600) && !ignored)
}

/// Removes what a trial of the volume made, by its name, which that trial made up: the empty file
/// of [`keeps_rights`], or the second name of [`Place::names_are_numbered`].
fn remove_trial(dir: libc::c_int, name: &CStr) -> io::Result<()> {
    #[cfg(test)]
    if let Some(kind) = MOUNT.get().trial_stays {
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
            folder: Arc::new(folder),
            path,
            open: false,
            reserve: allowed.reserved_name,
            beside: allowed.beside,
        };
        place.open = allowed.open_volume && !keeps_rights(&place.folder, &place.path)?;
        if place.beside && !place.open {
            let found = place.folder.metadata()?;
            if !own_alone(&found, 0o700) || past_the_mode(&place.folder) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "others may change what lies in the folder: a save cannot stage beside the \
                     name there",
                ));
            }
        }
        Ok((place, name.to_owned()))
    }

    /// The folder's path, resolved.
    pub(crate) fn path(&self) -> &Path {
        &self.path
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
        self.folder.as_raw_fd()
    }

    /// The path of the private folder a save staged in, or of what it staged beside the name, for
    /// messages.
    pub(crate) fn path_of(&self, staged: &Staged) -> PathBuf {
        let name = match &staged.container {
            Some(container) => &container.name,
            None => &staged.name,
        };
        self.path.join(OsStr::from_bytes(name.to_bytes()))
    }

    /// What holds the file or folder a save stages, and the name it has there: a new private
    /// folder of the save named `container`, the user's, mode 0700, empty, so that its entries only
    /// this user may change, and `name`; or the place itself, and `container`.
    fn new_holder(
        &self,
        container: &OsStr,
        name: &OsStr,
    ) -> io::Result<(Arc<File>, Option<Container>, CString)> {
        let own = c_name(container)?;
        if self.beside {
            return Ok((Arc::clone(&self.folder), None, own));
        }
        let name = c_name(name)?;
        let (holder, identity) = new_folder_at(self.dir(), &own, self.open)?;
        let container = Container {
            name: own,
            identity,
        };
        Ok((Arc::new(holder), Some(container), name))
    }

    /// Stages what `make` makes in the folder and under the name it is given, in a new private
    /// folder of the save named `container` or beside the name. Where `make` fails the private
    /// folder goes again; one that stays is recorded, and the error tells its path. What a step
    /// made and refused itself, it removes itself.
    fn stage<T>(
        &self,
        container: &OsStr,
        name: &OsStr,
        make: impl FnOnce(libc::c_int, &CStr) -> io::Result<(T, Option<Identity>)>,
    ) -> io::Result<(T, Staged)> {
        let (holder, container, name) = self.new_holder(container, name)?;
        match make(holder.as_raw_fd(), &name) {
            Ok((made, identity)) => {
                let beside = match container {
                    Some(_) => None,
                    None => open_at(holder.as_raw_fd(), &name, LOOK).ok().map(Arc::new),
                };
                Ok((
                    made,
                    Staged {
                        holder,
                        container,
                        name,
                        identity,
                        beside,
                        refused: Refused::default(),
                        second: Second::default(),
                    },
                ))
            }
            // Beside the name, `make` has taken away what it made.
            Err(error) if container.is_none() => Err(error),
            Err(error) => {
                // Only the save makes anything in its private folder, so the name tells it.
                let staged = Staged {
                    holder,
                    container,
                    name,
                    identity: None,
                    beside: None,
                    refused: Refused::default(),
                    second: Second::default(),
                };
                if self.remove(&staged).is_ok() {
                    return Err(error);
                }
                crate::files::note(self.left(&staged));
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
        let folder = open_at(staged.holder.as_raw_fd(), &staged.name, FOLDER)?;
        let found = identity_of(&folder.metadata()?);
        if staged.identity.is_some_and(|made| made != found) {
            return Err(moved());
        }
        let mut path = self.path_of(staged);
        if staged.container.is_some() {
            path.push(OsStr::from_bytes(staged.name.to_bytes()));
        }
        Ok(Within {
            folder,
            path,
            open: self.open,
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
        let to = c_name(name)?;
        let record = record_kept(staged, file);
        let given = match link_new(staged.holder.as_raw_fd(), &staged.name, self.dir(), &to) {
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
        let to = c_name(name)?;
        // Held over the rename: an open volume may number again what nothing holds.
        let held = open_at(staged.holder.as_raw_fd(), &staged.name, LOOK)?;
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
            if made == identity_of(&staged.holder.metadata()?) {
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
        let renamed = renameat_new(staged.holder.as_raw_fd(), &staged.name, self.dir(), to);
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
    /// says that the empty one may stay, as it does where the drive does not take the removal.
    fn over_reservation(&self, staged: &Staged, to: &CStr, folder: bool) -> io::Result<()> {
        let held = if folder {
            new_folder_at(self.dir(), to, self.open)?.0
        } else {
            new_file_at(self.dir(), to, self.open)?.0
        };
        match self.leads_to(to, &held, 0) {
            // A file that holds something is another's, also where it shows the same number, as on
            // a share that numbers by the name ([`Place::named`]).
            Ok(Some(found)) if found.is_dir() || found.len() == 0 => {}
            Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
            Err(error) => return Err(ReservationLeft::by(error)),
        }
        let (from, name) = (staged.holder.as_raw_fd(), staged.name.as_ptr());
        #[cfg(test)]
        let from = if MOUNT.get().stuck { -1 } else { from };
        // SAFETY: C strings that live for the call, relative to folders held open.
        let renamed = unsafe { libc::renameat(from, name, self.dir(), to.as_ptr()) } == 0;
        #[cfg(test)]
        let renamed = renamed && MOUNT.get().link_unanswered.is_none();
        if renamed {
            #[cfg(test)]
            renumber_where_asked(self.dir(), to);
            return Ok(());
        }
        let error = io::Error::last_os_error();
        match self.leads_to(to, &held, 1) {
            Ok(Some(_)) => {}
            Ok(None) => return Err(error),
            Err(_) => return Err(ReservationLeft::by(error)),
        }
        let removed = remove_found(self.dir(), to, folder);
        match removed.and_then(|()| settled(self.dir(), c".", flushed)) {
            Ok(()) => Err(error),
            Err(_) => Err(ReservationLeft::by(error)),
        }
    }

    /// What the name `to` in the place leads to, where that is `held`; `None` where it leads to
    /// something else or nothing, and an error where the look cannot tell, nor whether what it
    /// does not find is gone. The `turn` says to a test which look it is.
    #[cfg_attr(not(test), expect(unused_variables, reason = "for a test alone"))]
    fn leads_to(&self, to: &CStr, held: &File, turn: u8) -> io::Result<Option<std::fs::Metadata>> {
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
                settled(self.dir(), c".", flushed).map(|()| None)
            }
            // `ELOOP`: a link, which macOS opens for no look.
            Err(error) if is_moved(&error) || error.raw_os_error() == Some(libc::ELOOP) => Ok(None),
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
        let found = identity_of(&still(self.dir(), to, record)?);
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
        let dir = staged.holder.as_raw_fd();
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
        if staged.container.is_some() {
            // Empty until now: a save looks how names are numbered once, after its name was given.
            let _ = staged.second.set((name, identity));
            return;
        }
        let holder = Arc::clone(&staged.holder);
        let beside = open_at(holder.as_raw_fd(), &name, LOOK).ok().map(Arc::new);
        crate::files::note(self.left(&Staged {
            holder,
            container: None,
            name,
            identity,
            beside,
            refused: Refused::default(),
            second: Second::default(),
        }));
    }

    /// Removes the private folder, where the save has one, once a name was given: the staged name,
    /// where a hard link left it, and then the folder, empty; one no longer at its name counts as
    /// removed. One that holds a second name too ([`Second`]) stays, for the cleanup.
    pub(crate) fn finish(&self, staged: &Staged) -> io::Result<()> {
        unstage(&staged.holder, &staged.name, staged.identity)?;
        match &staged.container {
            Some(container) => gone(remove_made(
                self.dir(),
                &container.name,
                container.identity,
                true,
            )),
            None => Ok(()),
        }
    }

    /// Removes what was staged, which may hold what was written, and its private folder, as its
    /// record does ([`Left::remove`]); an error where either may stay.
    pub(crate) fn remove(&self, staged: &Staged) -> io::Result<()> {
        if self.left(staged).remove()? {
            Ok(())
        } else {
            Err(moved())
        }
    }

    /// What was staged, for a cleanup after the save, holding the place and the private folder
    /// with it.
    pub(crate) fn left(&self, staged: &Staged) -> Left {
        Left {
            parent: Arc::clone(&self.folder),
            holder: Arc::clone(&staged.holder),
            container: staged.container.clone(),
            name: staged.name.clone(),
            identity: staged.identity,
            _beside: staged.beside.clone(),
            refused: Arc::clone(&staged.refused),
            second: Arc::clone(&staged.second),
            path: self.path_of(staged),
        }
    }
}

/// The record of what was staged as `staged`, where that alone tells it: before the save gives it
/// a name, `held` shows something else or nothing, as where the writer put another file in the
/// handle it was given, or someone another folder at the staged name. Else `None`: `held` tells it.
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

impl Within {
    /// The folder `folder`, which was there before and lies at `path`, held to be filled: on a
    /// volume that keeps no access rights as an open one, as the folder was made there all the
    /// same.
    pub(crate) fn granted(folder: BorrowedFd<'_>, path: &Path) -> io::Result<Self> {
        let folder = File::from(folder.try_clone_to_owned()?);
        let open = !keeps_rights(&folder, path)?;
        Ok(Self {
            folder,
            path: path.to_owned(),
            open,
        })
    }

    /// The folder's path, for messages.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// A new private file named `name` in the folder, open for writing.
    pub(crate) fn new_file(&self, name: &OsStr) -> io::Result<(File, MadeAs)> {
        new_file_at(self.folder.as_raw_fd(), &c_name(name)?, self.open)
    }

    /// A new private folder named `name` in the folder, held open.
    pub(crate) fn new_folder(&self, name: &OsStr) -> io::Result<(Self, MadeAs)> {
        let (folder, made) = new_folder_at(self.folder.as_raw_fd(), &c_name(name)?, self.open)?;
        let path = self.path.join(name);
        let open = self.open;
        Ok((Self { folder, path, open }, made))
    }

    /// Removes what a writer made at `name`, a path from this folder, where that still leads to
    /// it: a file, or a `folder` that is empty by now. Each folder on the way is opened in the one
    /// before it, no link followed. What is not found counts as removed, for
    /// [`Within::settled`] to confirm.
    pub(crate) fn take_away(&self, name: &Path, made: MadeAs, folder: bool) -> io::Result<()> {
        gone(self.remove_beneath(name, made, folder))
    }

    /// Whether what was taken away, or not found, is gone from the drive too.
    pub(crate) fn settled(&self) -> io::Result<()> {
        settled(self.folder.as_raw_fd(), c".", flushed)
    }

    fn remove_beneath(&self, name: &Path, made: MadeAs, folder: bool) -> io::Result<()> {
        let mut on_the_way = Vec::new();
        for part in name.iter() {
            on_the_way.push(c_name(part)?);
        }
        let last = on_the_way.pop().ok_or(io::ErrorKind::InvalidInput)?;
        let mut holder = None;
        for part in on_the_way {
            let dir = holder.as_ref().unwrap_or(&self.folder).as_raw_fd();
            holder = Some(open_at(dir, &part, LOOK | libc::O_DIRECTORY)?);
        }
        let dir = holder.as_ref().unwrap_or(&self.folder).as_raw_fd();
        remove_made(dir, &last, made, folder)
    }
}

/// Whether an error of this kind refuses the removal of a folder that holds something: `ENOTEMPTY`,
/// or `EEXIST` on some systems.
fn holds_more(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::AlreadyExists
    )
}

impl Left {
    /// Where it was staged: its private folder, or what was staged beside the name.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Removes it, through its private folder held, with the second name it may have there, and
    /// then that folder where its name in the place still leads to it: `Ok(true)` once all are
    /// gone, `Ok(false)` where a name leads to something else now or the folder holds more, an
    /// error where a removal failed or may not have reached the drive. Once the drive refused one,
    /// a copy that a look no longer finds stays: only one found again and removed is gone.
    pub(crate) fn remove(&self) -> io::Result<bool> {
        let Some(unstaged) = self.unstage(&self.name, self.identity)? else {
            return Ok(false);
        };
        if let Some((second, identity)) = self.second.get()
            && self.unstage(second, *identity)?.is_none()
        {
            return Ok(false);
        }
        settled(self.holder.as_raw_fd(), c".", |folder| {
            let flushed = flushed(folder);
            self.refused.store(flushed.is_err(), Ordering::Relaxed);
            flushed
        })?;
        let Some(container) = &self.container else {
            return Ok(true);
        };
        let removed = remove_made(
            self.parent.as_raw_fd(),
            &container.name,
            container.identity,
            true,
        );
        match removed {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(error) if is_moved(&error) => Ok(false),
            // Something else lies in it too, or what was staged itself, which no look could tell.
            Err(error) if holds_more(error.kind()) => match unstaged {
                Unstaged::NeverMade(untold) => Err(untold),
                Unstaged::Removed | Unstaged::NotFound => Ok(false),
            },
            Err(error) => Err(error),
        }
    }

    /// Removes `name`, made as `identity`, from what holds it; `None` where something else lies at
    /// it now, which is left alone with the folder it lies in.
    fn unstage(&self, name: &CStr, identity: Option<Identity>) -> io::Result<Option<Unstaged>> {
        match unstage(&self.holder, name, identity) {
            Err(error) if is_moved(&error) => Ok(None),
            Ok(Unstaged::NotFound) if self.refused.load(Ordering::Relaxed) => Err(unanswered()),
            unstaged => unstaged.map(Some),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            }
        }
        if put == Put::Filled {
            let theirs = open_at(dir, name, FOLDER).unwrap();
            open_at(theirs.as_raw_fd(), c"theirs", NEW_FILE).unwrap();
        }
    }

    /// Where a test asks for it, keeps `name` in the folder `dir` under another name rather than
    /// have it removed, where a descriptor of this process still leads to it.
    pub(in super::super) fn kept_while_open(dir: libc::c_int, name: &CStr) -> bool {
        if !MOUNT.get().keeps_open {
            return false;
        }
        let removed = identity_at(dir, name).unwrap();
        let opened = |number| {
            let mut found = std::mem::MaybeUninit::<wide::stat>::uninit();
            // SAFETY: the call fills the struct where it succeeds, and fails for a free number.
            let found = unsafe {
                (wide::fstat(number, found.as_mut_ptr()) == 0).then(|| found.assume_init())
            };
            found.is_some_and(|found| identity_in(&found) == removed)
        };
        // SAFETY: C strings that live for the call.
        (3..1024).any(opened)
            && unsafe { libc::renameat(dir, name.as_ptr(), dir, c".kept".as_ptr()) } == 0
    }

    /// What another program puts at the name of a new folder, before the first look at it, is not
    /// taken for the folder, nor waited at: a named pipe and a private folder that holds something
    /// are refused, and stay.
    #[test]
    fn what_takes_the_name_of_a_new_folder_at_once_is_refused_and_stays() {
        use std::os::unix::fs::FileTypeExt;
        let folder = scratch("put");
        let pipes = crate::os::pipe_at(&folder.join("tried"), "a pipe put at a new folder's name");
        for (name, put) in [("pipe", Put::Pipe), ("filled", Put::Filled)] {
            if put == Put::Pipe && !pipes {
                continue;
            }
            let at = folder.join(name);
            let (tell, told) = std::sync::mpsc::channel();
            let path = at.clone();
            // In a thread of its own, as a call that waits at the pipe would never end.
            std::thread::spawn(move || {
                MOUNT.set(Mount {
                    put: Some(put),
                    ..Mount::default()
                });
                let _ = tell.send(crate::files::new_private_folder(&path));
            });
            let made = told.recv_timeout(std::time::Duration::from_secs(20));
            let refused = made
                .expect("it waits at the pipe")
                .map_err(|error| error.kind());
            let kind = match put {
                Put::Pipe => io::ErrorKind::NotADirectory,
                Put::Filled => io::ErrorKind::PermissionDenied,
            };
            assert_eq!(refused, Err(kind));
            match put {
                Put::Pipe => assert!(std::fs::metadata(&at).unwrap().file_type().is_fifo()),
                Put::Filled => assert!(at.join("theirs").exists()),
            }
        }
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
                assert_eq!((name.exists(), moved.exists()), (swapped, swapped), "{at}");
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
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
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
            assert_eq!((first.exists(), moved.exists()), (swapped, swapped));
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
        assert!(failed.is_err());
        let left = place.path().join(".staging");
        let record = crate::files::noted(&left).expect("no record");
        assert!(record.remove().unwrap());
        assert!(!left.exists());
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
            // Moved away, it is no longer this save's to remove; back at its name it goes.
            let away = folder.join("away");
            std::fs::rename(&left, &away).unwrap();
            assert!(record.remove().unwrap());
            std::fs::create_dir(&left).unwrap();
            assert!(!record.remove().unwrap());
            std::fs::remove_dir(&left).unwrap();
            std::fs::rename(&away, &left).unwrap();
            assert!(record.remove().unwrap());
            assert!(!left.exists());
        }
        std::fs::remove_dir_all(&folder).unwrap();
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
                    assert!(left.join("saved").exists());
                }
                mode(&left, 0o700);
                assert_eq!(record.remove().unwrap(), !with_another);
                assert!(!left.join("saved").exists());
                assert_eq!(left.join("another").exists(), with_another);
                assert_eq!(left.exists(), with_another);
                let _ = std::fs::remove_dir_all(&left);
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
        assert!(folder.join("export").is_dir() && !container.exists());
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

    fn says_that_it_stays(failed: &io::Error) -> bool {
        failed
            .get_ref()
            .is_some_and(|inner| inner.is::<ReservationLeft>())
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
        let (place, name) = Place::of(&folder.join("saved"), allowed).unwrap();
        for of_folder in [false, true] {
            let staged = if of_folder {
                place.new_folder(OsStr::new(".staged"), &name).unwrap()
            } else {
                place.new_file(OsStr::new(".staged"), &name).unwrap().1
            };
            // What was staged goes, so that the rename has nothing to name.
            unstage(&staged.holder, &staged.name, staged.identity).unwrap();
            let failed = place.over_reservation(&staged, c"saved", of_folder);
            assert_eq!(
                failed.map_err(|error| error.kind()),
                Err(io::ErrorKind::NotFound)
            );
            assert!(!folder.join("saved").exists());
            // On a drive taken out it is gone from the system's memory alone.
            MOUNT.set(Mount {
                unwritten: true,
                ..Mount::default()
            });
            let failed = place.over_reservation(&staged, c"saved", of_folder);
            MOUNT.set(Mount::default());
            let failed = failed.unwrap_err();
            assert_eq!(failed.kind(), io::ErrorKind::NotFound);
            assert!(says_that_it_stays(&failed), "{failed:?}");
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
                assert!(looked.is_err(), "{mount:?}: {looked:?}");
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
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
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
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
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
            assert!(record.remove().unwrap());
            assert!(!left.exists());
        }
        drop(place);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
