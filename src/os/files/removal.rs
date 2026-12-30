//! The looks at what a save made and its removal again on Unix, relative to folders held open and
//! with no link followed, and whether what was removed is gone from the drive too.
#![allow(
    unsafe_code,
    reason = "unlinkat, fcntl, fsync, lseek, fdopendir, readdir, statx, fstat and fstatfs are \
              foreign functions"
)]

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::Arc;

use super::super::unix::wide::{self, readdir};
use super::drive::Drive;
use super::mark::{Lies, Mark, listed_of, lists_any};
use super::place::{
    FOLDER, Identity, LOOK, MadeAs, identity_at, identity_in, identity_of, is_empty_at, open_at,
    shown_at,
};
#[cfg(test)]
use super::{
    MOUNT,
    place::{is_folder, kept_while_open},
};
use super::{c_name, c_path};

/// A name of the save that no longer leads to what the save made.
#[derive(Debug)]
struct Moved;

impl std::fmt::Display for Moved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a name of the save no longer leads to what the save made")
    }
}

impl std::error::Error for Moved {}

pub(super) fn moved() -> io::Error {
    io::Error::other(Moved)
}

pub(super) fn is_moved(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<Moved>())
}

/// An error where what was removed is in its folder still, under another name.
pub(super) fn none_there(there: bool) -> io::Result<()> {
    if there {
        let message = "the folder holds what the save made under another name";
        return Err(io::Error::other(message));
    }
    Ok(())
}

/// Whether `error` says that no descriptor is left, to this process or to the system.
fn is_short(error: &io::Error) -> bool {
    [Some(libc::EMFILE), Some(libc::ENFILE)].contains(&error.raw_os_error())
}

/// The refusal of a volume that no longer tells what lies on it.
pub(super) fn unanswered() -> io::Error {
    io::Error::other("the volume no longer tells what lies on it, as once its drive was taken out")
}

/// Whether the volume of the folder held as `dir` is there. macOS answers `NotFound` for everything
/// on one that is gone, as it may for what lay in a folder that someone removed, and only the
/// volume tells the two apart: one that is gone answers nothing of itself. Elsewhere a look that
/// finds nothing tells no more than that, and [`settled`] asks further.
fn volume_is_there(dir: libc::c_int) -> bool {
    #[cfg(test)]
    if super::mount::GONE.get() == Some(dir) {
        return false;
    }
    #[cfg(all(test, target_vendor = "apple"))]
    if MOUNT.get().finds_nothing {
        return false;
    }
    #[cfg(target_vendor = "apple")]
    {
        let mut volume = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: takes a descriptor, and a struct that lives for the call, which fills it.
        unsafe { libc::fstatfs(dir, volume.as_mut_ptr()) == 0 }
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        let _ = dir;
        true
    }
}

/// What `name` in the folder `dir` leads to now, refused where it is not `identity`, where one
/// tells it; `NotFound` where nothing is there, but not where the folder's volume is gone. Like
/// every look at a name it takes no descriptor: a cleanup may have none left.
pub(super) fn still(
    dir: libc::c_int,
    name: &CStr,
    identity: Option<Identity>,
) -> io::Result<wide::stat> {
    #[cfg(test)]
    if MOUNT.get().unread && !name.to_bytes().starts_with(b".staging-") {
        return Err(io::ErrorKind::NotFound.into());
    }
    #[cfg(test)]
    let shown_at =
        |dir, name| super::mount::not_found(dir, name).and_then(|()| shown_at(dir, name));
    let found = match shown_at(dir, name) {
        Err(error) if error.kind() == io::ErrorKind::NotFound && !volume_is_there(dir) => {
            return Err(unanswered());
        }
        found => found?,
    };
    if identity.is_none_or(|identity| identity_in(&found) == identity) {
        Ok(found)
    } else {
        Err(moved())
    }
}

/// Clears errno, which readdir sets only on an error and leaves as it is at the end.
fn clear_errno() {
    // SAFETY: the calling thread's errno, which this thread alone writes.
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = 0;
    };
    // SAFETY: as above.
    #[cfg(target_os = "android")]
    unsafe {
        *libc::__errno() = 0;
    };
    // SAFETY: as above.
    #[cfg(target_vendor = "apple")]
    unsafe {
        *libc::__error() = 0;
    };
}

/// The names in the folder `folder` but its own and that of the one above it.
pub(super) fn entries(folder: &File) -> io::Result<Vec<CString>> {
    let mut names = listed(folder)?;
    names.retain(|name| name.as_c_str() != c"." && name.as_c_str() != c"..");
    Ok(names)
}

/// The names that the folder `folder` lists, `.` and `..` with them where it does, read through a
/// copy of its descriptor.
fn listed(folder: &File) -> io::Result<Vec<CString>> {
    // SAFETY: fcntl takes integers.
    let copy = unsafe { libc::fcntl(folder.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the copy, above standard error as every descriptor of a save, which nothing else owns.
    let entries = Listing::of(unsafe { File::from_raw_fd(copy) })?.entries()?;
    Ok(entries.into_iter().map(|entry| entry.name).collect())
}

/// What a folder lists of one thing in it.
pub(super) struct Entry {
    pub(super) name: CString,
    /// Of what kind it is (`DT_REG`), where the list tells that.
    pub(super) kind: u8,
    /// The number that the list gives: of what something else is mounted over, not of that.
    pub(super) inode: u128,
}

/// A folder that is read, through a descriptor that it takes over.
pub(super) struct Listing {
    stream: NonNull<libc::DIR>,
    dir: libc::c_int,
}

impl Listing {
    /// Of `folder`, read from the first name on: its position is that of every copy of its
    /// descriptor, and a list read before, as when the folder was made, left that at the end.
    pub(super) fn of(folder: File) -> io::Result<Self> {
        let dir = folder.as_raw_fd();
        // SAFETY: takes a descriptor and integers.
        if unsafe { libc::lseek(dir, 0, libc::SEEK_SET) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a descriptor of a folder, held for the call.
        let stream = NonNull::new(unsafe { libc::fdopendir(dir) });
        let stream = stream.ok_or_else(io::Error::last_os_error)?;
        // The stream's from here on, which closes it.
        let _ = folder.into_raw_fd();
        Ok(Self { stream, dir })
    }

    pub(super) const fn dir(&self) -> libc::c_int {
        self.dir
    }

    /// An error where the reading fails before its end, as an incomplete list would mislead.
    pub(super) fn entries(&mut self) -> io::Result<Vec<Entry>> {
        let mut entries = Vec::new();
        loop {
            clear_errno();
            // SAFETY: the stream held; an entry stays valid until the next call.
            let entry = unsafe { readdir(self.stream.as_ptr()) };
            if entry.is_null() {
                let error = io::Error::last_os_error();
                return match error.raw_os_error() {
                    Some(0) | None => Ok(entries),
                    Some(_) => Err(error),
                };
            }
            // SAFETY: the entry just read, whose name ends with a NUL.
            let name = unsafe { CStr::from_ptr((&raw const (*entry).d_name).cast()) };
            // SAFETY: the entry just read.
            let (kind, inode) = unsafe { ((*entry).d_type, (*entry).d_ino) };
            let inode = inode.into();
            #[cfg(test)]
            let inode = super::mount::number_shown(inode, false);
            entries.push(Entry {
                name: name.to_owned(),
                kind,
                inode,
            });
        }
    }
}

impl Drop for Listing {
    fn drop(&mut self) {
        // SAFETY: closes the stream, and its descriptor with it, once.
        unsafe { libc::closedir(self.stream.as_ptr()) };
    }
}

/// Whether the folder held by `dir` lists nothing but itself and the one above it.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(crate) fn is_empty(dir: libc::c_int) -> io::Result<bool> {
    Ok(entries(&open_at(dir, c".", FOLDER)?)?.is_empty())
}

/// Removes what the folder `folder` holds, each step relative to it and no link followed: a link
/// in it is removed, not what it leads to. An entry not found since it was listed counts as
/// removed: the folder, which goes after it, tells where it is there still.
fn empty_out(folder: &File) -> io::Result<()> {
    for entry in entries(folder)? {
        gone(remove_entry(folder, &entry))?;
    }
    Ok(())
}

fn remove_entry(folder: &File, entry: &CStr) -> io::Result<()> {
    #[cfg(test)]
    if still(folder.as_raw_fd(), entry, None).is_ok_and(|found| !is_folder(&found))
        && kept_while_open(folder.as_raw_fd(), entry)?
    {
        return Ok(());
    }
    // SAFETY: C strings that live for the call; flags 0 remove a file or a link.
    if unsafe { libc::unlinkat(folder.as_raw_fd(), entry.as_ptr(), 0) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    // A folder: Linux says EISDIR, macOS EPERM.
    if !matches!(error.raw_os_error(), Some(libc::EISDIR | libc::EPERM)) {
        return Err(error);
    }
    empty_out(&open_at(folder.as_raw_fd(), entry, FOLDER)?)?;
    // SAFETY: as above; the folder, emptied.
    if unsafe { libc::unlinkat(folder.as_raw_fd(), entry.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Removes what a look found at `name` in the folder `dir`, a `folder` with all it holds: emptied
/// through the folder opened and checked to be `identity`, never another put at its name. Without
/// an identity, the name tells it, which the save made up.
pub(super) fn remove_at(
    dir: libc::c_int,
    name: &CStr,
    identity: Option<Identity>,
    folder: bool,
) -> io::Result<()> {
    if folder {
        let held = open_at(dir, name, FOLDER)?;
        let found = identity_of(&held.metadata()?);
        if identity.is_some_and(|identity| identity != found) {
            return Err(moved());
        }
        empty_out(&held)?;
    }
    remove_found(dir, name, folder)
}

/// Removes `name` from the folder `dir`, a `folder` only where it is empty, once a look found it
/// there or the save just made it. `NotFound` does not say then that it is gone: so Linux answers
/// for what a FAT volume holds once that cannot be read any more, and it is there still.
pub(super) fn remove_found(dir: libc::c_int, name: &CStr, folder: bool) -> io::Result<()> {
    let flags = if folder { libc::AT_REMOVEDIR } else { 0 };
    #[cfg(test)]
    if !folder && kept_while_open(dir, name)? {
        return Ok(());
    }
    #[cfg(test)]
    let name = if MOUNT.get().unread { c"none" } else { name };
    // SAFETY: a C string that lives for the call.
    if unsafe { libc::unlinkat(dir, name.as_ptr(), flags) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    Err(match error.kind() {
        io::ErrorKind::NotFound => unanswered(),
        _ => error,
    })
}

/// Removes the file or `folder`, empty by now, that was made as `name` in the folder `dir`, where
/// the name still leads to it. Unix removes a folder by its name alone: one put at the name between
/// the check and the removal goes only where it is empty and this user may remove it, which whoever
/// put it there, able to change the folder's entries, may do too.
pub(super) fn remove_made(
    dir: libc::c_int,
    name: &CStr,
    made: MadeAs,
    folder: bool,
) -> io::Result<()> {
    still(dir, name, made)?;
    remove_found(dir, name, folder)
}

/// Removes the folder made as `made` at `name` in the folder `parent`, where it is empty and the
/// name still leads to it, and has the drive take that. `NotFound` says that nothing is at the
/// name, whether on its drive or on what lies there once that is gone ([`gone_with_its_folder`]).
pub(crate) fn remove_folder(parent: OwnedFd, name: &CStr, made: Identity) -> io::Result<()> {
    let parent = Parent::held(File::from(parent))?;
    let before = parent.watched();
    match remove_made(parent.dir(), name, Some(made), true) {
        Ok(()) => before.confirmed(),
        Err(error) if is_moved(&error) => Err(io::Error::other("the path leads to another folder")),
        Err(error) => Err(error),
    }
}

/// `NotFound` counts as done.
pub(super) fn gone(removed: io::Result<()>) -> io::Result<()> {
    match removed {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
}

/// Whether someone removed the folder held as `dir`, which then holds nothing. The system keeps
/// that itself, and Linux is asked for no more than it keeps (`AT_STATX_DONT_SYNC`): the server of
/// a FUSE or NFS volume finds a removed folder no more, nor one that is there once what it serves
/// is gone. Android's own filter may end a program for a call it does not expect, so `fstat` is
/// asked there.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn was_removed(dir: libc::c_int) -> bool {
    #[cfg(target_os = "linux")]
    {
        let mut found = std::mem::MaybeUninit::<libc::statx>::uninit();
        let flags = libc::AT_EMPTY_PATH | libc::AT_STATX_DONT_SYNC;
        let (call, name) = (libc::SYS_statx, c"".as_ptr());
        // SAFETY: a C string and a struct that live for the call, which fills the struct where it
        // succeeds.
        let told = unsafe {
            libc::syscall(
                call,
                dir,
                name,
                flags,
                libc::STATX_NLINK,
                found.as_mut_ptr(),
            )
        };
        // SAFETY: filled by the call that just succeeded.
        told == 0 && unsafe { found.assume_init() }.stx_nlink == 0
    }
    #[cfg(target_os = "android")]
    {
        let mut found = std::mem::MaybeUninit::<super::super::unix::wide::stat>::uninit();
        // SAFETY: a struct that lives for the call, which fills it where it succeeds.
        let told = unsafe { super::super::unix::wide::fstat(dir, found.as_mut_ptr()) };
        // SAFETY: filled by the call that just succeeded.
        told == 0 && unsafe { found.assume_init() }.st_nlink == 0
    }
}

/// macOS does not find a removed folder itself, on a volume that is there.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) fn was_removed(dir: libc::c_int) -> bool {
    opened_to_ask(dir, c".").is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
        && volume_is_there(dir)
}

/// Whether the folder `dir` is one that a test's mount answers so for: with
/// [`super::Mount::removed_alone`] only one that was removed.
#[cfg(test)]
pub(super) fn is_so_mounted(dir: libc::c_int) -> bool {
    !MOUNT.get().removed_alone || was_removed(dir)
}

/// What the volume that `held` lies on is, by the number that `statfs` answers.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn kind_of_volume(held: &File) -> io::Result<u32> {
    let mut volume = std::mem::MaybeUninit::<libc::statfs64>::uninit();
    // SAFETY: a descriptor held for the call, which fills the struct where it succeeds.
    if unsafe { libc::fstatfs64(held.as_raw_fd(), volume.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: filled by the call that just succeeded.
    let kind = unsafe { volume.assume_init() }.f_type;
    #[allow(
        clippy::unnecessary_cast,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the type of f_type differs between systems; its values have 32 bits"
    )]
    Ok(kind as u32)
}

/// The numbers of FAT and exFAT there.
#[cfg(any(target_os = "linux", target_os = "android"))]
const FAT: u32 = 0x4D44;
#[cfg(any(target_os = "linux", target_os = "android"))]
const EXFAT: u32 = 0x2011_BAB0;

/// Whether `held` lies on a volume with FAT or exFAT.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn is_fat(held: &File) -> io::Result<bool> {
    Ok([FAT, EXFAT].contains(&kind_of_volume(held)?))
}

/// The same by the name that macOS gives the file system.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) fn is_fat(held: &File) -> io::Result<bool> {
    let mut volume = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: a descriptor held for the call, which fills the struct where it succeeds.
    if unsafe { libc::fstatfs(held.as_raw_fd(), volume.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: filled by the call that just succeeded.
    let name = unsafe { volume.assume_init() }.f_fstypename;
    let name = name.map(libc::c_char::cast_unsigned);
    Ok([&b"msdos\0"[..], b"exfat\0"]
        .iter()
        .any(|fat| name.starts_with(fat)))
}

/// Whether the folder `folder` lies on a FAT volume that cannot be read any more: Linux passes over
/// each part of a folder there that it cannot read, and so lists nothing in it, not even the
/// folder itself, which each but the topmost holds first.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn reads_as_nothing(folder: &File) -> io::Result<bool> {
    #[cfg(test)]
    if MOUNT.get().unread && is_so_mounted(folder.as_raw_fd()) {
        return Ok(true);
    }
    let fat = kind_of_volume(folder)? == FAT;
    Ok(fat && !listed(folder)?.iter().any(|name| name.as_c_str() == c"."))
}

/// Other systems say so where a folder cannot be read.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn reads_as_nothing(_folder: &File) -> io::Result<bool> {
    #[cfg(test)]
    let unread = MOUNT.get().unread;
    #[cfg(not(test))]
    let unread = false;
    Ok(unread)
}

/// Whether what was removed from the folder `name` in the folder `dir`, or what a look did not find
/// there, is gone from its drive too: that takes the change of the folder, asked through `opened`,
/// where that was before the removal, and `since` is the drive as it stood before the removal, or
/// before what is not found was made, which must have refused no flush from then on. An error where
/// it takes the change no more, as one taken out while the system still has the folder in memory, or
/// where the folder cannot be read, or not be found, as on a FUSE volume that lost what it shows,
/// or lies on another volume than `on`. `dir` itself, where someone removed it, holds nothing: there
/// the flush alone counts, which a drive refuses that was taken out before it took that removal.
/// Where nothing can be asked, as this user may not list the folder, or the one removed is found no
/// more, a drive counts as having taken it that never refused anything. The answer is the folder,
/// to be read further, where it can be.
pub(super) fn settled(
    dir: libc::c_int,
    name: &CStr,
    on: Option<u64>,
    mut opened: Option<File>,
    since: &Drive,
) -> io::Result<Option<File>> {
    use io::ErrorKind::{NotFound, PermissionDenied, StaleNetworkFileHandle};
    let removed = name == c"." && was_removed(dir);
    let folder = match opened_again(dir, name, &mut opened) {
        Err(error) if error.kind() == PermissionDenied => {
            return since.never_refused().map(|()| None);
        }
        Err(error) if removed && [NotFound, StaleNetworkFileHandle].contains(&error.kind()) => {
            return since.never_refused().map(|()| None);
        }
        // The caller would take it for its own answer, that nothing is at the name removed.
        Err(error) if error.kind() == NotFound => return Err(unanswered()),
        folder => folder?,
    };
    if let Some(volume) = on
        && folder.metadata()?.dev() != volume
    {
        return Err(unanswered());
    }
    since.took_from(opened.as_ref().unwrap_or(&folder))?;
    // Closed before the folder is read, which may take a descriptor.
    drop(opened);
    if !removed && reads_as_nothing(&folder)? {
        return Err(unanswered());
    }
    since.unrefused()?;
    Ok((!removed).then_some(folder))
}

/// The folder `name` in the folder `dir`, opened so that it can be flushed.
fn opened_to_ask(dir: libc::c_int, name: &CStr) -> io::Result<File> {
    #[cfg(test)]
    if let Some(code) = MOUNT.get().unopened {
        return Err(io::Error::from_raw_os_error(code));
    }
    open_at(dir, name, FOLDER)
}

/// [`opened_to_ask`], or without a descriptor left the one opened `before`, taken from there, where
/// a look finds that folder still.
fn opened_again(dir: libc::c_int, name: &CStr, before: &mut Option<File>) -> io::Result<File> {
    match opened_to_ask(dir, name) {
        Err(error) if is_short(&error) => {
            let before = before.take().ok_or(error)?;
            if identity_at(dir, name)? == identity_of(&before.metadata()?) {
                Ok(before)
            } else {
                Err(unanswered())
            }
        }
        opened => opened,
    }
}

/// Whether `path` leads to `file` now.
pub(crate) fn still_at(file: &File, path: &Path) -> io::Result<bool> {
    let made = identity_of(&file.metadata()?);
    match std::fs::symlink_metadata(path) {
        Ok(found) => Ok(identity_of(&found) == made),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Removes `file` at `path`, where that still leads to it: Unix removes a file by its name alone.
/// With nothing at the path, or something else, the file itself tells whether it is gone, or lies
/// elsewhere, as on a drive taken out, also one mounted anew at the same path; an error also where
/// its `drive`, as that stood before the file was made, does not take the removal.
pub(crate) fn remove_reserved(file: &File, path: &Path, drive: &Drive) -> io::Result<()> {
    let elsewhere = match std::fs::symlink_metadata(path) {
        Ok(found) if identity_of(&found) == identity_of(&file.metadata()?) => {
            let folder = crate::files::folder_of(path);
            // Asked before: the path may lead to another drive right after the removal.
            let volume = std::fs::metadata(folder)?.dev();
            // Opened before for what [`Watched::opened`] says, where a descriptor is left.
            let opened = opened_to_ask(libc::AT_FDCWD, &c_path(&folder.join("."))?).ok();
            let before = drive.now();
            std::fs::remove_file(path)?;
            #[cfg(all(test, target_os = "linux"))]
            if let Some(happens) = super::mount::REMOVED.take() {
                happens();
            }
            return gone_from_drive(folder, volume, &before, opened);
        }
        Ok(_) => moved(),
        Err(error) => error,
    };
    let held = file.metadata()?;
    if held.nlink() != 0 {
        return Err(elsewhere);
    }
    // Someone else removed it.
    gone_with_its_folder(path, held.dev(), drive)
}

/// Whether what was made at `path` on the volume `made_on`, and is not there now, is gone from the
/// drive too: its folder tells whether the drive took that or, where that went with it, the nearest
/// one above; `drive` is that volume's as it stood before that was made. One on another volume does
/// not tell, as where a drive taken out was mounted; nor, though the drive is there, one of an
/// overlay that numbers its files by the layers they lie in.
pub(crate) fn gone_with_its_folder(path: &Path, made_on: u64, drive: &Drive) -> io::Result<()> {
    // A relative path ends in an empty one: the current folder.
    let mut above = path.ancestors().skip(1).map(|folder| match folder {
        folder if folder.as_os_str().is_empty() => Path::new("."),
        folder => folder,
    });
    let there = above.find_map(|folder| match std::fs::metadata(folder) {
        // That alone says that it is gone: one that does not answer may hold what was made.
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        found => Some(found.map(|found| (folder, found.dev()))),
    });
    match there.transpose()? {
        Some((folder, volume)) if volume == made_on => gone_from_drive(folder, volume, drive, None),
        _ => Err(unanswered()),
    }
}

/// Whether what lay in `folder` on the volume numbered `volume`, and is removed or was not found, is
/// gone from the drive too ([`settled`]), asked through `opened`, where that was before the removal.
/// One on another volume does not tell, as where the path leads to another drive by now.
fn gone_from_drive(
    folder: &Path,
    volume: u64,
    since: &Drive,
    opened: Option<File>,
) -> io::Result<()> {
    // By the `.` in it, so that a link to the folder is followed.
    let path = c_path(&folder.join("."))?;
    settled(libc::AT_FDCWD, &path, Some(volume), opened, since).map(drop)
}

/// A folder that something lies in, held open: by the time that is looked for again, its path may
/// lead to another folder or another drive. No numbers would tell those apart later, as the topmost
/// folder of a drive put in after another can bear both of the first one's.
#[derive(Clone, Debug)]
pub(crate) struct Parent {
    folder: Arc<File>,
    /// Its drive, as it stood when the folder was opened, before anything that is asked about was
    /// made or found in it. Once that refused a flush, a later look finds nothing though the drive
    /// may hold what was removed still, and the next flush, with nothing left to write, goes well:
    /// so only what is found again and removed is gone from then on.
    drive: Drive,
    /// Its device and inode, which on Linux no other folder bears while it is held. On macOS one on
    /// a volume mounted after this one was forced off may, so that what is taken for the same is
    /// asked for the name too.
    numbers: Identity,
}

/// The folder of a path, opened once for all that a cleanup asks and removes there: here the
/// record of it is held open in the same way.
pub(crate) type Opened = Parent;

impl Parent {
    /// An error where nothing tells what `folder` is, and so whose refusals count for it.
    pub(super) fn held(folder: File) -> io::Result<Self> {
        #[cfg(test)]
        super::mount::look_failed()?;
        let numbers = identity_of(&folder.metadata()?);
        Ok(Self::told(folder, numbers))
    }

    /// `folder`, which a look at it held showed to bear `numbers`.
    pub(super) fn told(folder: File, numbers: Identity) -> Self {
        Self {
            folder: Arc::new(folder),
            drive: Drive::numbered(numbers),
            numbers,
        }
    }

    /// The one that `folder`, or a link there, leads to now.
    pub(crate) fn at(folder: &Path) -> io::Result<Self> {
        #[cfg(test)]
        crate::os::before_a_look();
        let folder = c_path(&folder.join("."))?;
        Self::held(open_at(libc::AT_FDCWD, &folder, LOOK | libc::O_DIRECTORY)?)
    }

    pub(crate) fn as_parent(&self) -> Self {
        self.clone()
    }

    /// This one through the descriptor of `held`, the same folder, so that it is held once.
    pub(crate) fn through(self, held: &Self) -> Self {
        Self {
            folder: Arc::clone(&held.folder),
            ..self
        }
    }

    pub(super) fn dir(&self) -> libc::c_int {
        self.folder.as_raw_fd()
    }

    pub(super) fn as_file(&self) -> &File {
        &self.folder
    }

    /// Its drive, as it stood when the folder was opened.
    pub(super) const fn drive(&self) -> &Drive {
        &self.drive
    }

    /// Whether its drive refused a flush since the folder was opened.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn has_refused(&self) -> bool {
        self.drive.has_refused()
    }

    /// This one with the numbers of `other`, as a volume mounted after this one's may bear them on
    /// macOS.
    #[cfg(test)]
    pub(crate) fn numbered_as(self, other: &Self) -> Self {
        Self {
            numbers: other.numbers,
            ..self
        }
    }

    /// Whether `other` bears the numbers of this folder, and so is it but for what
    /// [`Parent::numbers`] says of macOS.
    pub(crate) fn is(&self, other: &Self) -> bool {
        self.numbers == other.numbers
    }

    /// Whether something lies in this folder under the name that `path` ends in: `None` where the
    /// folder does not answer, as that of a volume that is gone.
    pub(crate) fn holds(&self, path: &Path) -> Option<bool> {
        #[cfg(test)]
        crate::os::before_a_look();
        match identity_at(self.dir(), &last_name(path).ok()?) {
            Ok(_) => Some(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                volume_is_there(self.dir()).then_some(false)
            }
            Err(_) => None,
        }
    }

    /// Whether what lies in this folder under the name that `path` ends in is an empty file, or
    /// with `folder` a folder, whatever that holds: `NotFound` where nothing does.
    pub(crate) fn shows_empty(&self, path: &Path, folder: bool) -> io::Result<bool> {
        #[cfg(test)]
        crate::os::before_a_look();
        is_empty_at(self.dir(), &last_name(path)?, folder)
    }

    /// Removes the file, or the `folder` where it is empty, that a look found in this folder under
    /// the name that `path` ends in: an error also where something is there still, or the drive did
    /// not take that.
    pub(crate) fn remove(&self, path: &Path, folder: bool) -> io::Result<()> {
        #[cfg(test)]
        crate::os::before_a_look();
        let before = self.watched();
        remove_found(self.dir(), &last_name(path)?, folder)?;
        self.finds_nothing_at(path)?;
        before.confirmed()
    }

    /// Whether what was made at `path` in this folder, and is not found by it, is gone from the
    /// drive too: an error where the folder holds it still, or cannot tell.
    pub(crate) fn holds_no_more(&self, path: &Path) -> io::Result<()> {
        let before = self.watched();
        self.finds_nothing_at(path)?;
        before.unfound()
    }

    fn finds_nothing_at(&self, path: &Path) -> io::Result<()> {
        #[cfg(test)]
        crate::os::before_a_look();
        match identity_at(self.dir(), &last_name(path)?) {
            Ok(_) => Err(moved()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// This folder before something is removed from it, or looked for in it: only from here on can
    /// anything say whether the drive took that.
    pub(super) fn watched(&self) -> Watched<'_> {
        Watched {
            folder: self,
            drive: self.drive.now(),
            opened: opened_to_ask(self.dir(), c".").ok(),
            removed: Vec::new(),
            apart: Vec::new(),
        }
    }
}

/// A [`Parent`] as it was before a removal from it, which alone can confirm one.
pub(super) struct Watched<'a> {
    folder: &'a Parent,
    /// Its drive as it stood by then.
    drive: Drive,
    /// The folder opened then: Linux tells each descriptor of a refusal once it is open, also of
    /// one that another program asked for and was told of meanwhile. `None` where it does not open,
    /// as without a free descriptor: then one opened after the removal is asked.
    opened: Option<File>,
    /// What may not lie in the folder any more, under whatever name, but for the names `apart`.
    removed: Vec<Mark>,
    apart: Vec<CString>,
}

impl Watched<'_> {
    /// Its drive, as it stood then.
    pub(super) const fn drive(&self) -> &Drive {
        &self.drive
    }

    /// Lets the folder's descriptor go for a step that failed with `error` for want of one: whether
    /// that step is to be tried again.
    pub(super) fn lets_go_for(&mut self, error: &io::Error) -> bool {
        is_short(error) && self.opened.take().is_some()
    }

    /// Has the folder looked through too for what was `removed`, under any name but those `apart`.
    pub(super) fn without(mut self, removed: Vec<Mark>, apart: &[CString]) -> Self {
        self.removed = removed;
        self.apart = apart.to_vec();
        self
    }

    /// Whether the drive took what was removed from the folder since, as [`settled`] tells, and the
    /// folder lists nothing of what [`Watched::without`] was told.
    pub(super) fn confirmed(self) -> io::Result<()> {
        self.asked().gone()
    }

    /// Whether what a look did not find in the folder is gone from the drive too: someone else
    /// removed it, at any moment since the folder was held.
    pub(super) fn unfound(self) -> io::Result<()> {
        let since = self.folder.drive.clone();
        self.settled(&since).gone()
    }

    /// What [`Watched::confirmed`] goes by.
    pub(super) fn asked(self) -> Answer {
        let since = self.drive.clone();
        self.settled(&since)
    }

    /// The folder is read also where its drive took nothing. One that was removed itself holds
    /// nothing, under whatever name.
    fn settled(self, since: &Drive) -> Answer {
        let dir = self.folder.dir();
        let (mut taken, folder) = match settled(dir, c".", None, self.opened, since) {
            Ok(folder) => (Ok(()), folder),
            Err(error) => (Err(error), opened_to_ask(dir, c".").ok()),
        };
        let now = since.now();
        let lists = match folder.map(|folder| listed_of(folder, &self.removed, &self.apart)) {
            Some(Ok(lists)) => Some(lists),
            Some(Err(error)) => {
                taken = taken.and(Err(error));
                None
            }
            None => was_removed(dir).then(|| vec![Lies::Not; self.removed.len()]),
        };
        Answer { taken, lists, now }
    }

    /// Whether the folder lists nothing of what [`Watched::without`] was told, no drive asked.
    pub(super) fn lists_none(self) -> io::Result<()> {
        if self.removed.is_empty() {
            return Ok(());
        }
        let folder = opened_again(self.folder.dir(), c".", &mut { self.opened })?;
        lists_any(folder, &self.removed, &self.apart).and_then(none_there)
    }
}

/// What a folder and its drive answer after a removal.
pub(super) struct Answer {
    /// Whether the drive took it, also an error where the folder should tell and does not.
    pub(super) taken: io::Result<()>,
    /// Whether the folder lists what [`Watched::without`] was told, each in its turn, under another
    /// name; `None` where it cannot be read.
    pub(super) lists: Option<Vec<Lies>>,
    /// The drive as it stood right before it was read.
    pub(super) now: Drive,
}

impl Answer {
    /// What nothing tells there ([`Lies::Untold`]) counts as gone, for the files of a writer, which
    /// nothing holds: every fill that failed on such a volume would tell of a copy else.
    fn gone(self) -> io::Result<()> {
        self.taken?;
        none_there((self.lists).is_some_and(|lists| lists.contains(&Lies::There)))
    }
}

/// The answer to another that asks the drive of `folder`.
#[cfg(test)]
pub(crate) fn flushed_from(folder: &File) -> io::Result<()> {
    Drive::of(folder).took_from(folder)
}

/// The name that `path` ends in.
fn last_name(path: &Path) -> io::Result<CString> {
    c_name(path.file_name().ok_or(io::ErrorKind::InvalidInput)?)
}

#[cfg(test)]
mod tests {
    use super::super::place::identity_at;
    use super::*;
    use crate::there::is_there;

    /// A folder that finds nothing under a name says so, but not on macOS where its volume is gone,
    /// as everything is not found there then.
    #[test]
    fn a_folder_whose_volume_is_gone_does_not_say_what_it_holds() {
        let folder = crate::fixture_root("removal-silent");
        let held = Parent::at(&folder).unwrap();
        std::fs::write(folder.join("made"), b"").unwrap();
        let told = ["made", "none"].map(|name| held.holds(&folder.join(name)));
        assert_eq!(told, [Some(true), Some(false)]);
        MOUNT.set(super::super::Mount {
            finds_nothing: true,
            ..super::super::Mount::default()
        });
        let gone = held.holds(&folder.join("none"));
        MOUNT.set(super::super::Mount::default());
        let apple = cfg!(target_vendor = "apple");
        assert_eq!(gone, (!apple).then_some(false));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// What a drive refused counts for what was made before it, and not for what is made on it
    /// since, as on the one put back that bears the numbers of the first on macOS.
    #[test]
    fn a_refusal_counts_for_what_was_there_before_it() {
        let folder = crate::fixture_root("removal-put-back");
        let before = Parent::at(&folder).unwrap();
        let another = Parent::at(&folder).unwrap();
        let took = |parent: &Parent| {
            let confirmed = parent.watched().confirmed();
            [confirmed.is_ok(), parent.watched().unfound().is_ok()]
        };
        super::super::mount::REFUSES_AFTER.set(Some(0));
        assert!(before.watched().confirmed().is_err());
        let since = Parent::at(&folder).unwrap();
        assert_eq!(
            [&before, &another, &since].map(took),
            [[true, false], [true, false], [true, true]]
        );
        std::fs::remove_dir(&folder).unwrap();
    }

    /// The folder itself, removed, is no answer where it cannot be opened for want of a descriptor,
    /// nor for any other reason but that its system finds it no more.
    #[test]
    fn a_removed_folder_that_does_not_open_says_nothing() {
        let folder = crate::fixture_root("removal-unopened");
        let gone = Parent::at(&folder).unwrap();
        std::fs::remove_dir(&folder).unwrap();
        for (code, says) in [
            (libc::EMFILE, false),
            (libc::ENFILE, false),
            (libc::EIO, false),
            (libc::ENOENT, true),
            // macOS tells a removed folder by the answer before alone.
            (libc::ESTALE, cfg!(not(target_vendor = "apple"))),
            (libc::EACCES, true),
        ] {
            MOUNT.set(super::super::Mount {
                unopened: Some(code),
                ..super::super::Mount::default()
            });
            let told = [gone.watched().confirmed(), gone.watched().unfound()];
            MOUNT.set(super::super::Mount::default());
            assert_eq!(told.map(|told| told.is_ok()), [says; 2], "{code}");
        }
        gone.watched().confirmed().unwrap();
        // Nor is it once the drive refused anything, whatever that was of.
        let above = Parent::at(folder.parent().unwrap()).unwrap();
        super::super::mount::REFUSES_AFTER.set(Some(0));
        assert!(above.watched().confirmed().is_err());
        for code in [libc::ENOENT, libc::ESTALE, libc::EACCES] {
            MOUNT.set(super::super::Mount {
                unopened: Some(code),
                ..super::super::Mount::default()
            });
            let told = gone.watched().confirmed();
            MOUNT.set(super::super::Mount::default());
            assert!(told.is_err(), "{code}");
        }
    }

    /// The drive is asked through the descriptor opened before the removal, as Linux tells each
    /// that is open of a refusal that another program was told of.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_removal_is_confirmed_through_what_was_open_before_it() {
        use super::super::mount::BEFORE_FLUSH;
        use std::rc::Rc;
        /// The descriptors that lead to `folder` now.
        fn leading_to(folder: &Path) -> Vec<libc::c_int> {
            let mut listed = crate::os::listed_descriptors().unwrap();
            listed.retain(|open| {
                std::fs::read_link(format!("/proc/self/fd/{open}")).is_ok_and(|to| to == folder)
            });
            listed
        }
        let folder = std::fs::canonicalize(crate::fixture_root("removal-opened")).unwrap();
        let asked = Rc::new(std::cell::Cell::new(None));
        let tells = Rc::clone(&asked);
        BEFORE_FLUSH.set(Some(Box::new(move |folder| {
            tells.set(Some(folder.as_raw_fd()));
        })));
        let parent = Parent::at(&folder).unwrap();
        for confirm in [Watched::confirmed, Watched::unfound] {
            let watched = parent.watched();
            let opened = watched.opened.as_ref().map(File::as_raw_fd);
            assert!(opened.is_some());
            confirm(watched).unwrap();
            assert_eq!(asked.take(), opened);
        }
        // So it is for a file reserved: open by the time the file is gone, and asked after.
        let reserved = crate::SaveOptions::new().reserve_file(&folder.join("reserved"));
        let (before, open) = (leading_to(&folder), Rc::new(std::cell::Cell::default()));
        let (tells, of) = (Rc::clone(&open), folder.clone());
        super::super::mount::REMOVED.set(Some(Box::new(move || tells.set(leading_to(&of)))));
        reserved.unwrap().remove().unwrap();
        let asked = asked.take().unwrap();
        assert!(!before.contains(&asked) && open.take().contains(&asked));
        BEFORE_FLUSH.set(None);
        std::fs::remove_dir(&folder).unwrap();
    }

    /// The drive tells one of a refusal, and answers the next at once that all is well: that one
    /// waits until the refusal is known, and says so too.
    #[test]
    fn a_flush_waits_until_a_refusal_before_it_is_known() {
        use std::sync::mpsc::channel;
        let folder = crate::fixture_root("removal-told-one");
        let (one, other) = (Parent::at(&folder).unwrap(), Parent::at(&folder).unwrap());
        let ((begin, begun), (says, said)) = (channel(), channel());
        let ((early, first), (holds, held)) = (channel(), channel());
        // No drive is waited for, which could take longer than the moment that the other one gets.
        let quick = super::super::Mount {
            unflushed: true,
            ..super::super::Mount::default()
        };
        let asks = std::thread::spawn(super::super::mount::on_this_drive(move || {
            MOUNT.set(quick);
            let watched = other.watched();
            holds.send(()).unwrap();
            begun.recv().unwrap();
            says.send(watched.confirmed().is_err()).unwrap();
        }));
        // The other one asks in the moment between the refusal and the word of it.
        super::super::mount::ONCE_REFUSED.set(Some(Box::new(move || {
            begin.send(()).unwrap();
            let waited = said.recv_timeout(std::time::Duration::from_millis(200));
            early.send((waited, said)).unwrap();
        })));
        // The other one knows the drive as it stood before the refusal, however late it started.
        held.recv().unwrap();
        super::super::mount::REFUSES_AFTER.set(Some(0));
        assert!(one.watched().confirmed().is_err());
        let (waited, said) = first.recv().unwrap();
        assert!(waited.is_err(), "answered before the refusal was known");
        assert!(said.recv().unwrap(), "takes its removal for done");
        asks.join().unwrap();
        std::fs::remove_dir(&folder).unwrap();
    }

    /// Every list of a folder held is a whole one, though each is read through the one descriptor.
    #[test]
    fn a_folder_held_lists_the_same_each_time() {
        let folder = crate::fixture_root("removal-listed");
        let held = open_at(libc::AT_FDCWD, &c_path(&folder).unwrap(), FOLDER).unwrap();
        assert!(entries(&held).unwrap().is_empty());
        std::fs::write(folder.join("made"), b"").unwrap();
        for _ in 0..3 {
            assert_eq!(entries(&held).unwrap(), [c"made".to_owned()]);
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A path without a folder in front lies in the current one, which tells of its drive too. Not
    /// in the iOS simulator, whose current folder may lie on a volume that takes no writes.
    #[cfg(not(target_os = "ios"))]
    #[test]
    fn a_name_alone_is_gone_from_the_current_folder() {
        use std::os::unix::fs::MetadataExt;
        let volume = std::fs::metadata(".").unwrap().dev();
        let drive = Drive::of(&File::open(".").unwrap());
        for path in ["spc-nothing", "spc-nothing/within"] {
            gone_with_its_folder(Path::new(path), volume, &drive).unwrap();
        }
    }

    /// Only a folder that is not there says that it went with what lay in it: one that a look cannot
    /// reach is not passed over for the one above, whose drive took nothing of it.
    #[test]
    fn a_folder_that_does_not_answer_is_not_taken_for_a_gone_one() {
        let folder = crate::fixture_root("removal-unreached");
        let volume = std::fs::metadata(&folder).unwrap().dev();
        let drive = Drive::of(&File::open(&folder).unwrap());
        // A link to itself is there, and leads nowhere.
        std::os::unix::fs::symlink("round", folder.join("round")).unwrap();
        gone_with_its_folder(&folder.join("none/made"), volume, &drive).unwrap();
        for unreached in ["round/made", "round/within/made"] {
            let told = gone_with_its_folder(&folder.join(unreached), volume, &drive);
            let kind = told.map_err(|error| error.kind() == io::ErrorKind::NotFound);
            assert_eq!(kind, Err(false), "{unreached}");
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A removal of what a look just found is no success where it finds nothing: an error of
    /// another kind than `NotFound`, which the callers count as done.
    #[test]
    fn a_removal_that_no_longer_finds_its_file_is_not_said_to_be_done() {
        let folder = crate::fixture_root("removal-unfound");
        let held = open_at(libc::AT_FDCWD, &c_path(&folder).unwrap(), FOLDER).unwrap();
        for of_folder in [false, true] {
            let removed = remove_found(held.as_raw_fd(), c"nothing", of_folder);
            let kind = removed.map_err(|error| error.kind());
            assert_eq!(kind, Err(io::ErrorKind::Other), "{of_folder}");
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A folder opened for a removal is checked before anything in it goes: another put at its
    /// name keeps what it holds.
    #[test]
    fn a_removal_keeps_what_another_folder_holds() {
        let folder = crate::fixture_root("removal-another");
        let held = open_at(libc::AT_FDCWD, &c_path(&folder).unwrap(), FOLDER).unwrap();
        for name in ["ours", "theirs"] {
            std::fs::create_dir(folder.join(name)).unwrap();
        }
        std::fs::write(folder.join("theirs/kept"), b"someone else's").unwrap();
        let ours = identity_at(held.as_raw_fd(), c"ours").unwrap();
        let removed = remove_at(held.as_raw_fd(), c"theirs", Some(ours), true);
        assert!(removed.is_err_and(|error| is_moved(&error)));
        assert!(is_there(folder.join("theirs/kept")));
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
