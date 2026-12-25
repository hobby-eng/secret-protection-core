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
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use super::super::unix::wide::readdir;
use super::c_path;
use super::place::{FOLDER, Identity, LOOK, MadeAs, identity_of, open_at};
#[cfg(test)]
use super::place::{MOUNT, kept_while_open};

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

/// The refusal of a volume that no longer tells what lies on it.
pub(super) fn unanswered() -> io::Error {
    io::Error::other("the volume no longer tells what lies on it, as once its drive was taken out")
}

/// Whether the volume of the folder held as `dir` is there. macOS answers `NotFound` for everything
/// on one that is gone, as it may for what lay in a folder that someone removed, and only the
/// volume tells the two apart: one that is gone answers nothing of itself. Elsewhere a look that
/// finds nothing tells no more than that, and [`settled`] asks further.
fn volume_is_there(dir: libc::c_int) -> bool {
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
/// tells it; `NotFound` where nothing is there, but not where the folder's volume is gone.
pub(super) fn still(
    dir: libc::c_int,
    name: &CStr,
    identity: Option<Identity>,
) -> io::Result<std::fs::Metadata> {
    #[cfg(test)]
    if MOUNT.get().unread && !name.to_bytes().starts_with(b".staging-") {
        return Err(io::ErrorKind::NotFound.into());
    }
    let found = match open_at(dir, name, LOOK) {
        Err(error) if error.kind() == io::ErrorKind::NotFound && !volume_is_there(dir) => {
            return Err(unanswered());
        }
        found => found?.metadata()?,
    };
    if identity.is_none_or(|identity| identity_of(&found) == identity) {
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

/// The names that the folder `folder` lists, `.` and `..` with them where it does, read from the
/// first one on through a copy of its descriptor, which shares its position: a list read before, as
/// when the folder was made, left that at the end. An error where the reading fails before its end,
/// as an incomplete list would mislead.
fn listed(folder: &File) -> io::Result<Vec<CString>> {
    // SAFETY: fcntl takes integers; the copy, above standard error as every descriptor of a save,
    // is the stream's below, which closes it.
    let copy = unsafe { libc::fcntl(folder.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: takes a descriptor and integers.
    if unsafe { libc::lseek(copy, 0, libc::SEEK_SET) } != 0 {
        let error = io::Error::last_os_error();
        // SAFETY: the copy, which nothing else owns, closed once.
        unsafe { libc::close(copy) };
        return Err(error);
    }
    // SAFETY: a descriptor of a folder, which the stream takes over.
    let stream = unsafe { libc::fdopendir(copy) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        // SAFETY: the copy, which no stream took, closed once.
        unsafe { libc::close(copy) };
        return Err(error);
    }
    let mut names = Vec::new();
    let read = loop {
        clear_errno();
        // SAFETY: the stream opened above; an entry stays valid until the next call.
        let entry = unsafe { readdir(stream) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            break match error.raw_os_error() {
                Some(0) | None => Ok(()),
                Some(_) => Err(error),
            };
        }
        // SAFETY: the entry just read, whose name ends with a NUL.
        let name = unsafe { CStr::from_ptr((&raw const (*entry).d_name).cast()) };
        names.push(name.to_owned());
    };
    // SAFETY: closes the stream, and the copy with it, once.
    unsafe { libc::closedir(stream) };
    read.map(|()| names)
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
    if !folder && kept_while_open(dir, name) {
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
pub(crate) fn remove_folder(parent: &OwnedFd, name: &CStr, made: Identity) -> io::Result<()> {
    let dir = parent.as_raw_fd();
    match remove_made(dir, name, Some(made), true) {
        Ok(()) => settled(dir, c".", flushed),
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

/// What became of something staged, where nothing says that it stays: for [`settled`] to confirm.
pub(super) enum Unstaged {
    /// It was at its name, and is removed.
    Removed,
    /// Nothing is at its name.
    NotFound,
    /// It was never made: the look at its name failed as the making did, with this error, as at a
    /// name longer than the file system takes, and its folder lists nothing.
    NeverMade(io::Error),
}

/// Removes what was staged as `name`, made as `identity`, in the folder `holder`.
pub(super) fn unstage(
    holder: &File,
    name: &CStr,
    identity: Option<Identity>,
) -> io::Result<Unstaged> {
    let dir = holder.as_raw_fd();
    let not_found = |error: &io::Error| error.kind() == io::ErrorKind::NotFound;
    match still(dir, name, identity) {
        Ok(found) => match remove_at(dir, name, identity, found.is_dir()) {
            Ok(()) => Ok(Unstaged::Removed),
            Err(error) if not_found(&error) => Ok(Unstaged::NotFound),
            Err(error) => Err(error),
        },
        Err(error) if not_found(&error) => Ok(Unstaged::NotFound),
        Err(error) if entries(holder).is_ok_and(|held| held.is_empty()) => {
            Ok(Unstaged::NeverMade(error))
        }
        Err(error) => Err(error),
    }
}

/// Whether someone removed the folder held as `dir`, which then holds nothing. The system keeps
/// that itself, and Linux is asked for no more than it keeps (`AT_STATX_DONT_SYNC`): the server of
/// a FUSE or NFS volume finds a removed folder no more, nor one that is there once what it serves
/// is gone. Android's own filter may end a program for a call it does not expect, so `fstat` is
/// asked there.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn was_removed(dir: libc::c_int) -> bool {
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
fn was_removed(dir: libc::c_int) -> bool {
    open_at(dir, c".", LOOK).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
        && volume_is_there(dir)
}

/// Whether the folder `folder` lies on a FAT volume that cannot be read any more: Linux passes over
/// each part of a folder there that it cannot read, and so lists nothing in it, not even the
/// folder itself, which each but the topmost holds first.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn reads_as_nothing(folder: &File) -> io::Result<bool> {
    #[cfg(test)]
    if MOUNT.get().unread {
        return Ok(true);
    }
    let mut volume = std::mem::MaybeUninit::<libc::statfs64>::uninit();
    // SAFETY: a descriptor held for the call, which fills the struct where it succeeds.
    if unsafe { libc::fstatfs64(folder.as_raw_fd(), volume.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: filled by the call that just succeeded.
    let kind = unsafe { volume.assume_init() }.f_type;
    #[allow(
        clippy::unnecessary_cast,
        clippy::cast_possible_wrap,
        clippy::cast_lossless,
        reason = "the types of f_type and of its values differ between systems"
    )]
    let fat = kind as i64 == libc::MSDOS_SUPER_MAGIC as i64;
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

/// Whether what was removed from the folder `name` in the folder `dir` is gone from the drive too,
/// and what a look did not find there is not on it: an error where the drive takes the change no
/// more, which `flush` tells, [`flushed`] or what a caller makes of it, as one taken out while the
/// system still has the folder in memory, or where the folder cannot be read, or not be found, as
/// on a FUSE volume that lost what it shows. A folder that this user may not list tells neither.
/// `dir` itself, where someone removed it, holds nothing: there the flush alone counts, which a
/// drive refuses that was taken out before it took that removal, and only where the folder still
/// opens.
pub(super) fn settled(
    dir: libc::c_int,
    name: &CStr,
    flush: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<()> {
    let removed = name == c"." && was_removed(dir);
    let folder = match open_at(dir, name, FOLDER) {
        Err(error) if removed || error.kind() == io::ErrorKind::PermissionDenied => return Ok(()),
        // The caller would take it for its own answer, that nothing is at the name removed.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(unanswered()),
        folder => folder?,
    };
    flush(&folder)?;
    if !removed && reads_as_nothing(&folder)? {
        return Err(unanswered());
    }
    Ok(())
}

/// Has the drive take what `file` holds: an error where it does not, or where nothing says so.
/// Apple's `sync_all` asks for a full flush alone (`F_FULLFSYNC`), which a volume may not know, as
/// an SMB share whose server does not offer it: a plain one counts there. Elsewhere `sync_all` is
/// that already, and asked again answers the same.
pub(crate) fn written_out(file: &File) -> io::Result<()> {
    match fully_flushed(file) {
        Err(error) if not_this_way(&error) => plainly_flushed(file),
        flushed => flushed,
    }
}

fn fully_flushed(file: &File) -> io::Result<()> {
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
pub(crate) fn flushed(object: &File) -> io::Result<()> {
    match written_out(object) {
        Err(error) if not_this_way(&error) => Ok(()),
        flushed => flushed,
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
/// the drive does not take the removal.
pub(crate) fn remove_reserved(file: &File, path: &Path) -> io::Result<()> {
    let elsewhere = match std::fs::symlink_metadata(path) {
        Ok(found) if identity_of(&found) == identity_of(&file.metadata()?) => {
            std::fs::remove_file(path)?;
            return gone_from_drive(crate::files::folder_of(path));
        }
        Ok(_) => moved(),
        Err(error) => error,
    };
    let held = file.metadata()?;
    if held.nlink() != 0 {
        return Err(elsewhere);
    }
    // Someone else removed it.
    gone_with_its_folder(path, held.dev())
}

/// Whether what was made at `path` on the volume `made_on`, and is not there now, is gone from the
/// drive too: its folder tells whether the drive took that or, where that went with it, the nearest
/// one above. One on another volume does not, as where a drive taken out was mounted; nor, though
/// the drive is there, one of an overlay that numbers its files by the layers they lie in.
pub(crate) fn gone_with_its_folder(path: &Path, made_on: u64) -> io::Result<()> {
    // A relative path ends in an empty one: the current folder.
    let mut above = path.ancestors().skip(1).map(|folder| match folder {
        folder if folder.as_os_str().is_empty() => Path::new("."),
        folder => folder,
    });
    let there = above.find_map(|folder| {
        let found = std::fs::metadata(folder).ok()?;
        Some((folder, found.dev()))
    });
    match there {
        Some((folder, volume)) if volume == made_on => gone_from_drive(folder),
        _ => Err(unanswered()),
    }
}

/// Whether what was removed from `folder`, or not found there, is gone from the drive too, as
/// [`settled`] tells of a folder held.
pub(crate) fn gone_from_drive(folder: &Path) -> io::Result<()> {
    // By the `.` in it, so that a link to the folder is followed.
    settled(libc::AT_FDCWD, &c_path(&folder.join("."))?, flushed)
}

#[cfg(test)]
mod tests {
    use super::super::place::identity_at;
    use super::*;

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
        for path in ["spc-nothing", "spc-nothing/within"] {
            gone_with_its_folder(Path::new(path), volume).unwrap();
        }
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
        assert!(folder.join("theirs/kept").exists());
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
