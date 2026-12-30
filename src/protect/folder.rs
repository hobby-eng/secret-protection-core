//! [`WritableFolder`]: a folder made new before isolation, the one place where
//! [`super::Isolation::enter_with_folders`] lets a program write.
#![allow(
    unsafe_code,
    reason = "mkdirat, fchmod, openat, unlinkat, fstatat and fstat are foreign functions"
)]
#![cfg_attr(
    not(any(target_os = "linux", target_os = "android", target_os = "macos")),
    allow(
        dead_code,
        reason = "only systems that grant folders check one before they grant it"
    )
)]

#[cfg(target_os = "macos")]
use std::ffi::OsString;
use std::ffi::{CStr, CString};
use std::fmt;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "macos")]
use std::path::Component;
use std::path::{Path, PathBuf};

use crate::files::{PublishError, StagedFolder};
use crate::os::{Drive, Within, wide};

/// How a folder is held: on Linux a handle that reads nothing, which Landlock takes.
#[cfg(any(target_os = "linux", target_os = "android"))]
const HOLD: libc::c_int = libc::O_PATH;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const HOLD: libc::c_int = libc::O_RDONLY;

/// A folder that [`WritableFolder::create`] made new, this user's, and held open, so that
/// isolation can let the program write beneath it and nowhere else. Isolation grants it only
/// while its path still leads to it and it is empty.
pub struct WritableFolder {
    descriptor: OwnedFd,
    path: PathBuf,
    /// Device and inode, as made.
    identity: (u64, u64),
    /// Its drive, as it stood before the folder was made.
    drive: Drive,
    private: bool,
    filled: bool,
}

impl WritableFolder {
    /// Makes the folder at `path` with mode 0700, inside its parent as opened once, which no one
    /// else may change; it must not exist yet. Refused when the folder made is not this user's;
    /// the folder is then removed again, best effort, where it is still the one made and this
    /// user's. A file system that keeps no Unix modes (FAT, exFAT, NTFS, many network mounts)
    /// gives it the mount's: [`WritableFolder::is_private`] says which. Isolation checks the path
    /// as given, so a relative one stops leading to it after a change of directory; a final `/`
    /// or `/.`, a doubled `/` and a `/.` inside it are not kept.
    pub fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        // Without a final `/` or `/.`, after which a check of the path would follow a link there.
        let path: PathBuf = path.as_ref().components().collect();
        let path = path.as_path();
        let (parent, name) = parent_of(path)?;
        let (device, inode) = identity(&status(parent.as_raw_fd())?);
        let drive = Drive::numbered((device, inode.into()));
        // SAFETY: a NUL-terminated name, relative to the parent held. mkdirat refuses a name
        // that exists and follows no symbolic link at it.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // The folder made, as the parent lists it now: the one `hold` must open, and the only
        // one a failure removes again.
        let made = identity(&entry(&parent, &name)?);
        let held = Self::hold(&parent, &name, path, made, drive);
        // SAFETY: geteuid takes nothing and only answers.
        let user = unsafe { libc::geteuid() };
        if held.is_err()
            && entry(&parent, &name).is_ok_and(|now| identity(&now) == made && now.st_uid == user)
        {
            // SAFETY: as above; removes the folder this call made, which is still empty.
            unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) };
        }
        held
    }

    /// Holds the folder `name` that `create` made in `parent` as `made`, after setting its mode
    /// to 0700 against a umask that took the owner's write or search bit, through the folder
    /// itself, never a link or another folder put in its place; a file system without modes
    /// ignores it. A umask that took the owner's read bit makes it fail, and `create` removes
    /// the folder again.
    fn hold(
        parent: &OwnedFd,
        name: &CStr,
        path: &Path,
        made: (u64, u64),
        drive: Drive,
    ) -> io::Result<Self> {
        let opened = open_at(
            parent.as_raw_fd(),
            name.to_bytes(),
            libc::O_RDONLY | libc::O_NOFOLLOW,
        )?;
        let found = status(opened.as_raw_fd())?;
        // SAFETY: geteuid takes nothing and only answers.
        if identity(&found) != made || found.st_uid != unsafe { libc::geteuid() } {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the folder made was replaced, or is not this user's",
            ));
        }
        // SAFETY: fchmod takes a descriptor this function owns and a mode.
        unsafe { libc::fchmod(opened.as_raw_fd(), 0o700) };
        let descriptor = open_at(opened.as_raw_fd(), b".", HOLD)?;
        let status = status(descriptor.as_raw_fd())?;
        let private = status.st_mode & 0o777 == 0o700
            && !past_the_mode(opened.as_raw_fd())
            && settled_above(descriptor.as_raw_fd())
            && settled_on_the_way(path);
        Ok(Self {
            descriptor,
            path: path.to_owned(),
            identity: made,
            drive,
            private,
            filled: false,
        })
    }

    /// The path it was made at.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The number under which [`crate::open_channels`] lists the descriptor that holds the folder,
    /// to name among the expected channels of [`crate::OpenChannels::only`].
    pub fn channel(&self) -> Option<i32> {
        crate::os::number_of(&self.descriptor)
    }

    /// Whether only this user can reach it, as made, by the owner and mode the file system reports:
    /// a mount that keeps no Unix modes may report this user and 0700 for every file, and then the
    /// mount's own options set the access. On macOS also false where an access list on it or
    /// above it allows anything to anyone, or where someone else could move it or a folder above
    /// it, or change a symbolic link on its path (docs/API.md).
    pub fn is_private(&self) -> bool {
        self.private
    }

    /// Whether its path still leads to the folder held and it is empty, as isolation requires of
    /// each folder before it grants it: ask it of each where [`super::Protection::FolderWrites`]
    /// was refused. Where all are, it was the process: isolated before, or on macOS with no
    /// sandbox, on Linux with no Landlock layer or filter of this crate; or on macOS a folder's
    /// path that the sandbox profile cannot hold: one with a quotation mark or a backslash, not in
    /// UTF-8, or that the system does not give (docs/API.md). An answer of this moment.
    pub fn still_new(&self) -> bool {
        self.at_its_path().unwrap_or(false) && empty(&self.descriptor).unwrap_or(false)
    }

    /// Whether its path leads to the folder held now, a link at it not followed.
    fn at_its_path(&self) -> io::Result<bool> {
        let now = std::fs::symlink_metadata(&self.path)?;
        Ok((now.dev(), now.ino()) == self.identity)
    }

    /// Has `write` fill the folder, before the isolation that grants it or after, for a program
    /// that can make nothing beside it any more, as [`crate::publish_new_folder`] would. The writer
    /// makes files and folders through a [`StagedFolder`], each new and private, or on a volume
    /// that keeps no access rights as the volume makes them, at the names they keep: they are seen
    /// there, half written, until this returns. The writer flushes what must be on the disk.
    ///
    /// After a failure, a stop signal that came meanwhile (`Stopped`) and a panic of `write` too,
    /// what the writer made this way is removed again, the last first, each only while its name
    /// still leads to it, which the name alone tells on a volume without access rights, or one that
    /// numbers a file by its name; what anyone put into the folder otherwise stays, and the folder
    /// can be filled once more. `LeftCopy` where something of it may stay: a removal failed, also
    /// that of what was refused as it was made, or its drive did not confirm it, the drive was taken
    /// out, something else lies at its name, a folder it made holds what is not its own, or the
    /// folder holds it under another name: after a rename by the writer, or as NFS and many FUSE
    /// file systems keep a removed file until it is closed. A mount that numbers each name by
    /// itself, as sshfs does, does not tell the last, and FAT32 and exFAT may not where the system
    /// does not know when a file was made, as Android: a writer that renames what it made looks
    /// for it there itself after a failure. Filled once, it is `Taken`.
    ///
    /// The path is looked at first: where it no longer leads to the folder, `Replaced`, and the
    /// writer is not called. After the writer the first failure is the answer: its own error, a
    /// stop signal, and only where neither came a second look at the path, `Replaced` too. So an
    /// error of the writer and `Stopped` do not tell where the path leads by then.
    ///
    /// [`crate::remove_left`] does not know of it, but for one file: before the writer runs, an
    /// empty file made in the folder and removed shows what the volume keeps, and where that one
    /// cannot be removed `LeftCopy` names it instead of the folder and `remove_left` tries again.
    /// Isolation grants no folder it lies in. A panic goes on to the caller, which hears nothing of
    /// what stayed.
    pub fn fill<T>(
        &mut self,
        write: impl FnOnce(&StagedFolder) -> io::Result<T>,
    ) -> Result<T, PublishError> {
        if self.filled {
            return Err(PublishError::Taken(self.path.clone()));
        }
        let still_there = || self.at_its_path().unwrap_or(false);
        if !still_there() {
            return Err(PublishError::Replaced(self.path.clone()));
        }
        let within = Within::granted(self.descriptor.as_fd(), &self.path)?;
        let filled = crate::files::fill(within, &self.path, still_there, write)?;
        self.filled = true;
        Ok(filled)
    }

    /// Removes the folder where no [`WritableFolder::fill`] succeeded, it is empty and its path
    /// still leads to it, through no link at its name; an error where it was not removed, as
    /// `NotFound` where nothing is at its path, or may not have been, as on a drive taken out. A
    /// filled one stays, and that is no error. An isolation that granted it refuses its removal,
    /// and it stays. Dropped, the folder stays.
    pub fn remove(self) -> io::Result<()> {
        if self.filled {
            return Ok(());
        }
        let (device, inode) = self.identity;
        let removed = parent_of(&self.path).and_then(|(parent, name)| {
            crate::os::remove_folder(parent, &name, (device, inode.into()))
        });
        match removed {
            // Said only where its own drive tells so.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                crate::os::gone_with_its_folder(&self.path, device, &self.drive).and(Err(error))
            }
            removed => removed,
        }
    }
}

impl AsFd for WritableFolder {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.descriptor.as_fd()
    }
}

impl AsRawFd for WritableFolder {
    fn as_raw_fd(&self) -> RawFd {
        self.descriptor.as_raw_fd()
    }
}

impl fmt::Debug for WritableFolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WritableFolder")
            .field("path", &self.path)
            .field("private", &self.private)
            .finish_non_exhaustive()
    }
}

/// The folder that `path` lies in, held open, and the name that it has there.
fn parent_of(path: &Path) -> io::Result<(OwnedFd, CString)> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path names no folder"))?;
    let parent = crate::files::folder_of(path).as_os_str().as_bytes();
    let parent = open_at(libc::AT_FDCWD, parent, HOLD)?;
    Ok((parent, CString::new(name.as_bytes())?))
}

/// Opens `name`, relative to `directory`, as a directory: an owned descriptor.
fn open_at(directory: RawFd, name: &[u8], flags: libc::c_int) -> io::Result<OwnedFd> {
    let name = CString::new(name)?;
    // SAFETY: a NUL-terminated name, read for the call.
    let opened = unsafe {
        wide::openat(
            directory,
            name.as_ptr(),
            flags | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if opened < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor, owned once here; it is held above standard error, so that a
    // standard stream the caller closed stays closed.
    crate::os::above_streams(unsafe { OwnedFd::from_raw_fd(opened) })
}

/// The entry `name` in `parent`, not followed if it is a link.
fn entry(parent: &OwnedFd, name: &CStr) -> io::Result<wide::stat> {
    let mut status = std::mem::MaybeUninit::<wide::stat>::uninit();
    // SAFETY: a NUL-terminated name; fstatat fills the stat when it succeeds.
    let read = unsafe {
        wide::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            status.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if read != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: filled by the call that just succeeded.
    Ok(unsafe { status.assume_init() })
}

/// Whether no one but this user and root can move the folder held by `descriptor`: each folder
/// above it, up to the root, belongs to one of them, and its group and others may write in it
/// only with the sticky bit, which keeps them from moving what is not theirs; no access list
/// there allows anything to anyone. Only macOS, whose sandbox grants a folder by its path; a
/// Landlock rule holds the folder itself, wherever it is moved.
#[cfg(target_os = "macos")]
fn settled_above(descriptor: RawFd) -> bool {
    // SAFETY: geteuid takes nothing and only answers.
    let user = unsafe { libc::geteuid() };
    let settled = |status: &wide::stat| {
        let writable_by_others = status.st_mode & 0o022 != 0;
        let sticky = status.st_mode & libc::S_ISVTX != 0;
        (status.st_uid == user || status.st_uid == 0) && (!writable_by_others || sticky)
    };
    let Ok(mut current) = open_at(descriptor, b"..", HOLD) else {
        return false;
    };
    // Deeper than any path can be, so that a loop the system should never show ends.
    for _ in 0..libc::PATH_MAX {
        let (Ok(here), Ok(above)) = (
            status(current.as_raw_fd()),
            open_at(current.as_raw_fd(), b"..", HOLD),
        ) else {
            return false;
        };
        if !settled(&here) || past_the_mode(current.as_raw_fd()) {
            return false;
        }
        // The root is its own parent.
        match status(above.as_raw_fd()) {
            Ok(top) if identity(&top) == identity(&here) => return true,
            Ok(_) => current = above,
            Err(_) => return false,
        }
    }
    false
}

/// Whether no one but this user and root can change where `path` leads before its last name,
/// the folder itself: every folder a name of it is looked up in is settled as above, a name in a
/// folder others may write in is theirs, and so is every symbolic link on the way. Only macOS, as
/// for [`settled_above`], which walks the folder's real parents and so misses a link that another
/// user can point elsewhere, along with the path the program writes by.
#[cfg(target_os = "macos")]
fn settled_on_the_way(path: &Path) -> bool {
    // SAFETY: geteuid takes nothing and only answers.
    let user = unsafe { libc::geteuid() };
    let ours = |owner: u32| owner == user || owner == 0;
    let start = if path.is_absolute() {
        Ok(PathBuf::from("/"))
    } else {
        std::env::current_dir()
    };
    let Ok(mut folder) = start else {
        return false;
    };
    // The names still to look up, the next one last; a link puts its target's names first.
    let mut names = Vec::new();
    push_names(&mut names, path);
    let mut links = 0;
    while names.len() > 1 {
        let Some(name) = names.pop() else { break };
        match name.as_bytes() {
            b"/" => folder = PathBuf::from("/"),
            b"." => {}
            b".." => {
                folder.pop();
            }
            _ => {
                let (Ok(here), Ok(entry)) = (
                    std::fs::symlink_metadata(&folder),
                    std::fs::symlink_metadata(folder.join(&name)),
                ) else {
                    return false;
                };
                let shared = here.mode() & 0o022 != 0;
                // S_ISVTX, the sticky bit, whose type differs between systems.
                let sticky = here.mode() & 0o1000 != 0;
                // A folder that cannot be opened cannot be checked: not settled, as above.
                let past = match open_at(libc::AT_FDCWD, folder.as_os_str().as_bytes(), HOLD) {
                    Ok(held) => past_the_mode(held.as_raw_fd()),
                    Err(_) => true,
                };
                if !ours(here.uid()) || (shared && (!sticky || !ours(entry.uid()))) || past {
                    return false;
                }
                if entry.file_type().is_symlink() {
                    links += 1;
                    let Ok(target) = std::fs::read_link(folder.join(&name)) else {
                        return false;
                    };
                    if links > 32 || !ours(entry.uid()) {
                        return false;
                    }
                    push_names(&mut names, &target);
                } else {
                    folder.push(&name);
                }
            }
        }
    }
    true
}

/// Puts the names of `path` before `names`, so that they are looked up next and in order, its
/// root as `/`.
#[cfg(target_os = "macos")]
fn push_names(names: &mut Vec<OsString>, path: &Path) {
    for component in path.components().rev() {
        names.push(match component {
            Component::RootDir => OsString::from("/"),
            other => other.as_os_str().to_owned(),
        });
    }
}

/// Elsewhere a Landlock rule holds the folder itself, wherever it is moved or its path leads.
#[cfg(not(target_os = "macos"))]
fn settled_above(_: RawFd) -> bool {
    true
}

#[cfg(not(target_os = "macos"))]
fn settled_on_the_way(_: &Path) -> bool {
    true
}

/// Whether others may reach the folder held by `descriptor` past its mode, or it cannot be
/// told: on macOS an access list that allows anything to anyone, or a volume mounted to ignore
/// owners and modes. Elsewhere the mode holds what a list may grant, and iOS gives each app its
/// own user.
#[cfg(target_os = "macos")]
fn past_the_mode(descriptor: RawFd) -> bool {
    crate::os::listed_access(descriptor) || crate::os::owners_ignored(descriptor)
}

#[cfg(not(target_os = "macos"))]
fn past_the_mode(_descriptor: RawFd) -> bool {
    false
}

fn status(descriptor: RawFd) -> io::Result<wide::stat> {
    let mut status = std::mem::MaybeUninit::<wide::stat>::uninit();
    // SAFETY: fstat fills the stat when it succeeds.
    if unsafe { wide::fstat(descriptor, status.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: filled by the call that just succeeded.
    Ok(unsafe { status.assume_init() })
}

/// Device and inode as `MetadataExt` gives them, which `still_new` compares against.
#[allow(
    clippy::useless_conversion,
    clippy::cast_sign_loss,
    clippy::unnecessary_cast,
    reason = "the types of st_dev and st_ino differ between systems; MetadataExt casts the same way"
)]
fn identity(status: &wide::stat) -> (u64, u64) {
    (status.st_dev as u64, u64::from(status.st_ino))
}

/// Whether the folder held by `descriptor` lists nothing but `.` and `..`.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn empty(descriptor: &OwnedFd) -> io::Result<bool> {
    crate::os::is_empty(descriptor.as_raw_fd())
}

/// Other systems grant no folder, so none is checked.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn empty(_descriptor: &OwnedFd) -> io::Result<bool> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    /// A final `/.` is no part of the path kept, which a check follows by name, nor is what names
    /// nothing inside it.
    #[test]
    fn a_folder_keeps_its_path_without_a_final_separator() {
        let place = crate::fixture_root("folder-test");
        let made = place.join("made");
        let folder = WritableFolder::create(format!("{}//./made/.", place.display())).unwrap();
        assert_eq!(folder.path().as_os_str(), made.as_os_str());
        assert!(folder.still_new());
        // The folder moved away and a link to it put at its path: the path leads to it no more.
        let moved = place.join("moved");
        std::fs::rename(&made, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &made).unwrap();
        assert!(!folder.still_new());
        drop(folder);
        std::fs::remove_file(&made).unwrap();
        std::fs::remove_dir(&moved).unwrap();
        std::fs::remove_dir(&place).unwrap();
    }
}
