//! The place a save goes into on Windows: its folder held open, a private folder of the save in it,
//! and what the save stages in that, made and given its name through handles, and removed through
//! them or, beneath the private folder held, by name.
#![allow(
    unsafe_code,
    reason = "CreateFileW, SetFileInformationByHandle and GetSecurityInfo are foreign functions"
)]

use std::cell::Cell;
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf};
use std::ptr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfo, FileRenameInfo, OPEN_EXISTING,
    READ_CONTROL, SetFileInformationByHandle,
};

use super::folder::{
    Identity, Mark, create_folder, create_private_file, device_name, final_path, identity_of,
    information_of, keeps_access_lists, mark_of, not_private, open_folder,
};
use super::parent::Parent;
use super::wide_path;
use crate::os::LeftAtName;

/// The folder a save goes into, held open from the save's start to its end, sharing no right to
/// move or remove it: no one may move it then, nor a folder above it, as NTFS and ReFS keep a
/// folder with something open in it in place.
pub(crate) struct Place {
    /// Held, never read: holding it keeps the folder in place.
    _folder: OwnedHandle,
    path: PathBuf,
    /// The volume keeps no access lists, and the caller allows that.
    open: bool,
    /// What it is, asked while the drive is surely there; `None` where nothing told it.
    identity: Option<Identity>,
}

/// What a save staged: a private folder of the save's own in the place, held open with the right
/// to remove it, whose entries only this user may change, and in it the file or folder staged. A
/// staged folder is held open with the right to rename it; a staged file by the writer's own
/// handle. Each is let go of, taken, once removed.
pub(crate) struct Staged {
    container: Cell<Option<Arc<OwnedHandle>>>,
    container_name: OsString,
    name: OsString,
    held: Cell<Option<OwnedHandle>>,
    identity: Identity,
}

/// A folder a save staged, or one made in it, held open: what is made in it lies in its path,
/// beneath the private folder held, whose entries only this user may change.
pub(crate) struct Within {
    /// Holding it keeps the folder's identity checked.
    folder: OwnedHandle,
    path: PathBuf,
    open: bool,
    /// What was made in it and beneath it and not removed at its name again, for
    /// [`Within::taking_away`] to look for ([`mark_of`]): each by itself, as a volume such
    /// as FAT32 may give what tells one to the next, and Windows the time of one to the next at its
    /// name.
    all_made: Arc<Mutex<Vec<Option<Mark>>>>,
}

/// What something was made as.
pub(crate) type MadeAs = Identity;

/// What the writer of a [`Within`] made, for [`Within::take_away`]: as what, and its place among all
/// that was made.
#[derive(Clone, Copy)]
pub(crate) struct Noted {
    made: MadeAs,
    place: usize,
}

/// What a save staged, for a cleanup after the save itself has ended: its private folder, held
/// through the save's own handle, which keeps it in place, so that no record can fail for want of
/// another, and the name and identity of what lies in it. `container` is `None` for a private
/// folder that the save had let go of already, and `identity` where nothing told it: only the save
/// makes anything in its private folder, so there the name tells it. `made` is false where the step
/// that was to make it failed and says nothing of what stayed: the volume may refuse the very name
/// to a look too then. `made_in` is the folder that the private one was made in.
pub(crate) struct Left {
    container: Option<Arc<OwnedHandle>>,
    path: PathBuf,
    name: OsString,
    identity: Option<Identity>,
    made: bool,
    made_in: Parent,
}

/// Whether what `handle` holds is a folder, and no link or junction: asked in a way that FAT32
/// answers too, which knows no `FileAttributeTagInfo`.
pub(super) fn is_folder(handle: &OwnedHandle) -> io::Result<bool> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    };
    let attributes = information_of(handle.as_handle())?.dwFileAttributes;
    Ok(
        attributes & FILE_ATTRIBUTE_DIRECTORY != 0
            && attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0,
    )
}

/// A new private folder at `path` in `parent`, held open with `access`, without the right to move
/// or remove it shared: taken only where it is a folder, empty and this user's alone, but on an
/// `open` volume; else removed again ([`removed_or_left`]) and refused.
fn new_held_folder(
    path: &Path,
    access: u32,
    open: bool,
    parent: &Parent,
) -> io::Result<OwnedHandle> {
    let wide = wide_path(path)?;
    create_folder(&wide)?;
    open_held(&wide, access | READ_CONTROL, FILE_FLAG_OPEN_REPARSE_POINT)
        .and_then(|held| {
            if is_made(&held, path, open)? {
                Ok(held)
            } else {
                Err(not_private())
            }
        })
        .map_err(|error| removed_or_left(error, path, parent))
}

/// The `error` for which the folder just made at `path` is refused, once that is removed again by
/// its name, which takes an empty one alone; where it may stay, a [`LeftAtName`]. One that is not
/// found was removed by someone else, where `parent`, the folder it was made in, is there still.
fn removed_or_left(error: io::Error, path: &Path, parent: &Parent) -> io::Error {
    #[cfg(test)]
    if super::folder::made_is_refused() {
        return LeftAtName::by(error, true);
    }
    let gone = match std::fs::remove_dir(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => parent.holds_no_more(path).is_ok(),
        removed => removed.is_ok(),
    };
    if gone {
        error
    } else {
        LeftAtName::by(error, true)
    }
}

/// The `error` for which the file just made, held as `handle` with the right to remove it, is
/// refused, once it is marked to go as that handle closes, wherever it lies by then; where it may
/// stay, a [`LeftAtName`].
pub(super) fn marked_or_left(error: io::Error, handle: &impl AsRawHandle) -> io::Error {
    #[cfg(test)]
    if super::folder::made_is_refused() {
        return LeftAtName::by(error, false);
    }
    match mark_deleted(handle) {
        Ok(()) => error,
        Err(_) => LeftAtName::by(error, false),
    }
}

/// What the file or folder that `handle` holds is, there and under whatever name.
fn told_of(handle: &impl AsHandle) -> io::Result<(MadeAs, Mark)> {
    let handle = handle.as_handle();
    Ok((identity_of(handle)?, mark_of(handle)?))
}

/// A new private folder at `path` in `parent`, held with the right to list it, and what tells it;
/// removed again where nothing does.
fn new_identified_folder(
    path: &Path,
    open: bool,
    parent: &Parent,
) -> io::Result<(OwnedHandle, (MadeAs, Mark))> {
    let held = new_held_folder(path, FILE_LIST_DIRECTORY, open, parent)?;
    match told_of(&held) {
        Ok(made) => Ok((held, made)),
        Err(error) => {
            drop(held);
            Err(removed_or_left(error, path, parent))
        }
    }
}

/// A new private file at `path`, for writing, and what tells it; removed again where nothing does.
fn new_identified_file(path: &Path, open: bool) -> io::Result<(std::fs::File, (MadeAs, Mark))> {
    let file = create_private_file(path, open)?;
    match told_of(&file) {
        Ok(made) => Ok((file, made)),
        Err(error) => Err(marked_or_left(error, &file)),
    }
}

/// Whether the folder `handle` holds, opened with READ_CONTROL at `path`, is as one this crate just
/// made: a folder and no link, on a volume that keeps access lists, this user's alone, also for
/// what is made in it, or on an `open` volume, which keeps none, and empty.
pub(super) fn is_made(handle: &OwnedHandle, path: &Path, open: bool) -> io::Result<bool> {
    #[cfg(test)]
    if super::folder::made_is_refused() {
        return Ok(false);
    }
    let keeps = keeps_access_lists(handle)?;
    Ok(is_folder(handle)?
        && keeps != open
        && (open || folder_user_alone(handle.as_raw_handle())?)
        && std::fs::read_dir(path)?.next().is_none())
}

/// Marks what `handle`, opened with DELETE, holds for deletion: it goes once its last handle is
/// closed.
pub(super) fn mark_deleted(handle: &impl AsRawHandle) -> io::Result<()> {
    let gone = FILE_DISPOSITION_INFO {
        DeleteFile: u8::from(true),
    };
    // SAFETY: a live handle opened with DELETE, and a FILE_DISPOSITION_INFO that lives for the
    // call.
    let marked = unsafe {
        SetFileInformationByHandle(
            handle.as_raw_handle(),
            FileDispositionInfo,
            (&raw const gone).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    if marked == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Removes what `handle`, opened with DELETE, holds: its name goes once that handle is closed,
/// whoever else has it open, so that the folder it lies in can go next; as [`mark_deleted`] where
/// the volume or an older Windows cannot do that. A folder goes only where it is empty.
pub(super) fn delete(handle: &impl AsRawHandle) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        FILE_DISPOSITION_INFO_EX, FileDispositionInfoEx,
    };
    let gone = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    // SAFETY: a live handle opened with DELETE, and a FILE_DISPOSITION_INFO_EX that lives for the
    // call.
    let deleted = unsafe {
        SetFileInformationByHandle(
            handle.as_raw_handle(),
            FileDispositionInfoEx,
            (&raw const gone).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if deleted == 0 {
        return mark_deleted(handle);
    }
    Ok(())
}

/// `NotFound` counts as done, for a later step to confirm: Windows answers so for every path of a
/// drive or a share that is gone, too.
fn gone(removed: io::Result<()>) -> io::Result<()> {
    match removed {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
}

/// What lies at `path` itself, a link not followed.
fn shown(path: &Path) -> io::Result<std::fs::Metadata> {
    #[cfg(test)]
    crate::os::before_a_look();
    std::fs::symlink_metadata(path)
}

/// Removes what a look found at `path`: a `folder` with all it holds, or a file.
fn taken(path: &Path, folder: bool) -> io::Result<()> {
    #[cfg(test)]
    crate::os::before_a_look();
    gone(if folder {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    })
}

/// What the folder at `path` holds.
fn listed(path: &Path) -> io::Result<std::fs::ReadDir> {
    #[cfg(test)]
    crate::os::before_a_look();
    #[cfg(test)]
    if super::folder::AWAY.get() {
        super::folder::AWAY.set(!super::folder::BACK.take());
        return Err(io::ErrorKind::NotFound.into());
    }
    std::fs::read_dir(path)
}

/// Removes the `entries` listed of a folder held, which only this user may change, by name. One
/// that is gone since, as a virus scanner may remove a file, counts as removed: the folder, which
/// goes through its handle after them, tells where one is there still.
fn empty_out(entries: impl Iterator<Item = io::Result<std::fs::DirEntry>>) -> io::Result<()> {
    for entry in entries {
        let entry = entry?;
        taken(&entry.path(), entry.file_type()?.is_dir())?;
    }
    Ok(())
}

/// Whether the path of a file reserved leads to it still: its handle shares no right to move or
/// remove it, nor a folder above it, so it does.
#[expect(
    clippy::unnecessary_wraps,
    reason = "Unix looks the name up, which can fail"
)]
pub(crate) const fn still_at(_file: &std::fs::File, _path: &Path) -> io::Result<bool> {
    Ok(true)
}

/// Removes the file reserved as `file` through its handle, gone once that is closed.
pub(crate) fn remove_reserved(
    file: &std::fs::File,
    _path: &Path,
    _drive: &crate::os::Drive,
) -> io::Result<()> {
    mark_deleted(file)
}

impl Place {
    /// Holds the folder of `target`, and gives the name that `target` takes in it; `allowed` says
    /// whether a volume that keeps no access lists will do.
    pub(crate) fn of(target: &Path, allowed: crate::os::Allowed) -> io::Result<(Self, OsString)> {
        let name = target
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path names no file"))?;
        // A device's name or a stream is refused here, as the `\\?\` path below takes either.
        let name = plain(name)?;
        let parent = crate::files::folder_of(target);
        let absolute = std::path::absolute(parent)?;
        // Listing takes part in sharing, as reading attributes alone does not.
        let access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES;
        let folder = open_held(&wide_path(&absolute)?, access, 0)?;
        let path = path_of_held(&folder)?;
        let open = allowed.open_volume && !keeps_access_lists(&folder)?;
        let identity = identity_of(folder.as_handle()).ok();
        Ok((
            Self {
                _folder: folder,
                path,
                open,
                identity,
            },
            name.to_owned(),
        ))
    }

    /// The folder's path, as Windows gives it.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The folder, for the record of what is made in it and stays.
    pub(crate) const fn as_parent(&self) -> Parent {
        Parent::made_as(self.identity)
    }

    /// The drive of this folder, which nothing asks here.
    #[expect(clippy::unused_self, reason = "the folder tells on Unix")]
    pub(crate) const fn drive(&self) -> crate::os::Drive {
        crate::os::Drive
    }

    /// Whether what is made here is this user's alone: not on a volume without access lists.
    pub(crate) const fn is_private(&self) -> bool {
        !self.open
    }

    /// A new file named `name` in the place itself, private where the volume keeps that, which its
    /// handle may remove.
    pub(crate) fn make_file(&self, name: &OsStr) -> io::Result<std::fs::File> {
        create_private_file(&self.path.join(name), self.open)
    }

    /// A new folder named `name` in the place itself, private where the volume keeps that.
    pub(crate) fn make_folder(&self, name: &OsStr) -> io::Result<MadeAs> {
        new_identified_folder(&self.path.join(name), self.open, &self.as_parent())
            .map(|(_, (made, _))| made)
    }

    /// Removes the folder that [`Place::make_folder`] made at `name`, where it is empty and the
    /// name still leads to it.
    pub(crate) fn unmake_folder(&self, name: &OsStr, made: MadeAs) -> io::Result<()> {
        remove_made(&self.path.join(name), made).map(drop)
    }

    /// The path of the private folder a save staged in, for messages.
    pub(crate) fn path_of(&self, staged: &Staged) -> PathBuf {
        self.path.join(&staged.container_name)
    }

    /// A new private folder of the save named `container` in the place, held with the right to
    /// remove it. One that was refused and stays is recorded, and the error tells its path.
    fn new_container(&self, container: &OsStr) -> io::Result<OwnedHandle> {
        let path = self.path.join(container);
        let parent = self.as_parent();
        new_held_folder(&path, DELETE | FILE_LIST_DIRECTORY, self.open, &parent)
            .map_err(|error| LeftAtName::recorded(error, || (path, parent)))
    }

    /// A new private file named `name` in a new private folder of the save named `container`,
    /// which its handle may rename.
    pub(crate) fn new_file(
        &self,
        container: &OsStr,
        name: &OsStr,
    ) -> io::Result<(std::fs::File, Staged)> {
        let held = self.new_container(container)?;
        match new_identified_file(&self.path.join(container).join(name), self.open) {
            Ok((file, (identity, _))) => Ok((
                file,
                Staged {
                    container: Cell::new(Some(Arc::new(held))),
                    container_name: container.to_owned(),
                    name: name.to_owned(),
                    held: Cell::new(None),
                    identity,
                },
            )),
            Err(error) => Err(self.abandoned(held, container, name, error)),
        }
    }

    /// The `error` of a step that staged nothing in the private folder `held` of the save named
    /// `container`, which goes, what the step made as `name` there removed before; where it stays,
    /// it is recorded and the error tells its path.
    fn abandoned(
        &self,
        held: OwnedHandle,
        container: &OsStr,
        name: &OsStr,
        error: io::Error,
    ) -> io::Error {
        let made = LeftAtName::is(&error);
        let error = LeftAtName::untold(error);
        if mark_deleted(&held).is_ok() {
            return error;
        }
        let path = self.path.join(container);
        crate::files::note(Left {
            container: Some(Arc::new(held)),
            path: path.clone(),
            name: name.to_owned(),
            identity: None,
            made,
            made_in: self.as_parent(),
        });
        crate::os::Leftover::of(path, error)
    }

    /// A new private folder named `name` in a new private folder of the save named `container`,
    /// held as made.
    pub(crate) fn new_folder(&self, container: &OsStr, name: &OsStr) -> io::Result<Staged> {
        let held_container = self.new_container(container)?;
        let made = new_held_folder(
            &self.path.join(container).join(name),
            DELETE | FILE_LIST_DIRECTORY,
            self.open,
            &Parent::of(&held_container),
        )
        .and_then(|held| match identity_of(held.as_handle()) {
            Ok(identity) => Ok((held, identity)),
            Err(error) => {
                // Gone as its handle closes here, before the folder it lies in, which else stays
                // with it.
                let _ = delete(&held);
                Err(error)
            }
        });
        match made {
            Ok((held, identity)) => Ok(Staged {
                container: Cell::new(Some(Arc::new(held_container))),
                container_name: container.to_owned(),
                name: name.to_owned(),
                held: Cell::new(Some(held)),
                identity,
            }),
            Err(error) => Err(self.abandoned(held_container, container, name, error)),
        }
    }

    /// Gives the staged file the name `name` through its handle, refused where it is taken: what
    /// is renamed is the object the handle holds, so no other can take the name.
    pub(crate) fn give_file(
        &self,
        _staged: &Staged,
        file: &std::fs::File,
        name: &OsStr,
    ) -> io::Result<crate::os::Given> {
        rename_held(file.as_raw_handle(), &self.path.join(name)).map(|()| crate::os::Given::Renamed)
    }

    /// Gives the staged folder the name `name` through its handle, refused where it is taken.
    pub(crate) fn give_folder(
        &self,
        staged: &Staged,
        name: &OsStr,
    ) -> io::Result<crate::os::Given> {
        let held = staged.held.take().ok_or(io::ErrorKind::NotFound)?;
        let renamed = rename_held(held.as_raw_handle(), &self.path.join(name));
        staged.held.set(Some(held));
        renamed.map(|()| crate::os::Given::Renamed)
    }

    /// The staged folder, held for a writer to fill, refused where its path no longer leads to it.
    pub(crate) fn within(&self, staged: &Staged) -> io::Result<Within> {
        let path = self.path_of(staged).join(&staged.name);
        let folder = open_folder(&wide_path(&path)?, FILE_LIST_DIRECTORY)?;
        if identity_of(folder.as_handle())? != staged.identity {
            return Err(moved());
        }
        Ok(Within {
            folder,
            path,
            open: self.open,
            all_made: Arc::default(),
        })
    }

    /// What was staged, for a cleanup after the save, holding its private folder with it.
    pub(crate) fn left(&self, staged: &Staged) -> Left {
        let container = staged.container.take();
        staged.container.set(container.clone());
        Left {
            container,
            path: self.path_of(staged),
            name: staged.name.clone(),
            identity: Some(staged.identity),
            made: true,
            made_in: self.as_parent(),
        }
    }

    /// Removes the private folder once a name was given: empty then, it goes once its handle is
    /// closed. A folder named stays held, as a file does by the save's handle, until then.
    pub(crate) fn finish(&self, staged: &Staged) -> io::Result<()> {
        let marked = match staged.container.take() {
            Some(held) => mark_deleted(held.as_ref()),
            None => Ok(()),
        };
        drop(staged.held.take());
        marked
    }

    /// Removes what was staged: a file, closed, by its name, where it is still what was made; a
    /// folder's contents by their names and the folder through its handle; then the private
    /// folder through its handle, which goes only empty. An error where any of it may stay, also on
    /// a drive that is gone, where no path leads to what the handles hold.
    pub(crate) fn remove(&self, staged: &Staged) -> io::Result<()> {
        let path = self.path_of(staged).join(&staged.name);
        match staged.held.take() {
            Some(held) => {
                let emptied = listed(&path)
                    .and_then(empty_out)
                    .and_then(|()| mark_deleted(&held));
                if emptied.is_err() {
                    staged.held.set(Some(held));
                    return emptied;
                }
                // Gone as its handle closes here.
            }
            None => match identity_at(&path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
                Ok(found) if found != staged.identity => return Err(moved()),
                Ok(_) => taken(&path, false)?,
            },
        }
        match staged.container.take() {
            Some(held) => {
                let marked = mark_deleted(held.as_ref());
                if marked.is_err() {
                    staged.container.set(Some(held));
                }
                marked
            }
            None => Ok(()),
        }
    }
}

/// Opens `name` with `access` and `flags`, sharing reading and writing but not the right to move
/// or remove it.
fn open_held(name: &[u16], access: u32, flags: u32) -> io::Result<OwnedHandle> {
    // SAFETY: a NUL-terminated name; the handle is owned below.
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | flags,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a handle the call just opened, which nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// `path`, absolute, as a verbatim path, which Windows takes as it is: `\\?\C:\…`, `\\?\UNC\…`.
pub(super) fn verbatim(path: &Path) -> io::Result<Vec<u16>> {
    let full: Vec<u16> = std::path::absolute(path)?
        .as_os_str()
        .encode_wide()
        .collect();
    let text = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
    let verbatim = if full.starts_with(&text(r"\\?\")) || full.starts_with(&text(r"\??\")) {
        full
    } else if let Some(share) = full.strip_prefix(text(r"\\").as_slice()) {
        text(r"\\?\UNC\")
            .into_iter()
            .chain(share.iter().copied())
            .collect()
    } else {
        text(r"\\?\").into_iter().chain(full).collect()
    };
    if verbatim.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a path with a NUL in it",
        ));
    }
    Ok(verbatim)
}

/// Renames what `handle` holds, opened with DELETE, to `to`, never replacing what is there:
/// `AlreadyExists` where something is.
fn rename_held(handle: std::os::windows::io::RawHandle, to: &Path) -> io::Result<()> {
    let name = verbatim(to)?;
    let bytes = name.len() * size_of::<u16>();
    let size = std::mem::offset_of!(FILE_RENAME_INFO, FileName) + bytes + size_of::<u16>();
    let too_long = || io::Error::new(io::ErrorKind::InvalidInput, "a path too long to rename to");
    let (length, size_u32) = (
        u32::try_from(bytes).map_err(|_| too_long())?,
        u32::try_from(size).map_err(|_| too_long())?,
    );
    // Zeroed words, aligned for the struct: ReplaceIfExists stays false, the name ends in a NUL.
    let mut buffer = vec![0_u64; size.div_ceil(size_of::<u64>())];
    let information = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: the buffer holds the struct and the name after it, with its NUL.
    unsafe {
        (&raw mut (*information).FileNameLength).write(length);
        ptr::copy_nonoverlapping(
            name.as_ptr(),
            (&raw mut (*information).FileName).cast::<u16>(),
            name.len(),
        );
    }
    // SAFETY: a live handle opened with DELETE, and a FILE_RENAME_INFO of `size` bytes.
    let renamed =
        unsafe { SetFileInformationByHandle(handle, FileRenameInfo, information.cast(), size_u32) };
    if renamed == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The volume's serial number and the index on it of what `path` names, a link not followed.
fn identity_at(path: &Path) -> io::Result<Identity> {
    identity_of(held_at(path)?.as_handle())
}

/// What `path` names, a link not followed, held to be asked what it is.
fn held_at(path: &Path) -> io::Result<OwnedHandle> {
    #[cfg(test)]
    crate::os::before_a_look();
    open_folder(&wide_path(path)?, FILE_READ_ATTRIBUTES)
}

/// Removes the file or empty folder at `path` where that is `made`, through the handle that tells
/// so: `NotFound` where nothing is there. What tells it under any name, where it had that one alone;
/// `None` where it had others, or that is not told.
pub(super) fn remove_made(path: &Path, made: Identity) -> io::Result<Option<Mark>> {
    #[cfg(test)]
    crate::os::before_a_look();
    let held = open_folder(&wide_path(path)?, DELETE | FILE_READ_ATTRIBUTES)?;
    if identity_of(held.as_handle())? != made {
        return Err(moved());
    }
    let one_name = information_of(held.as_handle())?.nNumberOfLinks <= 1;
    let mark = one_name.then(|| mark_of(held.as_handle()).ok()).flatten();
    delete(&held)?;
    Ok(mark)
}

/// The path Windows gives the folder held, in which every later name is made, not in one a link, a
/// junction or an alias leads to.
fn path_of_held(folder: &OwnedHandle) -> io::Result<PathBuf> {
    final_path(folder)
        .map(|units| PathBuf::from(OsString::from_wide(&units)))
        .ok_or_else(|| io::Error::other("Windows gives the folder held no path"))
}

/// `name` where Windows takes it as a name in the folder: not one it gives to a device, with no
/// `:`, which names a stream of a file, and with no dot or space at its end. An ordinary path
/// loses those, while the `\\?\` path a save works in keeps them, so what was saved would not be
/// found at the path given, nor opened by other programs.
pub(crate) fn plain(name: &OsStr) -> io::Result<&OsStr> {
    let bytes = name.as_encoded_bytes();
    let refused = if device_name(name) || bytes.contains(&b':') {
        "a name Windows gives to a device or a stream"
    } else if matches!(bytes.last(), Some(b'.' | b' ')) {
        "a name that ends with a dot or a space, which Windows drops from a path"
    } else {
        return Ok(name);
    };
    Err(io::Error::new(io::ErrorKind::InvalidInput, refused))
}

/// The refusal of a name that no longer leads to what was made.
pub(super) fn moved() -> io::Error {
    io::Error::other("a name of the save no longer leads to what the save made")
}

impl Within {
    /// The folder at `path`, which was there before, held in place to be filled; `None` where the
    /// path no longer leads to `identity`. On a volume that keeps no access lists it is an open
    /// one, as the folder was made there all the same.
    pub(super) fn granted(path: &Path, identity: Identity) -> io::Result<Option<Self>> {
        let access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES;
        let folder = match open_held(&wide_path(path)?, access, FILE_FLAG_OPEN_REPARSE_POINT) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            folder => folder?,
        };
        if identity_of(folder.as_handle())? != identity {
            return Ok(None);
        }
        let path = path_of_held(&folder)?;
        let open = !keeps_access_lists(&folder)?;
        Ok(Some(Self {
            folder,
            path,
            open,
            all_made: Arc::default(),
        }))
    }

    /// The folder's path, for messages.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    fn all_made(&self) -> MutexGuard<'_, Vec<Option<Mark>>> {
        self.all_made.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Notes what was just `made`, and what tells it under whatever name.
    fn note(&self, (made, mark): (MadeAs, Mark)) -> Noted {
        let mut all_made = self.all_made();
        all_made.push(Some(mark));
        let place = all_made.len() - 1;
        Noted { made, place }
    }

    /// A new private file named `name` in the folder, open for writing. Where one was refused and
    /// may stay, the error is a [`LeftAtName`].
    pub(crate) fn new_file(&self, name: &OsStr) -> io::Result<(std::fs::File, Noted)> {
        let (file, made) = new_identified_file(&self.path.join(plain(name)?), self.open)?;
        Ok((file, self.note(made)))
    }

    /// A new private folder named `name` in the folder, held as made: a folder, this user's
    /// alone, never one put at its name meanwhile; refused as [`Within::new_file`] says.
    pub(crate) fn new_folder(&self, name: &OsStr) -> io::Result<(Self, Noted)> {
        let path = self.path.join(plain(name)?);
        let (held, made) = new_identified_folder(&path, self.open, &Parent::of(&self.folder))?;
        let noted = self.note(made);
        let within = Self {
            folder: held,
            path,
            open: self.open,
            all_made: Arc::clone(&self.all_made),
        };
        Ok((within, noted))
    }

    /// Removes what a writer made at `name`, a path from this folder, where that still leads to
    /// it: a file, or a folder that is empty by now, through the handle that was checked.
    /// `Ok(false)` where nothing is found there, which counts as removed, for
    /// [`Within::taking_away`] to confirm. The record of what was made goes only where a number of
    /// its own tells that this was it, with its last name: else it may lie under another one, as a
    /// file that another program put at the name can have its index and its time.
    pub(crate) fn take_away(&self, name: &Path, noted: Noted, _folder: bool) -> io::Result<bool> {
        let Noted { made, place } = noted;
        let path = self.path.join(name);
        match remove_made(&path, made) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Ok(gone) => {
                if gone.is_some_and(|gone| gone.number.is_some())
                    && let Some(mark) = self.all_made().get_mut(place)
                {
                    *mark = None;
                }
            }
            Err(error) => return Err(error),
        }
        // On a volume such as FAT32, or an older Windows, it stays at its name while another
        // program has it open, and refuses the look.
        match identity_at(&path) {
            Ok(found) if found == made => Err(moved()),
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(true),
        }
    }

    /// Whether nothing is at `name`, a path from this folder, any more, for
    /// [`Within::taking_away`] to confirm.
    pub(crate) fn nothing_at(&self, name: &Path) -> bool {
        shown(&self.path.join(name)).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    }

    /// Has `take` take things away from this folder, which are gone where the folder's own path
    /// still leads to the folder held: its handle answers no more once its drive was gone, also
    /// where that is back. An error also where one of them lies in this folder under another name,
    /// as one that the writer renamed: by its number, or by its time where a look told that alone,
    /// of what was made or of what lies there, as on FAT32 every look does, and any may once.
    pub(crate) fn taking_away(&self, take: impl FnOnce() -> io::Result<bool>) -> io::Result<()> {
        use io::ErrorKind::{NotFound, PermissionDenied};
        let taken = take();
        let left = std::mem::take(&mut *self.all_made());
        taken?;
        if identity_at(&self.path)? != identity_of(self.folder.as_handle())? {
            return Err(moved());
        }
        let left = Vec::from_iter(left.into_iter().flatten());
        if left.is_empty() {
            return Ok(());
        }
        let numbers = BTreeSet::from_iter(left.iter().filter_map(|mark| mark.number));
        let unnumbered = left.iter().filter(|mark| mark.number.is_none());
        let unnumbered = BTreeSet::from_iter(unnumbered.map(|mark| mark.made));
        let times = BTreeSet::from_iter(left.iter().map(|mark| mark.made));
        let is_left = |found: &Mark| match found.number {
            Some(number) => numbers.contains(&number) || unnumbered.contains(&found.made),
            None => times.contains(&found.made),
        };
        for entry in listed(&self.path)? {
            match held_at(&entry?.path()).and_then(|held| mark_of(held.as_handle())) {
                Ok(found) if is_left(&found) => return Err(moved()),
                Ok(_) => {}
                // What refuses even this look is someone else's, or goes once it is closed.
                Err(error) if matches!(error.kind(), NotFound | PermissionDenied) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

impl Left {
    /// Where it was staged: its private folder.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Removes what lies in its private folder, held in place, where it is still what was staged,
    /// and then the folder through its handle, gone once that is closed. `Ok` only once nothing is
    /// left: whatever else is met is an error, for which the record stays, also where the name
    /// leads to something else, the folder still lists anything, or the drive is gone. A file
    /// another program has open goes from a volume such as FAT32, or an older Windows, only once
    /// it is closed, and a network file system may give it another name until then. A private
    /// folder that is not found is gone where the folder it was made in says so, which it does by
    /// its path alone: once that was moved or removed nothing tells. One marked for removal counts
    /// as gone, and no drive is asked whether it took any of this.
    pub(crate) fn remove(&self) -> io::Result<()> {
        let path = self.path.join(&self.name);
        let ours = match self.identity {
            Some(made) => identity_at(&path).map(|found| found == made),
            None => shown(&path).map(|_| true),
        };
        match ours {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            // The folder, which goes only empty, tells then whether anything was made.
            Err(_) if !self.made => {}
            Err(error) => return Err(error),
            Ok(false) => return Err(moved()),
            Ok(true) => taken(&path, shown(&path)?.is_dir())?,
        }
        let entries = match listed(&self.path) {
            Err(error) if no_folder(&error) => return self.made_in.holds_no_more(&self.path),
            entries => entries?,
        };
        if holds_any(entries)? {
            return Err(io::ErrorKind::DirectoryNotEmpty.into());
        }
        let marked = match &self.container {
            Some(container) => mark_deleted(container.as_ref()),
            None => Err(io::ErrorKind::NotFound.into()),
        };
        // A handle is of no use any more once its drive was gone, also where that is back: the
        // folder, empty, goes by its path then, which a live handle would not let it.
        marked.or_else(|_| {
            #[cfg(test)]
            crate::os::before_a_look();
            std::fs::remove_dir(&self.path)
        })
    }
}

/// Whether `error` says that no folder is at a path: nothing, or a file.
fn no_folder(error: &io::Error) -> bool {
    use io::ErrorKind::{NotADirectory, NotFound};
    [NotFound, NotADirectory].contains(&error.kind())
}

/// Whether a folder's `entries` hold anything. An error of reading them is returned, never taken
/// for an entry, so that a cleanup that met it keeps its record and can be tried again.
fn holds_any<T>(mut entries: impl Iterator<Item = io::Result<T>>) -> io::Result<bool> {
    Ok(entries.next().transpose()?.is_some())
}

/// `path` where something may be made at it: none of its names is a device's or holds a `:`, which
/// names a stream of a file, whose access list is that file's, and the last is one that Windows
/// keeps whole ([`plain`]). A folder above it is found by its name as every program finds it.
pub(crate) fn plain_path(path: &Path) -> io::Result<()> {
    let plain = path.components().all(|part| match part {
        Component::Normal(name) => !device_name(name) && !name.as_encoded_bytes().contains(&b':'),
        _ => true,
    });
    if !plain {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a path that names a device or a stream of a file",
        ));
    }
    path.file_name()
        .map_or(Ok(()), |name| self::plain(name).map(drop))
}

/// Whether what `handle`, opened with READ_CONTROL, holds is this user's alone: owned by this user,
/// its access list protected from what is above it and allowing all to this user and nothing to
/// anyone else, as this crate makes it.
pub(super) fn user_alone(handle: std::os::windows::io::RawHandle) -> io::Result<bool> {
    alone(handle, false)
}

/// [`user_alone`] for a folder, whose one entry, as this crate makes it, is inherited by every
/// file and folder made in it and beneath it too: not by files or folders alone, not by those
/// right in it alone, and not by them instead of the folder.
pub(super) fn folder_user_alone(handle: std::os::windows::io::RawHandle) -> io::Result<bool> {
    alone(handle, true)
}

fn alone(handle: std::os::windows::io::RawHandle, folder: bool) -> io::Result<bool> {
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetSecurityDescriptorControl,
        OWNER_SECURITY_INFORMATION, SE_DACL_PROTECTED,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
    /// ACCESS_ALLOWED_ACE_TYPE of winnt.h.
    const ALLOWED: u8 = 0;
    /// OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE, NO_PROPAGATE_INHERIT_ACE and INHERIT_ONLY_ACE
    /// of winnt.h.
    const INHERITED: u8 = 0x1 | 0x2;
    const NOT_PROPAGATED: u8 = 0x4;
    const CHILDREN_ONLY: u8 = 0x8;
    let (mut owner, mut list, mut descriptor) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
    // SAFETY: a live handle; the call allocates the descriptor that `owner` and `list` point
    // into, freed below.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            ptr::null_mut(),
            &raw mut list,
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(status).unwrap_or(i32::MAX),
        ));
    }
    let read = || -> io::Result<bool> {
        let user = super::worker::user()?;
        if list.is_null() || super::worker::sid_text(owner)? != user {
            return Ok(false);
        }
        let (mut control, mut revision) = (0_u16, 0_u32);
        // SAFETY: the descriptor read above, and two numbers that live for the call.
        if unsafe { GetSecurityDescriptorControl(descriptor, &raw mut control, &raw mut revision) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: an all-zero ACL_SIZE_INFORMATION is valid; the call fills it.
        let mut size: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: the list of the descriptor, and a struct of the size given.
        let sized = unsafe {
            GetAclInformation(
                list,
                (&raw mut size).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } != 0;
        if !sized {
            return Err(io::Error::last_os_error());
        }
        if control & SE_DACL_PROTECTED == 0 || size.AceCount != 1 {
            return Ok(false);
        }
        let mut entry = ptr::null_mut();
        // SAFETY: the list's one entry, which lives with the descriptor.
        if unsafe { GetAce(list, 0, &raw mut entry) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: every entry begins with an ACE_HEADER, and an allowing one is ACCESS_ALLOWED_ACE.
        let header = unsafe { &*entry.cast::<ACE_HEADER>() };
        // An entry for the children alone does not hold for the object itself.
        let flags = header.AceFlags;
        let inherited = flags & INHERITED == INHERITED && flags & NOT_PROPAGATED == 0;
        if header.AceType != ALLOWED || flags & CHILDREN_ONLY != 0 || (folder && !inherited) {
            return Ok(false);
        }
        // SAFETY: as above; its SID begins at SidStart, within the entry.
        let allowed = unsafe { &*entry.cast::<ACCESS_ALLOWED_ACE>() };
        let sid = (&raw const allowed.SidStart).cast_mut().cast();
        Ok(allowed.Mask & FILE_ALL_ACCESS == FILE_ALL_ACCESS
            && super::worker::sid_text(sid)? == user)
    };
    let alone = read();
    // SAFETY: frees the descriptor allocated above, once.
    unsafe { LocalFree(descriptor) };
    alone
}

#[cfg(test)]
mod tests {
    use super::super::folder::{AWAY, BACK, UNNUMBERED, UNREAD, UNTOLD};
    use super::super::parent::{Opened, Parent};
    use super::{Place, delete, identity_at, mark_deleted, moved};
    use crate::PublishError;
    use crate::saves::{NO_NAMES, names_in};
    use crate::there::is_there;
    use std::ffi::OsStr;
    use std::io;

    /// A place in a new folder, on a volume without access lists too.
    fn place(folder: &std::path::Path) -> Place {
        let allowed = crate::os::Allowed {
            open_volume: true,
            ..crate::os::Allowed::default()
        };
        Place::of(&folder.join("saved"), allowed).unwrap().0
    }

    /// A new folder that is refused and that someone else removed is not told as one that stays,
    /// but where the folder it lay in is not at its path any more, as with the drive gone, or
    /// another in its place.
    #[test]
    fn a_refused_folder_that_another_removed_is_no_leftover() {
        use crate::os::files::LeftAtName;
        let folder = crate::fixture_root("refused-gone");
        let parent = Opened::at(&folder).unwrap().as_parent();
        std::fs::create_dir(folder.join("another")).unwrap();
        for (within, stays) in [("", false), ("away", true), ("another", true)] {
            let path = folder.join(within).join("made");
            let told = super::removed_or_left(super::not_private(), &path, &parent);
            assert_eq!(told.kind(), io::ErrorKind::PermissionDenied);
            let inner = told.get_ref().unwrap();
            assert_eq!(inner.is::<LeftAtName>(), stays, "{told:?}");
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// Where nothing tells what was just made, a save stages nothing, its writer never runs and
    /// neither the staged file or folder nor the private folder stays.
    #[test]
    fn what_cannot_be_identified_does_not_stay() {
        let folder = crate::fixture_root("unidentified");
        let options = crate::SaveOptions::new().allow_open_volume();
        let ran = std::cell::Cell::new(false);
        UNTOLD.set(true);
        let file = options.publish_file(&folder.join("file"), |_| {
            ran.set(true);
            Ok(())
        });
        let staged = options.publish_folder(&folder.join("folder"), |_| {
            ran.set(true);
            Ok(())
        });
        UNTOLD.set(false);
        // The failure asked for, not one of a step before it.
        let untold = |saved: Result<(), crate::PublishError>| match saved {
            Err(crate::PublishError::Io(error)) => assert_eq!(error.kind(), io::ErrorKind::Other),
            other => panic!("{other:?}"),
        };
        untold(file.map(drop));
        untold(staged.map(drop));
        assert!(!ran.get());
        // Empty, or this fails.
        std::fs::remove_dir(folder).unwrap();
    }

    /// What a writer renamed in a granted folder is told also where the query for its number told
    /// none once, when it was made or when the folder is looked through, and by none that is not it.
    #[test]
    fn what_a_writer_renamed_is_told_though_one_query_gave_no_number() {
        let folder = crate::fixture_root("unnumbered");
        let identity = identity_at(&folder).unwrap();
        for (when_made, when_sought) in [(false, false), (true, false), (false, true), (true, true)]
        {
            let told = format!("unnumbered when made: {when_made}, when sought: {when_sought}");
            for renamed in [true, false] {
                let within = super::Within::granted(&folder, identity).unwrap().unwrap();
                UNNUMBERED.set(when_made);
                let (file, _) = within.new_file(OsStr::new("words")).unwrap();
                UNNUMBERED.set(false);
                drop(file);
                let (from, to) = (folder.join("words"), folder.join("renamed"));
                if renamed {
                    std::fs::rename(&from, &to).unwrap();
                } else {
                    std::fs::remove_file(&from).unwrap();
                }
                UNNUMBERED.set(when_sought);
                let taken = within.taking_away(|| Ok(true));
                UNNUMBERED.set(false);
                assert_eq!(taken.is_err(), renamed, "{told}: {taken:?}");
                if renamed {
                    std::fs::remove_file(to).unwrap();
                }
            }
        }
        std::fs::remove_dir(folder).unwrap();
    }

    /// A private folder that cannot go after a step that failed is told by the error and recorded,
    /// and a later cleanup removes it with what the step made, whose name alone tells it; what
    /// else lies in it stays, and the folder with it.
    #[test]
    fn a_private_folder_that_stays_after_a_failure_is_recorded() {
        let folder = crate::fixture_root("abandoned");
        let place = place(&folder);
        let (container, name) = (OsStr::new(".staging"), OsStr::new("saved"));
        let left = place.path().join(container);
        for with_another in [false, true] {
            let held = place.new_container(container).unwrap();
            std::fs::write(left.join(name), b"public").unwrap();
            if with_another {
                std::fs::write(left.join("another"), b"theirs").unwrap();
            }
            let full = io::ErrorKind::StorageFull;
            let failed = place.abandoned(held, container, name, full.into());
            assert_eq!(failed.kind(), full);
            assert!(failed.to_string().contains(&*left.to_string_lossy()));
            let record = crate::files::noted(&left).expect("no record");
            // Its name alone tells it: nothing asks for an identity here.
            UNTOLD.set(true);
            let removed = record.remove().map_err(|error| error.kind());
            UNTOLD.set(false);
            if with_another {
                assert!(!is_there(left.join(name)));
                assert_eq!(removed, Err(io::ErrorKind::DirectoryNotEmpty));
                let another = left.join("another");
                assert_eq!(std::fs::read(&another).unwrap(), b"theirs");
                std::fs::remove_file(another).unwrap();
                record.remove().unwrap();
            } else {
                removed.unwrap();
            }
            // Until its handle closes, Windows refuses every look into a folder that goes.
            drop(record);
            assert!(!is_there(&left));
        }
        let held = place.new_container(container).unwrap();
        delete(&held).unwrap();
        drop((held, place));
        std::fs::remove_dir(folder).unwrap();
    }

    /// A private folder that stayed after a step that failed, on a drive that went away, and that
    /// was removed elsewhere before the drive came back, is done: a later cleanup names it no more.
    /// While the drive is away, or another has its letter, the record stays, and so it does for
    /// good where the folder it lay in went too, as nothing else tells it from one that was moved.
    #[test]
    fn a_private_folder_gone_from_a_drive_that_is_back_is_done() {
        let folder = crate::fixture_root("gone-elsewhere");
        for with_its_folder in [false, true] {
            let into = folder.join("photos");
            std::fs::create_dir(&into).unwrap();
            let place = place(&into);
            let (container, name) = (OsStr::new(".staging"), OsStr::new("saved"));
            let left = place.path().join(container);
            let held = place.new_container(container).unwrap();
            // What keeps the folder from going at once.
            std::fs::write(left.join(name), b"public").unwrap();
            let full = io::ErrorKind::StorageFull;
            let _failed = place.abandoned(held, container, name, full.into());
            let mut record = crate::files::noted(&left).expect("no record");
            // No handle holds anything any more once the drive was gone.
            record.container = None;
            let identity = place.identity;
            drop(place);
            std::fs::remove_dir_all(if with_its_folder { &into } else { &left }).unwrap();
            AWAY.set(true);
            let kept = record.remove().map_err(|error| error.kind());
            assert_eq!(kept, Err(io::ErrorKind::NotFound), "{with_its_folder}");
            AWAY.set(false);
            let another = identity.map(|(volume, number)| (volume ^ 1, number));
            let made_in = std::mem::replace(&mut record.made_in, Parent::made_as(another));
            assert!(record.remove().is_err(), "{with_its_folder}");
            record.made_in = made_in;
            let removed = record.remove().map_err(|error| error.kind());
            if with_its_folder {
                assert_eq!(removed, Err(io::ErrorKind::NotFound));
            } else {
                assert_eq!(removed, Ok(()));
                std::fs::remove_dir(into).unwrap();
            }
        }
        std::fs::remove_dir(folder).unwrap();
    }

    /// One whose folder was moved while the drive was away is not gone: it is named until its path
    /// leads to it again, and goes then.
    #[test]
    fn a_private_folder_whose_own_folder_was_moved_stays_named() {
        let folder = crate::fixture_root("folder-moved");
        let (into, moved) = (folder.join("photos"), folder.join("moved"));
        std::fs::create_dir(&into).unwrap();
        let place = place(&into);
        let (container, name) = (OsStr::new(".staging"), OsStr::new("saved"));
        let left = place.path().join(container);
        let held = place.new_container(container).unwrap();
        std::fs::write(left.join(name), b"public").unwrap();
        let _failed = place.abandoned(held, container, name, io::ErrorKind::StorageFull.into());
        let mut record = crate::files::noted(&left).expect("no record");
        // No handle holds anything any more once the drive was gone.
        record.container = None;
        drop(place);
        std::fs::rename(&into, &moved).unwrap();
        for another in [false, true] {
            if another {
                std::fs::create_dir(&into).unwrap();
            }
            assert!(record.remove().is_err(), "another: {another}");
            assert!(is_there(moved.join(container).join(name)));
        }
        std::fs::remove_dir(&into).unwrap();
        std::fs::rename(&moved, &into).unwrap();
        // The copy itself was not what this record is of.
        std::fs::remove_file(left.join(name)).unwrap();
        record.remove().unwrap();
        assert!(!is_there(&left));
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Nor is one gone at whose path, or at that of the folder it lay in, a file lies now: what
    /// took the name stays, and is named, as on Unix.
    #[test]
    fn a_private_folder_whose_path_leads_to_a_file_now_stays_named() {
        let folder = crate::fixture_root("file-there");
        for with_its_folder in [false, true] {
            let into = folder.join("photos");
            std::fs::create_dir(&into).unwrap();
            let place = place(&into);
            let (container, name) = (OsStr::new(".staging"), OsStr::new("saved"));
            let left = place.path().join(container);
            let held = place.new_container(container).unwrap();
            std::fs::write(left.join(name), b"public").unwrap();
            let full = io::ErrorKind::StorageFull;
            let _failed = place.abandoned(held, container, name, full.into());
            let mut record = crate::files::noted(&left).expect("no record");
            // No handle holds anything any more once the drive was gone.
            record.container = None;
            drop(place);
            let theirs = if with_its_folder { &into } else { &left };
            std::fs::remove_dir_all(theirs).unwrap();
            std::fs::write(theirs, b"theirs").unwrap();
            assert!(record.remove().is_err(), "{with_its_folder}");
            assert_eq!(std::fs::read(theirs).unwrap(), b"theirs");
            std::fs::remove_file(theirs).unwrap();
            if !with_its_folder {
                std::fs::remove_dir(&into).unwrap();
            }
        }
        std::fs::remove_dir(folder).unwrap();
    }

    /// What a folder lists under a name is not taken for gone where the drive goes right after it
    /// was opened, before the handle tells what it leads to.
    #[test]
    fn what_was_opened_and_tells_nothing_is_not_taken_for_gone() {
        let folder = crate::fixture_root("opened-unread");
        let left = folder.join("left");
        std::fs::write(&left, b"").unwrap();
        let there = Opened::at(&folder).unwrap();
        UNREAD.set(true);
        let shown = there
            .shows_empty(&left, false)
            .map_err(|error| error.kind());
        assert!(!UNREAD.take(), "no handle was asked");
        assert!(shown.is_err_and(|kind| kind != io::ErrorKind::NotFound));
        assert!(there.shows_empty(&left, false).unwrap());
        drop(there);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// However often the drive goes and is back while a cleanup looks for a staged copy, before the
    /// first of its looks or between any two, the one that leaves the copy there keeps its record,
    /// and the next one, with the drive back, removes it.
    #[test]
    fn a_staged_copy_is_not_forgotten_however_its_drive_comes_and_goes() {
        use std::sync::Arc;
        /// Each look and each removal counts. The later ones ask one folder above after another, as
        /// the last of these do.
        const LOOKS: u32 = 14;
        let root = std::fs::canonicalize(crate::fixture_root("comes-and-goes")).unwrap();
        let (drive, away) = (root.join("drive"), root.join("away"));
        // The folder with the copy goes from its path, and no other path leads anywhere meanwhile.
        let moved = {
            let (drive, away) = (drive.clone(), away.clone());
            move |goes: bool| {
                let (from, to) = if goes {
                    (&drive, &away)
                } else {
                    (&away, &drive)
                };
                std::fs::rename(from, to).unwrap();
                AWAY.set(goes);
            }
        };
        let program = std::env::current_exe().unwrap();
        crate::os::in_each_way(LOOKS, |moves| {
            std::fs::create_dir(&drive).unwrap();
            let place = place(&drive);
            let (container, name) = (OsStr::new(".staging"), OsStr::new("saved"));
            let left = place.path().join(container);
            let held = place.new_container(container).unwrap();
            std::fs::write(left.join(name), b"public").unwrap();
            let full = io::ErrorKind::StorageFull;
            let _failed = place.abandoned(held, container, name, full.into());
            let mut record = crate::files::noted(&left).expect("no record");
            drop(place);
            // One that removes nothing, as each handle of a drive that was gone.
            record.container = Some(Arc::new(std::fs::File::open(&program).unwrap().into()));
            let looks = std::rc::Rc::new(std::cell::Cell::new(0));
            let (looked, goes) = (looks.clone(), moved.clone());
            let each = move || {
                let look = looked.replace(looked.get() + 1);
                if look < LOOKS && moves >> look & 1 == 1 {
                    goes(!AWAY.get());
                }
            };
            let removed = crate::os::while_looking(each, || record.remove());
            if AWAY.get() {
                moved(false);
            }
            let case = format!("{moves:b}: {removed:?}");
            assert!(removed.is_err() || !is_there(&left), "{case}");
            assert!(record.remove().is_ok(), "{case}");
            assert!(!is_there(&left), "{case}");
            std::fs::remove_dir(&drive).unwrap();
            looks.get()
        });
        std::fs::remove_dir(root).unwrap();
    }

    /// Where no path leads to the drive any more while a save runs, the save that then fails says
    /// that its copy stays; a later cleanup keeps its record and removes the copy once the drive is
    /// back. A folder being filled says the same of itself.
    #[test]
    fn a_save_whose_drive_goes_away_says_that_its_copy_stays() {
        use crate::PublishError;
        use std::io::Write;
        // By its real path, in which a save works.
        let folder = std::fs::canonicalize(crate::fixture_root("gone-away")).unwrap();
        let options = crate::SaveOptions::new().allow_open_volume();
        let goes = || {
            AWAY.set(true);
            crate::saves::writer_fails()
        };
        let told = |failed: Result<(), PublishError>| {
            AWAY.set(false);
            match failed {
                Err(PublishError::LeftCopy { staging, cause }) => {
                    assert!(crate::saves::is_the_writers(&cause), "{cause:?}");
                    staging
                }
                other => panic!("{other:?}"),
            }
        };
        for of_folder in [false, true] {
            let failed = if of_folder {
                options
                    .publish_folder(&folder.join("export"), |staged| {
                        staged.new_file("part")?.write_all(b"public")?;
                        Err::<(), _>(goes())
                    })
                    .map(drop)
            } else {
                options
                    .publish_file(&folder.join("saved"), |file| {
                        file.write_all(b"public")?;
                        Err(goes())
                    })
                    .map(drop)
            };
            let left = told(failed);
            let record = crate::files::noted(&left).expect("no record");
            AWAY.set(true);
            let not_found = Err(io::ErrorKind::NotFound);
            let removed = || record.remove().map_err(|error| error.kind());
            assert_eq!([removed(), removed()], [not_found, not_found]);
            // The drive comes back between the look at the private folder and the one at the folder
            // it was made in, which lists it.
            BACK.set(true);
            assert_eq!(removed(), Err(moved().kind()));
            assert!(!AWAY.get());
            assert!(is_there(&left));
            record.remove().unwrap();
            // Gone as the last handle of it closes.
            drop(record);
            assert_eq!(names_in(&folder), NO_NAMES);
        }
        let granted = folder.join("granted");
        let mut writable = crate::WritableFolder::create(&granted).unwrap();
        let failed = writable.fill(|staged| {
            staged.new_file("part")?.write_all(b"public")?;
            Err::<(), _>(goes())
        });
        assert_eq!(told(failed), writable.path());
        std::fs::remove_dir_all(&granted).unwrap();
        drop(writable);
        std::fs::remove_dir(folder).unwrap();
    }

    /// A file and a folder that go between the listing and their removal count as removed, and
    /// the rest goes all the same.
    #[test]
    fn an_entry_gone_since_the_listing_does_not_end_a_cleanup() {
        let folder = crate::fixture_root("emptied");
        for name in ["first", "middle", "last"] {
            std::fs::write(folder.join(name), b"public").unwrap();
            std::fs::create_dir_all(folder.join(name.to_uppercase() + " folder/inner")).unwrap();
        }
        let listed: Vec<_> = std::fs::read_dir(&folder).unwrap().collect();
        assert_eq!(listed.len(), 6);
        std::fs::remove_file(folder.join("middle")).unwrap();
        std::fs::remove_dir_all(folder.join("MIDDLE folder")).unwrap();
        super::empty_out(listed.into_iter()).unwrap();
        // Empty, or this fails.
        std::fs::remove_dir(folder).unwrap();
    }

    /// Whatever a private folder still lists after a cleanup keeps its record, whoever put it there
    /// and under whatever name: a file that a program has open shows until it is closed on some
    /// volumes, and under another name on others. The folder goes with the last of it.
    #[test]
    fn whatever_a_private_folder_still_lists_keeps_the_record() {
        let folder = crate::fixture_root("still-lists");
        let place = place(&folder);
        let (container, name) = (OsStr::new(".staging"), OsStr::new("saved"));
        let left = place.path().join(container);
        let held = place.new_container(container).unwrap();
        std::fs::write(left.join(name), b"public").unwrap();
        let _failed = place.abandoned(held, container, name, io::ErrorKind::StorageFull.into());
        let record = crate::files::noted(&left).expect("no record");
        for others in [
            &["another"][..],
            &["another", ".fuse_hidden01"],
            &[".nfs01"],
        ] {
            for other in others {
                std::fs::write(left.join(other), b"theirs").unwrap();
            }
            for _ in 0..2 {
                let stays = record.remove().unwrap_err().kind();
                assert_eq!(stays, io::ErrorKind::DirectoryNotEmpty, "{others:?}");
            }
            assert!(!is_there(left.join(name)));
            for other in others {
                assert_eq!(std::fs::read(left.join(other)).unwrap(), b"theirs");
                std::fs::remove_file(left.join(other)).unwrap();
            }
        }
        record.remove().unwrap();
        // Gone as the last handle of it closes.
        drop((record, place));
        assert!(!is_there(&left));
        std::fs::remove_dir(folder).unwrap();
    }

    /// What someone else removed while a program has it open, which refuses every look until that
    /// is closed, is none of what a writer made, and what the writer removed itself is gone.
    #[test]
    fn a_file_that_goes_once_it_is_closed_is_no_copy() {
        use super::super::folder::open_folder;
        use super::super::wide_path;
        use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_READ_ATTRIBUTES};
        let folder = crate::fixture_root("marked");
        let mut writable = crate::WritableFolder::create(folder.join("granted")).unwrap();
        let theirs = writable.path().join("theirs");
        let gone = writable.path().join("gone");
        let mut open = Vec::new();
        let failed = writable.fill(|staged| {
            drop(staged.new_file("gone")?);
            std::fs::remove_file(&gone)?;
            std::fs::write(&theirs, b"theirs")?;
            for access in [DELETE, FILE_READ_ATTRIBUTES] {
                open.push(open_folder(&wide_path(&theirs)?, access)?);
            }
            mark_deleted(&open[0])?;
            open.remove(0);
            let look = identity_at(&theirs).map_err(|error| error.kind());
            assert_eq!(look, Err(io::ErrorKind::PermissionDenied));
            Err::<(), _>(crate::saves::writer_fails())
        });
        assert!(matches!(failed, Err(PublishError::Io(_))), "{failed:?}");
        open.clear();
        assert_eq!(names_in(writable.path()), NO_NAMES);
        drop(writable);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// An empty folder holds nothing, an entry is something, and an error of the reading is the
    /// cleanup's error, not an entry that would make it give up its record.
    #[test]
    fn a_reading_error_is_no_entry() {
        assert!(!super::holds_any(std::iter::empty::<io::Result<()>>()).unwrap());
        assert!(super::holds_any([Ok(())].into_iter()).unwrap());
        let failed = super::holds_any([Err::<(), _>(io::Error::other("unreadable"))].into_iter());
        assert_eq!(failed.unwrap_err().to_string(), "unreadable");
    }
}
