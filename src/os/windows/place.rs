//! The place a save goes into on Windows: its folder held open, a private folder of the save in it,
//! and what the save stages in that, made and given its name through handles, and removed through
//! them or, beneath the private folder held, by name.
#![allow(
    unsafe_code,
    reason = "CreateFileW, SetFileInformationByHandle and GetSecurityInfo are foreign functions"
)]

use std::cell::Cell;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf};
use std::ptr;
use std::sync::Arc;

use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfo, FileRenameInfo, OPEN_EXISTING,
    READ_CONTROL, RemoveDirectoryW, SetFileInformationByHandle,
};

use super::folder::{
    Identity, create_folder, create_private_file, device_name, final_path, identity_of,
    information_of, keeps_access_lists, not_private, open_folder,
};
use super::wide_path;

/// The folder a save goes into, held open from the save's start to its end, sharing no right to
/// move or remove it: no one may move it then, nor a folder above it, as NTFS and ReFS keep a
/// folder with something open in it in place.
pub(crate) struct Place {
    /// Held, never read: holding it keeps the folder in place.
    _folder: OwnedHandle,
    path: PathBuf,
    /// The volume keeps no access lists, and the caller allows that.
    open: bool,
    /// The serial number of its volume, asked while the drive is surely there; `None` where nothing
    /// told it.
    volume: Option<u64>,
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
}

/// What the writer of a [`Within`] made.
pub(crate) type MadeAs = Identity;

/// What a save staged, for a cleanup after the save itself has ended: its private folder, held
/// through the save's own handle, which keeps it in place, so that no record can fail for want of
/// another, and the name and identity of what lies in it. `container` is `None` for a private
/// folder that the save had let go of already, and `identity` where nothing told it: only the save
/// makes anything in its private folder, so there the name tells it. `volume` is the one the save
/// worked on, `None` where nothing told that either.
pub(crate) struct Left {
    container: Option<Arc<OwnedHandle>>,
    path: PathBuf,
    name: OsString,
    identity: Option<Identity>,
    volume: Option<u64>,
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

/// A new private folder at `path`, held open with `access`, without the right to move or remove
/// it shared: taken only where it is a folder, empty and this user's alone, but on an `open`
/// volume; else removed again, by its name, and refused.
fn new_held_folder(path: &Path, access: u32, open: bool) -> io::Result<OwnedHandle> {
    let wide = wide_path(path)?;
    create_folder(&wide)?;
    let held =
        open_held(&wide, access | READ_CONTROL, FILE_FLAG_OPEN_REPARSE_POINT).and_then(|held| {
            if is_made(&held, path, open)? {
                Ok(held)
            } else {
                Err(not_private())
            }
        });
    if held.is_err() {
        // SAFETY: removes the empty folder made above, by its name.
        unsafe { RemoveDirectoryW(wide.as_ptr()) };
    }
    held
}

/// A new private folder at `path`, held with the right to list it, and what it was made as;
/// removed again where nothing tells that.
fn new_identified_folder(path: &Path, open: bool) -> io::Result<(OwnedHandle, MadeAs)> {
    let held = new_held_folder(path, FILE_LIST_DIRECTORY, open)?;
    match identity_of(held.as_handle()) {
        Ok(made) => Ok((held, made)),
        Err(error) => {
            drop(held);
            let _ = std::fs::remove_dir(path);
            Err(error)
        }
    }
}

/// A new private file at `path`, for writing, and what it was made as; removed again where nothing
/// tells that.
fn new_identified_file(path: &Path, open: bool) -> io::Result<(std::fs::File, MadeAs)> {
    let file = create_private_file(path, open)?;
    match identity_of(file.as_handle()) {
        Ok(made) => Ok((file, made)),
        Err(error) => {
            // Gone as its handle closes here.
            let _ = mark_deleted(&file);
            Err(error)
        }
    }
}

/// Whether the folder `handle` holds, opened with READ_CONTROL at `path`, is as one this crate just
/// made: a folder and no link, on a volume that keeps access lists, this user's alone, also for
/// what is made in it, or on an `open` volume, which keeps none, and empty.
pub(super) fn is_made(handle: &OwnedHandle, path: &Path, open: bool) -> io::Result<bool> {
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
pub(super) fn delete(handle: &OwnedHandle) -> io::Result<()> {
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

/// What the folder at `path` holds.
fn listed(path: &Path) -> io::Result<std::fs::ReadDir> {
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
        gone(if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())
        } else {
            std::fs::remove_file(entry.path())
        })?;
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
pub(crate) fn remove_reserved(file: &std::fs::File, _path: &Path) -> io::Result<()> {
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
        let volume = identity_of(folder.as_handle()).ok().map(volume_of);
        Ok((
            Self {
                _folder: folder,
                path,
                open,
                volume,
            },
            name.to_owned(),
        ))
    }

    /// The folder's path, as Windows gives it.
    pub(crate) fn path(&self) -> &Path {
        &self.path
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
        new_identified_folder(&self.path.join(name), self.open).map(|(_, made)| made)
    }

    /// Removes the folder that [`Place::make_folder`] made at `name`, where it is empty and the
    /// name still leads to it.
    pub(crate) fn unmake_folder(&self, name: &OsStr, made: MadeAs) -> io::Result<()> {
        remove_made(&self.path.join(name), made)
    }

    /// The path of the private folder a save staged in, for messages.
    pub(crate) fn path_of(&self, staged: &Staged) -> PathBuf {
        self.path.join(&staged.container_name)
    }

    /// A new private folder of the save named `container` in the place, held with the right to
    /// remove it.
    fn new_container(&self, container: &OsStr) -> io::Result<OwnedHandle> {
        new_held_folder(
            &self.path.join(container),
            DELETE | FILE_LIST_DIRECTORY,
            self.open,
        )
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
            Ok((file, identity)) => Ok((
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
        if mark_deleted(&held).is_ok() {
            return error;
        }
        let path = self.path.join(container);
        crate::files::note(Left {
            container: Some(Arc::new(held)),
            path: path.clone(),
            name: name.to_owned(),
            identity: None,
            volume: self.volume,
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
        )
        .and_then(|held| match identity_of(held.as_handle()) {
            Ok(identity) => Ok((held, identity)),
            Err(error) => {
                // Gone as its handle closes here, before the folder it lies in.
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
            volume: Some(volume_of(staged.identity)),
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
                Ok(_) => gone(std::fs::remove_file(&path))?,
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

/// The serial number of the volume that what `identity` names lies on.
const fn volume_of((volume, _): Identity) -> u64 {
    volume
}

/// The serial number of the volume that `path` leads to, a link or a volume mounted at it followed.
fn volume_at(path: &Path) -> io::Result<u64> {
    #[cfg(test)]
    if super::folder::AWAY.get() {
        return Err(io::ErrorKind::NotFound.into());
    }
    let held = open_held(&wide_path(path)?, FILE_READ_ATTRIBUTES, 0)?;
    identity_of(held.as_handle()).map(volume_of)
}

/// The volume's serial number and the index on it of what `path` names, a link not followed.
fn identity_at(path: &Path) -> io::Result<Identity> {
    let held = open_folder(&wide_path(path)?, FILE_READ_ATTRIBUTES)?;
    identity_of(held.as_handle())
}

/// Removes the file or empty folder at `path` where that is `made`, through the handle that tells
/// so: `NotFound` where nothing is there.
pub(super) fn remove_made(path: &Path, made: Identity) -> io::Result<()> {
    let held = open_folder(&wide_path(path)?, DELETE | FILE_READ_ATTRIBUTES)?;
    if identity_of(held.as_handle())? != made {
        return Err(moved());
    }
    delete(&held)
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
fn moved() -> io::Error {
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
        Ok(Some(Self { folder, path, open }))
    }

    /// The folder's path, for messages.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// A new private file named `name` in the folder, open for writing.
    pub(crate) fn new_file(&self, name: &OsStr) -> io::Result<(std::fs::File, MadeAs)> {
        new_identified_file(&self.path.join(plain(name)?), self.open)
    }

    /// A new private folder named `name` in the folder, held as made: a folder, this user's
    /// alone, never one put at its name meanwhile.
    pub(crate) fn new_folder(&self, name: &OsStr) -> io::Result<(Self, MadeAs)> {
        let path = self.path.join(plain(name)?);
        let (held, made) = new_identified_folder(&path, self.open)?;
        let within = Self {
            folder: held,
            path,
            open: self.open,
        };
        Ok((within, made))
    }

    /// Removes what a writer made at `name`, a path from this folder, where that still leads to
    /// it: a file, or a folder that is empty by now, through the handle that was checked. What is
    /// not found counts as removed, for [`Within::settled`] to confirm.
    pub(crate) fn take_away(&self, name: &Path, made: MadeAs, _folder: bool) -> io::Result<()> {
        gone(remove_made(&self.path.join(name), made))
    }

    /// Whether what was not found by its path is gone: the folder's own still leads to the folder
    /// held.
    pub(crate) fn settled(&self) -> io::Result<()> {
        if identity_at(&self.path)? == identity_of(self.folder.as_handle())? {
            Ok(())
        } else {
            Err(moved())
        }
    }
}

impl Left {
    /// Where it was staged: its private folder.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Removes what lies in its private folder, held in place, where it is still what was staged,
    /// and then the folder through its handle, gone once that is closed: `Ok(true)` once done,
    /// `Ok(false)` where the name in it leads to something else or the folder holds more, an error
    /// where a removal failed or has yet to take effect, or the drive is gone.
    pub(crate) fn remove(&self) -> io::Result<bool> {
        let path = self.path.join(&self.name);
        let ours = match self.identity {
            Some(made) => identity_at(&path).map(|found| found == made),
            None => std::fs::symlink_metadata(&path).map(|_| true),
        };
        match ours {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            // Never made, as under a name longer than the file system takes: nothing lies there.
            Err(error) if holds_any(listed(&self.path)?)? => return Err(error),
            Err(_) => {}
            Ok(false) => return Ok(false),
            Ok(true) if std::fs::symlink_metadata(&path)?.is_dir() => {
                gone(std::fs::remove_dir_all(&path))?;
            }
            Ok(true) => gone(std::fs::remove_file(&path))?,
        }
        let names = match listed(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound && self.is_gone() => {
                return Ok(true);
            }
            names => names?.map(|entry| entry.map(|entry| entry.file_name())),
        };
        // Something else lies in it too: the folder and what it holds are left alone.
        if holds_more(names, &self.name)? {
            return Ok(false);
        }
        if let Some(container) = &self.container {
            // A handle is of no use any more once its drive was gone, also where that is back: the
            // folder, empty, goes by its path then, which a live handle would not let it.
            mark_deleted(container.as_ref()).or_else(|_| std::fs::remove_dir(&self.path))?;
        }
        Ok(true)
    }

    /// Whether the private folder, not found at its path, is gone: the volume it was made on is
    /// there, and a second look does not find it either, as the drive may come back after the
    /// first. A folder above it tells the volume, also where the one it lay in went too. Another
    /// drive that has its letter now does not count, unless it bears the same serial number, as a
    /// copy of the whole drive does and another disk behind one share of a server may, nor does a
    /// volume that nothing told.
    fn is_gone(&self) -> bool {
        let there = self.volume.is_some_and(|made_on| {
            let mut above = self.path.ancestors().skip(1);
            above.any(|folder| volume_at(folder).is_ok_and(|now| now == made_on))
        });
        let not_found = |error: io::Error| error.kind() == io::ErrorKind::NotFound;
        there && listed(&self.path).is_err_and(not_found)
    }
}

/// Whether a private folder lists anything under `names` but what was staged as `own` and just
/// removed. That name alone is an error, so that the cleanup keeps its record: a file another
/// program has open goes from a volume such as FAT32, or an older Windows, only once it is closed.
fn holds_more(names: impl Iterator<Item = io::Result<OsString>>, own: &OsStr) -> io::Result<bool> {
    let mut stays = false;
    for name in names {
        if name? != own {
            return Ok(true);
        }
        stays = true;
    }
    if stays {
        return Err(io::ErrorKind::ResourceBusy.into());
    }
    Ok(false)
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
    use super::super::folder::{AWAY, BACK, UNTOLD};
    use super::{Place, delete};
    use crate::saves::{NO_NAMES, names_in};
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
            let removed = record.remove();
            UNTOLD.set(false);
            assert_eq!(removed.unwrap(), !with_another);
            assert!(!left.join(name).exists());
            assert_eq!(left.join("another").exists(), with_another);
            drop(record);
            assert_eq!(left.exists(), with_another);
        }
        std::fs::remove_dir_all(&left).unwrap();
        let held = place.new_container(container).unwrap();
        delete(&held).unwrap();
        drop((held, place));
        std::fs::remove_dir(folder).unwrap();
    }

    /// A private folder that stayed after a step that failed, on a drive that went away, and that
    /// was removed elsewhere before the drive came back, by itself or with the folder it lay in, is
    /// done: a later cleanup names it no more. While the drive is away, or another has its letter,
    /// the record stays.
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
            drop(place);
            std::fs::remove_dir_all(if with_its_folder { &into } else { &left }).unwrap();
            let kept = |record: &super::Left| {
                let kept = record.remove().map_err(|error| error.kind());
                assert_eq!(kept, Err(io::ErrorKind::NotFound), "{with_its_folder}");
            };
            AWAY.set(true);
            kept(&record);
            AWAY.set(false);
            let volume = record.volume;
            record.volume = volume.map(|volume| volume ^ 1);
            kept(&record);
            record.volume = volume;
            assert!(record.remove().unwrap(), "{with_its_folder}");
            if !with_its_folder {
                std::fs::remove_dir(into).unwrap();
            }
        }
        std::fs::remove_dir(folder).unwrap();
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
            assert!(record.remove().is_err() && record.remove().is_err());
            // The drive comes back between the look at the folder and the one at the volume.
            BACK.set(true);
            assert!(record.remove().is_err());
            assert!(!AWAY.get());
            assert!(left.exists());
            assert!(record.remove().unwrap());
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

    /// What was staged and still shows at its name after its removal is not gone yet, and is no
    /// other's either, which would end the cleanup's record.
    #[test]
    fn a_removal_yet_to_take_effect_keeps_the_record() {
        let listed = |names: &[&str]| {
            let names: Vec<_> = names.iter().map(|&name| Ok(name.into())).collect();
            super::holds_more(names.into_iter(), OsStr::new("saved")).map_err(|error| error.kind())
        };
        assert_eq!(listed(&[]), Ok(false));
        assert_eq!(listed(&["saved"]), Err(io::ErrorKind::ResourceBusy));
        assert_eq!(listed(&["another"]), Ok(true));
        assert_eq!(listed(&["saved", "another"]), Ok(true));
        let unreadable = [Err(io::ErrorKind::PermissionDenied.into())].into_iter();
        let failed = super::holds_more(unreadable, OsStr::new("saved"));
        assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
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
