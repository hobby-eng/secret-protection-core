//! The place a save goes into on Windows: its folder held open, and what the save stages there
//! made, given its name and removed through handles.
#![allow(
    unsafe_code,
    reason = "CreateFileW, SetFileInformationByHandle and GetSecurityInfo are foreign functions"
)]

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf};
use std::ptr;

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
    keeps_access_lists, not_private, open_folder,
};
use super::wide_path;
/// The folder a save goes into, held open from the save's start to its end, sharing no right to
/// move or remove it: no one may move it then, nor a folder above it, as NTFS and ReFS keep a
/// folder with something open in it in place.
pub(crate) struct Place {
    /// Held, never read: holding it keeps the folder in place.
    _folder: OwnedHandle,
    path: PathBuf,
}

/// A file or folder that a save staged in its place: its name there and, for a folder, the folder
/// held open with the right to rename it, which no one else may then move or remove. A staged
/// file is held by the writer's own handle.
pub(crate) struct Staged {
    name: OsString,
    held: Option<OwnedHandle>,
    identity: Identity,
}

/// A folder a save staged, or one made in it, held open: what is made in it lies in its path,
/// which the staged folder held keeps in place, and whose folders only this user may move.
pub(crate) struct Within {
    /// Held, never read: holding it keeps the folder's identity checked.
    _folder: OwnedHandle,
    path: PathBuf,
}

/// What a save staged, for a cleanup after the save itself has ended: its path and what it was
/// made as. Its removal is checked by the name, then made by it: best done while no one else
/// can change the folder.
pub(crate) struct Left {
    path: PathBuf,
    identity: Identity,
}

impl Place {
    /// Holds the folder of `target`, and gives the name that `target` takes in it.
    pub(crate) fn of(target: &Path) -> io::Result<(Self, OsString)> {
        let name = target
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path names no file"))?;
        let parent = target
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let absolute = std::path::absolute(parent)?;
        // Listing takes part in sharing, as reading attributes alone does not.
        let access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES;
        let folder = open_held(&wide_path(&absolute)?, access, 0)?;
        // Every later name is made in the path Windows gives the handle, through links and
        // junctions, not in one an alias leads to.
        let path = final_path(&folder)
            .map(|units| PathBuf::from(OsString::from_wide(&units)))
            .ok_or_else(|| io::Error::other("Windows gives the folder held no path"))?;
        Ok((
            Self {
                _folder: folder,
                path,
            },
            name.to_owned(),
        ))
    }

    /// The path of what was staged, for messages.
    pub(crate) fn path_of(&self, staged: &Staged) -> PathBuf {
        self.path.join(&staged.name)
    }

    /// A new private file named `name` in the place, as [`private_file`] makes one, which its
    /// handle may rename.
    pub(crate) fn new_file(&self, name: &OsStr) -> io::Result<(std::fs::File, Staged)> {
        let path = self.path.join(name);
        let file = create_private_file(&path, DELETE)?;
        match identity_of(file.as_handle()) {
            Ok(identity) => {
                let staged = Staged {
                    name: name.to_owned(),
                    held: None,
                    identity,
                };
                Ok((file, staged))
            }
            Err(error) => {
                drop(file);
                let _ = std::fs::remove_file(path);
                Err(error)
            }
        }
    }

    /// A new private folder named `name` in the place, as [`private_folder`] makes one, held as
    /// made: this user's, never one put at its name meanwhile.
    pub(crate) fn new_folder(&self, name: &OsStr) -> io::Result<Staged> {
        let wide = wide_path(&self.path.join(name))?;
        create_folder(&wide)?;
        let access = DELETE | FILE_LIST_DIRECTORY | READ_CONTROL;
        let held = open_held(&wide, access, FILE_FLAG_OPEN_REPARSE_POINT).and_then(|held| {
            if keeps_access_lists(&held)? && user_alone(held.as_raw_handle())? {
                let identity = identity_of(held.as_handle())?;
                Ok((held, identity))
            } else {
                Err(not_private())
            }
        });
        match held {
            Ok((held, identity)) => Ok(Staged {
                name: name.to_owned(),
                held: Some(held),
                identity,
            }),
            Err(error) => {
                // SAFETY: removes the empty folder made above, by its name.
                unsafe { RemoveDirectoryW(wide.as_ptr()) };
                Err(error)
            }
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
        let held = staged.held.as_ref().ok_or(io::ErrorKind::NotFound)?;
        rename_held(held.as_raw_handle(), &self.path.join(name)).map(|()| crate::os::Given::Renamed)
    }

    /// The staged folder, held for a writer to fill, refused where its path no longer leads to it.
    pub(crate) fn within(&self, staged: &Staged) -> io::Result<Within> {
        let path = self.path_of(staged);
        let folder = open_folder(&wide_path(&path)?, FILE_LIST_DIRECTORY)?;
        if identity_of(folder.as_handle())? != staged.identity {
            return Err(moved());
        }
        Ok(Within {
            _folder: folder,
            path,
        })
    }

    /// What was staged, for a cleanup after the save.
    pub(crate) fn left(&self, staged: &Staged) -> io::Result<Left> {
        Ok(Left {
            path: self.path_of(staged),
            identity: staged.identity,
        })
    }

    /// Removes what was staged: a file, closed, by its name; a folder's contents by their names,
    /// and the folder itself through its handle, gone once the handle is closed.
    pub(crate) fn remove(&self, staged: &Staged) -> io::Result<()> {
        let path = self.path_of(staged);
        let Some(held) = &staged.held else {
            // The file, closed, is held no more: its name must still lead to it.
            if identity_at(&path)? != staged.identity {
                return Err(moved());
            }
            return std::fs::remove_file(path);
        };
        for entry in std::fs::read_dir(&path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                std::fs::remove_dir_all(entry.path())?;
            } else {
                std::fs::remove_file(entry.path())?;
            }
        }
        let gone = FILE_DISPOSITION_INFO {
            DeleteFile: u8::from(true),
        };
        // SAFETY: a live handle opened with DELETE, and a FILE_DISPOSITION_INFO that lives for
        // the call.
        let marked = unsafe {
            SetFileInformationByHandle(
                held.as_raw_handle(),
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
fn verbatim(path: &Path) -> io::Result<Vec<u16>> {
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
    let held = open_folder(&wide_path(path)?, FILE_READ_ATTRIBUTES)?;
    identity_of(held.as_handle())
}

/// `name` where Windows takes it as a name in the folder: not one it gives to a device, and with
/// no `:`, which names a stream of a file.
fn plain(name: &OsStr) -> io::Result<&OsStr> {
    if device_name(name) || name.as_encoded_bytes().contains(&b':') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a name Windows gives to a device or a stream",
        ));
    }
    Ok(name)
}

/// The refusal of a name that no longer leads to what was made.
fn moved() -> io::Error {
    io::Error::other("a name of the save no longer leads to what the save made")
}

impl Within {
    /// The folder's path, for messages.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// A new private file named `name` in the folder, open for writing.
    pub(crate) fn new_file(&self, name: &OsStr) -> io::Result<std::fs::File> {
        create_private_file(&self.path.join(plain(name)?), 0)
    }

    /// A new private folder named `name` in the folder, held as made: this user's, never one put
    /// at its name meanwhile.
    pub(crate) fn new_folder(&self, name: &OsStr) -> io::Result<Self> {
        let path = self.path.join(plain(name)?);
        let wide = wide_path(&path)?;
        create_folder(&wide)?;
        let access = FILE_LIST_DIRECTORY | READ_CONTROL;
        let held = open_folder(&wide, access).and_then(|held| {
            if keeps_access_lists(&held)? && user_alone(held.as_raw_handle())? {
                Ok(held)
            } else {
                Err(not_private())
            }
        });
        match held {
            Ok(held) => Ok(Self {
                _folder: held,
                path,
            }),
            Err(error) => {
                // SAFETY: removes the empty folder made above, by its name.
                unsafe { RemoveDirectoryW(wide.as_ptr()) };
                Err(error)
            }
        }
    }
}

impl Left {
    /// Where it was staged.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Removes it where its path still leads to it: `Ok(true)` once it is gone, `Ok(false)` where
    /// the path leads to something else now, an error where the removal failed.
    pub(crate) fn remove(&self) -> io::Result<bool> {
        match identity_at(&self.path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(error) => return Err(error),
            Ok(found) if found != self.identity => return Ok(false),
            Ok(_) => {}
        }
        let removed = if std::fs::symlink_metadata(&self.path)?.is_dir() {
            std::fs::remove_dir_all(&self.path)
        } else {
            std::fs::remove_file(&self.path)
        };
        match removed {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(true),
        }
    }
}
/// `path` where each of its names is a plain one: not a device's name, and with no `:`, which
/// names a stream of a file, whose access list is that file's.
pub(super) fn plain_path(path: &Path) -> io::Result<()> {
    let plain = path.components().all(|part| match part {
        Component::Normal(name) => !device_name(name) && !name.as_encoded_bytes().contains(&b':'),
        _ => true,
    });
    if plain {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a path that names a device or a stream of a file",
        ))
    }
}

/// Whether what `handle`, opened with READ_CONTROL, holds is this user's alone: owned by this user,
/// its access list protected from what is above it and allowing all to this user and nothing to
/// anyone else, as this crate makes it.
pub(super) fn user_alone(handle: std::os::windows::io::RawHandle) -> io::Result<bool> {
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, GetSecurityDescriptorControl,
        OWNER_SECURITY_INFORMATION, SE_DACL_PROTECTED,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
    /// ACCESS_ALLOWED_ACE_TYPE of winnt.h.
    const ALLOWED: u8 = 0;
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
        if header.AceType != ALLOWED {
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
