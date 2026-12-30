//! The folder that something a save left lies in, on Windows. A cleanup follows the path to it once
//! and holds it open: it looks there and removes from there by a name in the folder held. Windows
//! answers `NotFound` for every path of a drive or a share that is gone too, but a handle of one
//! that is gone answers with another error, also once the drive is back. On a share the server
//! looks for that name by its path: where another disk takes the place of the folder's there right
//! between the two calls, the answer is that one's, a limit accepted.
#![allow(
    unsafe_code,
    reason = "NtOpenFile and RtlNtStatusToDosError are foreign functions"
)]

use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtOpenFile,
};
#[cfg(test)]
use windows_sys::Win32::Foundation::STATUS_BAD_NETWORK_NAME;
use windows_sys::Win32::Foundation::{
    ERROR_DELETE_PENDING, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError,
    STATUS_DELETE_PENDING, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::folder::{Identity, identity_of};
use super::place::{delete, moved};
use crate::files::folder_of;

/// The folder that something lies in, by its volume's serial number and its identifier there: both
/// are on the drive, so that they tell the folder also once the drive was away. `None` where
/// nothing told them.
#[derive(Clone, Debug)]
pub(crate) struct Parent(Option<Identity>);

impl Parent {
    pub(super) const fn made_as(identity: Option<Identity>) -> Self {
        Self(identity)
    }

    pub(super) fn of(folder: &OwnedHandle) -> Self {
        Self(identity_of(folder.as_handle()).ok())
    }

    /// Whether `other` is this folder, for sure.
    pub(crate) fn is(&self, other: &Self) -> bool {
        self.0.is_some() && self.0 == other.0
    }

    /// This one, which holds nothing open that it could share with `_held`, the same folder.
    pub(crate) const fn through(self, _held: &Self) -> Self {
        self
    }

    /// Whether something lies in this folder under the name that `path` ends in: `None` where the
    /// path leads to another one, or nothing tells.
    pub(crate) fn holds(&self, path: &Path) -> Option<bool> {
        let found = self.opened(path).and_then(|folder| folder.holds(path));
        found.ok()
    }

    /// Whether what was made at `path` in this folder, and is not found by it, is gone: an error
    /// where the folder holds it still, or the path leads to another one now, as on another drive,
    /// or nothing tells.
    pub(crate) fn holds_no_more(&self, path: &Path) -> io::Result<()> {
        if self.opened(path)?.holds(path)? {
            return Err(moved());
        }
        Ok(())
    }

    /// This folder, opened, where the path of what lies in it leads to it still.
    fn opened(&self, path: &Path) -> io::Result<Opened> {
        let there = Opened::at(folder_of(path))?;
        if !self.is(&there.as_parent()) {
            return Err(moved());
        }
        Ok(there)
    }
}

/// The folder of a path, opened once for all that a cleanup asks and removes there. It shares every
/// right, so that no one else is kept from moving it meanwhile.
pub(crate) struct Opened {
    folder: File,
    identity: Identity,
}

impl Opened {
    /// The one that `folder`, a link or a volume mounted there followed, leads to now:
    /// `NotADirectory` where that is a file.
    pub(crate) fn at(folder: &Path) -> io::Result<Self> {
        #[cfg(test)]
        crate::os::before_a_look();
        #[cfg(test)]
        if super::folder::AWAY.get() {
            return Err(io::ErrorKind::NotFound.into());
        }
        let folder = std::fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(folder)?;
        if !folder.metadata()?.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        let identity = identity_of(folder.as_handle())?;
        Ok(Self { folder, identity })
    }

    pub(crate) fn as_parent(&self) -> Parent {
        Parent(Some(self.identity))
    }

    /// Whether something lies in this folder under the name that `path` ends in.
    pub(super) fn holds(&self, path: &Path) -> io::Result<bool> {
        self.under(path, FILE_READ_ATTRIBUTES)
            .map(|found| found.is_some())
    }

    /// Whether what lies in this folder under the name that `path` ends in is an empty file, or
    /// with `folder` a folder, whatever that holds: `NotFound` where nothing does.
    pub(crate) fn shows_empty(&self, path: &Path, folder: bool) -> io::Result<bool> {
        match self.under(path, FILE_READ_ATTRIBUTES)? {
            Some(found) => is_empty(&found, folder),
            None => Err(io::ErrorKind::NotFound.into()),
        }
    }

    /// Removes the empty file, or the `folder` where it is empty, that a look found in this folder
    /// under the name that `path` ends in, through the handle that shows it is one still: an error
    /// also where it is not gone after. It is where the folder does not hold it, or lets it go as
    /// another program closes it, and its drive is there still, as the path leads to it.
    pub(crate) fn remove(&self, path: &Path, folder: bool) -> io::Result<()> {
        match self.under(path, FILE_READ_ATTRIBUTES | DELETE)? {
            Some(found) if is_empty(&found, folder)? => delete(&found)?,
            Some(_) => return Err(moved()),
            None => return Err(io::ErrorKind::NotFound.into()),
        }
        match self.under(path, FILE_READ_ATTRIBUTES) {
            Ok(None) => {}
            Err(error) if goes(&error) => {}
            found => return found.and(Err(moved())),
        }
        self.as_parent().opened(path).map(drop)
    }

    /// What lies in this folder under the name that `path` ends in, opened with `access`, a link
    /// there not followed, and every right shared. `None`, where nothing does, is what the folder
    /// held itself says: all else, as that the drive is gone, is an error, and so is one that
    /// [`goes`].
    fn under(&self, path: &Path, access: u32) -> io::Result<Option<File>> {
        #[cfg(test)]
        crate::os::before_a_look();
        #[cfg(test)]
        if super::folder::AWAY.get() {
            return is_found(STATUS_BAD_NETWORK_NAME).map(|_| None);
        }
        let refused = || io::Error::from(io::ErrorKind::InvalidInput);
        let name = path.file_name().ok_or_else(refused)?;
        let mut units: Vec<u16> = name.encode_wide().collect();
        let bytes = u16::try_from(units.len() * 2).map_err(|_| refused())?;
        let name = UNICODE_STRING {
            Length: bytes,
            MaximumLength: bytes,
            Buffer: units.as_mut_ptr(),
        };
        let attributes = OBJECT_ATTRIBUTES {
            Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: self.folder.as_raw_handle(),
            ObjectName: &raw const name,
            Attributes: OBJ_CASE_INSENSITIVE,
            ..OBJECT_ATTRIBUTES::default()
        };
        let mut found: HANDLE = ptr::null_mut();
        let mut answer = IO_STATUS_BLOCK::default();
        // SAFETY: the attributes name a live handle and a string that lives for the call, which
        // writes a handle and its answer.
        let status = unsafe {
            NtOpenFile(
                &raw mut found,
                access | SYNCHRONIZE,
                &raw const attributes,
                &raw mut answer,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                FILE_OPEN_REPARSE_POINT
                    | FILE_SYNCHRONOUS_IO_NONALERT
                    | FILE_OPEN_FOR_BACKUP_INTENT,
            )
        };
        Ok(is_found(status)?.then(|| {
            // SAFETY: a handle the call just opened, which nothing else owns.
            unsafe { File::from_raw_handle(found) }
        }))
    }
}

/// Whether a look in a folder held that ended with `status` found something: `false` for the one
/// status with which the folder itself says that it holds no such name, and an error for every
/// other.
fn is_found(status: NTSTATUS) -> io::Result<bool> {
    match status {
        STATUS_SUCCESS => Ok(true),
        STATUS_OBJECT_NAME_NOT_FOUND => Ok(false),
        STATUS_DELETE_PENDING => Err(io::Error::from_raw_os_error(GOES)),
        status => {
            // SAFETY: takes a number and gives one.
            let error = unsafe { RtlNtStatusToDosError(status) };
            Err(by_handle(io::Error::from_raw_os_error(error.cast_signed())))
        }
    }
}

/// The `error` that a handle gave, never `NotFound`: the caller would take that for what the
/// folder itself says of a name ([`Opened::shows_empty`]), and Windows has it for a path or a share
/// that is gone as well.
fn by_handle(error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::NotFound => io::Error::other(error),
        _ => error,
    }
}

/// What [`Opened::under`] answers of what was removed and is open still: no other of its answers
/// becomes this one, as Windows makes "access denied" of it.
const GOES: i32 = ERROR_DELETE_PENDING.cast_signed();

/// Whether `error` says that what was looked for is removed and goes once it is closed.
fn goes(error: &io::Error) -> bool {
    error.raw_os_error() == Some(GOES)
}

/// Whether `found` is an empty file, or with `folder` a folder, whatever that holds, and no link.
fn is_empty(found: &File, folder: bool) -> io::Result<bool> {
    let found = told_by(found).map_err(by_handle)?;
    Ok(if folder {
        found.is_dir()
    } else {
        found.is_file() && found.len() == 0
    })
}

/// What the handle `found` tells of what it leads to.
fn told_by(found: &File) -> io::Result<std::fs::Metadata> {
    #[cfg(test)]
    if super::folder::UNREAD.take() {
        let gone = windows_sys::Win32::Foundation::ERROR_BAD_NET_NAME;
        return Err(io::Error::from_raw_os_error(gone.cast_signed()));
    }
    found.metadata()
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::{
        STATUS_BAD_NETWORK_PATH, STATUS_FILE_INVALID, STATUS_NETWORK_NAME_DELETED,
        STATUS_NO_SUCH_DEVICE, STATUS_OBJECT_PATH_NOT_FOUND,
    };

    /// What Windows answers of a drive or a share that is gone is never what the folder held says
    /// of a name that it does not hold, though Windows has "not found" for some of these.
    #[test]
    fn a_drive_that_is_gone_never_says_that_nothing_is_found() {
        for status in [
            STATUS_OBJECT_PATH_NOT_FOUND,
            STATUS_BAD_NETWORK_PATH,
            STATUS_BAD_NETWORK_NAME,
            STATUS_NETWORK_NAME_DELETED,
            STATUS_NO_SUCH_DEVICE,
            STATUS_FILE_INVALID,
        ] {
            let error = is_found(status).expect_err(&format!("{status:x}"));
            assert_ne!(error.kind(), io::ErrorKind::NotFound, "{status:x}: {error}");
            assert!(!goes(&error), "{status:x}: {error}");
        }
        assert!(goes(&is_found(STATUS_DELETE_PENDING).unwrap_err()));
        assert!(!is_found(STATUS_OBJECT_NAME_NOT_FOUND).unwrap());
        assert!(is_found(STATUS_SUCCESS).unwrap());
        let nothing = crate::fixture_root("nothing-under-a-folder").join("none");
        let folder = Opened::at(folder_of(&nothing)).unwrap();
        let told = folder
            .shows_empty(&nothing, true)
            .map_err(|error| error.kind());
        assert_eq!(told, Err(io::ErrorKind::NotFound));
        std::fs::remove_dir(folder_of(&nothing)).unwrap();
    }
}
