//! A folder made new for an isolated process to write in, on Windows: only this user's, labelled
//! low integrity, where the isolation's low integrity level may make files, on a local drive and
//! outside the Startup folders.
#![allow(
    unsafe_code,
    reason = "CreateDirectoryW, CreateFileW, the volume and security calls of Windows are foreign \
              functions"
)]

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_INVALID_DATA, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{ACL, GetSecurityDescriptorSacl, LABEL_SECURITY_INFORMATION};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_LIST_DIRECTORY, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW,
    GetFinalPathNameByHandleW, GetVolumeInformationByHandleW, OPEN_EXISTING, READ_CONTROL,
    RemoveDirectoryW, VOLUME_NAME_DOS, WRITE_OWNER,
};
use windows_sys::Win32::System::WindowsProgramming::{
    DRIVE_CDROM, DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE,
};

use super::Descriptor;
use super::place::{folder_user_alone, is_folder, is_made, plain_path, user_alone};

/// The flag of a volume that keeps access lists and integrity labels (winnt.h).
const FILE_PERSISTENT_ACLS: u32 = 0x8;

/// A folder made new and held open, with what it was made as.
pub(crate) struct Folder {
    handle: OwnedHandle,
    path: PathBuf,
    /// The volume's serial number and the folder's index on it, as made.
    identity: Identity,
    private: bool,
}

/// `path` as Windows takes it, NUL-terminated; refused where it holds a NUL, which would cut it.
pub(crate) fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a path with a NUL in it",
        ));
    }
    Ok(wide.into_iter().chain([0]).collect())
}

impl Folder {
    /// Makes the folder at `path`, which must not exist yet, on a local drive and outside the
    /// Startup folders: its access list allows this user alone, inherited by what is made in it,
    /// and its label is low integrity, with no writing up, also inherited. A drive that keeps no
    /// access lists (FAT32, exFAT) takes neither: the folder is made, not private. Refused, and
    /// the folder removed again, where the label did not take on a drive that keeps it.
    pub(crate) fn create(path: &Path) -> io::Result<Self> {
        if !on_local_drive(path) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the folder would not lie on a local drive",
            ));
        }
        if in_startup_folder(path) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the folder would lie where a logon opens what is in it",
            ));
        }
        let name = wide_path(path)?;
        create_folder(&name)?;
        let made = Self::hold(path, &name);
        if made.is_err() {
            // SAFETY: removes the folder this call made, which is still empty, by its name.
            unsafe { RemoveDirectoryW(name.as_ptr()) };
        }
        made
    }

    /// Holds the folder made, checks that it lies on a local drive by the path Windows gives the
    /// handle, then labels it and reads the label back through that handle, never a folder put
    /// at its path meanwhile.
    fn hold(path: &Path, name: &[u16]) -> io::Result<Self> {
        let raw = open_folder(name, FILE_LIST_DIRECTORY | READ_CONTROL | WRITE_OWNER);
        let handle = raw?;
        if !held_locally(&handle) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the folder does not lie on a local drive",
            ));
        }
        // Where the folder held really lies, which no link above it changes now.
        let real = final_path(&handle).map(|units| PathBuf::from(OsString::from_wide(&units)));
        if real.is_none_or(|real| in_startup_folder(&real)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the folder lies where a logon opens what is in it",
            ));
        }
        let identity = identity(&handle)?;
        let keeps = keeps_access_lists(&handle)?;
        // The folder held is the one just made: a folder and no link, and where the volume keeps
        // access lists, this user's alone and empty, as no folder put at its name meanwhile is.
        let made = is_folder(&handle)?
            && (!keeps
                || (folder_user_alone(handle.as_raw_handle())?
                    && std::fs::read_dir(path)?.next().is_none()));
        if !made {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the folder at the name is not the one made",
            ));
        }
        if keeps {
            label_low(&handle)?;
            if !labelled_low(&handle)? {
                return Err(io::Error::other("the folder's low label did not read back"));
            }
        }
        Ok(Self {
            handle,
            path: path.to_owned(),
            identity,
            private: keeps,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn is_private(&self) -> bool {
        self.private
    }

    /// Whether its path still leads to the folder held, it is empty, and, where private, its
    /// access list, with what is made in it inheriting it, and its low label read back now as
    /// they were made.
    pub(crate) fn still_new(&self) -> bool {
        let Ok(name) = wide_path(&self.path) else {
            return false;
        };
        let same = open_folder(&name, FILE_LIST_DIRECTORY)
            .is_ok_and(|now| identity(&now).is_ok_and(|now| now == self.identity));
        let kept = !self.private
            || (folder_user_alone(self.handle.as_raw_handle()).unwrap_or(false)
                && labelled_low(&self.handle).unwrap_or(false));
        same && kept
            && std::fs::read_dir(&self.path).is_ok_and(|mut entries| entries.next().is_none())
    }

    /// The handle it is held by.
    pub(crate) fn handle(&self) -> &OwnedHandle {
        &self.handle
    }
}

impl std::fmt::Debug for Folder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WritableFolder")
            .field("path", &self.path)
            .field("private", &self.private)
            .finish_non_exhaustive()
    }
}

/// Opens the folder named `name` with `access`, a link at it not followed.
pub(super) fn open_folder(name: &[u16], access: u32) -> io::Result<OwnedHandle> {
    // SAFETY: a NUL-terminated name; the handle is owned below.
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a handle the call just opened, which nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

fn identity(handle: &OwnedHandle) -> io::Result<Identity> {
    // SAFETY: borrows a handle that lives for the call.
    identity_of(unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(handle.as_raw_handle()) })
}

/// The access list that allows this user alone, inherited by what is made in a folder.
fn only_user() -> io::Result<Descriptor> {
    let user = super::worker::user()?;
    let text: Vec<u16> = format!("O:{user}D:P(A;OICI;FA;;;{user})")
        .encode_utf16()
        .chain([0])
        .collect();
    Descriptor::of(text.as_ptr())
}

/// Makes the folder named `name` with the access list that allows this user alone.
pub(super) fn create_folder(name: &[u16]) -> io::Result<()> {
    let descriptor = only_user()?;
    let attributes = descriptor.attributes();
    // SAFETY: a NUL-terminated name and attributes that borrow a live descriptor.
    if unsafe { CreateDirectoryW(name.as_ptr(), &raw const attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The refusal of a volume that keeps no access lists.
pub(super) fn not_private() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "the volume keeps no access lists: nothing saved there is private",
    )
}

/// A new folder at `path` that this user alone may open; `AlreadyExists` where something is
/// there, and refused, the folder removed, on a volume that keeps no access lists.
pub(crate) fn private_folder(path: &Path) -> io::Result<()> {
    plain_path(path)?;
    let name = wide_path(path)?;
    create_folder(&name)?;
    // A folder and no link, on a volume that keeps access lists, this user's alone and empty, as
    // the folders of a save are checked.
    let kept = open_folder(&name, FILE_LIST_DIRECTORY | READ_CONTROL)
        .and_then(|held| is_made(&held, path));
    if kept.as_ref().is_ok_and(|&made| made) {
        return Ok(());
    }
    // SAFETY: removes the empty folder this call made, by its name.
    unsafe { RemoveDirectoryW(name.as_ptr()) };
    Err(kept.err().unwrap_or_else(not_private))
}

/// A new file at `path`, for writing, that this user alone may open; `AlreadyExists` where
/// something is there.
pub(crate) fn private_file(path: &Path) -> io::Result<std::fs::File> {
    create_private_file(path, 0)
}

/// [`private_file`], its handle with the rights `more` too, and shared with no one while open.
pub(super) fn create_private_file(path: &Path, more: u32) -> io::Result<std::fs::File> {
    use windows_sys::Win32::Foundation::GENERIC_WRITE;
    use windows_sys::Win32::Storage::FileSystem::{CREATE_NEW, FILE_ATTRIBUTE_NORMAL};
    plain_path(path)?;
    let name = wide_path(path)?;
    let descriptor = only_user()?;
    let attributes = descriptor.attributes();
    // SAFETY: a NUL-terminated name and attributes that borrow a live descriptor; CREATE_NEW
    // refuses a name that exists.
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE | READ_CONTROL | more,
            0,
            &raw const attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a handle the call just opened, which nothing else owns.
    let held = unsafe { OwnedHandle::from_raw_handle(raw) };
    // The file made is checked, not the volume alone: a name of a stream of a file that is there
    // would take that file's access list.
    let alone =
        keeps_access_lists(&held).and_then(|keeps| Ok(keeps && user_alone(held.as_raw_handle())?));
    match alone {
        Ok(true) => Ok(std::fs::File::from(held)),
        kept => {
            drop(held);
            let _ = std::fs::remove_file(path);
            Err(kept.err().unwrap_or_else(not_private))
        }
    }
}

/// The path Windows gives the handle, through every link and junction, with its drive letter
/// where it has one: `\\?\C:\…`, or `\\?\UNC\…` on a share.
pub(super) fn final_path(handle: &OwnedHandle) -> Option<Vec<u16>> {
    let mut path = vec![0_u16; 512];
    loop {
        let room = u32::try_from(path.len()).ok()?;
        // SAFETY: a live handle and a buffer of `room` units that lives for the call.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                handle.as_raw_handle(),
                path.as_mut_ptr(),
                room,
                VOLUME_NAME_DOS,
            )
        };
        let length = usize::try_from(length).ok()?;
        if length == 0 || length > 32_768 {
            return None;
        }
        if length < path.len() {
            path.truncate(length);
            return Some(path);
        }
        path.resize(length, 0);
    }
}

/// Whether the folder held lies on a local drive, by the path Windows gives its handle: on a
/// fixed, removable, optical or RAM disk with a letter. A share, or a path not told, is none.
fn held_locally(handle: &OwnedHandle) -> bool {
    let Some(path) = final_path(handle) else {
        return false;
    };
    let prefix: Vec<u16> = r"\\?\".encode_utf16().collect();
    let Some(&[letter, colon, slash, ..]) = path.strip_prefix(prefix.as_slice()) else {
        return false;
    };
    let lettered = u8::try_from(letter).is_ok_and(|letter| letter.is_ascii_alphabetic());
    if !lettered || colon != u16::from(b':') || slash != u16::from(b'\\') {
        return false;
    }
    let root = [letter, colon, slash, 0];
    // SAFETY: a NUL-terminated root path that lives for the call.
    let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
    matches!(
        kind,
        DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_CDROM | DRIVE_RAMDISK
    )
}

/// What a file or folder is: its volume's serial number and its 128-bit identifier there, which
/// ReFS needs whole.
pub(crate) type Identity = (u64, u128);

/// The [`Identity`] of what `handle` holds.
pub(super) fn identity_of(
    handle: std::os::windows::io::BorrowedHandle<'_>,
) -> io::Result<Identity> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
    };
    // SAFETY: an all-zero FILE_ID_INFO is valid; the call fills it.
    let mut information: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: a live handle and a struct of the size given, which lives for the call.
    let read = unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw_handle(),
            FileIdInfo,
            (&raw mut information).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    let id = u128::from_le_bytes(information.FileId.Identifier);
    Ok((information.VolumeSerialNumber, id))
}

/// Whether the volume of `handle` keeps access lists and labels: NTFS and ReFS do; FAT and exFAT
/// keep none, and integrity levels do not apply there.
pub(super) fn keeps_access_lists(handle: &OwnedHandle) -> io::Result<bool> {
    let mut flags = 0_u32;
    // SAFETY: a live handle; only the flags are written, into a live u32.
    let read = unsafe {
        GetVolumeInformationByHandleW(
            handle.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut flags,
            ptr::null_mut(),
            0,
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(flags & FILE_PERSISTENT_ACLS != 0)
}

/// Labels the folder held low integrity, inherited (`OICI`), with no writing up.
fn label_low(handle: &OwnedHandle) -> io::Result<()> {
    let label: Vec<u16> = "S:(ML;OICI;NW;;;LW)".encode_utf16().chain([0]).collect();
    let descriptor = Descriptor::of(label.as_ptr())?;
    let (mut present, mut defaulted) = (0, 0);
    let mut sacl: *mut ACL = ptr::null_mut();
    // SAFETY: a live descriptor; the outputs live for the call.
    let found = unsafe {
        GetSecurityDescriptorSacl(
            descriptor.0,
            &raw mut present,
            &raw mut sacl,
            &raw mut defaulted,
        )
    } != 0
        && present != 0;
    if !found {
        return Err(io::Error::from_raw_os_error(ERROR_INVALID_DATA as i32));
    }
    // SAFETY: a live handle opened with WRITE_OWNER; the label lies in the descriptor, which
    // outlives the call.
    let status = unsafe {
        SetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            sacl,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(
            i32::try_from(status).unwrap_or(i32::MAX),
        ))
    }
}

/// Whether the label of the folder held reads back as low integrity, inherited, with no writing
/// up.
fn labelled_low(handle: &OwnedHandle) -> io::Result<bool> {
    let mut descriptor = ptr::null_mut();
    // SAFETY: a live handle opened with READ_CONTROL; the call allocates a descriptor, freed
    // below.
    let status = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(status).unwrap_or(i32::MAX),
        ));
    }
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: a descriptor the call above allocated; the text is allocated by this call.
    let written = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            LABEL_SECURITY_INFORMATION,
            &raw mut text,
            ptr::null_mut(),
        )
    } != 0;
    let label = if written {
        // SAFETY: the text ends with a NUL and lives until it is freed below.
        let length = (0..)
            .take_while(|&at| unsafe { *text.add(at) } != 0)
            .count();
        // SAFETY: as above.
        let label = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
        // SAFETY: frees the text this call allocated, once.
        unsafe { LocalFree(text.cast()) };
        Some(label)
    } else {
        None
    };
    // SAFETY: frees the descriptor GetSecurityInfo allocated, once.
    unsafe { LocalFree(descriptor) };
    label
        .map(|label| label.contains("(ML;OICI;NW;;;LW)"))
        .ok_or_else(io::Error::last_os_error)
}

/// Whether `path`, made absolute against the current folder, lies on a local drive: never a
/// share, a device, a drive mapped to a share, or a name that Windows gives to a device.
pub(crate) fn on_local_drive(path: &Path) -> bool {
    let Ok(full) = std::path::absolute(path) else {
        return false;
    };
    let mut parts = full.components();
    let letter = match parts.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => letter,
            _ => return false,
        },
        _ => return false,
    };
    // No Win32 name holds a `?`: `\??\` begins an NT path, which opens as it is, a share
    // included. A `:` names a stream of a file, or a device as in `LPT1:x`.
    if parts.any(|part| {
        matches!(part, Component::Normal(name)
            if device_name(name) || name.to_string_lossy().contains(['?', '*', ':']))
    }) {
        return false;
    }
    // Where it really lies, through a junction or a link above it, such as one to a share.
    let letter = match real_location(path)
        .as_ref()
        .and_then(|real| real.components().next())
    {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(real) | Prefix::VerbatimDisk(real) => real,
            _ => return false,
        },
        _ => letter,
    };
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: a NUL-terminated root path that lives for the call.
    let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
    matches!(
        kind,
        DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_CDROM | DRIVE_RAMDISK
    )
}

/// The Startup folders, whose items the shell opens at each logon: the user's beneath %APPDATA%
/// and everyone's beneath %ProgramData%, where Windows keeps them.
const STARTUP_FOLDERS: [(&str, &str); 2] = [
    ("APPDATA", r"Microsoft\Windows\Start Menu\Programs\Startup"),
    (
        "ProgramData",
        r"Microsoft\Windows\Start Menu\Programs\StartUp",
    ),
];

/// Whether `path` lies in a Startup folder: where Windows keeps them, and where the registry
/// puts them, as Known Folder redirection and policies do.
pub(crate) fn in_startup_folder(path: &Path) -> bool {
    // A value the registry holds but does not give counts as everywhere: nothing is made.
    let Ok(configured) = configured_startup_folders() else {
        return true;
    };
    let folders: Vec<PathBuf> = STARTUP_FOLDERS
        .iter()
        .filter_map(|(variable, rest)| Some(Path::new(&std::env::var_os(variable)?).join(rest)))
        .chain(configured)
        .collect();
    in_any_of(path, &folders)
}

/// The Startup folders the registry names, the user's and everyone's, as Known Folder
/// redirection sets them, their variables expanded; an error where one is there but cannot be read.
fn configured_startup_folders() -> Result<Vec<PathBuf>, ()> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use windows_sys::core::w;
    let key = w!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders");
    [
        (HKEY_CURRENT_USER, w!("Startup")),
        (HKEY_LOCAL_MACHINE, w!("Common Startup")),
    ]
    .into_iter()
    .filter_map(|(root, value)| registry_text(root, key, value).transpose())
    .map(|text| text.map(PathBuf::from))
    .collect()
}

/// The text of a registry value, expanded where it holds variables; `None` where there is none,
/// an error where it cannot be read.
fn registry_text(
    root: windows_sys::Win32::System::Registry::HKEY,
    key: windows_sys::core::PCWSTR,
    value: windows_sys::core::PCWSTR,
) -> Result<Option<OsString>, ()> {
    use windows_sys::Win32::System::Registry::{RRF_RT_REG_SZ, RegGetValueW};
    let mut text = vec![0_u16; 1024];
    loop {
        let mut bytes = u32::try_from(text.len() * 2).map_err(|_| ())?;
        // SAFETY: NUL-terminated names and a buffer of `bytes` bytes, which the call fills; an
        // expandable value comes expanded, as a plain one.
        let status = unsafe {
            RegGetValueW(
                root,
                key,
                value,
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                text.as_mut_ptr().cast(),
                &raw mut bytes,
            )
        };
        match status {
            0 => {
                let length = text
                    .iter()
                    .position(|&unit| unit == 0)
                    .unwrap_or(text.len());
                return Ok(text.get(..length).map(OsString::from_wide));
            }
            // ERROR_FILE_NOT_FOUND: no such key or value, nothing configured.
            2 => return Ok(None),
            // ERROR_MORE_DATA: more room, up to the longest path.
            234 if text.len() < 32_768 => text.resize(text.len() * 2, 0),
            _ => return Err(()),
        }
    }
}

/// Whether `path` lies in one of `folders`, each where it really is: links and short names
/// resolved from the nearest folder of each that exists, letters compared without case. A folder
/// that cannot be told where it lies counts as holding it.
fn in_any_of(path: &Path, folders: &[PathBuf]) -> bool {
    let Some(real) = real_location(path) else {
        return false;
    };
    let real = PathBuf::from(real.to_string_lossy().to_lowercase());
    folders.iter().any(|folder| {
        real_location(folder)
            .is_none_or(|folder| real.starts_with(folder.to_string_lossy().to_lowercase()))
    })
}

/// Where `path` really lies: its nearest folder that exists, resolved, and the rest of it after.
fn real_location(path: &Path) -> Option<PathBuf> {
    let full = std::path::absolute(path).ok()?;
    full.ancestors().find_map(|folder| {
        let real = std::fs::canonicalize(folder).ok()?;
        let rest = full.strip_prefix(folder).ok()?;
        Some(if rest.as_os_str().is_empty() {
            real
        } else {
            real.join(rest)
        })
    })
}

/// Whether `name` is a name Windows gives to a device, with or without an extension: CON, PRN,
/// AUX, NUL, CONIN$, CONOUT$, COM and LPT with a digit or a superscript one, two or three.
pub(super) fn device_name(name: &OsStr) -> bool {
    let text = name.to_string_lossy().to_uppercase();
    let stem = text
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let numbered = |port: &str| {
        stem.strip_prefix(port).is_some_and(|rest| {
            let mut characters = rest.chars();
            matches!(
                (characters.next(), characters.next()),
                (Some('0'..='9' | '¹' | '²' | '³'), None)
            )
        })
    };
    matches!(stem, "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || numbered("COM")
        || numbered("LPT")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shares, devices, NT paths and streams are no local drive.
    #[test]
    fn only_paths_on_local_drives_pass() {
        assert!(on_local_drive(Path::new(r"C:\Windows\a.txt")));
        assert!(on_local_drive(Path::new("relative.txt")));
        for remote in [
            r"\\attacker.example\share\x",
            r"\\?\UNC\attacker.example\share\x",
            r"\\.\C:\x",
            r"\\?\GLOBALROOT\Device\x",
            r"C:\NUL",
            r"C:\x\com1.txt",
            r"C:\x\CONOUT$",
            "C:\\x\\lpt\u{b9}",
            r"C:\x\aux .txt",
            r"\??\UNC\attacker.example\share\x.txt",
            r"\??\C:\x.txt",
            "/??/UNC/attacker.example/share/x.txt",
            r"C:\x\x.cmd:stream.txt",
            r"C:\x\LPT1:x.txt",
        ] {
            assert!(!on_local_drive(Path::new(remote)), "{remote}");
        }
    }

    /// A folder in a Startup folder is told by where it really lies.
    #[test]
    fn a_startup_folder_is_found_where_it_really_lies() {
        let root = crate::fixture_root("startup");
        let startup = root.join("Startup");
        std::fs::create_dir_all(&startup).unwrap();
        std::fs::create_dir_all(root.join("Other")).unwrap();
        let folders = [startup.clone()];
        assert!(in_any_of(&startup.join("a"), &folders));
        assert!(in_any_of(&root.join("STARTUP").join("x"), &folders));
        assert!(in_any_of(
            &root.join("Other").join("..").join("Startup"),
            &folders
        ));
        assert!(!in_any_of(&root.join("Other").join("a"), &folders));
        assert!(!in_any_of(&root.join("Startup-old").join("a"), &folders));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A folder made is new, this user's alone and labelled low; a second at the same path is
    /// refused, and one written in is no longer new.
    #[test]
    fn a_folder_made_is_new_private_and_low() {
        let path = std::env::temp_dir().join(format!("spc-folder-{}", std::process::id()));
        let folder = Folder::create(&path).unwrap();
        assert!(folder.is_private());
        assert!(folder.still_new());
        assert!(Folder::create(&path).is_err());
        std::fs::write(path.join("x"), b"public").unwrap();
        assert!(!folder.still_new());
        drop(folder);
        std::fs::remove_dir_all(&path).unwrap();
    }

    /// A folder whose access list someone widened after it was made is no longer granted, while
    /// `is_private` keeps telling what held at its making.
    #[test]
    fn a_folder_widened_after_its_making_is_not_new() {
        let path = std::env::temp_dir().join(format!("spc-widened-{}", std::process::id()));
        let folder = Folder::create(&path).unwrap();
        assert!(folder.is_private());
        assert!(folder.still_new());
        let widened = std::process::Command::new("icacls")
            .arg(&path)
            .args(["/grant", "*S-1-1-0:(R)"])
            .output()
            .unwrap();
        assert!(widened.status.success(), "{widened:?}");
        assert!(folder.is_private());
        assert!(!folder.still_new());
        drop(folder);
        std::fs::remove_dir_all(&path).unwrap();
    }

    /// A folder whose one entry no longer passes to what is made in it is no longer granted:
    /// what the program makes there would take another access list.
    #[test]
    fn a_folder_whose_entry_no_longer_passes_on_is_not_new() {
        let path = std::env::temp_dir().join(format!("spc-uninherited-{}", std::process::id()));
        let folder = Folder::create(&path).unwrap();
        assert!(folder.still_new());
        let user = super::super::worker::user().unwrap();
        let narrowed = std::process::Command::new("icacls")
            .arg(&path)
            .arg("/grant:r")
            .arg(format!("*{user}:(F)"))
            .output()
            .unwrap();
        assert!(narrowed.status.success(), "{narrowed:?}");
        assert!(!folder.still_new());
        drop(folder);
        std::fs::remove_dir_all(&path).unwrap();
    }
}
