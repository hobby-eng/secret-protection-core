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
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetDriveTypeW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    GetVolumeInformationByHandleW, OPEN_EXISTING, QueryDosDeviceW, READ_CONTROL, RemoveDirectoryW,
    VOLUME_NAME_DOS, VOLUME_NAME_NT, WRITE_OWNER,
};
use windows_sys::Win32::System::WindowsProgramming::{
    DRIVE_CDROM, DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE,
};

use super::Descriptor;
use super::place::{folder_user_alone, is_folder, is_made, marked_or_left, plain_path, user_alone};
use crate::os::LeftAtName;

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

/// From how many units on, its NUL included, a path is given in its `\\?\` form: Windows holds one
/// given otherwise to 248 for a folder to be made and to 260 for the rest, but where the program's
/// manifest and a setting of the system both allow more.
const LONG_PATH: usize = 248;

/// `path` as Windows takes it, NUL-terminated; refused where it holds a NUL, which would cut it.
pub(crate) fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a path with a NUL in it",
        ));
    }
    // Counted whole, as Windows counts it, from the root of its drive or share. A path that begins
    // an NT path opens as it is, and would read here as one on the current drive.
    if !path.as_os_str().as_encoded_bytes().starts_with(br"\??\")
        && let Ok(full) = std::path::absolute(path)
        && full.as_os_str().encode_wide().count() >= LONG_PATH - 1
        && let Some(Component::Prefix(start)) = full.components().next()
        && matches!(start.kind(), Prefix::Disk(_) | Prefix::UNC(..))
    {
        wide = super::place::verbatim(&full)?;
    }
    wide.push(0);
    Ok(wide)
}

impl Folder {
    /// Makes the folder at `path`, which must not exist yet, on a local drive and outside the
    /// Startup folders: its access list allows this user alone, inherited by what is made in it,
    /// and its label is low integrity, with no writing up, also inherited. A drive that keeps no
    /// access lists (FAT32, exFAT) takes neither: the folder is made, not private. Refused, and
    /// the folder removed again, where the label did not take on a drive that keeps it.
    pub(crate) fn create(path: &Path) -> io::Result<Self> {
        // First, by its text alone: a name that no folder can have is no question of where it lies.
        plain_path(path)?;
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
            // Where that fails, the folder stays, empty, as the documentation of the call says.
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

    /// The folder, held in place to be filled; `None` where its path no longer leads to it.
    pub(crate) fn within(&self) -> io::Result<Option<super::place::Within>> {
        super::place::Within::granted(&self.path, self.identity)
    }

    /// Removes the folder where it is empty, only while its path still leads to it.
    pub(crate) fn remove(&self) -> io::Result<()> {
        super::place::remove_made(&self.path, self.identity).map(drop)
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
    #[cfg(test)]
    if AWAY.get() {
        return Err(io::ErrorKind::NotFound.into());
    }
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

/// The refusal of what was made and does not read back as this user's alone, whatever the reason.
pub(super) fn not_private() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "what was made was not found to be this user's alone: the volume may keep no access lists",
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
        .and_then(|held| is_made(&held, path, false));
    if kept.as_ref().is_ok_and(|&made| made) {
        return Ok(());
    }
    // Where that fails, the folder stays, empty, as the documentation of the call says.
    // SAFETY: removes the empty folder this call made, by its name.
    unsafe { RemoveDirectoryW(name.as_ptr()) };
    Err(kept.err().unwrap_or_else(not_private))
}

/// A new file at `path`, for writing, that this user alone may open; `AlreadyExists` where
/// something is there.
pub(crate) fn private_file(path: &Path) -> io::Result<std::fs::File> {
    crate::files::file_shaped(path)?;
    create_private_file(path, false).map_err(LeftAtName::untold)
}

/// [`private_file`], its handle with the right to rename and remove it, and shared with no one
/// while open; on an `open` volume, which keeps no access lists, a file as the volume makes it.
/// Where one was refused and may stay, the error is a [`LeftAtName`].
pub(super) fn create_private_file(path: &Path, open: bool) -> io::Result<std::fs::File> {
    use windows_sys::Win32::Foundation::GENERIC_WRITE;
    use windows_sys::Win32::Storage::FileSystem::{CREATE_NEW, DELETE, FILE_ATTRIBUTE_NORMAL};
    plain_path(path)?;
    let name = wide_path(path)?;
    let descriptor = only_user()?;
    let attributes = descriptor.attributes();
    // SAFETY: a NUL-terminated name and attributes that borrow a live descriptor; CREATE_NEW
    // refuses a name that exists.
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE | READ_CONTROL | DELETE,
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
    let alone = keeps_access_lists(&held).and_then(|keeps| match keeps {
        true => user_alone(held.as_raw_handle()),
        false => Ok(open),
    });
    #[cfg(test)]
    let alone = if made_is_refused() { Ok(false) } else { alone };
    match alone {
        Ok(true) => Ok(std::fs::File::from(held)),
        kept => {
            let refused = kept.err().unwrap_or_else(not_private);
            Err(marked_or_left(refused, &held))
        }
    }
}

/// The path Windows gives the handle, through every link and junction, with its drive letter
/// where it has one: `\\?\C:\…`, or `\\?\UNC\…` on a share. A volume mounted without Windows's
/// mount manager, as some RAM disks and encrypted volumes are, has no such path: there the letter
/// is the one that leads to the volume's device.
pub(super) fn final_path(handle: &OwnedHandle) -> Option<Vec<u16>> {
    path_by(handle, VOLUME_NAME_DOS)
        .or_else(|| lettered(&path_by(handle, VOLUME_NAME_NT)?, device_of))
}

/// `path`, which begins with a device's name, with the first drive letter that `device_of` says
/// leads to that very device in its place.
fn lettered(path: &[u16], device_of: impl Fn(u8) -> Option<Vec<u16>>) -> Option<Vec<u16>> {
    (b'A'..=b'Z').find_map(|letter| {
        let device = device_of(letter)?;
        let rest = path.strip_prefix(device.as_slice())?;
        (rest.first() == Some(&u16::from(b'\\'))).then(|| {
            (r"\\?\".encode_utf16())
                .chain([u16::from(letter), u16::from(b':')])
                .chain(rest.iter().copied())
                .collect()
        })
    })
}

/// The device a drive letter leads to, such as `\Device\HarddiskVolume3`; `None` where it leads to
/// none, as one that stands for a folder does.
fn device_of(letter: u8) -> Option<Vec<u16>> {
    let name = [u16::from(letter), u16::from(b':'), 0];
    let mut target = [0_u16; 1024];
    // SAFETY: a NUL-terminated name and a buffer of the length given, which live for the call.
    let length = unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), 1024) };
    // The texts the letter stood for, the one it stands for now first, each ended by a NUL.
    let device = target
        .get(..usize::try_from(length).ok()?)?
        .split(|&unit| unit == 0)
        .next()?;
    let devices: Vec<u16> = r"\Device\".encode_utf16().collect();
    (device.len() > devices.len() && device.starts_with(&devices)).then(|| device.to_vec())
}

/// The path Windows gives the handle, its volume named as `volume` asks.
fn path_by(handle: &OwnedHandle, volume: u32) -> Option<Vec<u16>> {
    let mut path = vec![0_u16; 512];
    loop {
        let room = u32::try_from(path.len()).ok()?;
        // SAFETY: a live handle and a buffer of `room` units that lives for the call.
        let length = unsafe {
            GetFinalPathNameByHandleW(handle.as_raw_handle(), path.as_mut_ptr(), room, volume)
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
    colon == u16::from(b':')
        && slash == u16::from(b'\\')
        && u8::try_from(letter).is_ok_and(|letter| letter.is_ascii_alphabetic() && local(letter))
}

/// Whether the drive of `letter` is there and local: a fixed, removable, optical or RAM disk.
fn local(letter: u8) -> bool {
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: a NUL-terminated root path that lives for the call.
    let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
    matches!(
        kind,
        DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_CDROM | DRIVE_RAMDISK
    )
}

/// The letter of the drive that `path` begins with; `None` for a share, a device or no drive.
fn drive_letter(path: &Path) -> Option<u8> {
    match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => Some(letter),
            _ => None,
        },
        _ => None,
    }
}

/// Where a path lies, as [`crate::path_place`] tells it.
pub(crate) fn path_place(path: &Path) -> crate::PathPlace {
    if !on_local_drive(path) {
        crate::PathPlace::Elsewhere
    } else if in_startup_folder(path) {
        crate::PathPlace::StartupFolder
    } else {
        crate::PathPlace::LocalDrive
    }
}

/// What a file or folder is: its volume's serial number and its 128-bit identifier there, which
/// ReFS needs whole.
pub(crate) type Identity = (u64, u128);

/// The [`Identity`] of what `handle` holds: on a volume without 128-bit identifiers, as FAT and
/// exFAT, by the 64-bit index, which holds there while the file is open or stays at its name
/// ([`mark_of`]).
pub(super) fn identity_of(
    handle: std::os::windows::io::BorrowedHandle<'_>,
) -> io::Result<Identity> {
    if let Some(identity) = identifier_of(handle)? {
        return Ok(identity);
    }
    index_of(handle)
}

/// What tells a file or folder under whatever name.
#[derive(Clone, Copy, Debug)]
pub(super) struct Mark {
    /// `None` where the query told none, as on a volume that has an index alone: that is the place
    /// of the file's entry in the folder, which may be another once the file was renamed, and
    /// another file's by then.
    pub(super) number: Option<Identity>,
    /// When it was made, in hundredths of a second, as closely as FAT and exFAT keep it: a rename
    /// leaves that.
    pub(super) made: u64,
}

/// The [`Mark`] of what `handle` holds.
pub(super) fn mark_of(handle: std::os::windows::io::BorrowedHandle<'_>) -> io::Result<Mark> {
    #[cfg(test)]
    let indexed = BY_NAME.get();
    #[cfg(not(test))]
    let indexed = false;
    let number = identifier_of(handle)?.filter(|_| !indexed);
    // In steps of 100 ns.
    let made = information_of(handle)?.ftCreationTime;
    let made = u64::from(made.dwHighDateTime) << 32 | u64::from(made.dwLowDateTime);
    Ok(Mark {
        number,
        made: made / 100_000,
    })
}

/// The [`Identity`] of what `handle` holds by its 128-bit identifier; `None` where the volume or
/// the system knows none.
fn identifier_of(handle: std::os::windows::io::BorrowedHandle<'_>) -> io::Result<Option<Identity>> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
    };
    #[cfg(test)]
    if UNTOLD.get() {
        return Err(io::ErrorKind::Other.into());
    }
    #[cfg(test)]
    if UNNUMBERED.get() {
        return Ok(None);
    }
    #[cfg(test)]
    if BY_NAME.get() {
        return Ok(Some((1, index_by_name(handle))));
    }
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
    let id = u128::from_le_bytes(information.FileId.Identifier);
    Ok((read != 0).then_some((information.VolumeSerialNumber, id)))
}

// Set by a test: neither query tells its thread what a handle holds, with UNNUMBERED that for the
// 128-bit identifier alone, or no path leads it anywhere, as with the drive gone, whose handles may
// still answer; with BACK the drive is there again once a folder on it was not found. With UNREAD
// it goes right after the next name on it was opened, before the handle tells what it leads to.
// With STAYS as `refuse_what_is_made` says.
#[cfg(test)]
thread_local! {
    pub(super) static UNTOLD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static UNNUMBERED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static AWAY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static BACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(super) static UNREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BY_NAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static STAYS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static TRIAL_STAYS: std::cell::Cell<Option<io::ErrorKind>> =
        const { std::cell::Cell::new(None) };
}

/// While it is `on`, this thread's volumes tell a file by an index alone, and that by its name, as
/// FAT32 does by the place of its entry in the folder.
#[cfg(test)]
pub(crate) fn tell_by_name(on: bool) {
    BY_NAME.set(on);
}

/// The index of what `handle` holds on such a volume.
#[cfg(test)]
fn index_by_name(handle: std::os::windows::io::BorrowedHandle<'_>) -> u128 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let path = final_path(&handle.try_clone_to_owned().unwrap()).unwrap();
    let mut index = DefaultHasher::new();
    path.hash(&mut index);
    index.finish().into()
}

/// Why the empty file of this thread's trials cannot be removed.
#[cfg(test)]
pub(crate) fn trial_stays() -> Option<io::ErrorKind> {
    TRIAL_STAYS.get()
}

/// Lets the empty file of this thread's trials stay, for the reason `kind`, or go again.
#[cfg(test)]
pub(crate) fn let_trials_stay(kind: Option<io::ErrorKind>) {
    TRIAL_STAYS.set(kind);
}

/// While it is `on`, what this thread's calls make is refused and cannot be removed again.
#[cfg(test)]
pub(crate) fn refuse_what_is_made(on: bool) {
    STAYS.set(on);
}

/// Whether what this thread's calls make is refused and stays.
#[cfg(test)]
pub(super) fn made_is_refused() -> bool {
    STAYS.get()
}

/// The serial number of the volume and the index on it of what `handle` holds.
fn index_of(handle: std::os::windows::io::BorrowedHandle<'_>) -> io::Result<Identity> {
    let information = information_of(handle)?;
    let index =
        u128::from(information.nFileIndexHigh) << 32 | u128::from(information.nFileIndexLow);
    Ok((u64::from(information.dwVolumeSerialNumber), index))
}

/// The attributes, the volume and the index of what `handle` holds, which every file system tells.
pub(super) fn information_of(
    handle: std::os::windows::io::BorrowedHandle<'_>,
) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    // SAFETY: an all-zero BY_HANDLE_FILE_INFORMATION is valid; the call fills it.
    let mut information: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: a live handle and a struct that lives for the call.
    if unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &raw mut information) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(information)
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
    // Told before anything is looked up at the path, which on a share would reach the network. A
    // letter with no root after it, as in `\\?\C:`, names the volume's device.
    let rooted = full.components().nth(1) == Some(Component::RootDir);
    if !rooted || !drive_letter(&full).is_some_and(local) {
        return false;
    }
    // No Win32 name holds a `?`: `\??\` begins an NT path, which opens as it is, a share
    // included. A `:` names a stream of a file, or a device as in `LPT1:x`.
    if full.components().any(|part| {
        matches!(part, Component::Normal(name)
            if device_name(name) || name.to_string_lossy().contains(['?', '*', ':']))
    }) {
        return false;
    }
    // Where it really lies, through a junction or a link, such as one to a share; a link that
    // cannot be followed tells nothing.
    real_location(path).is_some_and(|real| drive_letter(&real).is_some_and(local))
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
    use super::registry::Key;
    use windows_sys::Win32::System::Registry::RRF_RT_REG_SZ;
    /// The longest path in units, its NUL included.
    const LONGEST: usize = 1 << 15;
    let place = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
    let mut folders = Vec::new();
    for (key, value) in [
        (Key::of_user(place)?, "Startup"),
        (Key::of_machine(place)?, "Common Startup"),
    ] {
        let Some(key) = key else { continue };
        let units = key
            .units(value, RRF_RT_REG_SZ, LONGEST)?
            .unwrap_or_default();
        let named = units.split(|&unit| unit == 0).next().unwrap_or_default();
        // An empty value names no folder.
        if !named.is_empty() {
            folders.push(PathBuf::from(OsString::from_wide(named)));
        }
    }
    Ok(folders)
}

/// Whether `path`, on a local drive, lies in one of `folders`: by the names as they are written,
/// and where each really is, links and short names resolved from the nearest folder of each that
/// exists; letters compared without case. A folder on a share, on a drive mapped to one or on a
/// drive that is away holds nothing on a local drive, and is told by its name alone, so that no
/// share is asked. A folder whose name cannot be made whole counts as holding the path.
fn in_any_of(path: &Path, folders: &[PathBuf]) -> bool {
    let named = std::path::absolute(path).ok().map(|path| spelled(&path));
    let real = real_location(path).map(|path| spelled(&path));
    let within = |folder: &Path| {
        let folder = spelled(folder);
        [&named, &real]
            .into_iter()
            .flatten()
            .any(|path| path.starts_with(&folder))
    };
    folders.iter().any(|folder| {
        let Ok(full) = std::path::absolute(folder) else {
            return true;
        };
        within(&full)
            || (drive_letter(&full).is_some_and(local)
                && real_location(&full).is_some_and(|folder| within(&folder)))
    })
}

/// `path` to compare: in lower case, and without the `\\?\` that begins the paths Windows gives.
fn spelled(path: &Path) -> PathBuf {
    let text = path.to_string_lossy().to_lowercase();
    PathBuf::from(
        text.strip_prefix(r"\\?\")
            .filter(|rest| rest.as_bytes().get(1) == Some(&b':'))
            .unwrap_or(&text),
    )
}

/// Where `path` really lies: its nearest part that is there, resolved, and the rest of it after.
/// `None` where that part does not open, as a link to what is not there or may not be reached,
/// whose own place says nothing of where it leads.
fn real_location(path: &Path) -> Option<PathBuf> {
    let full = std::path::absolute(path).ok()?;
    let there = full.ancestors().find(|part| {
        !std::fs::symlink_metadata(part).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    })?;
    let real = resolved(there)?;
    let rest = full.strip_prefix(there).ok()?;
    Some(if rest.as_os_str().is_empty() {
        real
    } else {
        real.join(rest)
    })
}

/// What is at `path`, through every link, by the path Windows gives its handle ([`final_path`]).
fn resolved(path: &Path) -> Option<PathBuf> {
    use std::os::windows::fs::OpenOptionsExt;
    let held = std::fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .ok()?;
    final_path(&held.into()).map(|units| PathBuf::from(OsString::from_wide(&units)))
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

    /// A path of 247 units is given as it is, and a longer one, relative or on a share too, by its
    /// whole path in the form that Windows holds to no such length; a device's, an NT path and one
    /// that has the form already stay as they are.
    #[test]
    fn a_long_path_is_given_in_its_verbatim_form() {
        let wide = |path: &str| {
            let units = wide_path(Path::new(path)).unwrap();
            assert_eq!(units.last(), Some(&0));
            String::from_utf16(&units[..units.len() - 1]).unwrap()
        };
        let named = |start: &str, units: usize| {
            let mut path = start.to_owned();
            while path.len() < units {
                path.push(if path.len().is_multiple_of(50) {
                    '\\'
                } else {
                    'n'
                });
            }
            path
        };
        for (start, long) in [
            (r"C:\", r"\\?\C:\"),
            (r"\\host\share\", r"\\?\UNC\host\share\"),
        ] {
            let (short, past) = (named(start, 246), named(start, 247));
            assert_eq!(wide(&short), short);
            assert_eq!(wide(&past), past.replacen(start, long, 1));
        }
        for start in [r"\\?\C:\", r"\\.\pipe\", r"\??\C:\"] {
            let as_it_is = named(start, 300);
            assert_eq!(wide(&as_it_is), as_it_is);
        }
        let relative = named("folder", 247);
        let whole = std::path::absolute(&relative).unwrap();
        assert_eq!(wide(&relative), format!(r"\\?\{}", whole.display()));
        assert!(wide_path(Path::new("a\0b")).is_err());
    }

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
            r"\\?\C:",
        ] {
            assert!(!on_local_drive(Path::new(remote)), "{remote}");
        }
    }

    /// A path through a link that cannot be followed is told as no local one: where it leads is not
    /// known. Once what it leads to is there, it is.
    #[test]
    fn a_link_that_leads_nowhere_is_not_told() {
        let root = crate::fixture_root("dead-link");
        let (link, gone) = (root.join("link"), root.join("gone"));
        // A junction, which needs no privilege, unlike a symbolic link.
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([&link, &gone])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let paths = [link.clone(), link.join("a.txt"), link.join("b").join("c")];
        assert_eq!(
            paths.each_ref().map(|path| on_local_drive(path)),
            [false; 3]
        );
        assert!(on_local_drive(&root.join("new").join("a.txt")));
        std::fs::create_dir(&gone).unwrap();
        assert_eq!(paths.each_ref().map(|path| on_local_drive(path)), [true; 3]);
        std::fs::remove_dir(&link).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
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
        // A folder redirected to a share or to a drive that is away holds nothing here, and is
        // told by its name; one with no name to tell counts as holding everything.
        let away = (b'A'..=b'Z').rev().find(|&letter| !local(letter)).unwrap();
        let away = PathBuf::from(format!(r"{}:\Startup", char::from(away)));
        let share = PathBuf::from(r"\\server.example\profiles\Startup");
        for gone in [away, share] {
            assert!(!in_any_of(&root.join("a"), std::slice::from_ref(&gone)));
            assert!(in_any_of(&gone.join("A.cmd"), std::slice::from_ref(&gone)));
        }
        assert!(in_any_of(&root.join("a"), &[PathBuf::new()]));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A volume whose path Windows gives only by its device gets the letter that leads to that
    /// device, not to one whose name begins like it; the device of the system drive is found.
    #[test]
    fn a_device_path_gets_its_letter() {
        let units = |text: &str| text.encode_utf16().collect::<Vec<_>>();
        let devices = |letter: u8| match letter {
            b'C' => Some(units(r"\Device\HarddiskVolume3")),
            b'R' => Some(units(r"\Device\ImDisk1")),
            b'S' => Some(units(r"\Device\ImDisk10")),
            _ => None,
        };
        let path = |text: &str| lettered(&units(text), devices);
        assert_eq!(path(r"\Device\ImDisk1\a\b"), Some(units(r"\\?\R:\a\b")));
        assert_eq!(path(r"\Device\ImDisk10\"), Some(units(r"\\?\S:\")));
        for other in [
            r"\Device\ImDisk2\a",
            r"\Device\Mup\server\share\a",
            r"\Device\ImDisk1",
        ] {
            assert_eq!(path(other), None, "{other}");
        }
        let handle = open_folder(
            &wide_path(&std::env::temp_dir()).unwrap(),
            FILE_LIST_DIRECTORY,
        )
        .unwrap();
        let by_device = lettered(&path_by(&handle, VOLUME_NAME_NT).unwrap(), device_of);
        assert_eq!(by_device, path_by(&handle, VOLUME_NAME_DOS));
        assert_eq!(by_device, final_path(&handle));
    }

    /// A folder made is new, this user's alone and labelled low; a second at the same path is
    /// refused, and one written in is no longer new.
    #[test]
    fn a_folder_made_is_new_private_and_low() {
        let path = std::env::temp_dir().join(format!("spc-folder-{}", std::process::id()));
        let folder = Folder::create(&path).unwrap();
        assert!(folder.is_private());
        assert!(folder.still_new());
        let again = Folder::create(&path).map(drop);
        assert_eq!(again.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        std::fs::write(path.join("x"), b"public").unwrap();
        assert!(!folder.still_new());
        drop(folder);
        std::fs::remove_dir_all(&path).unwrap();
    }

    /// The path kept is the one given, with a separator or a `.` at its end too, and leads to the
    /// folder all the same.
    #[test]
    fn a_folder_keeps_its_path_as_it_was_given() {
        let path = std::env::temp_dir().join(format!("spc-given-{}", std::process::id()));
        for end in ["", r"\", "/", r"\."] {
            let given = format!("{}{end}", path.display());
            let folder = Folder::create(Path::new(&given)).unwrap();
            assert_eq!(folder.path().as_os_str(), given.as_str());
            assert!(folder.still_new(), "{given}");
            drop(folder);
            std::fs::remove_dir(&path).unwrap();
        }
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
