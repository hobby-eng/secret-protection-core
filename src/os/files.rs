//! Files and folders made new for this user alone, a rename that never replaces what is at its
//! target, and the [`Place`] a save goes into, held open from the save's start to its end.
#![allow(
    unsafe_code,
    reason = "openat, mkdirat, linkat, unlinkat, renameat2, renamex_np, renameatx_np and \
              MoveFileExW are foreign functions"
)]

use std::io;
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
use std::path::Path;
#[cfg(unix)]
use std::{
    ffi::{CStr, CString, OsStr},
    os::unix::ffi::OsStrExt,
    os::unix::fs::MetadataExt,
};

/// What a save may do without, or does otherwise, where its caller asks for it
/// ([`crate::SaveOptions`]).
#[derive(Clone, Copy, Debug, Default)]
#[cfg_attr(
    not(unix),
    allow(dead_code, reason = "Windows needs no other way to give a name")
)]
pub(crate) struct Allowed {
    /// A volume that keeps no access rights.
    pub(crate) open_volume: bool,
    /// A name taken by an empty file or folder first, where the file system can refuse a taken
    /// name in no other way.
    pub(crate) reserved_name: bool,
    /// What is staged lies beside the name rather than in a private folder of the save.
    pub(crate) beside: bool,
}

/// The failure of a save that took its name with an empty file or folder, which stays there, or
/// may, as no look could tell.
#[derive(Debug)]
pub(crate) struct ReservationLeft(pub(crate) io::Error);

impl std::fmt::Display for ReservationLeft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for ReservationLeft {}

#[cfg(unix)]
impl ReservationLeft {
    /// The error of the save that failed with `error`.
    fn by(error: io::Error) -> io::Error {
        io::Error::new(error.kind(), Self(error))
    }
}

/// The failure of a step that left something of the save's own behind, at a path recorded for
/// [`crate::remove_left`].
#[derive(Debug)]
#[cfg_attr(
    not(any(unix, windows)),
    allow(dead_code, reason = "nothing is saved, so nothing is left")
)]
pub(crate) struct Leftover {
    /// Where it lies.
    pub(crate) path: std::path::PathBuf,
    /// Why the step failed.
    pub(crate) error: io::Error,
}

impl std::fmt::Display for Leftover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}; a leftover of the save may stay at {}",
            self.error,
            self.path.display()
        )
    }
}

impl std::error::Error for Leftover {}

#[cfg(any(unix, windows))]
impl Leftover {
    /// The error of the step that failed with `error` and left what lies at `path`.
    pub(crate) fn of(path: std::path::PathBuf, error: io::Error) -> io::Error {
        io::Error::new(error.kind(), Self { path, error })
    }
}

#[cfg(unix)]
fn c_path(path: &Path) -> io::Result<CString> {
    c_name(path.as_os_str())
}

#[cfg(unix)]
fn c_name(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a path with a NUL byte"))
}

/// Renames `from` to `to`, refused with `AlreadyExists` where something is at `to`;
/// `Unsupported` where the file system cannot refuse a taken name so.
#[cfg(unix)]
pub(crate) fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    renameat_new(libc::AT_FDCWD, &c_path(from)?, libc::AT_FDCWD, &c_path(to)?)
}

/// Renames `from` in the folder `from_dir` to `to` in `to_dir`, as [`rename_new`].
#[cfg(any(target_os = "linux", target_os = "android"))]
fn renameat_new(
    from_dir: libc::c_int,
    from: &CStr,
    to_dir: libc::c_int,
    to: &CStr,
) -> io::Result<()> {
    // SAFETY: both names are C strings that live for the call.
    let done = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            from_dir,
            from.as_ptr(),
            to_dir,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if done == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP) => {
            Err(io::ErrorKind::Unsupported.into())
        }
        _ => Err(error),
    }
}

#[cfg(target_vendor = "apple")]
fn renameat_new(
    from_dir: libc::c_int,
    from: &CStr,
    to_dir: libc::c_int,
    to: &CStr,
) -> io::Result<()> {
    // SAFETY: both names are C strings that live for the call.
    let done = unsafe {
        libc::renameatx_np(
            from_dir,
            from.as_ptr(),
            to_dir,
            to.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    if done == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EINVAL | libc::ENOTSUP) => Err(io::ErrorKind::Unsupported.into()),
        _ => Err(error),
    }
}

/// Other Unix systems: no rename refuses a taken name.
#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_vendor = "apple"))
))]
fn renameat_new(
    _from_dir: libc::c_int,
    _from: &CStr,
    _to_dir: libc::c_int,
    _to: &CStr,
) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// MoveFileExW without MOVEFILE_REPLACE_EXISTING never replaces what is at `to`.
#[cfg(windows)]
pub(crate) fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    super::windows::plain_path(to)?;
    // A link to a folder is moved as a folder, and what is not there is told by the call.
    let is_file = std::fs::symlink_metadata(from).is_ok_and(|found| {
        found.file_attributes() & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY
            == 0
    });
    if is_file {
        crate::files::file_shaped(to)?;
    }
    let (from, to) = (
        super::windows::wide_path(from)?,
        super::windows::wide_path(to)?,
    );
    // SAFETY: both names are NUL-terminated and live for the call; flags 0 replace nothing.
    let moved = unsafe {
        windows_sys::Win32::Storage::FileSystem::MoveFileExW(from.as_ptr(), to.as_ptr(), 0)
    };
    if moved == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn rename_new(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// A new file at `path`, for writing, that only this user may open: mode 0600 on Unix, on
/// Windows an access list that allows this user alone. Refused with `AlreadyExists` where
/// something is there, a link included. On Unix its descriptor is moved above standard error
/// right after the open, so that a standard stream the caller closed stays closed and what is
/// written there later, as a diagnostic, goes nowhere near the file.
#[cfg(unix)]
pub(crate) fn private_file(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let name = c_path(path)?;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let file = place::above_or_taken_back(file, libc::AT_FDCWD, &name)?;
    #[cfg(test)]
    mount::as_mounted(&file);
    match file.metadata() {
        Ok(made) if own_alone(&made, 0o600) && !past_the_mode(&file) => Ok(file),
        made => {
            place::take_back(libc::AT_FDCWD, &name, place::made_as_file(&file), false);
            Err(made.err().unwrap_or_else(not_private))
        }
    }
}

/// A new folder at `path` that only this user may open: mode 0700 on Unix.
#[cfg(unix)]
pub(crate) fn private_folder(path: &Path) -> io::Result<()> {
    // Without a final `/` or `/.`, after which a look would follow a link put there.
    let name = c_path(path.components().as_path())?;
    place::new_folder_at(libc::AT_FDCWD, &name, false).map(drop)
}

/// Whether what was made is this user's, with exactly `mode` for its permissions: a file system
/// that keeps no Unix modes, as FAT or a share, gives the mount's instead. A folder may also have
/// the set-group-ID bit, which Linux gives every folder made in a folder that has it: it only
/// gives what is made inside the folder's group, which holds no permission here.
#[cfg(unix)]
fn own_alone(made: &std::fs::Metadata, mode: u32) -> bool {
    /// S_ISGID of sys/stat.h.
    const SET_GROUP_ID: u32 = 0o2000;
    let inherited = if made.is_dir() { SET_GROUP_ID } else { 0 };
    // SAFETY: geteuid takes nothing and answers.
    made.mode() & 0o7777 & !inherited == mode && made.uid() == unsafe { libc::geteuid() }
}

/// Whether something lets others past the mode: on macOS an access list that allows anything to
/// anyone, or a volume mounted to ignore owners.
#[cfg(target_os = "macos")]
fn past_the_mode(file: &std::fs::File) -> bool {
    super::listed_access(file.as_raw_fd()) || super::owners_ignored(file.as_raw_fd())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn past_the_mode(_file: &std::fs::File) -> bool {
    false
}

/// The refusal of what was made and does not read back as this user's alone, whatever the reason:
/// the volume, the umask, an access list, or another program that put its own there.
#[cfg(unix)]
fn not_private() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "what was made was not found to be this user's alone, with mode 0600, a folder 0700: the \
         file system may keep no such modes, or the umask take some away",
    )
}

#[cfg(windows)]
pub(crate) use super::windows::{
    Left, MadeAs, Place, Staged, Within, private_file, private_folder, remove_reserved, still_at,
};

#[cfg(not(any(unix, windows)))]
pub(crate) fn private_file(_path: &Path) -> io::Result<std::fs::File> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn private_folder(_path: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// What became of the name a save gave.
#[cfg_attr(
    not(unix),
    allow(
        dead_code,
        reason = "Windows renames through a handle and never links or loses a name"
    )
)]
pub(crate) enum Given {
    /// A hard link: the staged name stays, to be removed.
    Linked,
    /// A rename: the staged name went with it.
    Renamed,
    /// The look at the name did not find what was staged there: something else, or a failed look.
    Replaced,
}

#[cfg(unix)]
#[cfg(test)]
mod mount;
#[cfg(all(unix, test))]
pub(crate) use mount::{MOUNT, Mount, Put, Unanswered};
#[cfg(unix)]
mod place;
#[cfg(unix)]
pub(crate) use place::{Left, MadeAs, Place, Staged, Within};
#[cfg(unix)]
mod removal;
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(crate) use removal::is_empty;
#[cfg(unix)]
pub(crate) use removal::{
    flushed, gone_from_drive, gone_with_its_folder, remove_folder, remove_reserved, still_at,
    written_out,
};

/// Has the drive take what was changed in `file`: an error where it does not.
#[cfg(not(unix))]
pub(crate) fn written_out(file: &std::fs::File) -> io::Result<()> {
    file.sync_all()
}
#[cfg(not(unix))]
pub(crate) use written_out as flushed;

/// Whether what was removed from `folder`, or not found there, is gone: not where the folder went
/// too, as with its drive.
#[cfg(not(unix))]
pub(crate) fn gone_from_drive(folder: &Path) -> io::Result<()> {
    if folder.is_dir() {
        Ok(())
    } else {
        Err(io::ErrorKind::NotFound.into())
    }
}

/// Whether a link failed because the file system has no hard links, such as FAT and exFAT, or a
/// sandbox refuses them, as macOS's isolation does.
#[cfg(unix)]
fn no_hard_links(error: &io::Error) -> bool {
    let codes = [
        libc::EPERM,
        libc::EACCES,
        libc::ENOTSUP,
        libc::EOPNOTSUPP,
        libc::ENOSYS,
    ];
    error
        .raw_os_error()
        .is_some_and(|code| codes.contains(&code))
}

/// No save on a system with no files of its own: none of these is ever made.
#[cfg(not(any(unix, windows)))]
pub(crate) enum Place {}

#[cfg(not(any(unix, windows)))]
pub(crate) fn still_at(_file: &std::fs::File, _path: &Path) -> io::Result<bool> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn remove_reserved(_file: &std::fs::File, _path: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(any(unix, windows)))]
pub(crate) enum Staged {}

#[cfg(not(any(unix, windows)))]
pub(crate) enum Within {}

#[cfg(not(any(unix, windows)))]
#[derive(Clone, Copy)]
pub(crate) struct MadeAs;

/// None can be made, which its private field keeps from the callers: `Place::left` gives one with
/// no error, and code after it is not unreachable to the compiler.
#[cfg(not(any(unix, windows)))]
pub(crate) struct Left(std::convert::Infallible);

#[cfg(not(any(unix, windows)))]
impl Place {
    pub(crate) fn of(_target: &Path, _allowed: Allowed) -> io::Result<(Self, std::ffi::OsString)> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn path(&self) -> &Path {
        match *self {}
    }

    pub(crate) const fn is_private(&self) -> bool {
        match *self {}
    }

    pub(crate) fn make_file(&self, _name: &std::ffi::OsStr) -> io::Result<std::fs::File> {
        match *self {}
    }

    pub(crate) fn make_folder(&self, _name: &std::ffi::OsStr) -> io::Result<MadeAs> {
        match *self {}
    }

    pub(crate) fn unmake_folder(&self, _name: &std::ffi::OsStr, _made: MadeAs) -> io::Result<()> {
        match *self {}
    }

    pub(crate) fn path_of(&self, _staged: &Staged) -> std::path::PathBuf {
        match *self {}
    }

    pub(crate) fn new_file(
        &self,
        _container: &std::ffi::OsStr,
        _name: &std::ffi::OsStr,
    ) -> io::Result<(std::fs::File, Staged)> {
        match *self {}
    }

    pub(crate) fn new_folder(
        &self,
        _container: &std::ffi::OsStr,
        _name: &std::ffi::OsStr,
    ) -> io::Result<Staged> {
        match *self {}
    }

    pub(crate) fn finish(&self, _staged: &Staged) -> io::Result<()> {
        match *self {}
    }

    pub(crate) fn within(&self, _staged: &Staged) -> io::Result<Within> {
        match *self {}
    }

    pub(crate) fn give_file(
        &self,
        _staged: &Staged,
        _file: &std::fs::File,
        _name: &std::ffi::OsStr,
    ) -> io::Result<Given> {
        match *self {}
    }

    pub(crate) fn give_folder(
        &self,
        _staged: &Staged,
        _name: &std::ffi::OsStr,
    ) -> io::Result<Given> {
        match *self {}
    }

    pub(crate) fn remove(&self, _staged: &Staged) -> io::Result<()> {
        match *self {}
    }

    pub(crate) fn left(&self, _staged: &Staged) -> Left {
        match *self {}
    }
}

#[cfg(not(any(unix, windows)))]
impl Within {
    pub(crate) fn path(&self) -> &Path {
        match *self {}
    }

    pub(crate) fn new_file(&self, _name: &std::ffi::OsStr) -> io::Result<(std::fs::File, MadeAs)> {
        match *self {}
    }

    pub(crate) fn new_folder(&self, _name: &std::ffi::OsStr) -> io::Result<(Self, MadeAs)> {
        match *self {}
    }

    pub(crate) fn take_away(&self, _name: &Path, _made: MadeAs, _folder: bool) -> io::Result<()> {
        match *self {}
    }

    pub(crate) fn settled(&self) -> io::Result<()> {
        match *self {}
    }
}

#[cfg(not(any(unix, windows)))]
impl Left {
    pub(crate) fn path(&self) -> &Path {
        match self.0 {}
    }

    pub(crate) fn remove(&self) -> io::Result<bool> {
        match self.0 {}
    }
}
