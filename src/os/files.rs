//! Files and folders made new for this user alone, and a rename that never replaces what is at its
//! target.
#![allow(
    unsafe_code,
    reason = "renameat2, renamex_np and MoveFileExW are foreign functions"
)]

use std::io;
use std::path::Path;

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn c_path(path: &Path) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a path with a NUL byte"))
}

/// Renames `from` to `to`, refused with `AlreadyExists` where something is at `to`;
/// `Unsupported` where the file system cannot refuse a taken name so.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = (c_path(from)?, c_path(to)?);
    // SAFETY: both paths are C strings that live for the call.
    let done = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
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
pub(crate) fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = (c_path(from)?, c_path(to)?);
    // SAFETY: both paths are C strings that live for the call.
    if unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EINVAL | libc::ENOTSUP) => Err(io::ErrorKind::Unsupported.into()),
        _ => Err(error),
    }
}

/// MoveFileExW without MOVEFILE_REPLACE_EXISTING never replaces what is at `to`.
#[cfg(windows)]
pub(crate) fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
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

/// Other Unix systems: no rename refuses a taken name.
#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_vendor = "apple"))
))]
pub(crate) fn rename_new(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// A new file at `path`, for writing, that only this user may open: mode 0600 on Unix, on
/// Windows an access list that allows this user alone. Refused with `AlreadyExists` where
/// something is there, a link included.
#[cfg(unix)]
pub(crate) fn private_file(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    match file.metadata() {
        Ok(made) if own_alone(&made, 0o600) && !past_the_mode(&file) => Ok(file),
        made => {
            drop(file);
            let _ = std::fs::remove_file(path);
            Err(made.err().unwrap_or_else(not_private))
        }
    }
}

/// A new folder at `path` that only this user may open: mode 0700 on Unix.
#[cfg(unix)]
pub(crate) fn private_folder(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(path)?;
    let opened = std::fs::File::open(path);
    let past = match &opened {
        Ok(folder) => past_the_mode(folder),
        Err(_) => true,
    };
    match std::fs::symlink_metadata(path) {
        Ok(made) if made.is_dir() && own_alone(&made, 0o700) && !past => Ok(()),
        made => {
            let _ = std::fs::remove_dir(path);
            Err(made.err().unwrap_or_else(not_private))
        }
    }
}

/// Whether what was made is this user's, with exactly `mode` for its permissions: a file system
/// that keeps no Unix modes, as FAT or a share, gives the mount's instead.
#[cfg(unix)]
fn own_alone(made: &std::fs::Metadata, mode: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid takes nothing and answers.
    made.mode() & 0o7777 == mode && made.uid() == unsafe { libc::geteuid() }
}

/// Whether something lets others past the mode: on macOS an access list that allows anything to
/// anyone, or a volume mounted to ignore owners.
#[cfg(target_os = "macos")]
fn past_the_mode(file: &std::fs::File) -> bool {
    use std::os::fd::AsRawFd;
    super::listed_access(file.as_raw_fd()) || super::owners_ignored(file.as_raw_fd())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn past_the_mode(_file: &std::fs::File) -> bool {
    false
}

/// The refusal of a file system that keeps no private modes.
#[cfg(unix)]
fn not_private() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "the file system keeps no private modes here: nothing saved there is private",
    )
}

#[cfg(windows)]
pub(crate) use super::windows::{private_file, private_folder};

#[cfg(not(any(unix, windows)))]
pub(crate) fn private_file(_path: &Path) -> io::Result<std::fs::File> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn private_folder(_path: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
