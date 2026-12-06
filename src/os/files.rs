//! Files and folders made new for this user alone, a rename that never replaces what is at its
//! target, and the [`Place`] a save goes into, held open from the save's start to its end.
#![allow(
    unsafe_code,
    reason = "openat, mkdirat, linkat, unlinkat, renameat2, renamex_np, renameatx_np and \
              MoveFileExW are foreign functions"
)]

use std::io;
use std::path::Path;
#[cfg(unix)]
use std::{
    ffi::{CStr, CString, OsStr, OsString},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::ffi::OsStrExt,
    os::unix::fs::MetadataExt,
    path::PathBuf,
};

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
    // SAFETY: geteuid takes nothing and answers.
    made.mode() & 0o7777 == mode && made.uid() == unsafe { libc::geteuid() }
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

/// The refusal of a file system that keeps no private modes.
#[cfg(unix)]
fn not_private() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "the file system keeps no private modes here: nothing saved there is private",
    )
}

/// The refusal of a staged name that no longer leads to what was staged.
#[cfg(unix)]
fn moved() -> io::Error {
    io::Error::other("a name of the save no longer leads to what the save made")
}

#[cfg(windows)]
pub(crate) use super::windows::{Place, Staged, identity_at, private_file, private_folder};

#[cfg(not(any(unix, windows)))]
pub(crate) fn private_file(_path: &Path) -> io::Result<std::fs::File> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn private_folder(_path: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// The folder a save goes into, held open from the save's start to its end: every name the save
/// makes, checks, gives and removes lies in this one folder, never in one a path leads to later.
#[cfg(unix)]
pub(crate) struct Place {
    folder: std::fs::File,
    path: PathBuf,
}

/// A file or folder that a save staged in its place: its name there, and the object made.
#[cfg(unix)]
pub(crate) struct Staged {
    name: CString,
    identity: (u64, u64),
}

#[cfg(unix)]
impl Staged {
    /// The device and inode of what was staged.
    pub(crate) fn identity(&self) -> (u64, u64) {
        self.identity
    }
}

/// The device and inode of what `path` names, a link not followed.
#[cfg(unix)]
pub(crate) fn identity_at(path: &Path) -> io::Result<(u64, u64)> {
    let found = std::fs::symlink_metadata(path)?;
    Ok((found.dev(), found.ino()))
}

/// Opens `name` in the folder `dir` with `flags`, closed on `exec`; a new file gets mode 0600.
#[cfg(unix)]
fn open_at(dir: libc::c_int, name: &CStr, flags: libc::c_int) -> io::Result<std::fs::File> {
    let mode: libc::c_uint = 0o600;
    // SAFETY: a C string that lives for the call; the mode is read only with O_CREAT.
    let raw = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC, mode) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a descriptor the call just opened, which nothing else owns.
    Ok(std::fs::File::from(unsafe { OwnedFd::from_raw_fd(raw) }))
}

/// How a folder or a name is held to be looked at: on Linux by its place alone, which reads
/// nothing and is so open even where Landlock lets nothing be read.
#[cfg(any(target_os = "linux", target_os = "android"))]
const LOOK: libc::c_int = libc::O_PATH | libc::O_NOFOLLOW;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
const LOOK: libc::c_int = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;

/// Whether no one but this user and the system may change what the folder `found` at `path` holds:
/// owned by the user or by root, on Android by a user of the system too, and writable by no one
/// else unless sticky, where only an entry's owner moves it. Its group may write where the group
/// is the user's own, as systems that give each user a group of the same number make it, and
/// lists no other member where the group database can be read. On macOS no entry of its access
/// list may let anyone change what it holds.
#[cfg(unix)]
fn trusted(found: &std::fs::Metadata, path: &Path) -> bool {
    // SAFETY: geteuid and getegid take nothing and answer.
    let (user, group) = unsafe { (libc::geteuid(), libc::getegid()) };
    // Android's users below 10000, and its groups root and system, are the system's own.
    let system_user = |id: u32| id == 0 || (cfg!(target_os = "android") && id < 10_000);
    let system_group = |id: u32| id == 0 || (cfg!(target_os = "android") && id == 1000);
    let (mode, sticky) = (found.mode(), found.mode() & 0o1000 != 0);
    let own_group =
        || found.gid() == group && group == user && group_alone(group, user).unwrap_or(true);
    found.is_dir()
        && (found.uid() == user || system_user(found.uid()))
        && (sticky || mode & 0o002 == 0)
        && (sticky || mode & 0o020 == 0 || system_group(found.gid()) || own_group())
        && !others_may_change(path)
}

/// Whether the folder at `path` has an access list that lets anyone change what it holds, or
/// one that cannot be read: macOS alone reads them.
#[cfg(target_os = "macos")]
fn others_may_change(path: &Path) -> bool {
    c_path(path).map_or(true, |path| super::others_may_change(&path))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn others_may_change(_path: &Path) -> bool {
    false
}

/// Whether the group `group` lists no member but the user `user`; `None` where the group
/// database cannot be read, as isolation may keep it out of reach.
#[cfg(unix)]
fn group_alone(group: u32, user: u32) -> Option<bool> {
    let own = user_name(user)?;
    let mut buffer: Vec<libc::c_char> = vec![0; 1024];
    loop {
        let mut entry = std::mem::MaybeUninit::<libc::group>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: the call fills `entry` with pointers into `buffer`, both of which live below.
        let status = unsafe {
            libc::getgrgid_r(
                group,
                entry.as_mut_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &raw mut found,
            )
        };
        if status == libc::ERANGE && buffer.len() < 1 << 20 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 || found.is_null() {
            return None;
        }
        // SAFETY: filled by the call that succeeded; its list of members ends with a null.
        let mut member = unsafe { entry.assume_init() }.gr_mem;
        loop {
            // SAFETY: an entry of the list, at most its null end.
            let name = unsafe { *member };
            if name.is_null() {
                return Some(true);
            }
            // SAFETY: a NUL-terminated name inside `buffer`.
            if unsafe { CStr::from_ptr(name) } != own.as_c_str() {
                return Some(false);
            }
            // SAFETY: the next entry, as the list has not ended yet.
            member = unsafe { member.add(1) };
        }
    }
}

/// The login name of the user `user`; `None` where it cannot be read.
#[cfg(unix)]
fn user_name(user: u32) -> Option<CString> {
    let mut buffer: Vec<libc::c_char> = vec![0; 1024];
    loop {
        let mut entry = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: the call fills `entry` with pointers into `buffer`, both of which live below.
        let status = unsafe {
            libc::getpwuid_r(
                user,
                entry.as_mut_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &raw mut found,
            )
        };
        if status == libc::ERANGE && buffer.len() < 1 << 20 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 || found.is_null() {
            return None;
        }
        // SAFETY: filled by the call that succeeded; the name is NUL-terminated in `buffer`.
        return Some(unsafe { CStr::from_ptr(entry.assume_init().pw_name) }.to_owned());
    }
}

#[cfg(unix)]
impl Place {
    /// Holds the folder of `target`, and gives the name that `target` takes in it. That folder
    /// and every folder above it must be ones that no one but this user and the system may
    /// change, so that no one else can move what a save makes or writes beneath them:
    /// `PermissionDenied` otherwise.
    pub(crate) fn of(target: &Path) -> io::Result<(Self, OsString)> {
        let name = target
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the path names no file"))?;
        let parent = target
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let path = std::fs::canonicalize(parent)?;
        let folder = open_at(libc::AT_FDCWD, &c_path(&path)?, LOOK | libc::O_DIRECTORY)?;
        let held = folder.metadata()?;
        for (at, above) in path.ancestors().enumerate() {
            let found = std::fs::symlink_metadata(above)?;
            if at == 0 && (found.dev(), found.ino()) != (held.dev(), held.ino()) {
                return Err(moved());
            }
            if !trusted(&found, above) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "others may change {}: what is saved beneath it would not stay private",
                        above.display()
                    ),
                ));
            }
        }
        Ok((Self { folder, path }, name.to_owned()))
    }

    fn dir(&self) -> libc::c_int {
        self.folder.as_raw_fd()
    }

    /// The path of what was staged, for a writer that fills a folder by its path.
    pub(crate) fn path_of(&self, staged: &Staged) -> PathBuf {
        self.path.join(OsStr::from_bytes(staged.name.to_bytes()))
    }

    /// A new private file named `name` in the place, as [`private_file`] makes one.
    pub(crate) fn new_file(&self, name: &OsStr) -> io::Result<(std::fs::File, Staged)> {
        let name = c_name(name)?;
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
        let file = open_at(self.dir(), &name, flags)?;
        match file.metadata() {
            Ok(made) if own_alone(&made, 0o600) && !past_the_mode(&file) => {
                let identity = (made.dev(), made.ino());
                Ok((file, Staged { name, identity }))
            }
            made => {
                drop(file);
                // SAFETY: a C string that lives for the call; removes the file made above.
                unsafe { libc::unlinkat(self.dir(), name.as_ptr(), 0) };
                Err(made.err().unwrap_or_else(not_private))
            }
        }
    }

    /// A new private folder named `name` in the place, as [`private_folder`] makes one.
    pub(crate) fn new_folder(&self, name: &OsStr) -> io::Result<Staged> {
        let name = c_name(name)?;
        // SAFETY: a C string that lives for the call.
        if unsafe { libc::mkdirat(self.dir(), name.as_ptr(), 0o700) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
        let made = open_at(self.dir(), &name, flags)
            .and_then(|folder| Ok((folder.metadata()?, past_the_mode(&folder))));
        match made {
            Ok((made, false)) if made.is_dir() && own_alone(&made, 0o700) => {
                let identity = (made.dev(), made.ino());
                Ok(Staged { name, identity })
            }
            made => {
                // SAFETY: as above; removes the empty folder made above.
                unsafe { libc::unlinkat(self.dir(), name.as_ptr(), libc::AT_REMOVEDIR) };
                Err(made.err().unwrap_or_else(not_private))
            }
        }
    }

    /// What the staged name leads to now, refused where it is no longer what was staged.
    fn still(&self, staged: &Staged) -> io::Result<std::fs::Metadata> {
        let found = open_at(self.dir(), &staged.name, LOOK)?.metadata()?;
        if (found.dev(), found.ino()) == staged.identity {
            Ok(found)
        } else {
            Err(moved())
        }
    }

    /// Gives the staged file the name `name` by a hard link, which a taken name refuses: `true`,
    /// its staged name stays to be removed. Where the file system has no hard links, or a sandbox
    /// refuses them, by a rename that refuses a taken name: `false`.
    pub(crate) fn give_file(
        &self,
        staged: &Staged,
        _file: &std::fs::File,
        name: &OsStr,
    ) -> io::Result<bool> {
        self.still(staged)?;
        let to = c_name(name)?;
        // SAFETY: C strings that live for the call; flags 0 follow no link.
        if unsafe { libc::linkat(self.dir(), staged.name.as_ptr(), self.dir(), to.as_ptr(), 0) }
            == 0
        {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if !no_hard_links(&error) {
            return Err(error);
        }
        renameat_new(self.dir(), &staged.name, self.dir(), &to).map(|()| false)
    }

    /// Gives the staged folder the name `name`, refused where it is taken.
    pub(crate) fn give_folder(&self, staged: &Staged, name: &OsStr) -> io::Result<()> {
        self.still(staged)?;
        renameat_new(self.dir(), &staged.name, self.dir(), &c_name(name)?)
    }

    /// Removes what was staged, where its name still leads to it; `NotFound` where it is gone.
    pub(crate) fn remove(&self, staged: &Staged) -> io::Result<()> {
        if self.still(staged)?.is_dir() {
            return std::fs::remove_dir_all(self.path_of(staged));
        }
        // SAFETY: a C string that lives for the call.
        if unsafe { libc::unlinkat(self.dir(), staged.name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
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

/// No save on a system with no files of its own.
#[cfg(not(any(unix, windows)))]
pub(crate) struct Place;

#[cfg(not(any(unix, windows)))]
pub(crate) struct Staged;

#[cfg(not(any(unix, windows)))]
impl Staged {
    pub(crate) fn identity(&self) -> (u64, u64) {
        (0, 0)
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn identity_at(_path: &Path) -> io::Result<(u64, u64)> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(any(unix, windows)))]
impl Place {
    pub(crate) fn of(_target: &Path) -> io::Result<(Self, std::ffi::OsString)> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn path_of(&self, _staged: &Staged) -> std::path::PathBuf {
        std::path::PathBuf::new()
    }

    pub(crate) fn new_file(&self, _name: &std::ffi::OsStr) -> io::Result<(std::fs::File, Staged)> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn new_folder(&self, _name: &std::ffi::OsStr) -> io::Result<Staged> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn give_file(
        &self,
        _staged: &Staged,
        _file: &std::fs::File,
        _name: &std::ffi::OsStr,
    ) -> io::Result<bool> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn give_folder(&self, _staged: &Staged, _name: &std::ffi::OsStr) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn remove(&self, _staged: &Staged) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
