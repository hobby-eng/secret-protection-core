//! Files and folders made new for this user alone, a rename that never replaces what is at its
//! target, and the [`Place`] a save goes into, held open from the save's start to its end.
#![allow(
    unsafe_code,
    reason = "renameat2, renameatx_np, MoveFileExW and geteuid are foreign functions"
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

/// The failure of a step that made an empty file or folder at the name it was given, which stays
/// there, or may, as no look could tell. Its words are the failure's own: whoever knows the path
/// tells the rest.
#[derive(Debug)]
pub(crate) struct LeftAtName {
    /// Why the step failed.
    pub(crate) error: io::Error,
    /// A folder, else a file.
    #[cfg_attr(
        not(any(unix, windows)),
        allow(dead_code, reason = "nothing is made, so nothing stays")
    )]
    folder: bool,
}

impl std::fmt::Display for LeftAtName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for LeftAtName {}

impl LeftAtName {
    /// The step's own failure, for a caller that need not tell that something stays, or knows that
    /// nothing does.
    pub(crate) fn untold(error: io::Error) -> io::Error {
        match error.downcast::<Self>() {
            Ok(left) => left.error,
            Err(error) => error,
        }
    }
}

#[cfg(any(unix, windows))]
impl LeftAtName {
    /// Whether `error` is one: the step made something, which may have stayed.
    pub(crate) fn is(error: &io::Error) -> bool {
        error.get_ref().is_some_and(|inner| inner.is::<Self>())
    }

    /// The error of a step that failed with `error` and left its empty file or `folder` at the
    /// name.
    pub(crate) fn by(error: io::Error, folder: bool) -> io::Error {
        io::Error::new(error.kind(), Self { error, folder })
    }

    /// `error`, or where it tells that something stays at its name, which the save made up, the
    /// [`Leftover`] of it, recorded for [`crate::remove_left`]: `lies` gives its path and the
    /// folder it was made in.
    pub(crate) fn recorded(
        error: io::Error,
        lies: impl FnOnce() -> (std::path::PathBuf, Parent),
    ) -> io::Error {
        match error.downcast::<Self>() {
            Ok(left) => {
                let (path, made_in) = lies();
                let path = crate::files::note_empty(path, left.folder, made_in);
                Leftover::of(path, left.error)
            }
            Err(error) => error,
        }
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
    let file =
        place::above_or_taken_back(file, libc::AT_FDCWD, &name).map_err(LeftAtName::untold)?;
    #[cfg(test)]
    mount::as_mounted(&file);
    match file.metadata() {
        Ok(made) if own_alone(&made, 0o600) && !past_the_mode(&file) => Ok(file),
        made => {
            let refused = made.err().unwrap_or_else(not_private);
            let made = place::made_as_file(&file);
            let refused = place::take_back(refused, libc::AT_FDCWD, &name, made, false);
            Err(LeftAtName::untold(refused))
        }
    }
}

/// A new folder at `path` that only this user may open: mode 0700 on Unix.
#[cfg(unix)]
pub(crate) fn private_folder(path: &Path) -> io::Result<()> {
    // Without a final `/` or `/.`, after which a look would follow a link put there.
    let name = c_path(path.components().as_path())?;
    place::new_folder_at(libc::AT_FDCWD, &name, false)
        .map(drop)
        .map_err(LeftAtName::untold)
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
    Left, MadeAs, Noted, Opened, Parent, Place, Staged, Within, private_file, private_folder,
    remove_reserved, still_at,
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
mod drive;
#[cfg(unix)]
pub(crate) use drive::Drive;
#[cfg(unix)]
mod mark;
#[cfg(unix)]
#[cfg(test)]
mod mount;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use mount::REMOVED;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use mount::{BEFORE_FLUSH, LOOKS, as_a_drive, no_drives};
#[cfg(all(unix, test))]
pub(crate) use mount::{
    Empties, FAILS_LOOK, FAILS_THEN, MOUNT, Mount, Put, REFUSES_AFTER, REMOVALS, Unanswered,
    another_drive, let_trials_stay, no_numbers, refuse_what_is_made, renumber_where_asked,
    stays_as, the_volumes_stayed, trial_stays,
};
#[cfg(all(unix, test))]
pub(crate) use removal::flushed_from;
#[cfg(unix)]
mod place;
#[cfg(unix)]
pub(crate) use place::{Left, MadeAs, Noted, Place, Staged, Within};
#[cfg(unix)]
mod removal;
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(crate) use removal::is_empty;
#[cfg(unix)]
pub(crate) use removal::{
    Opened, Parent, gone_with_its_folder, remove_folder, remove_reserved, still_at,
};

/// The drive that something is made on. Unlike the one on Unix it keeps nothing of what it refused:
/// Windows flushes one file at a time, and nothing asks it about a removal.
#[cfg(not(unix))]
#[derive(Clone, Debug)]
pub(crate) struct Drive;

#[cfg(not(unix))]
impl Drive {
    /// Has `change` change `file`, and the drive take what that holds then: an error where it does
    /// not.
    pub(crate) fn takes(
        &self,
        file: &std::fs::File,
        change: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        change()?;
        file.sync_all()
    }

    pub(crate) fn takes_where_it_flushes(
        &self,
        file: &std::fs::File,
        change: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        self.takes(file, change)
    }
}

/// Whether a link failed because the file system has no hard links, such as FAT and exFAT, or a
/// sandbox refuses them, as macOS's isolation does.
#[cfg(unix)]
pub(crate) fn no_hard_links(error: &io::Error) -> bool {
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

#[cfg(all(test, any(unix, windows)))]
thread_local! {
    /// What a test has happen before each look of its thread at a folder that something was made
    /// in, by the folder's path or at what it holds.
    static LOOKING: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Has happen what a test asks for before each look.
#[cfg(all(test, any(unix, windows)))]
pub(crate) fn before_a_look() {
    // Taken out meanwhile: what happens may look itself.
    if let Some(mut happens) = LOOKING.take() {
        happens();
        LOOKING.set(Some(happens));
    }
}

/// Does `call` while `happens` does what it does before each look.
#[cfg(all(test, any(unix, windows)))]
pub(crate) fn while_looking<T>(happens: impl FnMut() + 'static, call: impl FnOnce() -> T) -> T {
    LOOKING.set(Some(Box::new(happens)));
    let answer = call();
    LOOKING.set(None);
    answer
}

/// Has `run` do its work once for each way in which something happens, or not, before each of up to
/// `looks` looks, told bit by bit: it says how many looks it took. A way that differs from an
/// earlier one only in later looks than that one took is the same again, and left out.
#[cfg(all(test, any(unix, windows)))]
pub(crate) fn in_each_way(looks: u32, mut run: impl FnMut(u32) -> u32) {
    let first = |taken: u32, moves: u32| moves & ((1 << taken) - 1);
    let mut done: Vec<(u32, u32)> = Vec::new();
    for moves in 0..1 << looks {
        if (done.iter()).any(|&(taken, before)| first(taken, moves) == before) {
            continue;
        }
        let taken = run(moves).min(looks);
        done.push((taken, first(taken, moves)));
    }
}

/// Whether a link failed because the drive has no hard links, as FAT and exFAT.
#[cfg(all(test, windows))]
pub(crate) fn no_hard_links(error: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED};
    let codes = [ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED];
    (error.raw_os_error()).is_some_and(|code| codes.contains(&code.cast_unsigned()))
}

/// No save on a system with no files of its own: none of these is ever made.
#[cfg(not(any(unix, windows)))]
pub(crate) enum Place {}

#[cfg(not(any(unix, windows)))]
pub(crate) fn still_at(_file: &std::fs::File, _path: &Path) -> io::Result<bool> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn remove_reserved(_: &std::fs::File, _path: &Path, _drive: &Drive) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(any(unix, windows)))]
pub(crate) enum Staged {}

#[cfg(not(any(unix, windows)))]
pub(crate) enum Within {}

#[cfg(not(any(unix, windows)))]
#[derive(Clone, Copy)]
pub(crate) struct MadeAs;

#[cfg(not(any(unix, windows)))]
#[derive(Clone, Copy)]
pub(crate) struct Noted;

/// None can be made, which its private field keeps from the callers: `Place::left` gives one with
/// no error, and code after it is not unreachable to the compiler.
#[cfg(not(any(unix, windows)))]
pub(crate) struct Left(std::convert::Infallible);

/// None can be made, as of [`Left`].
#[cfg(not(any(unix, windows)))]
#[derive(Clone, Debug)]
pub(crate) struct Parent(std::convert::Infallible);

#[cfg(not(any(unix, windows)))]
impl Parent {
    pub(crate) fn is(&self, _other: &Self) -> bool {
        match self.0 {}
    }

    pub(crate) fn through(self, _held: &Self) -> Self {
        match self.0 {}
    }

    pub(crate) fn holds(&self, _path: &Path) -> Option<bool> {
        match self.0 {}
    }

    pub(crate) fn holds_no_more(&self, _path: &Path) -> io::Result<()> {
        match self.0 {}
    }
}

/// None can be opened, as none can be made.
#[cfg(not(any(unix, windows)))]
pub(crate) struct Opened(std::convert::Infallible);

#[cfg(not(any(unix, windows)))]
impl Opened {
    pub(crate) fn at(_folder: &Path) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn as_parent(&self) -> Parent {
        match self.0 {}
    }

    pub(crate) fn shows_empty(&self, _path: &Path, _folder: bool) -> io::Result<bool> {
        match self.0 {}
    }

    pub(crate) fn remove(&self, _path: &Path, _folder: bool) -> io::Result<()> {
        match self.0 {}
    }
}

#[cfg(not(any(unix, windows)))]
impl Place {
    pub(crate) fn of(_target: &Path, _allowed: Allowed) -> io::Result<(Self, std::ffi::OsString)> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn path(&self) -> &Path {
        match *self {}
    }

    pub(crate) fn as_parent(&self) -> Parent {
        match *self {}
    }

    pub(crate) const fn drive(&self) -> Drive {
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

    pub(crate) fn new_file(&self, _name: &std::ffi::OsStr) -> io::Result<(std::fs::File, Noted)> {
        match *self {}
    }

    pub(crate) fn new_folder(&self, _name: &std::ffi::OsStr) -> io::Result<(Self, Noted)> {
        match *self {}
    }

    pub(crate) fn take_away(&self, _name: &Path, _noted: Noted, _folder: bool) -> io::Result<bool> {
        match *self {}
    }

    pub(crate) fn nothing_at(&self, _name: &Path) -> bool {
        match *self {}
    }

    pub(crate) fn taking_away(&self, _take: impl FnOnce() -> io::Result<bool>) -> io::Result<()> {
        match *self {}
    }
}

#[cfg(not(any(unix, windows)))]
impl Left {
    pub(crate) fn path(&self) -> &Path {
        match self.0 {}
    }

    pub(crate) fn remove(&self) -> io::Result<()> {
        match self.0 {}
    }
}
