//! The place a save goes into on Unix: its folder held open, and what the save stages there made,
//! filled, given its name and removed relative to the folders that hold it, never by a path.
#![allow(
    unsafe_code,
    reason = "openat, mkdirat, linkat, unlinkat, fdopendir and readdir are foreign functions"
)]

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::{
    Given, c_name, c_path, no_hard_links, not_private, own_alone, past_the_mode, renameat_new,
};

/// What an object was made as: its device and inode.
pub(crate) type Identity = (u64, u128);

/// The folder a save goes into, held open from the save's start to its end: every name the save
/// makes, checks, gives and removes lies in this one folder, never in one a path leads to later.
pub(crate) struct Place {
    folder: File,
    path: PathBuf,
}

/// A file or folder that a save staged in its place: its name there, and the object made.
pub(crate) struct Staged {
    name: CString,
    identity: Identity,
}

/// A folder a save staged, or one made in it, held open: what is made in it is made relative to
/// it, never through a path.
pub(crate) struct Within {
    folder: File,
    path: PathBuf,
}

/// What a save staged, for a cleanup after the save itself has ended: the folder it lies in,
/// held open, its name there and what it was made as.
pub(crate) struct Left {
    parent: File,
    name: CString,
    identity: Identity,
    path: PathBuf,
}

/// Opens `name` in the folder `dir` with `flags`, closed on `exec`; a new file gets mode 0600.
fn open_at(dir: libc::c_int, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    let mode: libc::c_uint = 0o600;
    // SAFETY: a C string that lives for the call; the mode is read only with O_CREAT.
    let raw = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC, mode) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a descriptor the call just opened, which nothing else owns.
    Ok(File::from(unsafe { OwnedFd::from_raw_fd(raw) }))
}

/// How a name is held to be looked at: on Linux by its place alone, which reads nothing.
#[cfg(any(target_os = "linux", target_os = "android"))]
const LOOK: libc::c_int = libc::O_PATH | libc::O_NOFOLLOW;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const LOOK: libc::c_int = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK;

/// A folder opened to make things in and to read what it holds, a link not followed.
const FOLDER: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;

fn identity_of(found: &std::fs::Metadata) -> Identity {
    (found.dev(), u128::from(found.ino()))
}

/// A name of the save that no longer leads to what the save made.
#[derive(Debug)]
struct Moved;

impl std::fmt::Display for Moved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a name of the save no longer leads to what the save made")
    }
}

impl std::error::Error for Moved {}

fn moved() -> io::Error {
    io::Error::other(Moved)
}

fn is_moved(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<Moved>())
}

/// What `name` in the folder `dir` leads to now, refused where it is not `identity`.
fn still(dir: libc::c_int, name: &CStr, identity: Identity) -> io::Result<std::fs::Metadata> {
    let found = open_at(dir, name, LOOK)?.metadata()?;
    if identity_of(&found) == identity {
        Ok(found)
    } else {
        Err(moved())
    }
}

/// A new private file named `name` in the folder `dir`, as `private_file` makes one: removed
/// again and refused where it does not read back as this user's alone.
fn new_file_at(dir: libc::c_int, name: &CStr) -> io::Result<(File, Identity)> {
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    let file = open_at(dir, name, flags)?;
    match file.metadata() {
        Ok(made) if own_alone(&made, 0o600) && !past_the_mode(&file) => {
            Ok((file, identity_of(&made)))
        }
        made => {
            drop(file);
            // SAFETY: a C string that lives for the call; removes the file made above.
            unsafe { libc::unlinkat(dir, name.as_ptr(), 0) };
            Err(made.err().unwrap_or_else(not_private))
        }
    }
}

/// A new private folder named `name` in the folder `dir`, held open, as `private_folder` makes
/// one: removed again and refused where it does not read back as this user's alone.
fn new_folder_at(dir: libc::c_int, name: &CStr) -> io::Result<(File, Identity)> {
    // SAFETY: a C string that lives for the call.
    if unsafe { libc::mkdirat(dir, name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let made = open_at(dir, name, FOLDER)
        .and_then(|folder| Ok((folder.metadata()?, past_the_mode(&folder), folder)));
    match made {
        // Empty too, as a folder just made is: not one put at its name meanwhile with things in it.
        Ok((made, false, folder))
            if made.is_dir()
                && own_alone(&made, 0o700)
                && entries(&folder).is_ok_and(|names| names.is_empty()) =>
        {
            Ok((folder, identity_of(&made)))
        }
        made => {
            // SAFETY: as above; removes the empty folder made above.
            unsafe { libc::unlinkat(dir, name.as_ptr(), libc::AT_REMOVEDIR) };
            Err(made.err().unwrap_or_else(not_private))
        }
    }
}

/// The names in the folder `folder` but `.` and `..`, read through a copy of its descriptor.
fn entries(folder: &File) -> io::Result<Vec<CString>> {
    // SAFETY: fcntl takes integers; the copy is the stream's below, which closes it.
    let copy = unsafe { libc::fcntl(folder.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a descriptor of a folder, which the stream takes over.
    let stream = unsafe { libc::fdopendir(copy) };
    if stream.is_null() {
        let error = io::Error::last_os_error();
        // SAFETY: the copy, which no stream took, closed once.
        unsafe { libc::close(copy) };
        return Err(error);
    }
    let mut names = Vec::new();
    loop {
        // SAFETY: the stream opened above; an entry stays valid until the next call.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            break;
        }
        // SAFETY: the entry just read, whose name ends with a NUL.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name != c"." && name != c".." {
            names.push(name.to_owned());
        }
    }
    // SAFETY: closes the stream, and the copy with it, once.
    unsafe { libc::closedir(stream) };
    Ok(names)
}

/// Removes the folder `name` in the folder `dir` and all it holds, each step relative to the
/// folder above it and no link followed: a link in it is removed, not what it leads to. With
/// `identity`, only the folder opened as that: what it holds is removed through it. A reading cut
/// short leaves the folder, which then refuses to go.
fn remove_tree_at(dir: libc::c_int, name: &CStr, identity: Option<Identity>) -> io::Result<()> {
    let folder = open_at(dir, name, FOLDER)?;
    if identity
        .is_some_and(|identity| folder.metadata().map(|m| identity_of(&m)).ok() != Some(identity))
    {
        return Err(moved());
    }
    for entry in entries(&folder)? {
        // SAFETY: C strings that live for the call; flags 0 remove a file or a link.
        if unsafe { libc::unlinkat(folder.as_raw_fd(), entry.as_ptr(), 0) } != 0 {
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                // A folder: Linux says EISDIR, macOS EPERM.
                Some(libc::EISDIR | libc::EPERM) => {
                    remove_tree_at(folder.as_raw_fd(), &entry, None)?
                }
                Some(libc::ENOENT) => {}
                _ => return Err(error),
            }
        }
    }
    drop(folder);
    // SAFETY: as above; the folder, emptied.
    if unsafe { libc::unlinkat(dir, name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Removes what `name` in the folder `dir` leads to where it is still `identity`: a folder with
/// all it holds. `NotFound` where nothing is there.
fn remove_at(dir: libc::c_int, name: &CStr, identity: Identity) -> io::Result<()> {
    if still(dir, name, identity)?.is_dir() {
        return remove_tree_at(dir, name, Some(identity));
    }
    // SAFETY: a C string that lives for the call.
    if unsafe { libc::unlinkat(dir, name.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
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
        // The path, resolved, names what the save made in messages; every step goes through the
        // folder held.
        let path = std::fs::canonicalize(parent)?;
        let folder = open_at(libc::AT_FDCWD, &c_path(&path)?, LOOK | libc::O_DIRECTORY)?;
        Ok((Self { folder, path }, name.to_owned()))
    }

    fn dir(&self) -> libc::c_int {
        self.folder.as_raw_fd()
    }

    /// The path of what was staged, for messages.
    pub(crate) fn path_of(&self, staged: &Staged) -> PathBuf {
        self.path.join(OsStr::from_bytes(staged.name.to_bytes()))
    }

    /// A new private file named `name` in the place.
    pub(crate) fn new_file(&self, name: &OsStr) -> io::Result<(File, Staged)> {
        let name = c_name(name)?;
        let (file, identity) = new_file_at(self.dir(), &name)?;
        Ok((file, Staged { name, identity }))
    }

    /// A new private folder named `name` in the place.
    pub(crate) fn new_folder(&self, name: &OsStr) -> io::Result<Staged> {
        let name = c_name(name)?;
        let (_, identity) = new_folder_at(self.dir(), &name)?;
        Ok(Staged { name, identity })
    }

    /// The staged folder, held open for a writer to fill, refused where its name no longer leads
    /// to it.
    pub(crate) fn within(&self, staged: &Staged) -> io::Result<Within> {
        let folder = open_at(self.dir(), &staged.name, FOLDER)?;
        if identity_of(&folder.metadata()?) != staged.identity {
            return Err(moved());
        }
        let path = self.path_of(staged);
        Ok(Within { folder, path })
    }

    /// Gives the staged file the name `name` by a hard link, which a taken name refuses, its
    /// staged name left to remove; where the file system has no hard links, or a sandbox refuses
    /// them, by a rename that refuses a taken name. The name is then looked at: `Replaced` where
    /// it leads to something else than what was staged.
    pub(crate) fn give_file(
        &self,
        staged: &Staged,
        _file: &File,
        name: &OsStr,
    ) -> io::Result<Given> {
        still(self.dir(), &staged.name, staged.identity)?;
        let to = c_name(name)?;
        // SAFETY: C strings that live for the call; flags 0 follow no link.
        let given = if unsafe {
            libc::linkat(self.dir(), staged.name.as_ptr(), self.dir(), to.as_ptr(), 0)
        } == 0
        {
            Given::Linked
        } else {
            let error = io::Error::last_os_error();
            if !no_hard_links(&error) {
                return Err(error);
            }
            renameat_new(self.dir(), &staged.name, self.dir(), &to)?;
            Given::Renamed
        };
        Ok(self.checked(&to, staged.identity, given))
    }

    /// Gives the staged folder the name `name`, refused where it is taken, and looks at the name
    /// then: `Replaced` where it leads to something else than what was staged.
    pub(crate) fn give_folder(&self, staged: &Staged, name: &OsStr) -> io::Result<Given> {
        still(self.dir(), &staged.name, staged.identity)?;
        let to = c_name(name)?;
        renameat_new(self.dir(), &staged.name, self.dir(), &to)?;
        Ok(self.checked(&to, staged.identity, Given::Renamed))
    }

    /// `given` where the name `to` leads to `identity`, else `Replaced`: someone who can change
    /// the folder's entries put something else at the staged name between its check and its
    /// naming, or at the name since.
    fn checked(&self, to: &CStr, identity: Identity, given: Given) -> Given {
        match open_at(self.dir(), to, LOOK).and_then(|found| found.metadata()) {
            Ok(found) if identity_of(&found) == identity => given,
            _ => Given::Replaced,
        }
    }

    /// Removes what was staged, where its name still leads to it; `NotFound` where it is gone.
    pub(crate) fn remove(&self, staged: &Staged) -> io::Result<()> {
        remove_at(self.dir(), &staged.name, staged.identity)
    }

    /// What was staged, for a cleanup after the save, with the place held by a copy of its
    /// descriptor.
    pub(crate) fn left(&self, staged: &Staged) -> io::Result<Left> {
        Ok(Left {
            parent: self.folder.try_clone()?,
            name: staged.name.clone(),
            identity: staged.identity,
            path: self.path_of(staged),
        })
    }
}

impl Within {
    /// The folder's path, for messages.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// A new private file named `name` in the folder, open for writing.
    pub(crate) fn new_file(&self, name: &OsStr) -> io::Result<File> {
        new_file_at(self.folder.as_raw_fd(), &c_name(name)?).map(|(file, _)| file)
    }

    /// A new private folder named `name` in the folder, held open.
    pub(crate) fn new_folder(&self, name: &OsStr) -> io::Result<Self> {
        let (folder, _) = new_folder_at(self.folder.as_raw_fd(), &c_name(name)?)?;
        let path = self.path.join(name);
        Ok(Self { folder, path })
    }
}

impl Left {
    /// Where it was staged.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Removes it where its name still leads to it: `Ok(true)` once it is gone, `Ok(false)` where
    /// the name leads to something else now, an error where the removal failed.
    pub(crate) fn remove(&self) -> io::Result<bool> {
        let dir = self.parent.as_raw_fd();
        let found = match open_at(dir, &self.name, LOOK).and_then(|found| found.metadata()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(error) => return Err(error),
            Ok(found) if identity_of(&found) != self.identity => return Ok(false),
            Ok(found) => found,
        };
        let removed = if found.is_dir() {
            remove_tree_at(dir, &self.name, Some(self.identity))
        } else {
            // SAFETY: a C string that lives for the call.
            match unsafe { libc::unlinkat(dir, self.name.as_ptr(), 0) } {
                0 => Ok(()),
                _ => Err(io::Error::last_os_error()),
            }
        };
        match removed {
            Err(error) if is_moved(&error) => Ok(false),
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name that leads to something else than what was staged is told as replaced, and the
    /// folder opened for a removal is checked before anything in it goes.
    #[test]
    fn a_name_that_leads_elsewhere_is_replaced() {
        let folder =
            std::env::temp_dir().join(format!("spc-place-{}-replaced", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let (place, _) = Place::of(&folder.join("export")).unwrap();
        let staged = place.new_folder(OsStr::new(".export.staged")).unwrap();
        // Another folder takes the name; the staged one, renamed, keeps what is in it.
        std::fs::create_dir(folder.join("export")).unwrap();
        std::fs::write(folder.join("export").join("theirs"), b"someone else's").unwrap();
        let to = c_name(OsStr::new("export")).unwrap();
        assert!(matches!(
            place.checked(&to, staged.identity, Given::Renamed),
            Given::Replaced
        ));
        let removed = remove_tree_at(place.dir(), &to, Some(staged.identity));
        assert!(removed.is_err_and(|error| is_moved(&error)));
        assert!(folder.join("export").join("theirs").exists());
        drop(place);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
