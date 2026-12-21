//! The place a save goes into on Unix: its folder held open, and a private folder of the save's
//! own made in it, where what the save stages is made, filled, given its name and removed,
//! relative to folders held open, never by a path.
//!
//! What is staged lies in that private folder, whose entries only this user may change: no one
//! else can put another object at a staged name, so a name given selects what the save made, even
//! in a folder whose own entries others may change.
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

/// The folder a save goes into, held open from the save's start to its end.
pub(crate) struct Place {
    folder: File,
    path: PathBuf,
}

/// What a save staged: the private folder it made in the place, held open, and in it the file or
/// folder staged, by its name there and the object made.
pub(crate) struct Staged {
    container: File,
    container_name: CString,
    container_identity: Identity,
    name: CString,
    identity: Identity,
}

/// A folder a save staged, or one made in it, held open: what is made in it is made relative to
/// it, never through a path.
pub(crate) struct Within {
    folder: File,
    path: PathBuf,
}

/// What a save staged, for a cleanup after the save itself has ended: the place and the private
/// folder, held by copies of their descriptors, and what each was made as.
pub(crate) struct Left {
    parent: File,
    container: File,
    container_name: CString,
    container_identity: Identity,
    name: CString,
    identity: Identity,
    path: PathBuf,
}

/// Opens `name` in the folder `dir` with `flags`, closed on `exec`, at a number above standard
/// error, so that a standard stream the caller closed stays closed and nothing written there goes
/// into what the save makes; a new file gets mode 0600. A file this call made, with `O_EXCL`,
/// is removed again where its descriptor cannot be moved.
fn open_at(dir: libc::c_int, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    let mode: libc::c_uint = 0o600;
    // SAFETY: a C string that lives for the call; the mode is read only with O_CREAT.
    let raw = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC, mode) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a descriptor the call just opened, which nothing else owns.
    let opened = unsafe { OwnedFd::from_raw_fd(raw) };
    super::super::above_streams(opened)
        .map(File::from)
        .inspect_err(|_| {
            let made = libc::O_CREAT | libc::O_EXCL;
            if flags & made == made {
                // SAFETY: a C string that lives for the call; removes the file made above.
                unsafe { libc::unlinkat(dir, name.as_ptr(), 0) };
            }
        })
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
/// one: taken only where it reads back as this user's alone and empty, as one just made is; else
/// removed again, where it is empty, and refused.
fn new_folder_at(dir: libc::c_int, name: &CStr) -> io::Result<(File, Identity)> {
    // SAFETY: a C string that lives for the call.
    if unsafe { libc::mkdirat(dir, name.as_ptr(), 0o700) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let made = open_at(dir, name, FOLDER).and_then(|folder| {
        let found = folder.metadata()?;
        let alone = found.is_dir()
            && own_alone(&found, 0o700)
            && !past_the_mode(&folder)
            && entries(&folder)?.is_empty();
        Ok((folder, found, alone))
    });
    match made {
        Ok((folder, found, true)) => Ok((folder, identity_of(&found))),
        made => {
            // SAFETY: as above; removes the folder made above, where it is empty, by its name, as
            // `remove_container` does.
            unsafe { libc::unlinkat(dir, name.as_ptr(), libc::AT_REMOVEDIR) };
            Err(made.err().unwrap_or_else(not_private))
        }
    }
}

/// Clears errno, which readdir sets only on an error and leaves as it is at the end.
fn clear_errno() {
    // SAFETY: the calling thread's errno, which this thread alone writes.
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = 0;
    };
    // SAFETY: as above.
    #[cfg(target_os = "android")]
    unsafe {
        *libc::__errno() = 0;
    };
    // SAFETY: as above.
    #[cfg(target_vendor = "apple")]
    unsafe {
        *libc::__error() = 0;
    };
}

/// The names in the folder `folder` but `.` and `..`, read through a copy of its descriptor; an
/// error where the reading fails before its end, as an incomplete list would mislead.
fn entries(folder: &File) -> io::Result<Vec<CString>> {
    // SAFETY: fcntl takes integers; the copy, above standard error as every descriptor of a save,
    // is the stream's below, which closes it.
    let copy = unsafe { libc::fcntl(folder.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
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
    let read = loop {
        clear_errno();
        // SAFETY: the stream opened above; an entry stays valid until the next call.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            break match error.raw_os_error() {
                Some(0) | None => Ok(()),
                Some(_) => Err(error),
            };
        }
        // SAFETY: the entry just read, whose name ends with a NUL.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name != c"." && name != c".." {
            names.push(name.to_owned());
        }
    };
    // SAFETY: closes the stream, and the copy with it, once.
    unsafe { libc::closedir(stream) };
    read.map(|()| names)
}

/// Removes what the folder `folder` holds, each step relative to it and no link followed: a link
/// in it is removed, not what it leads to.
fn empty_out(folder: &File) -> io::Result<()> {
    for entry in entries(folder)? {
        // SAFETY: C strings that live for the call; flags 0 remove a file or a link.
        if unsafe { libc::unlinkat(folder.as_raw_fd(), entry.as_ptr(), 0) } == 0 {
            continue;
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            // A folder: Linux says EISDIR, macOS EPERM.
            Some(libc::EISDIR | libc::EPERM) => {
                let inner = open_at(folder.as_raw_fd(), &entry, FOLDER)?;
                empty_out(&inner)?;
                drop(inner);
                // SAFETY: as above; the folder, emptied.
                let removed = unsafe {
                    libc::unlinkat(folder.as_raw_fd(), entry.as_ptr(), libc::AT_REMOVEDIR)
                };
                if removed != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Some(libc::ENOENT) => {}
            _ => return Err(error),
        }
    }
    Ok(())
}

/// Removes what `name` in the folder `dir` leads to where it is still `identity`: a folder with all
/// it holds, emptied through the folder opened and checked to be that one, never another put at its
/// name. `NotFound` where nothing is there.
fn remove_at(dir: libc::c_int, name: &CStr, identity: Identity) -> io::Result<()> {
    if still(dir, name, identity)?.is_dir() {
        let folder = open_at(dir, name, FOLDER)?;
        if identity_of(&folder.metadata()?) != identity {
            return Err(moved());
        }
        empty_out(&folder)?;
        drop(folder);
        // SAFETY: a C string that lives for the call; only an empty folder goes.
        if unsafe { libc::unlinkat(dir, name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(());
    }
    // SAFETY: a C string that lives for the call.
    if unsafe { libc::unlinkat(dir, name.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Removes the empty private folder `name` in `dir`, where its name still leads to `identity`.
/// Unix removes a folder by its name alone: one put at the name between the check and the
/// removal goes only where it is empty and this user may remove it, which whoever put it there,
/// able to change the folder's entries, may do too.
fn remove_container(dir: libc::c_int, name: &CStr, identity: Identity) -> io::Result<()> {
    still(dir, name, identity)?;
    // SAFETY: a C string that lives for the call; only an empty folder goes.
    if unsafe { libc::unlinkat(dir, name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `EXDEV` from a link or rename between two folders of one file system: a policy refuses the
/// move, as a Landlock layer of ABI 1 (Linux 5.13 to 5.18) does even beneath a granted folder.
/// `Unsupported`, as the save cannot name what it made from its private folder there.
fn between_folders(error: io::Error) -> io::Error {
    if error.raw_os_error() == Some(libc::EXDEV) {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "the system refuses to move a name from one folder to another here, as Landlock \
             ABI 1 does",
        )
    } else {
        error
    }
}

/// `NotFound` counts as done.
fn gone(removed: io::Result<()>) -> io::Result<()> {
    match removed {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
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

    /// The path of the private folder a save staged in, for messages.
    pub(crate) fn path_of(&self, staged: &Staged) -> PathBuf {
        self.path
            .join(OsStr::from_bytes(staged.container_name.to_bytes()))
    }

    /// A new private folder of the save named `container` in the place: the user's, mode 0700,
    /// empty, so that its entries only this user may change.
    fn new_container(&self, container: &OsStr) -> io::Result<(File, CString, Identity)> {
        let name = c_name(container)?;
        let (folder, identity) = new_folder_at(self.dir(), &name)?;
        Ok((folder, name, identity))
    }

    /// A new private file named `name` in a new private folder of the save named `container`.
    pub(crate) fn new_file(&self, container: &OsStr, name: &OsStr) -> io::Result<(File, Staged)> {
        let (folder, container_name, container_identity) = self.new_container(container)?;
        let made = c_name(name).and_then(|name| {
            let (file, identity) = new_file_at(folder.as_raw_fd(), &name)?;
            Ok((file, name, identity))
        });
        match made {
            Ok((file, name, identity)) => Ok((
                file,
                Staged {
                    container: folder,
                    container_name,
                    container_identity,
                    name,
                    identity,
                },
            )),
            Err(error) => {
                drop(folder);
                let _ = remove_container(self.dir(), &container_name, container_identity);
                Err(error)
            }
        }
    }

    /// A new private folder named `name` in a new private folder of the save named `container`.
    pub(crate) fn new_folder(&self, container: &OsStr, name: &OsStr) -> io::Result<Staged> {
        let (folder, container_name, container_identity) = self.new_container(container)?;
        let made = c_name(name).and_then(|name| {
            let (_, identity) = new_folder_at(folder.as_raw_fd(), &name)?;
            Ok((name, identity))
        });
        match made {
            Ok((name, identity)) => Ok(Staged {
                container: folder,
                container_name,
                container_identity,
                name,
                identity,
            }),
            Err(error) => {
                drop(folder);
                let _ = remove_container(self.dir(), &container_name, container_identity);
                Err(error)
            }
        }
    }

    /// The staged folder, held open for a writer to fill.
    pub(crate) fn within(&self, staged: &Staged) -> io::Result<Within> {
        let folder = open_at(staged.container.as_raw_fd(), &staged.name, FOLDER)?;
        if identity_of(&folder.metadata()?) != staged.identity {
            return Err(moved());
        }
        let path = self
            .path_of(staged)
            .join(OsStr::from_bytes(staged.name.to_bytes()));
        Ok(Within { folder, path })
    }

    /// Gives the staged file the name `name` in the place by a hard link from the private folder,
    /// which a taken name refuses; where the file system has no hard links, or a sandbox refuses
    /// them, by a rename that refuses a taken name. The name is looked at then: `Replaced` where
    /// it leads to something else already, or to nothing that can be read.
    pub(crate) fn give_file(
        &self,
        staged: &Staged,
        _file: &File,
        name: &OsStr,
    ) -> io::Result<Given> {
        let (from, to) = (staged.container.as_raw_fd(), c_name(name)?);
        // SAFETY: C strings that live for the call; flags 0 follow no link.
        let linked =
            unsafe { libc::linkat(from, staged.name.as_ptr(), self.dir(), to.as_ptr(), 0) } == 0;
        let given = if linked {
            Given::Linked
        } else {
            let error = io::Error::last_os_error();
            if !no_hard_links(&error) {
                return Err(between_folders(error));
            }
            renameat_new(from, &staged.name, self.dir(), &to).map_err(between_folders)?;
            Given::Renamed
        };
        Ok(self.checked(&to, staged.identity, given))
    }

    /// Gives the staged folder the name `name` in the place by a rename from the private folder,
    /// refused where it is taken; `Replaced` where the name leads to something else already, or
    /// to nothing that can be read.
    pub(crate) fn give_folder(&self, staged: &Staged, name: &OsStr) -> io::Result<Given> {
        let to = c_name(name)?;
        renameat_new(staged.container.as_raw_fd(), &staged.name, self.dir(), &to)
            .map_err(between_folders)?;
        Ok(self.checked(&to, staged.identity, Given::Renamed))
    }

    /// `given` where the name `to` leads to `identity`, else `Replaced`: the name leads to
    /// something else, as when someone who may change the place's entries moved what was named
    /// and put something else there, or the look failed, gone or refused, and what was named may
    /// still lie there.
    fn checked(&self, to: &CStr, identity: Identity, given: Given) -> Given {
        match open_at(self.dir(), to, LOOK).and_then(|found| found.metadata()) {
            Ok(found) if identity_of(&found) == identity => given,
            _ => Given::Replaced,
        }
    }

    /// Removes the private folder once a name was given: the staged name, where a hard link left
    /// it, and then the folder, empty.
    pub(crate) fn finish(&self, staged: &Staged) -> io::Result<()> {
        gone(remove_at(
            staged.container.as_raw_fd(),
            &staged.name,
            staged.identity,
        ))?;
        gone(remove_container(
            self.dir(),
            &staged.container_name,
            staged.container_identity,
        ))
    }

    /// Removes what was staged and its private folder; `NotFound` where it is gone.
    pub(crate) fn remove(&self, staged: &Staged) -> io::Result<()> {
        gone(remove_at(
            staged.container.as_raw_fd(),
            &staged.name,
            staged.identity,
        ))?;
        remove_container(
            self.dir(),
            &staged.container_name,
            staged.container_identity,
        )
    }

    /// What was staged, for a cleanup after the save, with the place and the private folder held
    /// by copies of their descriptors.
    pub(crate) fn left(&self, staged: &Staged) -> io::Result<Left> {
        Ok(Left {
            parent: self.folder.try_clone()?,
            container: staged.container.try_clone()?,
            container_name: staged.container_name.clone(),
            container_identity: staged.container_identity,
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
    /// Where it was staged: its private folder.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Removes it, through its private folder held, and then that folder where its name in the
    /// place still leads to it: `Ok(true)` once both are gone, `Ok(false)` where the name leads to
    /// something else now or the folder holds more, an error where a removal failed.
    pub(crate) fn remove(&self) -> io::Result<bool> {
        match remove_at(self.container.as_raw_fd(), &self.name, self.identity) {
            // Something else lies in it now: the folder and what it holds are left alone.
            Err(error) if is_moved(&error) => return Ok(false),
            removed => gone(removed)?,
        }
        let container = remove_container(
            self.parent.as_raw_fd(),
            &self.container_name,
            self.container_identity,
        );
        match container {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(error) if is_moved(&error) => Ok(false),
            // Something else lies in it too (`ENOTEMPTY`, or `EEXIST` on some systems).
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::AlreadyExists
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        crate::fixture_root(&format!("place-{name}"))
    }

    /// What is staged lies in a private folder of the save, which only the user may change; a
    /// name given leads to it, and one that leads to something else is told as replaced.
    #[test]
    fn a_save_stages_in_a_private_folder_and_names_what_it_made() {
        use std::os::unix::fs::PermissionsExt;
        let folder = scratch("staged");
        let (place, name) = Place::of(&folder.join("export")).unwrap();
        let staged = place
            .new_folder(OsStr::new(".export.staged"), &name)
            .unwrap();
        let container = place.path_of(&staged);
        let mode = std::fs::metadata(&container).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert!(container.join("export").is_dir());
        assert!(matches!(
            place.give_folder(&staged, &name).unwrap(),
            Given::Renamed
        ));
        place.finish(&staged).unwrap();
        assert!(folder.join("export").is_dir() && !container.exists());
        // Something else at a name is told as replaced.
        let other = c_name(OsStr::new("export")).unwrap();
        assert!(matches!(
            place.checked(&other, (0, 0), Given::Renamed),
            Given::Replaced
        ));
        drop(place);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A folder opened for a removal is checked before anything in it goes: another put at its
    /// name keeps what it holds.
    #[test]
    fn a_removal_keeps_what_another_folder_holds() {
        let folder = scratch("removal");
        let (place, name) = Place::of(&folder.join("export")).unwrap();
        let staged = place
            .new_folder(OsStr::new(".export.staged"), &name)
            .unwrap();
        let theirs = folder.join("theirs");
        std::fs::create_dir(&theirs).unwrap();
        std::fs::write(theirs.join("kept"), b"someone else's").unwrap();
        let held = OwnedFd::from(
            open_at(place.dir(), &c_name(OsStr::new("theirs")).unwrap(), FOLDER).unwrap(),
        );
        let removed = remove_at(place.dir(), c"theirs", staged.identity);
        assert!(removed.is_err_and(|error| is_moved(&error)));
        assert!(theirs.join("kept").exists());
        drop((held, place));
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
