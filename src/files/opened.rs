//! [`open_regular_file`]: an ordinary file opened to read, and nothing else at its path.

use std::fs::File;
use std::io;
use std::path::Path;

/// Why [`open_regular_file`] opened nothing.
#[non_exhaustive]
#[derive(Debug)]
pub enum OpenFileError {
    /// Something else is at the path: a folder, a pipe, a socket, a terminal or another device.
    NotAFile,
    /// The system refused, as where nothing is at the path or the user may not read it.
    Io(io::Error),
}

impl std::fmt::Display for OpenFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAFile => f.write_str("what is at the path is no ordinary file"),
            Self::Io(error) => write!(f, "the file could not be opened: {error}"),
        }
    }
}

impl std::error::Error for OpenFileError {}

impl From<io::Error> for OpenFileError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Opens the ordinary file at `path` to read, through a link too, for a path that a person or
/// another program named. A plain open of a named pipe waits until someone writes to it, and one
/// of a device may act on the device: this one never waits for a pipe and answers by what it
/// opened, on Unix after a look at the path, so that a path changed between the two gives nothing
/// else either.
///
/// On Unix a terminal opened so does not become the program's own. On Windows a pipe's server
/// cannot act as the user who opened it; whether the path leads to a share or a device tells
/// [`crate::path_place`], before the file is opened. The file is not locked: another program may
/// change it while it is read.
pub fn open_regular_file(path: impl AsRef<Path>) -> Result<File, OpenFileError> {
    let file = open(path.as_ref())?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(OpenFileError::NotAFile)
    }
}

#[cfg(unix)]
fn open(path: &Path) -> Result<File, OpenFileError> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(OpenFileError::NotAFile);
    }
    Ok(open_at_once(path)?)
}

/// Opens whatever is at `path` now, a pipe that nobody writes to without a wait.
#[cfg(unix)]
fn open_at_once(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // O_NONBLOCK changes nothing of the reads of an ordinary file.
    File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
}

/// Windows is asked nothing before the open: a look at a pipe's name connects to the pipe. An open
/// for reading alone finds no folder: refused by its name, and with a separator at its end, as a
/// drive's root has, not found.
#[cfg(windows)]
fn open(path: &Path) -> Result<File, OpenFileError> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
    let opened = File::options()
        .read(true)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(path);
    match opened {
        Ok(file) if crate::os::on_a_disk(&file) => Ok(file),
        Ok(_) => Err(OpenFileError::NotAFile),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound
            ) && is_a_folder(path) =>
        {
            Err(OpenFileError::NotAFile)
        }
        Err(error) => Err(error.into()),
    }
}

/// Whether a folder is at `path`, by an open that asks for no right to it, as [`Path::is_dir`]
/// looks too, but in which the server of a pipe put there meanwhile cannot act as the user either.
#[cfg(windows)]
fn is_a_folder(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, SECURITY_IDENTIFICATION,
    };
    File::options()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(path)
        .and_then(|opened| opened.metadata())
        .is_ok_and(|found| found.is_dir())
}

#[cfg(not(any(unix, windows)))]
fn open(path: &Path) -> Result<File, OpenFileError> {
    Ok(File::open(path)?)
}

#[cfg(test)]
#[cfg(any(unix, windows))]
mod tests {
    use super::*;
    use std::io::Read;

    fn refused(path: impl AsRef<Path>) -> bool {
        matches!(open_regular_file(path), Err(OpenFileError::NotAFile))
    }

    /// An ordinary file opens and reads; a folder, with a separator at its end or as the root too,
    /// is told from a path with nothing at it.
    #[test]
    fn an_ordinary_file_opens_and_a_folder_does_not() {
        let folder = crate::fixture_root("opened");
        let path = folder.join("words");
        std::fs::write(&path, b"public words").unwrap();
        let mut read = Vec::new();
        let mut file = open_regular_file(&path).unwrap();
        file.read_to_end(&mut read).unwrap();
        assert_eq!(read, b"public words");
        assert!(refused(&folder) && refused(folder.join("")));
        assert!(refused(folder.ancestors().last().unwrap()));
        let missing = open_regular_file(folder.join("none"));
        assert!(
            matches!(&missing, Err(OpenFileError::Io(error)) if error.kind() == io::ErrorKind::NotFound),
            "{missing:?}"
        );
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// A pipe that nobody writes to is refused at once, and so are a socket and a device. One that
    /// took the path after the look opens without a wait, and is told by the file opened.
    #[cfg(unix)]
    #[test]
    fn a_pipe_a_socket_and_a_device_are_refused_at_once() {
        use std::os::unix::fs::{FileTypeExt, symlink};
        let folder = crate::fixture_root("opened-pipe");
        let pipe = folder.join("pipe");
        if crate::os::pipe_at(&pipe, "a pipe opened as a file") {
            assert!(std::fs::metadata(&pipe).unwrap().file_type().is_fifo());
            symlink(&pipe, folder.join("link")).unwrap();
            assert!(refused(&pipe) && refused(folder.join("link")));
            let opened = open_at_once(&pipe).unwrap();
            assert!(!opened.metadata().unwrap().is_file());
        }
        // Too long a name for a socket in some temporary folders, and refused on Android.
        match std::os::unix::net::UnixListener::bind(folder.join("s")) {
            Ok(_) => assert!(refused(folder.join("s"))),
            Err(error) => {
                let none_here = [io::ErrorKind::InvalidInput, io::ErrorKind::PermissionDenied];
                assert!(none_here.contains(&error.kind()), "{error:?}");
                crate::os::not_checked(&format!("a socket opened as a file: {error}"));
            }
        }
        assert!(refused("/dev/null"));
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_device_is_refused() {
        assert!(refused("NUL") && refused(r"\\.\NUL"));
    }
}
