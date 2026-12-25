//! [`path_place`]: whether a path lies on a local drive and out of the Startup folders of Windows.

use std::path::Path;

/// Where a path lies, as [`path_place`] tells it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathPlace {
    /// On a local drive with a letter, and in no Startup folder.
    LocalDrive,
    /// Not on a local drive, or not told: a share, a drive mapped to one, a device, an NT path, a
    /// name with a stream or one Windows gives a device, or a link that leads to one of these or
    /// cannot be followed. Opening it could reach the network or a device.
    Elsewhere,
    /// On a local drive, in a Startup folder, whose items the shell opens at the next logon: the
    /// user's or everyone's, where Windows keeps them and where the registry puts them; or the
    /// registry names one that cannot be read.
    StartupFolder,
    /// Returned on every platform other than Windows.
    Unsupported,
}

/// Where `path`, which need not exist, lies on Windows, through the links and junctions above it:
/// for a program that opens or makes a file at a path another program or a person named. A save
/// does not ask it: ask before one. `WritableFolder` checks its own path so. It is an answer of
/// this moment, by the path: whoever may change a folder above it may lead it elsewhere afterwards.
/// A share, and a drive mapped to one, is told by its name, and the path is not looked up there; a
/// link on a local drive is followed, which asks the server where it leads to a share.
pub fn path_place(path: impl AsRef<Path>) -> PathPlace {
    #[cfg(windows)]
    {
        crate::os::path_place(path.as_ref())
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        PathPlace::Unsupported
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_told_on_windows_only() {
        let here = path_place(std::env::temp_dir().join("a.txt"));
        let share = path_place(r"\\server.example\share\a.txt");
        if cfg!(windows) {
            assert_eq!(here, PathPlace::LocalDrive);
            assert_eq!(share, PathPlace::Elsewhere);
        } else {
            assert_eq!([here, share], [PathPlace::Unsupported; 2]);
        }
    }

    /// A file in the user's Startup folder would open at the next logon.
    #[cfg(windows)]
    #[test]
    fn a_startup_folder_is_told() {
        let roaming = std::env::var_os("APPDATA").unwrap();
        let startup = Path::new(&roaming).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        assert_eq!(path_place(startup.join("a.cmd")), PathPlace::StartupFolder);
        assert_eq!(path_place(startup), PathPlace::StartupFolder);
    }
}
