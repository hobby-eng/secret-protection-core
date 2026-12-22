//! [`WritableFolder`] on Windows: a folder made new before isolation, labelled low integrity, the
//! one place [`super::Isolation::enter_with_folders`] meant for the isolated program's files.

use std::io;
use std::path::Path;

/// A folder that [`WritableFolder::create`] made new, this user's alone and labelled low
/// integrity, and held open, so that an isolated program, lowered to low integrity, can make
/// files beneath it. Isolation grants it only while its path still leads to it, it is empty and
/// its access list and low label read back as made.
pub struct WritableFolder(crate::os::Folder);

impl WritableFolder {
    /// Makes the folder at `path`, which must not exist yet, on a local drive and outside the
    /// Startup folders: its access list allows this user alone and its label is low integrity
    /// with no writing up, both inherited by what is made in it, the label read back. A drive
    /// that keeps no access lists (FAT32, exFAT) takes neither: [`WritableFolder::is_private`]
    /// says so. Refused, and removed again, unless the path Windows gives the folder's handle
    /// lies on a local drive and outside the Startup folders, where Windows keeps them and where
    /// the registry puts them; refused too where the registry names one it cannot give.
    pub fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        crate::os::Folder::create(path.as_ref()).map(Self)
    }

    /// The path it was made at.
    pub fn path(&self) -> &Path {
        self.0.path()
    }

    /// Whether only this user could reach it and its label held when it was made: false on a
    /// drive that keeps no access lists. The answer does not change later; isolation reads the
    /// access list and label again before it grants the folder.
    pub fn is_private(&self) -> bool {
        self.0.is_private()
    }

    /// Whether its path still leads to the folder held, it is empty and, where it was made
    /// private, its access list and low label read back as made, as isolation requires of each
    /// folder before it grants it: ask it of each where [`super::Protection::FolderWrites`] is not
    /// confirmed, to tell which. An answer of this moment.
    pub fn still_new(&self) -> bool {
        self.0.still_new()
    }
}

impl std::os::windows::io::AsHandle for WritableFolder {
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.0.handle().as_handle()
    }
}

impl std::fmt::Debug for WritableFolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
