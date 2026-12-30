//! [`WritableFolder`] on Windows: a folder made new before isolation, labelled low integrity, the
//! one place [`super::Isolation::enter_with_folders`] meant for the isolated program's files.

use std::io;
use std::path::Path;

use crate::files::{PublishError, StagedFolder};

/// A folder that [`WritableFolder::create`] made new, this user's alone and labelled low
/// integrity, and held open, so that an isolated program, lowered to low integrity, can make
/// files beneath it. Isolation grants it only while its path still leads to it, it is empty and
/// its access list and low label read back as made.
pub struct WritableFolder {
    folder: crate::os::Folder,
    filled: bool,
}

impl WritableFolder {
    /// Makes the folder at `path`, which must not exist yet, on a local drive and outside the
    /// Startup folders: its access list allows this user alone and its label is low integrity with
    /// no writing up, both inherited by what is made in it, the label read back. A drive that keeps
    /// no access lists (FAT32, exFAT) takes neither: [`WritableFolder::is_private`] says so.
    /// Refused, and removed again where it can be, unless the path Windows gives its handle lies on
    /// a local drive and outside the Startup folders, where Windows keeps them and where the
    /// registry puts them; refused too where the registry names one it cannot give. A path that
    /// holds a device's name or a `:` below its drive, and a name that ends with a dot or a space,
    /// which Windows drops but for a `\\?\` path, are `InvalidInput`.
    pub fn create(path: impl AsRef<Path>) -> io::Result<Self> {
        Ok(Self {
            folder: crate::os::Folder::create(path.as_ref())?,
            filled: false,
        })
    }

    /// The path it was made at, as it was given.
    pub fn path(&self) -> &Path {
        self.folder.path()
    }

    /// The number under which [`crate::open_channels`] lists the handle that holds the folder, to
    /// name among the expected channels of [`crate::OpenChannels::only_since`].
    pub fn channel(&self) -> Option<i32> {
        crate::os::number_of(self.folder.handle())
    }

    /// Whether only this user could reach it and its label held when it was made: false on a
    /// drive that keeps no access lists. The answer does not change later; isolation reads the
    /// access list and label again before it grants the folder.
    pub fn is_private(&self) -> bool {
        self.folder.is_private()
    }

    /// Whether its path still leads to the folder held, it is empty and, where it was made private,
    /// its access list and low label read back as made, as isolation requires of each folder before
    /// it grants it: ask it of each where [`super::Protection::FolderWrites`] is not confirmed, and
    /// [`WritableFolder::is_private`] too, which is false of every folder on a drive without access
    /// lists, a new one as well. Where both are true of all, it was the process, whose
    /// [`super::Protection::LowIntegrity`] tells (docs/API.md). An answer of this moment.
    pub fn still_new(&self) -> bool {
        self.folder.still_new()
    }

    /// Has `write` fill the folder, before the isolation that grants it or after, for a program
    /// that can make nothing beside it any more, as [`crate::publish_new_folder`] would. The writer
    /// makes files and folders through a [`StagedFolder`], each new and private, or on a volume
    /// that keeps no access lists as the volume makes them, at the names they keep: they are seen
    /// there, half written, until this returns. The writer flushes what must be on the disk.
    ///
    /// After a failure, a stop signal that came meanwhile (`Stopped`) and a panic of `write` too,
    /// what the writer made this way is removed again, the last first, each only while its name
    /// still leads to it; what anyone put into the folder otherwise stays, and the folder can be
    /// filled once more. `LeftCopy` where something of it may stay: a removal failed, also that of
    /// what was refused as it was made, the drive was taken out, something else lies at its name, a
    /// folder it made holds what is not its own, or the writer gave it another name in the folder,
    /// which FAT32 and exFAT may not tell where another file had that name some seconds before.
    /// Where its path does not lead to it at the start, `Replaced`, and the writer is not called;
    /// from then on the folder is held, so that no one can move or remove it. After the writer its
    /// own error is the answer, else a stop signal that came by then. Filled once, it is `Taken`.
    /// [`crate::remove_left`] does not know of it. A panic goes on to the caller, which hears
    /// nothing of what stayed.
    pub fn fill<T>(
        &mut self,
        write: impl FnOnce(&StagedFolder) -> io::Result<T>,
    ) -> Result<T, PublishError> {
        if self.filled {
            return Err(PublishError::Taken(self.path().to_owned()));
        }
        let Some(within) = self.folder.within()? else {
            return Err(PublishError::Replaced(self.path().to_owned()));
        };
        let filled = crate::files::fill(within, self.path(), || true, write)?;
        self.filled = true;
        Ok(filled)
    }

    /// Removes the folder where no [`WritableFolder::fill`] succeeded, it is empty and its path
    /// still leads to it, through no link at its name; an error where it was not removed, as
    /// `NotFound` where nothing is at its path. A filled one stays, and that is no error. An
    /// isolation that granted it lets it go. Dropped, the folder stays.
    pub fn remove(self) -> io::Result<()> {
        if self.filled {
            return Ok(());
        }
        self.folder.remove()
    }
}

impl std::os::windows::io::AsHandle for WritableFolder {
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.folder.handle().as_handle()
    }
}

impl std::fmt::Debug for WritableFolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.folder.fmt(f)
    }
}
