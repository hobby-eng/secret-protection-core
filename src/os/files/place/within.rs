//! What the writer of a staged or granted folder makes in it, each name relative to that folder held
//! open, and how all of it is taken away again after a failure ([`Within`]).

use std::ffi::{CStr, OsStr};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::Path;
use std::sync::{Arc, MutexGuard, PoisonError};

use super::super::c_name;
use super::super::mark::{Going, Mark, numbers_go};
use super::super::removal::{Parent, remove_found, still};
use super::{LOOK, MadeAs, Noted, Within, keeps_rights, new_file_at, new_folder_at, open_at};

impl Within {
    /// The folder `folder`, which was there before and lies at `path`, held to be filled: on a
    /// volume that keeps no access rights as an open one, as the folder was made there all the
    /// same.
    pub(crate) fn granted(folder: BorrowedFd<'_>, path: &Path) -> io::Result<Self> {
        let folder = Parent::held(File::from(folder.try_clone_to_owned()?));
        let open = !keeps_rights(&folder, path)?;
        Ok(Self {
            folder,
            path: path.to_owned(),
            open,
            marks: Arc::default(),
        })
    }

    /// The folder's path, for messages.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    fn marks(&self) -> MutexGuard<'_, Vec<Mark>> {
        self.marks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Notes what was just `made`, which `held` holds: each by itself, as the next one may get the
    /// number that tells this one.
    fn note(&self, held: &File, made: MadeAs) -> Noted {
        let mark = Mark::held(held).ok().map(|mark| {
            let mut marks = self.marks();
            marks.push(mark);
            marks.len() - 1
        });
        Noted { made, mark }
    }

    /// A new private file named `name` in the folder, open for writing. Where one was refused and
    /// may stay, the error is a [`LeftAtName`].
    pub(crate) fn new_file(&self, name: &OsStr) -> io::Result<(File, Noted)> {
        let (file, made) = new_file_at(self.folder.dir(), &c_name(name)?, self.open)?;
        let noted = self.note(&file, made);
        Ok((file, noted))
    }

    /// A new private folder named `name` in the folder, held open; refused as
    /// [`Within::new_file`] says.
    pub(crate) fn new_folder(&self, name: &OsStr) -> io::Result<(Self, Noted)> {
        let (folder, made) = new_folder_at(self.folder.dir(), &c_name(name)?, self.open)?;
        let noted = self.note(&folder, made);
        let within = Self {
            folder: Parent::held(folder),
            path: self.path.join(name),
            open: self.open,
            marks: Arc::clone(&self.marks),
        };
        Ok((within, noted))
    }

    /// Removes what a writer made at `name`, a path from this folder, where that still leads to
    /// it: a file, or a `folder` that is empty by now. `Ok(false)` where nothing is found there,
    /// which counts as removed, for [`Within::taking_away`] to confirm. What was removed is noted in
    /// place of what was made where it is known to be that, else beside it: then what was made may
    /// lie under another name.
    pub(crate) fn take_away(&self, name: &Path, noted: Noted, folder: bool) -> io::Result<bool> {
        let removed = self.beneath(name, |dir, last| {
            let found = still(dir, last, noted.made)?;
            let going = Going::of(dir, last, &found);
            remove_found(dir, last, folder)?;
            let gone = going.removed(&found);
            let mut marks = self.marks();
            let made = noted.mark.and_then(|place| marks.get_mut(place));
            match made.filter(|made| made.is(&gone, numbers_go(self.folder.as_file()))) {
                Some(made) => *made = gone,
                None => marks.push(gone),
            }
            Ok(())
        });
        match removed {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            removed => removed.map(|()| true),
        }
    }

    /// Has `take` take things away from this folder, and the drive take that: `take` answers
    /// whether a look found all of them, or some not, and is called once more where it had too few
    /// descriptors. An error also where one of them lies in this folder under another name, as one
    /// that the writer renamed.
    pub(crate) fn taking_away(&self, mut take: impl FnMut() -> io::Result<bool>) -> io::Result<()> {
        let mut before = self.folder.watched();
        let mut all_found = take();
        if all_found
            .as_ref()
            .is_err_and(|error| before.lets_go_for(error))
        {
            all_found = take();
        }
        let marks = std::mem::take(&mut *self.marks());
        let before = before.without(marks, &[]);
        if all_found? {
            before.confirmed()
        } else {
            before.unfound()
        }
    }

    /// Whether nothing is at `name`, a path from this folder, any more, for
    /// [`Within::taking_away`] to confirm.
    pub(crate) fn nothing_at(&self, name: &Path) -> bool {
        let found = self.beneath(name, |dir, last| still(dir, last, None));
        found.is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    }

    /// What `call` answers for the last part of `name`, a path from this folder, in the folder that
    /// holds it, each on the way opened in the one before it, no link followed.
    fn beneath<T>(
        &self,
        name: &Path,
        call: impl FnOnce(libc::c_int, &CStr) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut on_the_way = Vec::new();
        for part in name.iter() {
            on_the_way.push(c_name(part)?);
        }
        let last = on_the_way.pop().ok_or(io::ErrorKind::InvalidInput)?;
        let mut holder: Option<File> = None;
        for part in on_the_way {
            let dir = holder.as_ref().map_or(self.folder.dir(), File::as_raw_fd);
            holder = Some(open_at(dir, &part, LOOK | libc::O_DIRECTORY)?);
        }
        let dir = holder.as_ref().map_or(self.folder.dir(), File::as_raw_fd);
        call(dir, &last)
    }
}
