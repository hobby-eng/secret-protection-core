//! What a save knows of what it staged, until a cleanup knows that it is gone.

use std::ffi::CString;
use std::fs::File;

use super::super::drive::Drive;
use super::super::mark::{Mark, numbers_go};
use super::Identity;

/// What is known of what was staged, to the save and to every record of it alike, so that what one
/// of them was told of a removal counts for the others.
pub(super) struct Known {
    /// The names in the place under which it is no other than known: the staged one, and the one
    /// that the save gave it or was to give.
    pub(super) apart: Vec<CString>,
    /// Of the staged name, and of the private folder.
    pub(super) first: Since,
    pub(super) container: Since,
    /// What lay at the staged name before a look found something else there, or nothing, beside the
    /// destination on an open volume, where the name alone leads to what was staged. Sought from
    /// then on, across the tries and also where the folder could not be listed.
    pub(super) replaced: Vec<Seen>,
    /// What the place held under another name than the save gave it, and the drive as it stood
    /// before it was last found there. Empty with a private folder, which tells by itself.
    pub(super) elsewhere: Option<(Drive, Vec<Mark>)>,
    /// The save gave it its name: whatever else someone calls it from then on is the saved file.
    pub(super) given: bool,
    pub(super) second: Option<Second>,
    /// The step that was to make something at the staged name failed, and no look has told since
    /// whether anything is there: the file system may refuse the very name to a look too, as one
    /// too long for it or not in its encoding.
    pub(super) untold: bool,
}

/// What was last known to be at a name. `None` once nothing is at the name, nor in the folder under
/// another one, and the drive took that, until something is found there again.
pub(super) type Since = Option<Seen>;

pub(super) struct Seen {
    /// The drive as it stood before it was found there, or made: a refusal from then on may be of
    /// its removal.
    pub(super) drive: Drive,
    /// What tells it, where that is known: as it was made, or as it was last found, which on an
    /// open volume may be with another number.
    pub(super) mark: Option<Mark>,
    /// Held, where it lies beside the name and that worked: Linux forgets a name no one holds, and
    /// on a FAT volume whose drive was taken out finds it no more. Until right before its removal,
    /// as NFS keeps a removed file for whoever holds it. On FAT it also tells the number that the
    /// file has now ([`Seen::sought`]).
    pub(super) held: Option<File>,
}

/// The second name that [`Place::names_are_numbered`] gave a file in the save's private folder and
/// could not remove, and what it leads to, `None` where nothing tells it but its name: the folder
/// goes only after it.
pub(super) struct Second {
    pub(super) name: CString,
    pub(super) identity: Option<Identity>,
    pub(super) since: Since,
}

impl Known {
    /// Of what is made from now on, on the `drive` as it stands.
    pub(super) fn made_on(drive: &Drive) -> Self {
        let seen = || {
            Some(Seen {
                drive: drive.clone(),
                mark: None,
                held: None,
            })
        };
        Self {
            apart: Vec::new(),
            first: seen(),
            replaced: Vec::new(),
            elsewhere: None,
            given: false,
            container: seen(),
            second: None,
            untold: false,
        }
    }
}

impl Seen {
    /// What tells it in `folder` now, by who holds it, where the volume may give it another number
    /// any time, as FAT does. All that lasts there else is the hundredth of a second it was made in,
    /// which other files have too.
    fn now(&self, folder: &File) -> Option<Mark> {
        let held = self.held.as_ref().filter(|_| numbers_go(folder));
        held.and_then(|held| Mark::now(held).ok())
    }

    /// What tells it in `folder`, to look for it under another name.
    pub(super) fn sought(&self, folder: &File) -> Option<Mark> {
        self.now(folder).or(self.mark)
    }

    /// Whether what a look `found` in `folder` is it for certain.
    pub(super) fn is(&self, found: &Mark, folder: &File) -> bool {
        match self.now(folder) {
            Some(now) => now.is_now(found),
            None => (self.mark).is_some_and(|mark| mark.accounted_for_by(found, folder)),
        }
    }

    /// The same, held on only where that tells more than its mark: elsewhere a file system may keep
    /// what someone removes in the folder, under a name of its own, for whoever holds it.
    pub(super) fn for_seeking(self, folder: &File) -> Self {
        let held = self.held.filter(|_| numbers_go(folder));
        Self { held, ..self }
    }
}
