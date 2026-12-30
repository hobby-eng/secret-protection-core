//! What a save knows of what it staged, until a cleanup knows that it is gone.

use std::ffi::CString;
use std::fs::File;
use std::io;

use super::super::drive::Drive;
use super::super::mark::{Lies, Mark, numbers_go};
use super::super::removal::none_there;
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
    /// What lies beside the destination under another name than the staged one, or may: what a
    /// list of the folder showed there, and what lay at the staged name before a look found
    /// something else at it, on an open volume, where that name alone leads to what was staged.
    /// Each is sought by itself, until a look finds it at the staged name again. Empty with a
    /// private folder, which tells by itself.
    pub(super) sought: Vec<Seen>,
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
    /// The same of the last list that showed it under another name, whose removal the drive has
    /// not taken as far as is known. Where a list could not tell whether it is there, it counts as
    /// there since it was last known to be.
    pub(super) elsewhere: Option<Drive>,
    /// What tells it: as it was made, or as it was last found, which on an open volume may be with
    /// another number. `None` in a private folder, where nothing has to, and where the look at a
    /// second name failed that was made beside the first: then no list tells that it is gone.
    pub(super) mark: Option<Mark>,
    /// Held, where it lies beside the name: Linux forgets a name no one holds, and on a FAT volume
    /// whose drive was taken out finds it no more. Until right before its removal, as NFS keeps a
    /// removed file for whoever holds it. On FAT it also tells the number that the file has now
    /// ([`Seen::sought`]), and so it may on a volume that is not told.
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
        let seen = || Some(Seen::on(drive.clone()));
        Self {
            apart: Vec::new(),
            first: seen(),
            sought: Vec::new(),
            given: false,
            container: seen(),
            second: None,
            untold: false,
        }
    }
}

impl Seen {
    /// Seen at its name on the `drive` as it stands, with nothing but that to tell it.
    pub(super) const fn on(drive: Drive) -> Self {
        Self {
            drive,
            elsewhere: None,
            mark: None,
            held: None,
        }
    }

    /// What tells it in `folder` now, by who holds it, where the volume may give it another number
    /// any time, as FAT does. All that lasts there else is the hundredth of a second it was made in,
    /// which other files have too.
    fn now(&self, folder: &File) -> Option<Mark> {
        let held = self.held.as_ref();
        let held = held.filter(|_| numbers_go(folder) != Some(false));
        held.and_then(|held| Mark::now(held).ok())
    }

    /// What tells it in `folder`, to look for it under another name.
    pub(super) fn sought(&self, folder: &File) -> Option<Mark> {
        self.now(folder).or(self.mark)
    }

    /// Whether what a look `found` in `folder`, at the name that it had, is it: for certain, or
    /// as far as anything tells.
    pub(super) fn is(&self, found: &Mark, folder: &File) -> bool {
        match self.now(folder) {
            Some(now) => now.is_now(found),
            None => (self.mark).is_none_or(|mark| mark.accounted_for_by(found, folder)),
        }
    }

    /// Notes whether a list of the folder shows it under another name, on the drive as it stood
    /// `now`; `None` where none could tell that. An error where it does, where it did and the drive
    /// refused a flush since, so that it may hold that name still, and where nothing tells.
    pub(super) fn listed(&mut self, lists: Option<Lies>, now: &Drive) -> io::Result<()> {
        match lists {
            Some(Lies::There) => self.elsewhere = Some(now.clone()),
            Some(Lies::Untold) => {
                self.elsewhere.get_or_insert_with(|| self.drive.clone());
            }
            Some(Lies::Not) => {
                if let Some(last) = &self.elsewhere {
                    last.unrefused()?;
                }
                self.elsewhere = None;
            }
            None => return none_there(self.elsewhere.is_some() || self.mark.is_none()),
        }
        none_there(self.elsewhere.is_some())
    }

    /// The same, held on only where that may tell more than its mark ([`Seen::let_go`]).
    pub(super) fn for_seeking(mut self, folder: &File) -> Self {
        self.let_go(folder);
        self
    }

    /// Holds it no more where its mark tells it as well: a file system may keep what someone removes
    /// in the folder, under a name of its own, for whoever holds it. Asked again before each list,
    /// as the volume may not have been told before.
    pub(super) fn let_go(&mut self, folder: &File) {
        if self.held.is_some() && numbers_go(folder) == Some(false) {
            self.held = None;
        }
    }
}
