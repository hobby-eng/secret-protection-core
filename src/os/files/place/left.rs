//! What a save left, removed again through the folders that the save held. One rule holds for all
//! of it: it is gone once nothing is at its name in the folder it was made in, that folder holds it
//! under no other name, and the drive took that, having refused no flush since something was last
//! found there ([`Since`]). Whatever else a cleanup meets is an error, for which the record stays: a
//! name that leads to something else, a private folder that something still lies in, a look or a
//! removal refused. The other names count, as NFS and many FUSE file systems keep a removed file
//! that a program has open in its folder, under a name of their own: a private folder goes only
//! empty, and one that others use is looked through for what bears the [`Mark`] of what was removed.

use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::{MutexGuard, PoisonError};

use super::super::mark::{Going, Mark};
use super::super::removal::{
    Answer, Lists, Parent, Watched, gone, is_empty, none_there, remove_at, remove_made, still,
    was_removed,
};
use super::known::{Known, Second, Seen, Since};
use super::{Identity, LOOK, Left, is_folder, names_of, open_at};

/// An error where the drive refused a flush since something was last found at a name.
fn unrefused(since: &Since) -> io::Result<()> {
    since.as_ref().map_or(Ok(()), |seen| seen.drive.unrefused())
}

/// What tells in `folder` what lay at a name, `since` it was last found there, or once the save has
/// `given` it its own name.
fn marked(since: &Since, given: bool, folder: &File) -> Option<Mark> {
    let mark = since.as_ref()?.sought(folder)?;
    Some(if given { mark.saved() } else { mark })
}

fn not_found(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
}

impl Left {
    /// Where it was staged: its private folder, or what was staged beside the name.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The place it lies in, held, where `other` may lie in the same one.
    pub(crate) fn place_with(&self, other: &Self) -> Option<Parent> {
        (self.place.is(&other.place)).then(|| self.place.as_parent())
    }

    /// This one through the first of `places` that holds what this one does, so that a place is held
    /// once, however much stays in it.
    pub(crate) fn sharing(mut self, places: &[Parent]) -> Self {
        let holds = self.place.holds(&self.path);
        if let Some(place) = places.iter().find(|place| place.holds(&self.path) == holds) {
            self.place = self.place.through(place);
            if self.container.is_none() {
                self.holder = self.holder.through(place);
            }
        }
        self
    }

    fn known(&self) -> MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Removes it, through its private folder held, with the second name it may have there, and
    /// then that folder: `Ok` only once all of it is gone from the drive too.
    pub(crate) fn remove(&self) -> io::Result<()> {
        let mut known = self.known();
        self.unstage_all(&mut known)?;
        let Some(container) = &self.container else {
            return Ok(());
        };
        let before = self.place.watched();
        match remove_made(self.place.dir(), &container.name, container.identity, true) {
            Err(error) if not_found(&error) => self.holds_nothing()?,
            removed => {
                removed?;
                known.container = Some(Seen {
                    drive: before.drive().clone(),
                    mark: None,
                    held: None,
                });
            }
        }
        unrefused(&known.container)?;
        before.confirmed()?;
        known.container = None;
        Ok(())
    }

    /// Removes what lies at either name, whatever became of the other, and has the drive take that.
    /// The drive is asked also where nothing went: one that refuses by now would lose the private
    /// folder in the system's memory alone, where no later look finds it.
    fn unstage_all(&self, known: &mut Known) -> io::Result<()> {
        let mut before = self.holder.watched();
        let Known {
            apart,
            first,
            elsewhere,
            given,
            second,
            untold,
            replaced,
            ..
        } = known;
        let first_goes = self
            .unstage(
                &self.name,
                self.identity,
                first,
                replaced,
                untold,
                &mut before,
            )
            .and_then(|()| if *untold { Ok(()) } else { unrefused(first) });
        let second_goes = second.as_mut().map_or(Ok(()), |second| {
            let Second {
                name,
                identity,
                since,
            } = second;
            let replaced = &mut Vec::new();
            self.unstage(name, *identity, since, replaced, &mut false, &mut before)?;
            unrefused(since)
        });
        let mut marks = Vec::new();
        if self.container.is_none() {
            let folder = self.holder.as_file();
            marks.extend(elsewhere.iter().flat_map(|(_, marks)| marks));
            let others = replaced.iter().filter(|_| !*given);
            let others = others.filter_map(|seen| seen.sought(folder));
            for mark in others.chain(marked(first, *given, folder)) {
                if !marks.contains(&mark) {
                    marks.push(mark);
                }
            }
        }
        let Answer { taken, lists } = before.without(marks.clone(), apart).asked();
        if taken.is_ok() && first_goes.is_ok() && !*untold {
            let last = first
                .take()
                .map(|seen| seen.for_seeking(self.holder.as_file()));
            if matches!(lists, Lists::Any(_)) {
                replaced.extend(last.filter(|seen| seen.held.is_some()));
            }
        }
        // Nor is it gone where it was there and the folder cannot be read now.
        let hidden = match lists {
            Lists::Any(drive) => {
                // Who holds one is asked again for the number that it has by then.
                marks.retain(|mark| !mark.is_of_now());
                *elsewhere = Some((drive, marks));
                none_there(true)
            }
            Lists::Untold => none_there(elsewhere.is_some()),
            Lists::None => elsewhere
                .as_ref()
                .map_or(Ok(()), |(drive, _)| drive.unrefused()),
        };
        if let Some(second) = second
            && taken.is_ok()
            && second_goes.is_ok()
        {
            second.since = None;
        }
        first_goes.and(second_goes).and(taken).and(hidden)
    }

    /// Removes what lies at `name`, where that is still what was made: nothing is there after, or
    /// what the step made that was to make something is still `untold`. What a look finds is there,
    /// whatever was known of it before, `since` this very look; what is not known to be the same,
    /// where only the name leads to it, is `replaced`.
    fn unstage(
        &self,
        name: &CStr,
        identity: Option<Identity>,
        since: &mut Since,
        replaced: &mut Vec<Seen>,
        untold: &mut bool,
        before: &mut Watched<'_>,
    ) -> io::Result<()> {
        let dir = self.holder.dir();
        let found = match still(dir, name, identity) {
            // The private folder, which goes only empty, tells whether anything is there: a look
            // at the name is refused, or finds nothing as that folder was removed itself.
            Err(error) if *untold && (!not_found(&error) || was_removed(dir)) => return Ok(()),
            Err(error) if not_found(&error) => None,
            found => Some(found?),
        };
        *untold = false;
        let Some(found) = found else { return Ok(()) };
        let going = Going::of(dir, name, &found);
        if identity.is_none() && self.container.is_none() {
            let folder = self.holder.as_file();
            replaced.extend(since.take().map(|seen| seen.for_seeking(folder)));
            replaced.retain(|seen| !seen.is(&going.mark, folder));
        }
        let seen = since.insert(Seen {
            drive: before.drive().clone(),
            mark: Some(going.mark),
            held: None,
        });
        let mut removed = remove_at(dir, name, identity, is_folder(&found));
        if removed
            .as_ref()
            .is_err_and(|error| before.lets_go_for(error))
        {
            removed = remove_at(dir, name, identity, is_folder(&found));
        }
        let removed = gone(removed);
        if removed.is_ok() {
            seen.mark = Some(going.removed(&found));
        } else if self.container.is_none() {
            seen.held = open_at(dir, name, LOOK).ok();
        }
        removed
    }

    /// Whether the private folder, which is not found at its name, was removed or is empty: an
    /// error where someone moved it with something of the save in it.
    fn holds_nothing(&self) -> io::Result<()> {
        use io::ErrorKind::{DirectoryNotEmpty, NotFound, StaleNetworkFileHandle};
        let dir = self.holder.dir();
        if was_removed(dir) {
            return Ok(());
        }
        match is_empty(dir) {
            Ok(false) => Err(DirectoryNotEmpty.into()),
            Err(error) if ![NotFound, StaleNetworkFileHandle].contains(&error.kind()) => Err(error),
            _ => Ok(()),
        }
    }

    /// Removes what a save staged once a name was given: the staged name, where a hard link left it,
    /// and then the private folder, empty; one no longer at its name counts as removed. One that
    /// holds a second name too stays, for the cleanup. Without a private folder the file may have no
    /// name in the place but the one given: as its count of names mostly says at once.
    pub(super) fn finish(&self) -> io::Result<()> {
        let mut known = self.known();
        let Known {
            apart,
            first,
            untold,
            given,
            ..
        } = &mut *known;
        *given = true;
        let mut before = self.holder.watched();
        let replaced = &mut Vec::new();
        self.unstage(
            &self.name,
            self.identity,
            first,
            replaced,
            untold,
            &mut before,
        )?;
        match &self.container {
            Some(container) => {
                let dir = self.place.dir();
                match remove_made(dir, &container.name, container.identity, true) {
                    Err(error) if not_found(&error) => self.holds_nothing(),
                    removed => removed,
                }
            }
            None if (apart.last()).is_some_and(|given| {
                names_of(self.place.dir(), given).is_ok_and(|names| names == 1)
            }) =>
            {
                Ok(())
            }
            None => {
                let mark = Vec::from_iter(marked(first, true, self.holder.as_file()));
                before.without(mark, apart).lists_none()
            }
        }
    }
}
