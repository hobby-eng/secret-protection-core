//! Every state that the cleanup of one staged copy can get into, by a search over the answers of
//! the system, against a model of what the drive holds. It checks the one rule of
//! [`super::left`]: a cleanup that says that all is gone is right about the drive, whatever went
//! before, and one with nothing left to doubt says so.
use super::super::mount::{BEFORE_FLUSH, MOUNT, Mount, REFUSES_AFTER};
use super::*;
use crate::there::is_there;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;

/// The names: the copy, its second name, the private folder.
const F: usize = 0;
const S: usize = 1;
const C: usize = 2;

/// What is known of one name, to the model alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Name {
    /// The system shows it.
    seen: bool,
    /// The drive holds it.
    drive: bool,
    /// Its removal waits for a flush.
    dirty: bool,
    /// The drive refused a flush after its removal, and none was taken after a later one.
    unsure: bool,
    /// Someone else removed it from a drive that had refused a flush: nothing found there tells
    /// what the drive holds, until it is found again.
    doubted: bool,
    /// Put there after the drive had let go of it, and by no cleanup looked at since.
    unnoticed: bool,
}

const THERE: Name = Name {
    seen: true,
    drive: true,
    dirty: false,
    unsure: false,
    doubted: false,
    unnoticed: false,
};

/// Which calls the permissions refuse during a cleanup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Modes {
    #[default]
    Plain,
    /// Each look in the private folder, which lists all the same.
    NoLook,
    /// Each removal from it.
    NoRemoval,
    /// The removal of the private folder.
    Kept,
    /// Each look in the place.
    PlaceNoLook,
    /// Each list of the place, so that its drive cannot be asked through it.
    PlaceNoList,
}

/// How the drive answers one flush.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Flush {
    #[default]
    Taken,
    Refused,
    /// It refuses one that another holder of the folder asks for right before, and takes this one.
    RefusedToAnother,
    /// The same, asked for another folder of the volume: whose it lost is told to no one else.
    RefusedElsewhere,
}

/// What happens before and during one cleanup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Event {
    /// The names shown again before it.
    back: [bool; 3],
    /// The name whose file or folder someone else removes before it, once those are back.
    goes: Option<usize>,
    /// Someone else's file comes into the private folder before it, or goes from there.
    theirs: bool,
    flushes: [Flush; 3],
    modes: Modes,
    /// The name that is shown again within the cleanup, after its looks and before its first flush.
    within: Option<usize>,
    /// Someone has the copy open over it, so that a removal only gives it another name, until an
    /// event without this.
    open: bool,
}

/// What is known of the copy as its save ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Made {
    Yes,
    /// The step that was to make it failed, and the volume takes no such name.
    Never,
    /// That step failed, and made it all the same.
    Untold,
}

#[derive(Clone, Copy, Debug)]
struct Kind {
    second: bool,
    /// The numbers tell what was made, not its name alone.
    numbered: bool,
    folder: bool,
    beside: bool,
    made: Made,
    /// Names can be shown again within a cleanup too.
    within: bool,
    /// The copy can be open elsewhere.
    kept: bool,
}

const PLAIN: Kind = Kind {
    second: false,
    numbered: false,
    folder: false,
    beside: false,
    made: Made::Yes,
    within: false,
    kept: false,
};

/// A volume in memory, which takes no name that is not its text.
const VOLUME: Mount = Mount {
    refuses_name: Some(libc::EINVAL),
    unflushed: true,
    ..Mount::NONE
};

impl Name {
    fn put(&mut self) {
        *self = Self {
            unnoticed: !self.drive,
            ..THERE
        };
    }
}

struct World {
    place: PathBuf,
    private: PathBuf,
    /// Holds a hard link to each file, so that a name shown again leads to the same one.
    keep: PathBuf,
    names: Rc<RefCell<[Name; 3]>>,
    /// Whether the drive refused a flush.
    refused: Rc<Cell<bool>>,
    theirs: bool,
    /// The private folder went while its list was refused, and keeps that: nothing asks a drive
    /// through it any more.
    unasked: bool,
    /// The copy as someone has it open.
    open: Option<File>,
    /// Another file than the one made was put at its name, which only a look there tells of.
    anew: bool,
    /// Once the copy is gone from beside the name that someone had open: whether the drive refused
    /// that, until it took it.
    closed: Rc<Cell<Option<bool>>>,
    /// The drive had refused a flush by then, and no cleanup has to know that this was before.
    closed_late: bool,
    /// The copy got its other name where no list told of it, and none has since.
    unlisted: bool,
    record: Left,
    kind: Kind,
}

fn mode(path: &Path, bits: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
}

fn numbers(folder: &File) -> Identity {
    identity_of(&folder.metadata().unwrap())
}

impl World {
    fn new(root: &Path, kind: Kind) -> Self {
        let (place, keep) = (root.join("place"), root.join("keep"));
        for folder in [&place, &keep] {
            std::fs::create_dir_all(folder).unwrap();
        }
        mode(&place, 0o700);
        let allowed = Allowed {
            beside: kind.beside,
            ..Allowed::default()
        };
        let (held, _) = Place::of(&place.join("saved"), allowed).unwrap();
        let private = place.join(".staging");
        let name = match kind.made {
            Made::Never => OsStr::from_bytes(b"saved\xff"),
            _ => OsStr::new("saved"),
        };
        let container = OsStr::new(".staging");
        let staged = match kind {
            Kind { folder: true, .. } => held.new_folder(container, name).unwrap(),
            // Also where the step failed: nothing here asks what it answered.
            _ => {
                let make = |dir, name: &CStr| match kind.made {
                    Made::Never => new_file_at(dir, c"other", false).inspect(|_| {
                        std::fs::remove_file(private.join("other")).unwrap();
                    }),
                    _ => new_file_at(dir, name, false),
                };
                held.stage(container, name, make).unwrap().1
            }
        };
        if kind.numbered {
            let first = if kind.beside {
                private.clone()
            } else {
                private.join("saved")
            };
            std::fs::hard_link(first, keep.join("0")).unwrap();
        }
        if kind.second {
            std::fs::write(private.join("second"), b"public").unwrap();
            let made = identity_of(&std::fs::metadata(private.join("second")).unwrap());
            if kind.numbered {
                std::fs::hard_link(private.join("second"), keep.join("1")).unwrap();
            }
            held.keep_second(&staged, c"second".to_owned(), kind.numbered.then_some(made));
        }
        let mut record = held.left(&staged);
        if !kind.numbered {
            record.identity = None;
            if let Some(container) = &mut record.container {
                container.identity = None;
            }
        }
        record.known.lock().unwrap().untold = kind.made != Made::Yes;
        let there = |there| if there { THERE } else { Name::default() };
        let names = [
            there(kind.made != Made::Never),
            there(kind.second),
            there(!kind.beside),
        ];
        Self {
            place,
            private,
            keep,
            names: Rc::new(RefCell::new(names)),
            refused: Rc::default(),
            theirs: false,
            unasked: false,
            open: None,
            anew: false,
            closed: Rc::default(),
            closed_late: false,
            unlisted: false,
            record,
            kind,
        }
    }

    fn path(&self, name: usize) -> PathBuf {
        match name {
            F if self.kind.beside => self.private.clone(),
            F => self.private.join("saved"),
            S => self.private.join("second"),
            _ => self.private.clone(),
        }
    }

    /// Where the copy lies while someone has it open that removed it.
    fn kept(&self) -> PathBuf {
        self.path(F).with_file_name(".nfs-kept")
    }

    /// Whether the folder at the private folder's name is the one that the record holds.
    fn is_held(&self) -> bool {
        let there = std::fs::metadata(&self.private).map(|found| identity_of(&found));
        self.kind.beside || there.ok() == Some(numbers(self.record.holder.as_file()))
    }

    /// What tells this state from others: all that a later answer can turn on.
    fn key(&self) -> ([Name; 3], bool, [bool; 20]) {
        let known = self.record.known.lock().unwrap();
        let second = known.second.as_ref().map(|second| &second.since);
        // Whether the drive took what went, and whether it refused anything since it was there.
        let told = |since: Option<&Since>| {
            let since = since.and_then(Option::as_ref);
            [
                since.is_none(),
                since.is_some_and(|seen| seen.drive.has_refused()),
            ]
        };
        let [first, second, container] =
            [Some(&known.first), second, Some(&known.container)].map(told);
        let others = known.sought.iter().chain(&known.first);
        let told = [
            first[0],
            first[1],
            second[0],
            second[1],
            container[0],
            container[1],
            known.untold,
            others.clone().next().is_some(),
            others.clone().any(|seen| seen.elsewhere.is_some()),
            others
                .filter_map(|seen| seen.elsewhere.as_ref())
                .any(Drive::has_refused),
            self.is_held(),
            self.theirs,
            self.unasked,
            self.open.is_some(),
            self.anew,
            is_there(self.kept()),
            self.closed.get().is_some(),
            self.closed.get() == Some(true),
            self.closed_late,
            self.unlisted,
        ];
        (*self.names.borrow(), self.refused.get(), told)
    }

    fn put(&mut self, name: usize) {
        let path = self.path(name);
        if name == C || name == F && self.kind.folder {
            std::fs::create_dir(&path).unwrap();
        } else if self.kind.numbered {
            std::fs::hard_link(self.keep.join(name.to_string()), &path).unwrap();
        } else {
            std::fs::write(&path, b"public").unwrap();
            self.anew |= name == F;
        }
        self.names.borrow_mut()[name].put();
    }

    /// Whether `event` can happen now.
    fn can(&self, event: Event) -> bool {
        let names = self.names.borrow();
        let Kind { beside, folder, .. } = self.kind;
        let private = names[C].seen || event.back[C] || beside;
        let absent = |name: usize| !names[name].seen;
        // Into another folder made at that name only what the drive holds comes back.
        let may = |name: usize| absent(name) && (self.is_held() || names[name].drive);
        let first = !event.back[F] || may(F) && private && !(folder && self.kind.numbered);
        let second = !event.back[S] || may(S) && private;
        // Only by its name, as no folder gets its number again, and with what the drive holds of it.
        let third = !event.back[C]
            || absent(C)
                && !self.kind.numbered
                && !beside
                && [F, S]
                    .iter()
                    .all(|&name| event.back[name] == names[name].drive);
        let modes = private && !beside || !matches!(event.modes, Modes::NoLook | Modes::NoRemoval);
        // What only waits to be written is not shown again: the drive refused nothing yet.
        let within = event.within.is_none_or(|name| {
            may(name) && !names[name].dirty && !event.back[name] && self.is_held() && private
        });
        let theirs = !event.theirs || private && !beside;
        let shown = |name: usize| names[name].seen || event.back[name];
        let goes = event.goes.is_none_or(|name| {
            // Nothing tells of one that came and went since the last cleanup.
            let known = names[name];
            let ours = !known.unnoticed && (known.seen || event.back[name] && known.drive);
            let alone = self.theirs == event.theirs && !shown(F) && !shown(S);
            ours && self.is_held() && (name != C || alone)
        });
        // Nor of a file that no look found, where someone else's removal gave it another name.
        let told = self.kind.numbered || !self.anew && !event.back[F];
        let open =
            !event.open || (shown(F) || self.open.is_some()) && (event.goes.is_none() || told);
        first && second && third && modes && within && theirs && goes && open
    }

    /// Has each flush of the next cleanup answered as `event` says, and the model learn of it, in
    /// folders where `modes` gives one other bits meanwhile.
    fn answer_flushes(&self, event: Event, modes: (PathBuf, u32)) {
        let (kind, names) = (self.kind, Rc::clone(&self.names));
        let (refused, closed) = (Rc::clone(&self.refused), Rc::clone(&self.closed));
        let folders = [&self.record.holder, &self.record.place];
        let (holder, place) = (numbers(folders[0].as_file()), numbers(folders[1].as_file()));
        let shows = folders.map(Parent::as_parent);
        let elsewhere = File::open(&self.keep).unwrap();
        let within = event.within.map(|name| {
            let from = kind.numbered.then(|| self.keep.join(name.to_string()));
            (name, self.path(name), from)
        });
        let (count, asks) = (Cell::new(0), Cell::new(false));
        BEFORE_FLUSH.set(Some(Box::new(move |folder| {
            if asks.get() {
                return;
            }
            if count.get() == 0
                && let Some((name, path, from)) = &within
            {
                match from {
                    Some(from) => std::fs::hard_link(from, path).unwrap(),
                    None if *name == F && kind.folder => std::fs::create_dir(path).unwrap(),
                    None => std::fs::write(path, b"public").unwrap(),
                }
                names.borrow_mut()[*name].put();
            }
            let answer = event.flushes.get(count.get()).copied().unwrap_or_default();
            count.set(count.get() + 1);
            let another = match answer {
                Flush::RefusedToAnother => Some(folder),
                Flush::RefusedElsewhere => Some(&elsewhere),
                Flush::Taken | Flush::Refused => None,
            };
            if let Some(folder) = another {
                asks.set(true);
                REFUSES_AFTER.set(Some(0));
                assert!(super::super::removal::flushed_from(folder).is_err());
                asks.set(false);
            }
            REFUSES_AFTER.set((answer == Flush::Refused).then_some(0));
            let asked = numbers(folder);
            refused.set(refused.get() || answer != Flush::Taken);
            if closed.get() == Some(false) && (answer != Flush::Taken || asked == place) {
                closed.set((answer != Flush::Taken).then_some(true));
            }
            // Read through the folders held, whatever the modes say. The private one may be gone.
            let set = |bits| std::fs::set_permissions(&modes.0, PermissionsExt::from_mode(bits));
            let _ = set(0o700);
            for name in [F, S, C] {
                let in_place = name == C || kind.beside;
                // One refused may be of any folder of the volume, and one taken is of its own.
                let of_it = asked == if in_place { place } else { holder };
                if !of_it && answer == Flush::Taken || name == C && kind.beside {
                    continue;
                }
                let own = match name {
                    F if !kind.beside => c"saved",
                    S => c"second",
                    _ => c".staging",
                };
                let found = identity_at(shows[usize::from(in_place)].dir(), own);
                if found.is_err_and(|error| error.kind() == io::ErrorKind::NotFound) {
                    let known = &mut names.borrow_mut()[name];
                    known.dirty |= known.seen;
                    known.seen = false;
                    if answer == Flush::Taken && known.dirty {
                        *known = Name {
                            doubted: known.doubted,
                            ..Name::default()
                        };
                    } else if answer != Flush::Taken && known.drive {
                        known.dirty = false;
                        known.unsure = true;
                    }
                }
            }
            let _ = set(modes.1);
        })));
    }

    /// One cleanup under `event`: whether it says that all is gone, and what is wrong with that.
    fn step(&mut self, event: Event) -> (bool, Option<String>) {
        if !event.open && self.open.take().is_some() {
            // As the file system does once the last one closes it.
            if std::fs::remove_file(self.kept()).is_ok() && self.kind.beside {
                self.closed.set(Some(false));
                self.closed_late = self.refused.get();
            }
        }
        for name in [C, F, S] {
            if event.back[name] {
                self.put(name);
            }
        }
        if event.open && is_there(self.path(F)) {
            self.open = Some(File::open(self.path(F)).unwrap());
        }
        if event.theirs {
            self.theirs = !self.theirs;
            let theirs = self.private.join("theirs");
            if self.theirs {
                std::fs::write(theirs, b"theirs").unwrap();
            } else {
                std::fs::remove_file(theirs).unwrap();
            }
        }
        if let Some(name) = event.goes {
            let path = self.path(name);
            if path.is_dir() {
                std::fs::remove_dir(path).unwrap();
            } else if event.open && name == F {
                let _ = std::fs::remove_file(self.kept());
                std::fs::rename(path, self.kept()).unwrap();
                self.unlisted = true;
            } else {
                std::fs::remove_file(path).unwrap();
            }
            let known = &mut self.names.borrow_mut()[name];
            known.doubted = self.refused.get();
            (known.seen, known.dirty) = (false, true);
        }
        let before = *self.names.borrow();
        // What the cleanup may not remove, and what it cannot reach.
        let stays = self.theirs || !self.is_held() && (before[F].seen || before[S].seen);
        let (own, bits) = match event.modes {
            Modes::Plain => (&self.place, 0o700),
            Modes::NoLook => (&self.private, 0o400),
            Modes::NoRemoval => (&self.private, 0o500),
            Modes::Kept => (&self.place, 0o500),
            Modes::PlaceNoLook => (&self.place, 0o400),
            Modes::PlaceNoList => (&self.place, 0o300),
        };
        mode(own, bits);
        self.unlisted |= event.open && before[F].seen;
        self.answer_flushes(event, (own.clone(), bits));
        MOUNT.set(Mount {
            keeps_open: event.open,
            ..VOLUME
        });
        let answer = self.record.remove();
        MOUNT.set(VOLUME);
        BEFORE_FLUSH.set(None);
        REFUSES_AFTER.set(None);
        // The private folder may be gone.
        let _ = std::fs::set_permissions(own, std::fs::Permissions::from_mode(0o700));
        let lists = ![Modes::PlaceNoList, Modes::PlaceNoLook].contains(&event.modes);
        self.unlisted &= !(lists && is_there(self.kept()));
        let looks = match event.modes {
            Modes::NoLook => false,
            Modes::PlaceNoLook => !self.kind.beside,
            _ => true,
        };
        self.unasked |= event.modes == Modes::NoLook && !is_there(&self.private);
        for name in [F, S, C] {
            if name == C && self.kind.beside {
                continue;
            }
            self.names.borrow_mut()[name].unnoticed &= !(before[name].seen && looks);
            let there = std::fs::symlink_metadata(self.path(name)).is_ok();
            let known = &mut self.names.borrow_mut()[name];
            assert!(there || !known.seen || known.drive);
            known.dirty |= known.seen && !there;
            known.seen = there;
        }
        let holds = self.names.borrow().map(|name| name.drive);
        let answers = Event {
            back: event.back,
            goes: event.goes,
            theirs: event.theirs,
            ..Event::default()
        };
        let doubted = |name: &Name| (name.unsure || name.doubted) && !name.seen;
        let closed = self.closed.get();
        let doubt = before.iter().any(doubted)
            || self.unasked && self.refused.get()
            || closed == Some(true)
            || self.closed_late;
        // No drive is asked through a folder that this user may not list: one that never refused
        // anything is taken at its word, for what lay right in there.
        let unasked = event.modes == Modes::PlaceNoList
            && !self.refused.get()
            && (self.kind.beside || holds == [false, false, true]);
        let wrong = match &answer {
            Ok(()) if holds != [false; 3] && !unasked => {
                Some(format!("forgotten, the drive holds {holds:?}"))
            }
            Ok(()) if self.theirs => Some("forgotten beside what someone put there".to_owned()),
            Ok(()) if (is_there(self.kept()) || closed.is_some()) && !self.unlisted => {
                Some("forgotten under another name".to_owned())
            }
            Err(error) if event == answers && !doubt && !stays => {
                Some(format!("named with nothing in doubt: {error}"))
            }
            _ => None,
        };
        (answer.is_ok(), wrong)
    }
}

/// All that can happen around one cleanup. With a second name what others do is left to the kinds
/// without one, as it does not turn on how many names there are: together that is ten times as much.
fn events(kind: Kind) -> Vec<Event> {
    use Flush::{Refused, RefusedElsewhere, RefusedToAnother, Taken};
    let modes = [
        Modes::NoLook,
        Modes::NoRemoval,
        Modes::Kept,
        Modes::PlaceNoLook,
        Modes::PlaceNoList,
    ];
    let mut all = Vec::new();
    for bits in 0..16_u32 {
        let bit = |at: u32| bits >> at & 1 == 1;
        let event = Event {
            back: [bit(0), bit(1), bit(2)],
            theirs: bit(3),
            ..Event::default()
        };
        let never = event.back[S] && !kind.second || event.back[F] && kind.made == Made::Never;
        if never || event.theirs && kind.second {
            continue;
        }
        let refusals = [Refused, RefusedToAnother, RefusedElsewhere];
        let refusals = refusals.into_iter().flat_map(|refusal| {
            [
                [refusal, Taken, Taken],
                [Taken, refusal, Taken],
                [Taken, Taken, refusal],
            ]
        });
        let flushes = [[Taken; 3], [Refused; 3]].into_iter().chain(refusals);
        for flushes in flushes {
            let others = [RefusedToAnother, RefusedElsewhere];
            if kind.second && others.iter().any(|other| flushes.contains(other)) {
                continue;
            }
            all.push(Event { flushes, ..event });
            for modes in modes {
                all.push(Event {
                    flushes,
                    modes,
                    ..event
                });
            }
            for goes in [Some(F), Some(S), Some(C)] {
                all.push(Event {
                    flushes,
                    goes,
                    ..event
                });
            }
            if kind.kept {
                for goes in [None, Some(F)] {
                    all.push(Event {
                        flushes,
                        goes,
                        open: true,
                        ..event
                    });
                }
                all.extend(modes.map(|modes| Event {
                    flushes,
                    modes,
                    open: true,
                    ..event
                }));
            }
            for name in [Some(F), kind.second.then_some(S)].into_iter().flatten() {
                if kind.within {
                    all.push(Event {
                        flushes,
                        within: Some(name),
                        ..event
                    });
                }
            }
        }
    }
    all
}

/// Searches every state reached from the start by any events, each once, and tells the shortest
/// way to the first answer that is wrong.
#[expect(
    clippy::print_stdout,
    reason = "how far a search went; libtest shows it with a failure or where asked"
)]
fn search(name: &str, kind: Kind) {
    if !crate::os::modes_refuse(&format!("every state of a cleanup: {name}")) {
        return;
    }
    MOUNT.set(VOLUME);
    let root = crate::fixture_root(&format!("states-{name}"));
    let events = events(kind);
    let mut seen = BTreeSet::new();
    let mut open = VecDeque::from([Vec::<Event>::new()]);
    let (mut count, mut cleanups) = (0, 0);
    while let Some(way) = open.pop_front() {
        let begun = |count: usize| {
            let own = root.join(count.to_string());
            let mut world = World::new(&own, kind);
            for event in &way {
                world.step(*event);
            }
            (own, world)
        };
        let mut next = None;
        for event in &events {
            let (own, mut world) = next.take().unwrap_or_else(|| {
                count += 1;
                begun(count)
            });
            if !world.can(*event) {
                next = Some((own, world));
                continue;
            }
            cleanups += 1;
            let (gone, wrong) = world.step(*event);
            let on = [way.as_slice(), &[*event]].concat();
            assert_eq!(wrong, None, "after {on:#?}");
            if !gone && seen.insert(world.key()) {
                open.push_back(on);
            }
            std::fs::remove_dir_all(&own).unwrap();
        }
        if let Some((own, _)) = next {
            std::fs::remove_dir_all(own).unwrap();
        }
    }
    println!("{name}: {} states, {cleanups} cleanups", seen.len());
    assert!(!seen.is_empty() && cleanups > seen.len());
    MOUNT.set(Mount::default());
    std::fs::remove_dir_all(&root).unwrap();
}

macro_rules! searches {
    ($($(#[$told:meta])* $name:ident: {$($field:ident: $is:expr),*};)*) => {
        $($(#[$told])* #[test] fn $name() {
            search(stringify!($name), Kind { $($field: $is,)* ..PLAIN });
        })*
    };
}

searches! {
    /// A file that its name alone tells, also shown again between a look and the flush.
    a_file_by_its_name: {within: true};
    a_file_by_its_number: {numbered: true, within: true};
    a_file_with_a_second_name: {second: true, within: true};
    a_file_with_a_second_name_by_number: {second: true, numbered: true};
    a_folder_by_its_name: {folder: true};
    a_folder_with_a_second_name: {folder: true, second: true};
    a_file_beside_the_name: {beside: true, within: true};
    a_file_beside_the_name_by_number: {beside: true, numbered: true};
    /// The file system gives what is removed another name while someone has it open.
    a_file_kept_in_its_folder: {kept: true};
    a_file_kept_beside_the_name: {beside: true, kept: true};
    a_file_kept_beside_the_name_by_number: {beside: true, numbered: true, kept: true};
    /// The volume refuses the name, in the step that was to make the file and in each look.
    a_file_that_was_never_made: {made: Made::Never};
    /// The step that made the file said that it failed.
    a_file_that_was_made_untold: {made: Made::Untold, within: true};
}
