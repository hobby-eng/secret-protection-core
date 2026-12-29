//! Every state that the records of empty files and folders left can get into, as [`super`]'s
//! `remove_noted` tries them again: a search over the answers of the system, against a model of
//! what the drive holds. The drive shows at a path, and stays there, goes, comes back as a new
//! mount, or gives its place to another one.
use super::*;
use crate::os::{BEFORE_FLUSH, MOUNT, Mount, REFUSES_AFTER, as_a_drive, no_drives};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::rc::Rc;

/// What is known of one name, to the model alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Name {
    /// The newest mount shows it.
    seen: bool,
    /// The drive holds it.
    drive: bool,
    /// Its removal waits for a flush.
    dirty: bool,
    /// The drive refused a flush, before or after someone removed it: nothing found there tells
    /// what the drive holds, until it is found again.
    doubted: bool,
    /// Someone filled it.
    filled: bool,
}

const THERE: Name = Name {
    seen: true,
    drive: true,
    dirty: false,
    doubted: false,
    filled: false,
};

/// What the path of the drive leads to during a cleanup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum There {
    #[default]
    Drive,
    /// The drive, put back as a new mount before it.
    Anew,
    Other,
    Nothing,
}

/// How the drive answers one flush.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Flush {
    #[default]
    Taken,
    Refused,
    /// It refuses one that another holder of the folder asks for right before, and takes this one.
    RefusedToAnother,
    /// The same, asked for another folder of the drive.
    RefusedElsewhere,
}

/// What happens before and during one cleanup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Event {
    there: There,
    /// The names shown again before it.
    back: [bool; 2],
    /// The name whose file or folder someone else removes before it.
    goes: Option<usize>,
    /// The name that someone fills before it, or empties again.
    fills: Option<usize>,
    flushes: [Flush; 3],
    /// The mode of the drive's folder during it, where not the usual one.
    mode: Option<u32>,
    /// The name that is shown again within it, right before its first flush.
    within: Option<usize>,
}

const NAMES: [&str; 2] = [".staging-1", ".staging-2"];

struct World {
    root: PathBuf,
    /// The newest mount of the drive, wherever it shows, and how many there were.
    drive: PathBuf,
    mounts: usize,
    names: Rc<RefCell<[Name; 2]>>,
    /// Whether a cleanup found the name on the newest mount: before, only the old one tells of it,
    /// which shows it for ever.
    found: [bool; 2],
    /// Whether the drive refused a flush since its newest mount.
    refused: Rc<Cell<bool>>,
    /// Whether an older mount went before it wrote what was removed there, which its next flush
    /// tells, once.
    lost: Rc<Cell<bool>>,
    records: [Option<Empty>; 2],
    folder: bool,
}

/// Another folder of the drive that shows at its newest mount.
const ELSEWHERE: &str = "elsewhere";

/// Makes the topmost folder `drive` of a new mount in `root`, with another folder of its own.
fn mounted(root: &Path, drive: &Path) {
    fs::create_dir(drive).unwrap();
    mode(drive, 0o700);
    let elsewhere = root.join(ELSEWHERE);
    let _ = fs::remove_dir(&elsewhere);
    fs::create_dir(&elsewhere).unwrap();
    as_a_drive(&[drive, &elsewhere]);
}

fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}

fn made(path: &Path, folder: bool) {
    if folder {
        fs::create_dir(path).unwrap();
    } else {
        fs::write(path, b"").unwrap();
    }
}

fn fill(path: &Path, folder: bool, filled: bool) {
    let within = path.join("theirs");
    match (folder, filled) {
        (true, true) => fs::write(within, b"theirs").unwrap(),
        (true, false) => fs::remove_file(within).unwrap(),
        (false, true) => fs::write(path, b"theirs").unwrap(),
        (false, false) => fs::write(path, b"").unwrap(),
    }
}

impl World {
    fn new(root: &Path, folder: bool, count: usize) -> Self {
        let drive = root.join("drive-1");
        let other = root.join("other");
        fs::create_dir_all(&other).unwrap();
        no_drives();
        as_a_drive(&[&other]);
        mounted(root, &drive);
        let mut world = Self {
            root: root.to_owned(),
            drive,
            mounts: 1,
            names: Rc::default(),
            found: [true; 2],
            refused: Rc::default(),
            lost: Rc::default(),
            records: [None, None],
            folder,
        };
        world.show(There::Drive);
        for name in 0..count {
            world.put(name);
            world.records[name] = Some(Empty {
                path: world.at().join(NAMES[name]),
                folder,
                made_in: Parent::at(&world.at()).unwrap(),
            });
        }
        world
    }

    fn at(&self) -> PathBuf {
        self.root.join("mount")
    }

    fn put(&self, name: usize) {
        let known = self.names.borrow()[name];
        let path = self.drive.join(NAMES[name]);
        made(&path, self.folder);
        if known.filled {
            fill(&path, self.folder, true);
        }
        self.names.borrow_mut()[name] = Name {
            filled: known.filled,
            ..THERE
        };
    }

    /// Has the path lead to what `there` says: a link, so that the drive's folder stays itself.
    fn show(&mut self, there: There) {
        let _ = fs::remove_file(self.at());
        if there == There::Anew {
            self.mounts += 1;
            self.refused.set(false);
            let waited = self.names.borrow().iter().any(|name| name.dirty);
            self.lost.set(self.lost.get() || waited);
            self.found = [false; 2];
            self.drive = self.root.join(format!("drive-{}", self.mounts));
            mounted(&self.root, &self.drive);
            for name in 0..2 {
                if self.names.borrow()[name].drive {
                    self.put(name);
                } else {
                    self.names.borrow_mut()[name] = Name::default();
                }
            }
        }
        let to = match there {
            There::Drive | There::Anew => self.drive.clone(),
            There::Other => self.root.join("other"),
            There::Nothing => return,
        };
        std::os::unix::fs::symlink(to, self.at()).unwrap();
    }

    /// What tells this state from others: all that a later answer can turn on.
    fn key(&self) -> ([Name; 2], [bool; 4], [Option<[bool; 3]>; 2]) {
        let newest = Parent::at(&self.drive).unwrap();
        let told = |empty: &Empty| {
            let Empty { path, made_in, .. } = empty;
            [
                made_in.is(&newest),
                made_in.has_refused(),
                made_in.holds(path) == Some(true),
            ]
        };
        let records = self.records.each_ref();
        let told = records.map(|record| record.as_ref().map(told));
        let [first, second] = self.found;
        (
            *self.names.borrow(),
            [first, second, self.refused.get(), self.lost.get()],
            told,
        )
    }

    /// Whether `event` can happen now.
    fn can(&self, event: Event) -> bool {
        let names = self.names.borrow();
        let shows = matches!(event.there, There::Drive | There::Anew);
        let absent = |name: usize| {
            self.records[name].is_some()
                && !names[name].seen
                && names[name].drive
                && event.there == There::Drive
        };
        let back = (0..2).all(|name| !event.back[name] || absent(name));
        let fills = event
            .fills
            .is_none_or(|name| names[name].seen && event.there == There::Drive);
        // What only waits to be written is not shown again: the drive refused nothing yet.
        let within = event
            .within
            .is_none_or(|name| absent(name) && !names[name].dirty && !event.back[name]);
        let goes = event.goes.is_none_or(|name| {
            names[name].seen && !names[name].filled && event.there == There::Drive
        });
        back && goes && fills && within && (event.mode.is_none() || shows)
    }

    /// Has each flush of the next cleanup answered as `event` says, and the model learn of it.
    fn answer_flushes(&self, event: Event) {
        let (names, refused) = (Rc::clone(&self.names), Rc::clone(&self.refused));
        let lost = Rc::clone(&self.lost);
        let newest = Parent::at(&self.drive).unwrap();
        let elsewhere = File::open(self.root.join(ELSEWHERE)).unwrap();
        let numbers = |folder: &fs::Metadata| (folder.dev(), folder.ino());
        let drive = numbers(&fs::metadata(&self.drive).unwrap());
        let within = event
            .within
            .map(|name| (name, self.drive.join(NAMES[name]), self.folder));
        let (count, asks) = (Cell::new(0), Cell::new(false));
        BEFORE_FLUSH.set(Some(Box::new(move |folder| {
            if asks.get() {
                return;
            }
            if count.get() == 0
                && let Some((name, path, folder)) = &within
            {
                made(path, *folder);
                names.borrow_mut()[*name] = THERE;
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
                assert!(crate::os::flushed_from(folder).is_err());
                asks.set(false);
            }
            REFUSES_AFTER.set((answer == Flush::Refused).then_some(0));
            let on_it = numbers(&folder.metadata().unwrap()) == drive;
            if !on_it && lost.take() {
                REFUSES_AFTER.set(Some(0));
            }
            if !on_it && answer != Flush::RefusedElsewhere {
                return;
            }
            refused.set(refused.get() || answer != Flush::Taken);
            for (name, known) in names.borrow_mut().iter_mut().enumerate() {
                if newest.holds(Path::new(NAMES[name])) == Some(false) {
                    known.dirty |= known.seen;
                    known.seen = false;
                    known.doubted |= answer != Flush::Taken;
                    if known.dirty {
                        // What the drive refused once it is not asked for again.
                        known.dirty = false;
                        known.drive = answer != Flush::Taken;
                    }
                }
            }
        })));
    }

    /// One cleanup under `event`: what is wrong with what it says.
    fn step(&mut self, event: Event) -> Vec<String> {
        self.show(event.there);
        for (name, back) in event.back.into_iter().enumerate() {
            if back {
                self.put(name);
            }
        }
        if let Some(name) = event.fills {
            let filled = &mut self.names.borrow_mut()[name].filled;
            *filled = !*filled;
            fill(&self.drive.join(NAMES[name]), self.folder, *filled);
        }
        if let Some(name) = event.goes {
            let path = self.drive.join(NAMES[name]);
            if self.folder {
                fs::remove_dir(path).unwrap();
            } else {
                fs::remove_file(path).unwrap();
            }
            let known = &mut self.names.borrow_mut()[name];
            known.doubted = self.refused.get();
            (known.seen, known.dirty) = (false, true);
        }
        let before = *self.names.borrow();
        self.answer_flushes(event);
        if let Some(bits) = event.mode {
            mode(&self.drive, bits);
        }
        let noted: Vec<Empty> = self.records.iter_mut().filter_map(Option::take).collect();
        let asked = Vec::from_iter(noted.iter().map(|empty| empty.path.clone()));
        let (left, again) = remove_noted(noted);
        BEFORE_FLUSH.set(None);
        REFUSES_AFTER.set(None);
        mode(&self.drive, 0o700);
        let name_of = |path: &Path| NAMES.iter().position(|name| path.ends_with(name)).unwrap();
        for empty in again {
            let name = name_of(&empty.path);
            self.records[name] = Some(empty);
        }
        for (name, at) in NAMES.iter().enumerate() {
            let there = fs::symlink_metadata(self.drive.join(at)).is_ok();
            let known = &mut self.names.borrow_mut()[name];
            known.dirty |= known.seen && !there;
            known.seen = there;
        }
        let names = *self.names.borrow();
        let shows = matches!(event.there, There::Drive | There::Anew);
        for (found, before) in self.found.iter_mut().zip(before) {
            *found |= before.seen && shows && event.mode != Some(0o400);
        }
        let quiet = event.flushes == [Flush::Taken; 3] && event.mode.is_none();
        let mut wrong = Vec::new();
        for path in asked {
            let name = name_of(&path);
            let (named, kept) = (left.contains(&path), self.records[name].is_some());
            // Through a folder that this user may not list no drive is asked: one that never refused
            // anything is taken at its word.
            let unasked = event.mode == Some(0o300) && !self.refused.get();
            if !named && names[name].drive && !unasked {
                wrong.push(format!("forgotten, and the drive holds {}", NAMES[name]));
            }
            if named != kept {
                wrong.push(format!("named: {named}, kept: {kept}"));
            }
            if before[name].filled && names[name].seen != before[name].seen {
                wrong.push("removed with what someone put there".to_owned());
            }
            let Name {
                seen,
                doubted,
                filled,
                ..
            } = before[name];
            let doubt = !seen && (doubted || !self.found[name]) || filled;
            if named && quiet && shows && event.within.is_none() && !doubt {
                wrong.push("named with nothing in doubt".to_owned());
            }
        }
        wrong
    }
}

/// All that can happen around one cleanup. With two names what others do is left to the searches
/// with one, as it does not turn on how many there are: together that is ten times as much.
fn events(count: usize) -> Vec<Event> {
    use Flush::{Refused, RefusedElsewhere, RefusedToAnother, Taken};
    let others = [RefusedToAnother, RefusedElsewhere];
    let refusals = [Refused, RefusedToAnother, RefusedElsewhere].map(|refusal| {
        [
            [refusal, Taken, Taken],
            [Taken, refusal, Taken],
            [Taken, Taken, refusal],
        ]
    });
    let flushes = [[Taken; 3], [Refused; 3]];
    let flushes = Vec::from_iter(flushes.into_iter().chain(refusals.concat()));
    let one = |name: usize| (name < count).then_some(name);
    let mut all = Vec::new();
    for there in [There::Drive, There::Anew, There::Other, There::Nothing] {
        for back in [[false; 2], [true, false], [false, true], [true; 2]] {
            for &flushes in &flushes {
                if count == 2 && others.iter().any(|other| flushes.contains(other)) {
                    continue;
                }
                let event = Event {
                    there,
                    back,
                    flushes,
                    ..Event::default()
                };
                all.push(event);
                all.extend([0o400, 0o500, 0o300].map(|bits| Event {
                    mode: Some(bits),
                    ..event
                }));
                for name in [0, 1].into_iter().filter_map(one) {
                    let (fills, goes, within) = (Some(name), Some(name), Some(name));
                    all.extend([Event { goes, ..event }, Event { within, ..event }]);
                    if count == 1 {
                        all.push(Event { fills, ..event });
                    }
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
fn search(name: &str, folder: bool, count: usize) {
    if !crate::os::modes_refuse(&format!("every state of what is tried again: {name}")) {
        return;
    }
    MOUNT.set(Mount {
        unflushed: true,
        ..Mount::default()
    });
    let root = crate::fixture_root(&format!("states-{name}"));
    let events = events(count);
    let mut seen = BTreeSet::new();
    let mut open = VecDeque::from([Vec::<Event>::new()]);
    let (mut worlds, mut cleanups) = (0, 0);
    while let Some(way) = open.pop_front() {
        let mut next = None;
        for &event in &events {
            let (own, mut world) = next.take().unwrap_or_else(|| {
                worlds += 1;
                let own = root.join(worlds.to_string());
                let mut world = World::new(&own, folder, count);
                for &event in &way {
                    world.step(event);
                }
                (own, world)
            });
            if !world.can(event) {
                next = Some((own, world));
                continue;
            }
            cleanups += 1;
            let wrong = world.step(event);
            let on = [way.as_slice(), &[event]].concat();
            assert_eq!(wrong, Vec::<String>::new(), "after {on:#?}");
            if world.records.iter().any(Option::is_some) && seen.insert(world.key()) {
                open.push_back(on);
            }
            fs::remove_dir_all(&own).unwrap();
        }
        if let Some((own, _)) = next {
            fs::remove_dir_all(own).unwrap();
        }
    }
    println!("{name}: {} states, {cleanups} cleanups", seen.len());
    assert!(!seen.is_empty() && cleanups > seen.len());
    MOUNT.set(Mount::default());
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn an_empty_file() {
    search("an-empty-file", false, 1);
}

#[test]
fn an_empty_folder() {
    search("an-empty-folder", true, 1);
}

#[test]
fn two_empty_files() {
    search("two-empty-files", false, 2);
}

#[test]
fn two_empty_folders() {
    search("two-empty-folders", true, 2);
}
