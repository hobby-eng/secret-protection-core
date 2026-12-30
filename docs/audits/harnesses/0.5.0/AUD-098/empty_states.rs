//! AUD-098: every state that the records of empty leftovers can get into, by a search over the
//! answers of the system, against a model of what the drive holds. The drive is mounted at a path:
//! it stays, goes, comes back as a new mount, or another one takes its place.
use super::*;
use crate::os::REFUSES_AFTER;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::rc::Rc;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Name {
    /// The newest mount shows it.
    seen: bool,
    drive: bool,
    dirty: bool,
    unsure: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum There {
    #[default]
    Drive,
    /// The drive comes back as a new mount before the call.
    Anew,
    Other,
    Nothing,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Event {
    there: There,
    back: [bool; 2],
    refuses: [bool; 3],
    bits: u32,
}

struct World {
    root: PathBuf,
    /// The newest mount of the drive, wherever it lies, and how many there were.
    drive: PathBuf,
    mounts: usize,
    names: Rc<RefCell<[Name; 2]>>,
    records: [Option<Empty>; 2],
    folder: bool,
}

const NAMES: [&str; 2] = [".staging-1", ".staging-2"];

impl World {
    fn new(root: &Path, folder: bool, two: bool) -> Self {
        fs::create_dir_all(root.join("other")).unwrap();
        let drive = root.join("drive-1");
        fs::create_dir(&drive).unwrap();
        let mut world = Self {
            root: root.to_owned(),
            drive,
            mounts: 1,
            names: Rc::default(),
            records: [None, None],
            folder,
        };
        for name in 0..1 + usize::from(two) {
            world.put(name);
        }
        world.mount(There::Drive);
        for name in 0..1 + usize::from(two) {
            let path = world.at().join(NAMES[name]);
            let made_in = Parent::at(world.at().as_path()).unwrap();
            world.records[name] = Some(Empty {
                path,
                folder,
                made_in,
            });
        }
        world
    }

    fn at(&self) -> PathBuf {
        self.root.join("mount")
    }

    fn put(&mut self, name: usize) {
        let path = self.drive.join(NAMES[name]);
        if self.folder {
            fs::create_dir(&path).unwrap();
        } else {
            fs::write(&path, b"").unwrap();
        }
        self.names.borrow_mut()[name] = Name {
            seen: true,
            drive: true,
            ..Name::default()
        };
    }

    /// Has the path lead to what `there` says: a link, so that the drive's folder stays itself.
    fn mount(&mut self, there: There) {
        let _ = fs::remove_file(self.at());
        if there == There::Anew {
            self.mounts += 1;
            self.drive = self.root.join(format!("drive-{}", self.mounts));
            fs::create_dir(&self.drive).unwrap();
            for name in 0..2 {
                let known = self.names.borrow()[name];
                self.names.borrow_mut()[name] = Name {
                    seen: false,
                    dirty: false,
                    unsure: known.drive,
                    ..known
                };
                if known.drive {
                    self.put(name);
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

    fn key(&self) -> ([Name; 2], [Option<(bool, bool)>; 2]) {
        let newest = Parent::at(&self.drive).unwrap();
        let told = |empty: &Empty| {
            (
                empty.made_in.is(&newest),
                crate::os::knows_a_refusal(&empty.made_in),
            )
        };
        (
            *self.names.borrow(),
            self.records
                .each_ref()
                .map(|record| record.as_ref().map(told)),
        )
    }

    fn can(&self, event: Event) -> bool {
        let names = self.names.borrow();
        (0..2).all(|name| {
            !event.back[name]
                || self.records[name].is_some()
                    && !names[name].seen
                    && names[name].drive
                    && event.there == There::Drive
        }) && (event.bits == 0 || event.there != There::Nothing)
            && (event.there != There::Anew || self.mounts < 9)
    }

    fn step(&mut self, event: Event) -> Vec<String> {
        self.mount(event.there);
        for name in 0..2 {
            if event.back[name] {
                self.put(name);
            }
        }
        let shown = fs::canonicalize(self.at()).ok();
        let mode = |bits| {
            if let Some(shown) = &shown {
                fs::set_permissions(shown, fs::Permissions::from_mode(bits)).unwrap();
            }
        };
        let before = *self.names.borrow();
        let held = Parent::at(&self.drive).unwrap();
        mode(if event.bits == 0 { 0o700 } else { event.bits });
        let count = Rc::new(RefCell::new(0));
        let newest = fs::metadata(&self.drive).unwrap();
        let names = Rc::clone(&self.names);
        crate::os::before_each_flush(Some(Box::new(move |folder| {
            let refuses = event.refuses.get(*count.borrow()).copied().unwrap_or(false);
            *count.borrow_mut() += 1;
            REFUSES_AFTER.set(refuses.then_some(0));
            let asked = folder.metadata().unwrap();
            if (asked.dev(), asked.ino()) != (newest.dev(), newest.ino()) {
                return;
            }
            for (name, known) in names.borrow_mut().iter_mut().enumerate() {
                if held.holds(Path::new(NAMES[name])) == Some(false) {
                    if known.seen {
                        *known = Name {
                            seen: false,
                            dirty: true,
                            ..*known
                        };
                    }
                    match refuses {
                        true if known.drive => {
                            *known = Name {
                                dirty: false,
                                unsure: true,
                                ..*known
                            }
                        }
                        false if known.dirty => *known = Name::default(),
                        _ => {}
                    }
                }
            }
        })));
        let noted: Vec<Empty> = self.records.iter_mut().filter_map(Option::take).collect();
        let asked: Vec<PathBuf> = noted.iter().map(|empty| empty.path.clone()).collect();
        let (left, again) = remove_noted(noted);
        crate::os::before_each_flush(None);
        REFUSES_AFTER.set(None);
        mode(0o700);
        for empty in again {
            let name = NAMES
                .iter()
                .position(|name| empty.path.ends_with(name))
                .unwrap();
            self.records[name] = Some(empty);
        }
        for name in 0..2 {
            let there = fs::symlink_metadata(self.drive.join(NAMES[name])).is_ok();
            let known = &mut self.names.borrow_mut()[name];
            known.dirty |= known.seen && !there;
            known.seen = there;
        }
        let names = *self.names.borrow();
        let clean = event.refuses == [false; 3]
            && event.bits == 0
            && matches!(event.there, There::Drive | There::Anew);
        let mut wrong = Vec::new();
        for path in asked {
            let name = NAMES.iter().position(|name| path.ends_with(name)).unwrap();
            let (named, kept) = (left.contains(&path), self.records[name].is_some());
            // A folder that this user may not list says nothing of its drive (TECHNICAL.md).
            if !named && names[name].drive && event.bits != 0o300 {
                wrong.push("forgotten, and the drive holds it".to_owned());
            }
            if named && !kept {
                wrong.push("named once, and nothing of others there".to_owned());
            }
            if named && clean && !(before[name].unsure && !before[name].seen) {
                wrong.push("named with nothing in doubt".to_owned());
            }
            if !named && kept {
                wrong.push("kept and not named".to_owned());
            }
        }
        wrong
    }
}

fn search(root: &Path, folder: bool, two: bool) -> (usize, usize, BTreeMap<String, Vec<Event>>) {
    let mut events = Vec::new();
    for there in [There::Drive, There::Anew, There::Other, There::Nothing] {
        for bits in 0..32_u32 {
            for mode in [0, 0o400, 0o500, 0o300] {
                let bit = |at: u32| bits >> at & 1 == 1;
                events.push(Event {
                    there,
                    back: [bit(0), bit(1)],
                    refuses: [bit(2), bit(3), bit(4)],
                    bits: mode,
                });
            }
        }
    }
    let (mut seen, mut wrong) = (BTreeSet::new(), BTreeMap::new());
    let mut open = VecDeque::from([Vec::<Event>::new()]);
    let (mut count, mut cleanups) = (0, 0);
    while let Some(way) = open.pop_front() {
        for event in &events {
            count += 1;
            let own = root.join(count.to_string());
            let mut world = World::new(&own, folder, two);
            for event in &way {
                world.step(*event);
            }
            if world.can(*event) {
                cleanups += 1;
                let said = world.step(*event);
                let on = [way.as_slice(), &[*event]].concat();
                for said in said {
                    wrong.entry(said).or_insert_with(|| on.clone());
                }
                if world.records.iter().any(Option::is_some) && seen.insert(world.key()) {
                    open.push_back(on);
                }
            }
            fs::remove_dir_all(&own).unwrap();
        }
    }
    (seen.len(), cleanups, wrong)
}

fn check(name: &str, folder: bool, two: bool) {
    let root = crate::fixture_root(&format!("model-{name}"));
    let (states, cleanups, wrong) = search(&root, folder, two);
    println!(
        "{name}: {states} states, {cleanups} cleanups, {} kinds of fault",
        wrong.len()
    );
    for (said, way) in &wrong {
        println!("  {said}");
        for event in way {
            println!("    after {event:?}");
        }
    }
    assert!(states > 0 && cleanups > states);
    assert!(wrong.is_empty());
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn an_empty_file() {
    check("empty-file", false, false);
}
#[test]
fn an_empty_folder() {
    check("empty-folder", true, false);
}
#[test]
fn two_empty_files() {
    check("two-empty-files", false, true);
}
#[test]
fn two_empty_folders() {
    check("two-empty-folders", true, true);
}
