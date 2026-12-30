//! AUD-098: every state that the cleanup of one staged copy can get into, found by a search over
//! all answers of the system, against a model of what the drive holds.
use super::super::mount::{BEFORE_FLUSH, REFUSES_AFTER};
use super::*;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;

/// The names: the copy, its second name, the private folder.
const F: usize = 0;
const S: usize = 1;
const C: usize = 2;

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
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Modes {
    #[default]
    Plain,
    /// The private folder lists, and refuses each look in it.
    NoLook,
    /// It refuses a removal from it.
    NoRemoval,
    /// The place refuses the removal of the private folder.
    Kept,
    /// The place refuses each look in it.
    PlaceNoLook,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Event {
    back: [bool; 3],
    /// Someone else's file is put in the private folder.
    theirs: bool,
    refuses: [bool; 3],
    modes: Modes,
    /// The name that is shown again within the call, after its looks and before the first flush.
    meanwhile: Option<usize>,
}

#[derive(Clone, Copy, Debug)]
struct Kind {
    second: bool,
    numbered: bool,
    folder: bool,
    beside: bool,
    never_made: bool,
    /// Names can be shown again within a call too.
    meanwhile: bool,
}

struct World {
    place: PathBuf,
    private: PathBuf,
    keep: PathBuf,
    names: Rc<RefCell<[Name; 3]>>,
    theirs: bool,
    record: Left,
    kind: Kind,
}

fn mode(path: &Path, bits: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
}

impl World {
    fn new(root: &Path, kind: Kind) -> Self {
        let place = root.join("place");
        let keep = root.join("keep");
        std::fs::create_dir_all(&place).unwrap();
        std::fs::create_dir_all(&keep).unwrap();
        mode(&place, 0o700);
        let allowed = Allowed {
            beside: kind.beside,
            ..Allowed::default()
        };
        let (held, name) = Place::of(&place.join("saved"), allowed).unwrap();
        let staged = if kind.never_made {
            let made = held.stage(OsStr::new(".staging"), &name, |_, _| Ok(((), None)));
            made.unwrap().1
        } else if kind.folder {
            held.new_folder(OsStr::new(".staging"), &name).unwrap()
        } else {
            held.new_file(OsStr::new(".staging"), &name).unwrap().1
        };
        let private = place.join(".staging");
        if kind.numbered && !kind.never_made {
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
        if kind.never_made {
            record.name = None;
        }
        let there = |there| Name {
            seen: there,
            drive: there,
            dirty: false,
            unsure: false,
        };
        Self {
            names: Rc::new(RefCell::new([
                there(!kind.never_made),
                there(kind.second),
                there(!kind.beside),
            ])),
            place,
            private,
            keep,
            theirs: false,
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

    /// What the system shows now; a name that went waits for a flush.
    fn look(&self) {
        let mut names = self.names.borrow_mut();
        for name in [F, S, C] {
            if name == C && self.kind.beside {
                continue;
            }
            let there = std::fs::symlink_metadata(self.path(name)).is_ok();
            assert!(there || !names[name].seen || names[name].drive);
            if names[name].seen && !there {
                names[name].dirty = true;
            }
            names[name].seen = there;
        }
    }

    /// Whether the private folder is the one that the record holds.
    fn held(&self) -> bool {
        let there = std::fs::metadata(&self.private)
            .map(|found| identity_of(&found))
            .ok();
        self.kind.beside
            || there
                == Some(identity_of(
                    &self.record.holder.as_file().metadata().unwrap(),
                ))
    }

    fn key(&self) -> ([Name; 3], [bool; 6]) {
        let refused = [&self.record.holder, &self.record.place].map(|folder| folder.is_refused());
        let own = [self.record.first_gone.get(), self.record.second_gone.get()];
        (
            *self.names.borrow(),
            [
                refused[0],
                refused[1],
                own[0],
                own[1],
                self.held(),
                self.theirs,
            ],
        )
    }

    fn put(&mut self, name: usize) {
        let path = self.path(name);
        if name == C {
            std::fs::create_dir(&path).unwrap();
        } else if self.kind.numbered {
            std::fs::hard_link(self.keep.join(name.to_string()), &path).unwrap();
        } else if name == F && self.kind.folder {
            std::fs::create_dir(&path).unwrap();
        } else {
            std::fs::write(&path, b"public").unwrap();
        }
        self.names.borrow_mut()[name] = Name {
            seen: true,
            drive: true,
            ..Name::default()
        };
    }

    /// Whether `event` can happen now.
    fn can(&self, event: Event) -> bool {
        let names = self.names.borrow();
        let private = names[C].seen || event.back[C] || self.kind.beside;
        let absent = |name: usize| !names[name].seen;
        // Into another folder made at that name only what the drive holds comes back.
        let may = |name: usize| absent(name) && (self.held() || names[name].drive);
        (!event.back[F] || may(F) && private && !self.kind.never_made && !(self.kind.folder && self.kind.numbered))
            && (!event.back[S] || may(S) && private && self.kind.second)
            // Only by its name, as no folder gets its number again.
            && (!event.back[C] || absent(C) && !self.kind.numbered && !self.kind.beside)
            && (!event.theirs || private && !self.theirs && !self.kind.beside)
            // What the drive holds of the private folder comes back with it.
            && (!event.back[C] || [F, S].iter().all(|name| event.back[*name] == names[*name].drive))
            && (private && !self.kind.beside || !matches!(event.modes, Modes::NoLook | Modes::NoRemoval))
            && event.meanwhile.is_none_or(|name| may(name) && !event.back[name] && self.held() && private)
    }

    /// One cleanup under `event`: the answer, and what is wrong with it.
    fn step(&mut self, event: Event) -> (io::Result<bool>, Vec<String>) {
        for name in [C, F, S] {
            if event.back[name] {
                self.put(name);
            }
        }
        if event.theirs {
            std::fs::write(self.private.join("theirs"), b"theirs").unwrap();
            self.theirs = true;
        }
        let before = *self.names.borrow();
        let (own, bits) = match event.modes {
            Modes::Plain => (None, 0),
            Modes::NoLook => (Some(&self.private), 0o400),
            Modes::NoRemoval => (Some(&self.private), 0o500),
            Modes::Kept => (Some(&self.place), 0o500),
            Modes::PlaceNoLook => (Some(&self.place), 0o400),
        };
        if let Some(own) = own {
            mode(own, bits);
        }
        let holder = numbers(self.record.holder.as_file());
        let place = numbers(self.record.place.as_file());
        let flushes = Rc::new(RefCell::new(0));
        // The names as the flush meets them: read through the descriptors, whatever the modes say.
        let (names, count) = (Rc::clone(&self.names), Rc::clone(&flushes));
        let kind = self.kind;
        let comes = event.meanwhile.map(|name| {
            let from = kind.numbered.then(|| self.keep.join(name.to_string()));
            (name, self.path(name), from)
        });
        let shows = [self.record.holder.clone(), self.record.place.clone()];
        BEFORE_FLUSH.set(Some(Box::new(move |folder| {
            if *count.borrow() == 0
                && let Some((name, path, from)) = &comes
            {
                match from {
                    Some(from) => std::fs::hard_link(from, path).unwrap(),
                    None if *name == F && kind.folder => std::fs::create_dir(path).unwrap(),
                    None => std::fs::write(path, b"public").unwrap(),
                }
                names.borrow_mut()[*name] = Name {
                    seen: true,
                    drive: true,
                    ..Name::default()
                };
            }
            let refuses = event.refuses.get(*count.borrow()).copied().unwrap_or(false);
            *count.borrow_mut() += 1;
            REFUSES_AFTER.set(refuses.then_some(0));
            let asked = numbers(folder);
            let mut names = names.borrow_mut();
            for name in [F, S, C] {
                let of = if name == C || kind.beside {
                    &place
                } else {
                    &holder
                };
                if asked != *of || name == C && kind.beside {
                    continue;
                }
                let (dir, own) = match name {
                    F if kind.beside => (&shows[1], c".staging"),
                    F => (&shows[0], c"saved"),
                    S => (&shows[0], c"second"),
                    _ => (&shows[1], c".staging"),
                };
                if let Err(error) = identity_at(dir.dir(), own)
                    && error.kind() == io::ErrorKind::NotFound
                {
                    let known = &mut names[name];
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
        let answer = self.record.remove();
        BEFORE_FLUSH.set(None);
        REFUSES_AFTER.set(None);
        if let Some(own) = own {
            // The private folder may be gone.
            let _ = std::fs::set_permissions(own, std::fs::Permissions::from_mode(0o700));
        }
        self.look();
        let mut wrong = Vec::new();
        let names = *self.names.borrow();
        let after = [F, S, C].map(|name| names[name].drive);
        let clean =
            event.refuses == [false; 3] && event.modes == Modes::Plain && event.meanwhile.is_none();
        match &answer {
            Ok(true) if after != [false; 3] => {
                wrong.push(format!("forgotten, and the drive holds {after:?}"));
            }
            Ok(false) if !self.theirs => {
                wrong.push("named once, and nothing of others there".into())
            }
            Ok(false) if after[F] || after[S] => {
                wrong.push(format!("named once, and the drive holds {after:?}"));
            }
            // Every name that is not seen was confirmed: nothing to wait for.
            Err(error) if clean && !before.iter().any(|name| name.unsure && !name.seen) => {
                wrong.push(format!("named with nothing in doubt: {error}"));
            }
            _ => {}
        }
        (answer, wrong)
    }
}

fn numbers(folder: &File) -> Identity {
    identity_of(&folder.metadata().unwrap())
}

fn events(kind: Kind) -> Vec<Event> {
    let mut all = Vec::new();
    let modes = [
        Modes::Plain,
        Modes::NoLook,
        Modes::NoRemoval,
        Modes::Kept,
        Modes::PlaceNoLook,
    ];
    for bits in 0..128_u32 {
        let bit = |at: u32| bits >> at & 1 == 1;
        for modes in modes {
            all.push(Event {
                back: [bit(0), bit(1), bit(2)],
                refuses: [bit(3), bit(4), bit(5)],
                theirs: bit(6),
                modes,
                meanwhile: None,
            });
        }
    }
    if kind.meanwhile {
        let still: Vec<_> = all
            .iter()
            .filter(|event| event.modes == Modes::Plain)
            .copied()
            .collect();
        for name in [Some(F), kind.second.then_some(S)].into_iter().flatten() {
            all.extend(still.iter().map(|event| Event {
                meanwhile: Some(name),
                ..*event
            }));
        }
    }
    all.retain(|event| (kind.second || !event.back[S]) && (!kind.never_made || !event.back[F]));
    all
}

/// Searches every state reached from the start by any events, each once: how many states and
/// cleanups, and what went wrong with the shortest way there.
fn search(kind: Kind, root: &Path) -> (usize, usize, BTreeMap<String, Vec<Event>>) {
    let events = events(kind);
    let (mut seen, mut wrong) = (BTreeSet::new(), BTreeMap::new());
    let mut open = VecDeque::from([Vec::<Event>::new()]);
    let (mut count, mut answers) = (0, 0);
    while let Some(way) = open.pop_front() {
        for event in &events {
            count += 1;
            let own = root.join(count.to_string());
            let mut world = World::new(&own, kind);
            for event in &way {
                let _ = world.step(*event);
            }
            if world.can(*event) {
                answers += 1;
                let (answer, said) = world.step(*event);
                let on = [way.as_slice(), &[*event]].concat();
                for said in said {
                    wrong.entry(said).or_insert_with(|| on.clone());
                }
                if answer.is_err() && seen.insert(world.key()) {
                    open.push_back(on);
                }
            }
            std::fs::remove_dir_all(&own).unwrap();
        }
    }
    (seen.len(), answers, wrong)
}

fn check(name: &str, kind: Kind) {
    let root = crate::fixture_root(&format!("model-{name}"));
    let (states, cleanups, wrong) = search(kind, &root);
    println!(
        "{name}: {states} states, {cleanups} cleanups, {} kinds of fault",
        wrong.len()
    );
    for (said, way) in &wrong {
        println!("  {said}\n    after {way:#?}");
    }
    assert!(states > 0 && cleanups > states);
    assert!(wrong.is_empty());
    std::fs::remove_dir_all(&root).unwrap();
}

macro_rules! kinds {
    ($meanwhile:literal; $($name:ident: $second:literal $numbered:literal $folder:literal $beside:literal $never:literal;)*) => {
        $(#[test] fn $name() {
            super::check(stringify!($name), super::Kind {
                second: $second, numbered: $numbered, folder: $folder, beside: $beside, never_made: $never,
                meanwhile: $meanwhile,
            });
        })*
    };
}

/// Names come back between two calls alone.
mod between {
    kinds! { false;
        file_by_name: false false false false false;
        file_by_number: false true false false false;
        file_and_second_by_name: true false false false false;
        file_and_second_by_number: true true false false false;
        folder_by_name: false false true false false;
        folder_and_second_by_name: true false true false false;
        file_beside_by_name: false false false true false;
        file_beside_by_number: false true false true false;
        never_made_by_name: false false false false true;
    }
}

/// Or within a call too, once its looks found nothing at the name.
mod meanwhile {
    kinds! { true;
        file_by_name_within: false false false false false;
        file_by_number_within: false true false false false;
        file_and_second_by_name_within: true false false false false;
        file_beside_by_name_within: false false false true false;
    }
}
