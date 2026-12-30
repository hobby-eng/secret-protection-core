//! Every short sequence of what others can do in the folder to what a save staged beside its name,
//! or what a writer made in a granted folder, against a model of what lies there: an answer that
//! nothing stays is right, a copy is named only while something of the save, or what was found at
//! its name, lies there, and nothing goes but what was at that name.
use super::*;
use crate::os::{
    FAILS_LOOK, REFUSES_AFTER, another_drive, flushed_from, no_numbers, renumber_where_asked,
};
use std::collections::BTreeSet;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

/// One thing that happens, to what is at the staged name where it says no other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// It is renamed in the folder.
    Rename,
    /// It gets a second name there.
    Link,
    /// Someone removes it.
    Remove,
    /// Something of someone else's comes to the name, empty or as long as the copy.
    PutEmpty,
    PutWords,
    /// The writer of a granted folder makes a file at the name again.
    Another,
    /// The copy, which lies under another name, is renamed once more, removed, or comes back.
    Again,
    Gone,
    Back,
    /// Someone makes a file elsewhere in the folder.
    Empty,
    Words,
    /// The drive refuses a flush to another save.
    Refused,
    /// The save fails, or a cleanup comes after that: with all it needs, where its first look
    /// fails, where it may remove nothing from the folder, and where it may not list it.
    Clean,
    Unseen,
    Unremovable,
    Unlisted,
}

use Step::*;

const STEPS: [Step; 16] = [
    Rename,
    Link,
    Remove,
    PutEmpty,
    PutWords,
    Another,
    Again,
    Gone,
    Back,
    Empty,
    Words,
    Refused,
    Clean,
    Unseen,
    Unremovable,
    Unlisted,
];

/// Those that end the save, or clean up after it.
const ENDS: [Step; 4] = [Clean, Unseen, Unremovable, Unlisted];

const WORDS: &[u8] = b"public words";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum What {
    File,
    Folder,
    Granted,
}

/// Whether something was seen where it may still lie on the drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    /// Not, or the drive took since that it went.
    No,
    Yes,
    /// The drive refused a flush since, which may have been of its removal: so until it is found
    /// again.
    Doubted,
}

impl Seen {
    /// The drive refuses a flush.
    fn refused(&mut self) {
        if *self == Self::Yes {
            *self = Self::Doubted;
        }
    }

    /// Nothing was there, and the drive took a flush.
    fn unfound(&mut self) {
        if *self == Self::Yes {
            *self = Self::No;
        }
    }
}

/// One file or folder that lies there, by its names.
#[derive(Debug)]
struct Thing {
    names: Vec<String>,
    /// Of the save, or found at its name by a cleanup where nothing but that name tells what the
    /// save made.
    counts: bool,
    /// An empty file of someone else's.
    empty: bool,
    /// Someone else's that got the number of what was there before.
    reused: bool,
    /// Under another name than the staged one, by a cleanup that listed the folder.
    elsewhere: Seen,
}

struct World {
    place: PathBuf,
    held: fs::File,
    what: What,
    name: String,
    things: Vec<Thing>,
    others: usize,
    /// The numbers of what the save made, and of what lay at its name.
    numbers: BTreeSet<u64>,
    /// The writer made a file at the name twice.
    again: bool,
    /// The last cleanup found something of the save under another name.
    told: bool,
    /// Whether something of the save was seen at its name: from when it was made.
    at_name: Seen,
    /// The drive refused a flush.
    refused: bool,
}

impl World {
    fn at(&self, name: &str) -> Option<usize> {
        let mut things = self.things.iter();
        things.position(|thing| thing.names.iter().any(|own| own == name))
    }

    /// The first thing of the save that has another name, and that name.
    fn elsewhere(&self) -> Option<(usize, String)> {
        let things = self.things.iter().enumerate().filter(|(_, it)| it.counts);
        let mut named = things.flat_map(|(at, it)| it.names.iter().map(move |name| (at, name)));
        let (at, name) = named.find(|(_, name)| **name != self.name)?;
        Some((at, name.clone()))
    }

    fn new_name(&mut self) -> String {
        self.others += 1;
        format!("other-{}", self.others)
    }

    /// The number that the volume gave what is at `name`.
    fn number(&self, name: &str) -> u64 {
        fs::symlink_metadata(self.place.join(name)).unwrap().ino()
    }

    /// Has the mount give what is at `name` the number of that name, where it does so.
    fn numbered(&self, name: &str) {
        let name = std::ffi::CString::new(name).unwrap();
        renumber_where_asked(self.held.as_raw_fd(), &name);
    }

    fn rename(&mut self, at: usize, from: &str, to: &str) {
        fs::rename(self.place.join(from), self.place.join(to)).unwrap();
        self.numbered(to);
        let names = &mut self.things[at].names;
        names.retain(|name| name != from);
        names.push(to.to_owned());
    }

    /// Knows of what the save made just now at its name.
    fn made(&mut self) {
        self.numbers.insert(self.number(&self.name));
        self.things.push(Thing {
            names: vec![self.name.clone()],
            counts: true,
            empty: false,
            reused: false,
            elsewhere: Seen::No,
        });
        self.at_name = Seen::Yes;
    }

    /// Puts something of someone else's at `name`.
    fn put(&mut self, name: &str, words: &[u8], folder: bool) {
        let path = self.place.join(name);
        if folder {
            fs::create_dir(path).unwrap();
        } else {
            fs::write(path, words).unwrap();
        }
        self.numbered(name);
        let reused = self.numbers.contains(&self.number(name));
        let names = vec![name.to_owned()];
        self.things.push(Thing {
            names,
            counts: false,
            empty: words.is_empty() && !folder,
            reused,
            elsewhere: Seen::No,
        });
    }

    fn remove(&mut self, name: &str) {
        let path = self.place.join(name);
        if path.is_dir() {
            fs::remove_dir_all(path).unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
        self.things
            .iter_mut()
            .for_each(|thing| thing.names.retain(|own| own != name));
    }

    /// Does `step`, one that is no cleanup; `false` where nothing is there for it.
    fn step(&mut self, step: Step, granted: Option<&crate::StagedFolder>) -> bool {
        let own = self.name.clone();
        let at = self.at(&own);
        match (step, at) {
            (Rename, Some(at)) => {
                let to = self.new_name();
                self.rename(at, &own, &to);
            }
            (Link, Some(at)) if self.what != What::Folder && !MOUNT.get().numbers_go => {
                let to = self.new_name();
                if MOUNT.get().renumbers {
                    return false;
                }
                match fs::hard_link(self.place.join(&own), self.place.join(&to)) {
                    Ok(()) => self.things[at].names.push(to),
                    // As Android's policy refuses second names to a program.
                    Err(refused) if crate::os::no_hard_links(&refused) => return false,
                    Err(error) => panic!("a second name: {error}"),
                }
            }
            (Remove, Some(_)) => self.remove(&own),
            (PutEmpty, None) => self.put(&own, b"", self.what == What::Folder),
            (PutWords, None) => self.put(&own, WORDS, false),
            (Another, None) => {
                let Some(granted) = granted else { return false };
                self.again = true;
                granted.new_file(&own).unwrap().write_all(WORDS).unwrap();
                self.made();
            }
            (Again | Gone | Back, at) => {
                let Some((which, from)) = self.elsewhere() else {
                    return false;
                };
                match (step, at) {
                    (Again, _) => {
                        let to = self.new_name();
                        self.rename(which, &from, &to);
                    }
                    (Gone, _) => self.remove(&from),
                    // Over a name that the writer gave again it is told as another's there.
                    (_, None) if !self.again => self.rename(which, &from, &own),
                    _ => return false,
                }
            }
            (Empty | Words, _) => {
                let name = self.new_name();
                self.put(&name, if step == Words { WORDS } else { b"" }, false);
            }
            (Refused, _) => {
                REFUSES_AFTER.set(Some(0));
                assert!(flushed_from(&self.held).is_err());
                self.refused = true;
                self.at_name.refused();
                self.things
                    .iter_mut()
                    .for_each(|thing| thing.elsewhere.refused());
            }
            _ => return false,
        }
        true
    }

    /// Gives the folder the rights, and the next look the answer, for a cleanup that is `how`.
    fn begin(&mut self, how: Step) {
        if is_there(self.place.join(&self.name)) {
            self.numbers.insert(self.number(&self.name));
        }
        let bits = match how {
            Unremovable => 0o500,
            Unlisted => 0o300,
            _ => 0o700,
        };
        fs::set_permissions(&self.place, fs::Permissions::from_mode(bits)).unwrap();
        FAILS_LOOK.set((how == Unseen).then_some(0));
    }

    /// Whether what the save made can be told under another name: by a number that goes with it, or,
    /// where numbers do not last, for a file of the writer's by when it was made, which Android
    /// does not say. A staged copy is held meanwhile, and shows its number of the moment.
    fn tells(&self, mount: Mount) -> bool {
        let made = fs::symlink_metadata(&self.place).unwrap().created();
        let dated = made.is_ok() && !mount.unknown_driver;
        match self.what {
            What::Granted if mount.numbers_go => {
                dated || !mount.renumbers && mount.empties == Empties::Lasting
            }
            _ => !mount.renumbers || mount.numbers_go,
        }
    }

    /// What is wrong with a cleanup that was `how` and said whether something is `named`.
    fn ended(&mut self, mount: Mount, how: Step, named: bool) -> Option<String> {
        self.begin(Clean);
        self.judged(mount, how, named, &names_in(&self.place))
    }

    /// [`World::ended`], where the cleanup left the names `there`.
    fn judged(&mut self, mount: Mount, how: Step, named: bool, there: &[String]) -> Option<String> {
        let own = self.name.clone();
        // What nothing there may tell from the save's: a file that got the number of what is gone,
        // where it came as soon as here; where numbers do not last, in a granted folder what was
        // made in the same hundredth of a second, or at any time where the volume does not tell
        // that; and all empty files where those have one number.
        let one_number = mount.numbers_go && mount.empties == Empties::One;
        let granted = self.what == What::Granted;
        let alike = |thing: &Thing| {
            let as_new = granted && mount.numbers_go && !thing.counts;
            as_new || thing.reused || one_number && thing.empty
        };
        let at = self.at(&own);
        if let Some(at) = at {
            let thing = &mut self.things[at];
            // A number that is one of the name is that of whatever lies at it, once a look showed it.
            let shown = how != Unseen || !there.contains(&own);
            thing.counts |= shown && (mount.without_modes || mount.renumbers);
            // A cleanup takes from its name what is the save's, or may be. Someone else's stays,
            // and so does all in a folder that nothing may be removed from.
            if how != Unremovable && (thing.counts || alike(thing)) {
                thing
                    .names
                    .retain(|name| *name != own || there.contains(name));
            }
        }
        let mut known = Vec::from_iter(self.things.iter().flat_map(|thing| thing.names.clone()));
        known.sort();
        if known != there {
            return Some(format!("it left {there:?} of {known:?}"));
        }
        let doubted = self.sees(at, how, there);
        let stays =
            |thing: &&Thing| thing.names.contains(&own) || thing.counts && !thing.names.is_empty();
        let left = self.things.iter().find(stays);
        // Where no list tells the names, or nothing tells one file from another, what has another
        // name is not found, unless it was before.
        let untold = !there.contains(&own) && (!self.tells(mount) || how == Unlisted && !self.told);
        let elsewhere = left.is_some() && !there.contains(&own);
        if how != Unlisted {
            self.told = named && elsewhere && self.tells(mount);
        }
        let mut lie_there = self.things.iter().filter(|thing| !thing.names.is_empty());
        // Of two files that the writer made at one name, what lay there had the number of one: taken
        // for that, and for someone else's in the place of the other.
        let taken_for_one = self.again && at.is_some_and(|at| self.things[at].reused);
        let alike = lie_there.any(alike) || taken_for_one;
        let left = left.filter(|left| !(one_number && left.empty) || left.names.contains(&own));
        // Where the volume tells the save's from what others made, a refused flush counts until it
        // is found again, whatever hides it.
        let doubted_there = doubted && !mount.without_modes && !mount.renumbers;
        match (named, left) {
            (false, Some(left)) if !untold || doubted_there => Some(format!("forgotten: {left:?}")),
            (false, None) if doubted_there => {
                Some("what the drive may hold is forgotten".to_owned())
            }
            (true, None) if how == Clean && !alike && !doubted => {
                Some(format!("named with nothing there: {there:?}"))
            }
            _ => None,
        }
    }

    /// Takes in what a cleanup that was `how` saw, which found the thing `at` at the save's name
    /// and left the names `there`: whether the drive may hold something of the save still.
    fn sees(&mut self, at: Option<usize>, how: Step, there: &[String]) -> bool {
        let own_there = there.contains(&self.name);
        let found = at.filter(|_| how != Unseen || !own_there);
        // Someone else's with the number of what the save made is taken for that.
        let taken_for_it = |at: usize| self.things[at].reused && !self.things[at].counts;
        if found.is_some_and(|at| self.things[at].counts || taken_for_it(at)) {
            // Whatever was seen there before, this is what the name leads to.
            self.at_name = Seen::Yes;
        }
        // The one answer for a granted folder counts every refusal, but where each file that the
        // writer made was found at the name it was made at.
        let made = self.things.iter().enumerate().filter(|(_, it)| it.counts);
        let unfound = made.filter(|(which, _)| at != Some(*which)).count();
        if self.what == What::Granted {
            return self.refused && unfound > usize::from(at.is_some_and(taken_for_it));
        }
        for (which, thing) in self.things.iter_mut().enumerate() {
            let others = thing.names.iter().any(|name| *name != self.name);
            if at == Some(which) && thing.names.is_empty() {
                // Found, and removed with its last name.
                thing.elsewhere = Seen::No;
            } else if how != Unlisted && thing.counts && others {
                thing.elsewhere = Seen::Yes;
            } else if how != Unlisted {
                // The look that failed was the one at the save's name: the list is whole.
                thing.elsewhere.unfound();
            }
        }
        // Without the right to open the folder nothing asks the drive: one that never refused a flush
        // counts as having taken it.
        let took = [Clean, Unremovable].contains(&how) || how == Unlisted && !self.refused;
        if took && !own_there {
            self.at_name.unfound();
        }
        let elsewhere = self.things.iter().map(|thing| thing.elsewhere);
        elsewhere
            .chain([self.at_name])
            .any(|seen| seen == Seen::Doubted)
    }
}

/// How far a sequence went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Went {
    /// Something in it cannot happen after what was before.
    No,
    /// A cleanup before its end had nothing left to do.
    Early,
    Whole,
}

/// What a cleanup that was to be `how` was: with all it needs where it came to no look to fail.
fn as_it_was(how: Step) -> Step {
    let came = FAILS_LOOK.take().is_none();
    if how == Unseen && !came { Clean } else { how }
}

/// Goes through `steps` on `mount`, and tells what was wrong.
fn goes(root: &Path, what: What, mount: Mount, steps: &[Step]) -> Result<Went, String> {
    let place = root.join("place");
    no_numbers();
    another_drive(root);
    let mut granted = WritableFolder::create(&place).unwrap();
    let mut world = World {
        held: fs::File::open(&place).unwrap(),
        place: place.clone(),
        what,
        name: String::new(),
        things: Vec::new(),
        others: 0,
        numbers: BTreeSet::new(),
        again: false,
        told: false,
        at_name: Seen::No,
        refused: false,
    };
    let (first, rest) = steps.split_at(steps.iter().position(|step| ENDS.contains(step)).unwrap());
    let (how, rest) = (rest[0], &rest[1..]);
    let mut could = true;
    let mut before = |world: &mut World, granted: Option<&crate::StagedFolder>| {
        world.name = names_in(&place).pop().unwrap();
        world.made();
        could = first.iter().all(|step| world.step(*step, granted));
        world.begin(if could { how } else { Clean });
        writer_fails()
    };
    let options = SaveOptions::new().allow_open_volume().stage_beside();
    let failed = while_mounted(mount, || match what {
        What::File => {
            let saved = options.publish_file(&place.join("saved"), |file| {
                file.write_all(WORDS)?;
                Err::<(), _>(before(&mut world, None))
            });
            saved.map(drop)
        }
        What::Folder => {
            let saved = options.publish_folder(&place.join("saved"), |folder| {
                folder.new_file("words")?.write_all(WORDS)?;
                Err::<(), _>(before(&mut world, None))
            });
            saved.map(drop)
        }
        What::Granted => granted.fill(|folder| {
            folder.new_file("first")?.write_all(WORDS)?;
            Err::<(), _>(before(&mut world, Some(folder)))
        }),
    });
    let how = as_it_was(how);
    let named = matches!(failed, Err(PublishError::LeftCopy { .. }));
    if !named && !failed_by_its_writer(&failed) {
        return Err(format!("{failed:?}"));
    }
    let clean = |world: &mut World, how| {
        world.begin(how);
        let named = !while_mounted(mount, || remove_left_in(&place)).is_empty();
        world
            .ended(mount, as_it_was(how), named)
            .map_or(Ok(named), Err)
    };
    let mut on = || {
        if !could {
            return Ok(Went::No);
        }
        world.ended(mount, how, named).map_or(Ok(()), Err)?;
        if !named {
            // Nothing is left to clean up: whatever comes to the name now is none of the save.
            return Ok(Went::Early);
        }
        for step in rest {
            if ENDS.contains(step) {
                if !clean(&mut world, *step)? {
                    return Ok(Went::Early);
                }
            } else if !while_mounted(mount, || world.step(*step, None)) {
                return Ok(Went::No);
            }
        }
        if what != What::Granted && clean(&mut world, Clean)? {
            let at_the_end = |wrong| format!("at the end, {wrong}");
            // Each copy that lies elsewhere comes back and goes, whatever the drive refused.
            while steps.contains(&Refused) && while_mounted(mount, || world.step(Back, None)) {
                if !clean(&mut world, Clean).map_err(at_the_end)? {
                    return Ok(Went::Whole);
                }
            }
            let all = world.things.iter();
            let of_it = all.filter(|thing| thing.counts || thing.names.contains(&world.name));
            for name in Vec::from_iter(of_it.flat_map(|thing| thing.names.clone())) {
                world.remove(&name);
            }
            clean(&mut world, Clean).map_err(at_the_end)?;
        }
        Ok(Went::Whole)
    };
    let went = on();
    world.begin(Clean);
    fs::remove_dir_all(&place).unwrap();
    drop(crate::files::noted_in(&place));
    went
}

/// How many sequences a search tried, each once, and how far they went.
#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    tried: usize,
    impossible: usize,
    early: usize,
    whole: usize,
}

/// Goes through all sequences of up to `most` steps on `mount`, each ended by a cleanup, a longer
/// one only where all of the one before it could happen, and tells the first ones that end wrong.
#[expect(
    clippy::print_stdout,
    reason = "how far a search went; libtest shows it with a failure or where asked"
)]
fn search(name: &str, what: What, mount: Mount, most: usize) -> Option<Counts> {
    if !crate::os::modes_refuse(&format!("every sequence of steps: {name}")) {
        return None;
    }
    let root = scratch(&format!("sequences-{name}"));
    let (mut counts, mut wrong) = (Counts::default(), Vec::new());
    // With how far each went when a cleanup ended it, but for the one of no steps.
    let mut ways = vec![(Vec::new(), None)];
    for _ in 0..most {
        let mut on = Vec::new();
        for ((way, tried), step) in ways.iter().flat_map(|way| STEPS.map(|step| (way, step))) {
            let ended = |way: &[Step]| ENDS.iter().any(|end| way.contains(end));
            // A granted folder has no cleanup after the writer's failure.
            if what == What::Granted && ended(way) {
                continue;
            }
            // Tried already, as the end that every sequence without a cleanup gets.
            if let (Some(went), Clean, false) = (tried, step, ended(way)) {
                if *went == Went::Whole {
                    on.push(([way.as_slice(), &[Clean]].concat(), Some(Went::Whole)));
                }
                continue;
            }
            let way = [way.as_slice(), &[step]].concat();
            let whole = if ended(&way) {
                way.clone()
            } else {
                [way.as_slice(), &[Clean]].concat()
            };
            counts.tried += 1;
            match goes(&root, what, mount, &whole) {
                Ok(went) => {
                    *match went {
                        Went::No => &mut counts.impossible,
                        Went::Early => &mut counts.early,
                        Went::Whole => &mut counts.whole,
                    } += 1;
                    // What comes before the end of the save goes on whatever a cleanup says then.
                    if went == Went::Whole || went == Went::Early && !ended(&way) {
                        on.push((way, Some(went)));
                    }
                }
                Err(why) => wrong.push(format!("{whole:?}: {why}")),
            }
        }
        ways = on;
    }
    println!("{name}: {counts:?}, {} wrong", wrong.len());
    assert!(
        wrong.is_empty(),
        "{name}: {} wrong:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(400)].join("\n")
    );
    fs::remove_dir_all(root).unwrap();
    Some(counts)
}

/// On a volume that keeps access rights, where the numbers tell what the save made.
const KEEPS_RIGHTS: Mount = Mount {
    unflushed: true,
    ..Mount::NONE
};
/// On one that keeps none, where only its name does.
const OPEN: Mount = Mount {
    without_modes: true,
    ..KEEPS_RIGHTS
};
const FAT: Mount = Mount {
    numbers_go: true,
    ..OPEN
};

macro_rules! searches {
    ($($name:ident: {$($field:ident: $is:expr),*} on $volume:ident;)*) => {
        $(mod $name {
            use super::*;
            const MOUNT: Mount = Mount { $($field: $is,)* ..$volume };
            #[test] fn file() { search(concat!(stringify!($name), "-file"), What::File, MOUNT, DEPTH); }
            #[test] fn folder() { search(concat!(stringify!($name), "-folder"), What::Folder, MOUNT, DEPTH); }
            #[test] fn granted() { search(concat!(stringify!($name), "-granted"), What::Granted, MOUNT, DEPTH); }
        })*
    };
}

const DEPTH: usize = 3;

searches! {
    counted: {counts_names: Some(true)} on KEEPS_RIGHTS;
    counted_open: {counts_names: Some(true)} on OPEN;
    uncounted: {counts_names: Some(false)} on KEEPS_RIGHTS;
    uncounted_open: {counts_names: Some(false)} on OPEN;
    undated: {counts_names: Some(false), unknown_driver: true} on KEEPS_RIGHTS;
    undated_open: {counts_names: Some(false), unknown_driver: true} on OPEN;
    seconds: {counts_names: Some(true), times_in: Some(1_000_000_000)} on KEEPS_RIGHTS;
    renumbered: {counts_names: Some(false), renumbers: true} on KEEPS_RIGHTS;
    renumbered_open: {counts_names: Some(false), renumbers: true} on OPEN;
    fat: {empties: Empties::Lasting} on FAT;
    fat_made_up: {empties: Empties::MadeUp} on FAT;
    fat_one: {empties: Empties::One} on FAT;
    fat_undated: {empties: Empties::Lasting, unknown_driver: true} on FAT;
    fat_made_up_undated: {empties: Empties::MadeUp, unknown_driver: true} on FAT;
    fat_one_undated: {empties: Empties::One, unknown_driver: true} on FAT;
    fat_same_time: {empties: Empties::Lasting, same_birth: true} on FAT;
    fat_made_up_same_time: {empties: Empties::MadeUp, same_birth: true} on FAT;
    fat_one_same_time: {empties: Empties::One, same_birth: true} on FAT;
    fat_renumbered: {empties: Empties::MadeUp, renumbers: true} on FAT;
    fat_renumbered_same_time: {empties: Empties::MadeUp, renumbers: true, same_birth: true} on FAT;
}

/// The model tells that a cleanup took what is not the save's, where the volume tells the two apart,
/// and that something went where nothing may be removed.
#[test]
fn what_is_someone_elses_may_not_go() {
    let place = scratch("sequences-model");
    let replaced = |mount: Mount, how: Step, counts: bool| {
        let own = "own".to_owned();
        let mut world = World {
            held: fs::File::open(&place).unwrap(),
            place: place.clone(),
            what: What::File,
            name: own.clone(),
            things: vec![Thing {
                names: vec![own],
                counts,
                empty: false,
                reused: false,
                elsewhere: Seen::No,
            }],
            others: 0,
            numbers: BTreeSet::new(),
            again: false,
            told: false,
            at_name: Seen::No,
            refused: false,
        };
        world.judged(mount, how, false, &[])
    };
    let of_others = replaced(KEEPS_RIGHTS, Clean, false);
    assert!(of_others.is_some_and(|wrong| wrong.contains("it left")));
    assert!(replaced(KEEPS_RIGHTS, Unremovable, true).is_some());
    assert_eq!(replaced(KEEPS_RIGHTS, Clean, true), None);
    // The name alone tells there what the save made.
    assert_eq!(replaced(OPEN, Clean, false), None);
    fs::remove_dir_all(place).unwrap();
}

/// So it does where a writer renamed what it made and someone else took the name, also where the
/// volume keeps whole seconds: the numbers tell the two apart by any clock.
#[test]
fn what_took_the_name_in_a_granted_folder_may_not_go() {
    let place = scratch("sequences-replaced");
    let thing = |name: &str, counts| Thing {
        names: vec![name.to_owned()],
        counts,
        empty: false,
        reused: false,
        elsewhere: Seen::No,
    };
    for times_in in [None, Some(1_000_000_000)] {
        let mount = Mount {
            counts_names: Some(true),
            times_in,
            ..KEEPS_RIGHTS
        };
        for (there, right) in [(&["other-1", "own"][..], true), (&["other-1"], false)] {
            let mut world = World {
                held: fs::File::open(&place).unwrap(),
                place: place.clone(),
                what: What::Granted,
                name: "own".to_owned(),
                things: vec![thing("other-1", true), thing("own", false)],
                others: 1,
                numbers: BTreeSet::new(),
                again: false,
                told: false,
                at_name: Seen::Yes,
                refused: false,
            };
            let there = Vec::from_iter(there.iter().map(|name| (*name).to_owned()));
            let wrong = world.judged(mount, Clean, true, &there);
            assert_eq!(wrong.is_none(), right, "{times_in:?}: {wrong:?}");
        }
    }
    fs::remove_dir_all(place).unwrap();
}

/// The model lets a cleanup name a copy that is not there only from when the drive refused a flush
/// until the copy was found again and removed.
#[test]
fn a_refused_flush_excuses_no_more_than_what_it_may_have_lost() {
    let place = scratch("sequences-doubted");
    let mut world = World {
        held: fs::File::open(&place).unwrap(),
        place: place.clone(),
        what: What::File,
        name: "own".to_owned(),
        things: vec![Thing {
            names: vec!["other-1".to_owned()],
            counts: true,
            empty: false,
            reused: false,
            elsewhere: Seen::No,
        }],
        others: 1,
        numbers: BTreeSet::new(),
        again: false,
        told: false,
        at_name: Seen::Yes,
        refused: false,
    };
    let mut named = |names: &[&str], refused: bool, there: &[&str]| {
        let owned = |names: &[&str]| Vec::from_iter(names.iter().map(|name| (*name).to_owned()));
        world.things[0].names = owned(names);
        if refused {
            assert!(world.step(Refused, None));
        }
        world
            .judged(KEEPS_RIGHTS, Clean, true, &owned(there))
            .is_none()
    };
    // It lies elsewhere, and is removed there, before the drive refuses anything and after.
    assert!(named(&["other-1"], false, &["other-1"]));
    assert!(!named(&[], false, &[]));
    assert!(named(&["other-1"], false, &["other-1"]));
    assert!(named(&[], true, &[]));
    assert!(named(&[], false, &[]));
    // It came back, and the cleanup removed it.
    assert!(!named(&["own"], false, &[]));
    fs::remove_dir_all(place).unwrap();
}

/// Counted by hand, for one step and the cleanup that ends it: nothing can come to the name that the
/// copy has, and nothing be done to one that lies elsewhere (`PutEmpty`, `PutWords`, `Another`,
/// `Again`, `Gone`, `Back`); the copy stays where it has another name, is not seen or may not be
/// removed (`Rename`, `Link`, `Unseen`, `Unremovable`); nothing is left of it after the other six.
/// Where no file takes a second name, `Link` cannot happen either.
#[test]
fn a_search_counts_each_sequence_once() {
    let Some(counts) = search("counting", What::File, KEEPS_RIGHTS, 1) else {
        return;
    };
    let linked = usize::from(takes_a_second_name());
    let by_hand = Counts {
        tried: 16,
        impossible: 7 - linked,
        early: 6,
        whole: 3 + linked,
    };
    assert_eq!(counts, by_hand);
}
