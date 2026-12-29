//! What a save, a granted folder and `remove_left` tell of what stays, through the public API alone,
//! for AUD-099-API001, FUN002, FUN004 and FUN007. `saving open|starved|many|renamed FOLDER`, with a
//! new folder. Exit 1 where something stays that the answer does not name, or too much is needed.
use secret_protection_core::{PublishError, SaveOptions, WritableFolder, remove_left};
use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

const WORDS: &[u8] = b"public words";

fn fails() -> io::Error {
    io::Error::other("the writer fails")
}

fn new_folder(path: &Path) -> PathBuf {
    DirBuilder::new().mode(0o700).create(path).unwrap();
    path.to_owned()
}

fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, Permissions::from_mode(bits)).unwrap();
}

/// The files anywhere beneath `folder` that hold what was written.
fn copies(folder: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(copies(&path));
        } else if fs::read(&path).is_ok_and(|read| read == WORDS) {
            found.push(path);
        }
    }
    found
}

/// Whether the answer says that something stayed.
fn told<T>(answer: &Result<T, PublishError>) -> bool {
    matches!(
        answer,
        Err(PublishError::LeftCopy { .. } | PublishError::LeftStagingLink { .. })
    )
}

/// Calls `work` with so many descriptors free.
fn with_free<T>(free: usize, work: impl FnOnce() -> T) -> T {
    let mut held = Vec::new();
    while let Ok(file) = File::open("/dev/null") {
        held.push(file);
    }
    held.truncate(held.len() - free);
    work()
}

fn judge(name: &str, wrong: bool, what: &str) -> bool {
    println!("{}: {name}: {what}", if wrong { "WRONG" } else { "right" });
    wrong
}

/// Saves whose file something still has open as the save removes it.
fn open(folder: &Path) -> bool {
    let private = SaveOptions::new().allow_open_volume();
    let mut wrong = false;
    for (way, options) in [("private", private), ("beside", private.stage_beside())] {
        for succeeds in [false, true] {
            let place = new_folder(&folder.join(format!("{way}-{succeeds}")));
            let mut open = None;
            let answer = options.publish_file(&place.join("saved"), |file| {
                file.write_all(WORDS)?;
                open = Some(file.try_clone()?);
                if succeeds { Ok(()) } else { Err(fails()) }
            });
            if succeeds {
                // Whoever saved the file takes it away again, sure that this was all.
                fs::remove_file(place.join("saved")).unwrap();
            }
            let there = copies(&place);
            let named = remove_left().len();
            let name = format!("{way}, the save {}", if succeeds { "goes through" } else { "fails" });
            let what = format!(
                "told {}, remove_left names {named}, the words lie in {} places",
                told(&answer),
                there.len()
            );
            wrong |= judge(&name, !there.is_empty() && !told(&answer), &what);
            drop(open);
            remove_left();
        }
    }
    let mut open = None;
    let mut granted = WritableFolder::create(folder.join("granted")).unwrap();
    let answer = granted.fill(|folder| {
        let mut file = folder.new_file("words")?;
        file.write_all(WORDS)?;
        open = Some(file);
        Err::<(), _>(fails())
    });
    let there = copies(granted.path());
    let what = format!("told {}, the words lie in {} places", told(&answer), there.len());
    wrong | judge("WritableFolder::fill", !there.is_empty() && !told(&answer), &what)
}

/// A cleanup with so few descriptors free as were enough before.
fn starved(folder: &Path) -> bool {
    let mut wrong = false;
    for (kind, free) in [("file", 1), ("folder", 2)] {
        let place = new_folder(&folder.join(kind));
        let mut private = PathBuf::new();
        // The private folder keeps what lies in it, until its rights come back.
        let mut keep = || {
            private = fs::read_dir(&place).unwrap().next().unwrap().unwrap().path();
            mode(&private, 0o500);
            fails()
        };
        let options = SaveOptions::new();
        let failed = if kind == "folder" {
            let made = options.publish_folder(&place.join("saved"), |folder| {
                folder.new_file("words")?.write_all(WORDS)?;
                Err::<(), _>(keep())
            });
            made.map(|(_, saved)| saved)
        } else {
            options.publish_file(&place.join("saved"), |file| {
                file.write_all(WORDS)?;
                Err::<(), _>(keep())
            })
        };
        assert!(told(&failed));
        mode(&private, 0o700);
        let named = with_free(free, || remove_left().len());
        let what = format!("{named} named with {free} free");
        wrong |= judge(&format!("remove_left, a staged {kind}"), private.exists(), &what);
        remove_left();
    }
    let reserved = SaveOptions::new().reserve_file(&folder.join("reserved")).unwrap();
    let removed = with_free(1, || reserved.remove());
    wrong |= judge("ReservedFile::remove", removed.is_err(), &format!("{removed:?} with 1 free"));
    let granted = WritableFolder::create(folder.join("granted")).unwrap();
    let removed = with_free(2, || granted.remove());
    wrong |= judge("WritableFolder::remove", removed.is_err(), &format!("{removed:?} with 2 free"));
    let mut granted = WritableFolder::create(folder.join("filled")).unwrap();
    let mut held = Vec::new();
    let answer = granted.fill(|folder| {
        folder.new_file("words")?.write_all(WORDS)?;
        while let Ok(file) = File::open("/dev/null") {
            held.push(file);
        }
        held.pop();
        Err::<(), _>(fails())
    });
    drop(held);
    let there = copies(granted.path());
    let what = format!("told {}, the words lie in {} places, 1 free", told(&answer), there.len());
    wrong | judge("WritableFolder::fill", !there.is_empty(), &what)
}

/// How many descriptors so many leftovers keep.
fn many(folder: &Path) -> bool {
    let open = || fs::read_dir("/proc/self/fd").unwrap().count();
    let mut wrong = false;
    for (way, options) in [
        ("private", SaveOptions::new()),
        ("beside", SaveOptions::new().stage_beside()),
    ] {
        let place = new_folder(&folder.join(way));
        let mut counts = Vec::new();
        for number in 0..100 {
            let failed = options.publish_file(&place.join(format!("saved-{number}")), |file| {
                file.write_all(WORDS)?;
                mode(&place, 0o500);
                Err::<(), _>(fails())
            });
            assert!(told(&failed));
            mode(&place, 0o700);
            counts.push(open());
        }
        let what = format!("{} open after the first leftover, {} after 100", counts[0], counts[99]);
        // One for each that stays, as docs/API.md says, and the folder saved to once.
        wrong |= judge(way, counts[99] - counts[0] > 99, &what);
        assert_eq!(remove_left().len(), 0);
    }
    wrong
}

/// A writer that gives its file another name in the granted folder and then fails.
fn renamed(folder: &Path) -> bool {
    let mut granted = WritableFolder::create(folder.join("granted")).unwrap();
    let at = granted.path().to_owned();
    let answer = granted.fill(|folder| {
        folder.new_file("words.tmp")?.write_all(WORDS)?;
        fs::rename(at.join("words.tmp"), at.join("words"))?;
        Err::<(), _>(fails())
    });
    let there = copies(&at);
    let what = format!("told {}, the words lie in {} places", told(&answer), there.len());
    judge("WritableFolder::fill", !there.is_empty() && !told(&answer), &what)
}

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let folder = Path::new(&words[1]);
    let wrong = match words[0].as_str() {
        "open" => open(folder),
        "starved" => starved(folder),
        "many" => many(folder),
        "renamed" => renamed(folder),
        other => panic!("{other}: open, starved, many or renamed"),
    };
    std::process::exit(i32::from(wrong));
}
