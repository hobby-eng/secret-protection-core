//! One save in the folder `home` of the current one, private and empty, and what a program does after
//! it, while file calls of the library fail. Whichever those are, whatever of a save lies there is
//! told, a save said to be done is whole and alone, and what a writer renamed is removed and named no
//! more once it is `back` at its name. Taken `away` from the folder instead, it is named as long as
//! the program runs where the drive refused a flush since. Without a failure all that the run is
//! about has to happen: the writer comes to its end, renames, and has its own error told.
//!
//! `every_call WAY WRITER back|away [PHASE CALL]`: the phase and the system call that a tracer has
//! fail. Without them the failures are those that `faults.c` writes to the file `SPC_LOG`, if any.
use secret_protection_core::{PublishError, SaveOptions, StagedFolder, WritableFolder, remove_left};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

const WORDS: &[u8] = b"public sample";

/// Does `call`, the library's alone, between two calls that the tracer and `faults.c` know.
fn phase<T>(name: &str, call: impl FnOnce() -> T) -> T {
    let _ = fs::symlink_metadata(format!("/spc-begin-{name}"));
    let answer = call();
    let _ = fs::symlink_metadata("/spc-end");
    answer
}

/// All that lies in `folder` and beneath it.
fn beneath(folder: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(beneath(&path));
        }
        found.push(path);
    }
    found.sort();
    found
}

/// The first thing that lies in `folder`, as a writer or another program may look for it.
fn first_in(folder: &Path) -> io::Result<PathBuf> {
    let first = fs::read_dir(folder)?.next().ok_or(ErrorKind::NotFound)?;
    first.map(|entry| entry.path())
}

/// Which calls failed, each with its phase.
fn failures(given: &[String]) -> Vec<(String, String)> {
    let told = std::env::var_os("SPC_LOG").map(fs::read_to_string);
    let lines = match given {
        [phase, call] => format!("{phase} {call}"),
        [] => told.map_or_else(String::new, |told| told.unwrap_or_default()),
        _ => panic!("every_call WAY WRITER back|away [PHASE CALL]"),
    };
    let words = |line: &str| {
        let (phase, call) = line.split_once(' ').unwrap();
        (phase.to_owned(), call.to_owned())
    };
    lines.lines().map(words).collect()
}

struct Writer<'a> {
    home: &'a Path,
    way: &'a str,
    writer: &'a str,
    /// What it renamed, from where to where.
    renamed: Option<(PathBuf, PathBuf)>,
    /// Whether it did all that it was to do.
    ended: bool,
}

impl Writer<'_> {
    fn end(&mut self) -> io::Result<()> {
        if self.writer == "renames" {
            let folder = match self.way {
                "file" | "folder" => first_in(self.home)?,
                "granted" => self.home.join("final"),
                _ => self.home.to_owned(),
            };
            let (from, to) = (first_in(&folder)?, folder.join("renamed"));
            fs::rename(&from, &to)?;
            self.renamed = Some((from, to));
        }
        self.ended = true;
        match self.writer {
            "works" => Ok(()),
            _ => Err(ErrorKind::WriteZero.into()),
        }
    }

    fn file(&mut self, file: &mut File) -> io::Result<()> {
        file.write_all(WORDS)?;
        self.end()
    }

    fn folder(&mut self, folder: &StagedFolder) -> io::Result<()> {
        folder.new_file("alpha")?.write_all(WORDS)?;
        let inner = folder.new_folder("inner")?;
        inner.new_file("beta")?.write_all(WORDS)?;
        self.end()
    }
}

/// Whether `answer` is the writer's own error, as it is or as the cause of another.
fn is_the_writers(answer: &PublishError) -> bool {
    match answer {
        PublishError::Io(error) => error.kind() == ErrorKind::WriteZero,
        PublishError::LeftCopy { cause, .. } | PublishError::LeftReservation { cause, .. } => {
            is_the_writers(cause)
        }
        _ => false,
    }
}

/// Whether `answer` says that something of the save may lie there.
fn tells(answer: &Result<(), PublishError>) -> bool {
    match answer {
        Ok(()) => false,
        // Made at the start of a save, and recorded.
        Err(PublishError::Io(error)) => error.to_string().contains("may stay at"),
        Err(PublishError::Taken(_) | PublishError::Stopped) => panic!("{answer:?}"),
        Err(_) => true,
    }
}

fn main() {
    let home = std::env::current_dir().unwrap().join("home");
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [way, writer, after, given @ ..] = &arguments[..] else {
        panic!("every_call WAY WRITER back|away [PHASE CALL]");
    };
    let away = match &**after {
        "back" => false,
        "away" => true,
        _ => panic!("neither back nor away: {after}"),
    };
    assert!(beneath(&home).is_empty());
    let (to, second) = (home.join("final"), home.join("second"));
    let beside = SaveOptions::new().stage_beside();
    let mut write = Writer {
        home: &home,
        way,
        writer,
        renamed: None,
        ended: false,
    };
    // Held to the end, as what goes with it is no answer of the save.
    let mut granted = None;
    let result = match &**way {
        "granted" => {
            let mut folder = WritableFolder::create(&to).unwrap();
            let result = phase("save", || folder.fill(|folder| write.folder(folder)));
            granted = Some(folder);
            result
        }
        "reserved" => phase("save", || {
            let mut file = (SaveOptions::new().reserve_file(&to)).map_err(PublishError::Io)?;
            let filled = file.fill(|file| write.file(file)).map(drop);
            if filled.is_err() {
                // What a drop could not tell.
                file.remove().map_err(|error| PublishError::LeftReservation {
                    reserved: to.clone(),
                    cause: Box::new(PublishError::Io(error)),
                })?;
            }
            filled
        }),
        way => phase("save", || match way {
            "file" => (SaveOptions::new().publish_file(&to, |file| write.file(file))).map(drop),
            "folder" => (SaveOptions::new().publish_folder(&to, |f| write.folder(f))).map(drop),
            "file-beside" => beside.publish_file(&to, |file| write.file(file)).map(drop),
            "folder-beside" => beside.publish_folder(&to, |f| write.folder(f)).map(drop),
            _ => panic!("no way {way}"),
        }),
    };
    let there = beneath(&home);
    println!("{result:?}, {there:?}");
    // The folder granted is the caller's, and lies there whatever the save made.
    let folder_granted = |path: &Path| way == "granted" && path == to;
    let made = there.iter().filter(|path| !folder_granted(path)).count();
    if result.is_ok() {
        let mut whole = vec![to.clone()];
        if ["granted", "folder", "folder-beside"].contains(&&**way) {
            whole.extend(["alpha", "inner", "inner/beta"].map(|name| to.join(name)));
        }
        assert_eq!(there, whole, "said to be done");
        for file in whole.iter().filter(|path| path.is_file()) {
            assert_eq!(fs::read(file).unwrap(), WORDS);
        }
    }
    // A name that could not be reserved: what may stay there is empty, as its description says.
    let reserved = way == "reserved" && there == [to.clone()];
    let empty = reserved && fs::metadata(&to).unwrap().len() == 0;
    assert!(result.is_ok() || made == 0 || tells(&result) || empty, "FORGOTTEN");
    let renamed_there = write.renamed.as_ref().is_some_and(|(_, to)| is_there(to));
    let as_planned = write.ended
        && renamed_there == (writer == "renames")
        && match &result {
            Ok(()) => writer == "works",
            Err(error) => writer != "works" && is_the_writers(error),
        };

    // What a cleanup has to name for as long as it lies there: all but what has the saved name.
    let of_a_save = |path: &&PathBuf| !path.starts_with(&to) && !path.starts_with(&second);
    let forgotten = |named: &[PathBuf]| {
        named.is_empty() && beneath(&home).iter().any(|path| of_a_save(&path))
    };
    let named = phase("cleanup", remove_left);
    println!("cleanup: {named:?}, {:?}", beneath(&home));
    assert!(!forgotten(&named), "FORGOTTEN by the cleanup");

    if std::env::var_os("SPC_FAT").is_some() {
        // What was made in one hundredth of a second is not told apart there, a limit accepted.
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let save = || beside.publish_file(&second, |file| file.write_all(WORDS));
    let other = phase("second", save).map(drop);
    println!("second save: {other:?}");
    assert!(other.is_ok() || !is_there(&second) || tells(&other), "FORGOTTEN by the second");

    let renamed = write.renamed.take().filter(|_| way != "granted");
    if let Some((from, to)) = &renamed {
        // Its private folder may be all that is left of it.
        if is_there(to) {
            fs::rename(to, if away { home.with_file_name("away") } else { from.clone() }).unwrap();
        }
    }
    let mut named = phase("return", remove_left);
    println!("return: {named:?}, {:?}", beneath(&home));
    assert!(!forgotten(&named), "FORGOTTEN once it was back");
    for _ in 0..2 {
        named = remove_left();
    }
    let there = beneath(&home);
    println!("at the end: {named:?}, {there:?}");
    let failures = failures(given);
    assert!(as_planned && other.is_ok() || !failures.is_empty(), "NOT AS PLANNED");
    let refused = |phase: &str| {
        let refuses = |(at, call): &(String, String)| at.starts_with(phase) && call.contains("sync");
        failures.iter().any(refuses)
    };
    // A flush that failed leaves in doubt what was removed before it, and not found again since: that
    // is named, and an empty private folder stays with it, which would go in memory alone.
    let doubted = refused("");
    let stays = there.iter().find(of_a_save);
    let named_and_empty = |path: &PathBuf| {
        named.contains(path) && fs::read_dir(path).is_ok_and(|mut held| held.next().is_none())
    };
    assert!(stays.is_none_or(|path| doubted && named_and_empty(path)), "STAYS: {stays:?}");
    assert!(named.is_empty() || doubted, "NAMED FOR EVER");
    if let Some((from, _)) = renamed {
        let own = named.iter().any(|path| from.starts_with(path));
        if away {
            // What lay in a private folder is gone with that, whose own removal the drive takes.
            let doubted = refused("second") && way.ends_with("-beside");
            assert!(own || !doubted, "FORGOTTEN though the drive refused a flush");
        } else {
            // Found again, it is settled where the cleanup that finds it learns that nothing else is
            // left of it: not where the drive fails that one too.
            let failed_then = failures.iter().any(|(phase, _)| phase == "return");
            assert!(!own || doubted && failed_then, "NAMED FOR EVER, though it was back");
        }
    }
    drop(granted);
}

fn is_there(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}
