//! One save in the current folder, private and empty, and what a program does after it, while a
//! tracer makes one file call of the library fail. Whichever that is, whatever of a save lies there
//! is told, a save said to be done is whole and alone, and once what a writer renamed is back at
//! its name a cleanup removes it and names it no more.
//!
//! `every_call WAY WRITER PHASE CALL`: the phase and the system call that fails, or `none none`.
use secret_protection_core::{PublishError, SaveOptions, StagedFolder, WritableFolder, remove_left};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

const WORDS: &[u8] = b"public sample";

/// Does `call`, the library's alone, between two calls that the trace shows.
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

struct Writer<'a> {
    home: &'a Path,
    way: &'a str,
    writer: &'a str,
    /// What it renamed, from where to where.
    renamed: Option<(PathBuf, PathBuf)>,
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
    let home = std::env::current_dir().unwrap();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [way, writer, failed_in, call] = &arguments[..] else {
        panic!("every_call WAY WRITER PHASE CALL");
    };
    assert!(beneath(&home).is_empty());
    let (to, second) = (home.join("final"), home.join("second"));
    let beside = SaveOptions::new().stage_beside();
    let mut write = Writer {
        home: &home,
        way,
        writer,
        renamed: None,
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
    assert!(result.is_ok() || made == 0 || tells(&result), "FORGOTTEN");

    // What a cleanup has to name for as long as it lies there: all but what has the saved name.
    let of_a_save = |path: &&PathBuf| !path.starts_with(&to) && !path.starts_with(&second);
    let forgotten = |named: &[PathBuf]| {
        named.is_empty() && beneath(&home).iter().any(|path| of_a_save(&path))
    };
    let named = phase("cleanup", remove_left);
    println!("cleanup: {named:?}, {:?}", beneath(&home));
    assert!(!forgotten(&named), "FORGOTTEN by the cleanup");

    let save = || beside.publish_file(&second, |file| file.write_all(WORDS));
    let other = phase("second", save).map(drop);
    println!("second save: {other:?}");
    assert!(other.is_ok() || !is_there(&second) || tells(&other), "FORGOTTEN by the second");

    let back = write.renamed.take().filter(|_| way != "granted");
    if let Some((from, to)) = &back {
        // Its private folder may be all that is left of it.
        if is_there(to) {
            fs::rename(to, from).unwrap();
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
    // A flush that failed leaves in doubt what was removed before it, and not found again since: that
    // is named, and an empty private folder stays with it, which would go in memory alone.
    let doubted = call.contains("sync");
    let stays = there.iter().find(of_a_save);
    let named_and_empty = |path: &PathBuf| {
        named.contains(path) && fs::read_dir(path).is_ok_and(|mut held| held.next().is_none())
    };
    assert!(stays.is_none_or(|path| doubted && named_and_empty(path)), "STAYS: {stays:?}");
    assert!(named.is_empty() || doubted, "NAMED FOR EVER");
    if let Some((from, _)) = back
        && failed_in != "return"
    {
        let own = named.iter().any(|path| from.starts_with(path));
        assert!(!own, "NAMED FOR EVER, though it was back");
    }
    drop(granted);
}

fn is_there(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}
