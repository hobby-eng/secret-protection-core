//! gone CASE FOLDER: failed saves in FOLDER whose copy is gone: does an answer still name it?
//! `failed`: saves and fills that fail, beside files made at the same moment. `later`: the copy was
//! kept for who had it open, was closed, and a later file has its number. `threads`: eight threads
//! that save and fail at once, half with the copy open. Exit 1 where a copy that is gone is named.
#![allow(clippy::unwrap_used)]
use secret_protection_core::{PublishError, SaveOptions, WritableFolder, remove_left};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SAVES: usize = 50;

fn names(folder: &Path) -> Vec<String> {
    let listed = fs::read_dir(folder).unwrap();
    listed.map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect()
}
fn fails() -> io::Error {
    io::Error::other("the writer fails")
}
fn options() -> SaveOptions {
    SaveOptions::new().allow_open_volume().stage_beside().reserve_name()
}

/// How many of the failed saves and fills name a copy, none of which is there.
fn failed(folder: &Path) -> usize {
    let mut named = 0;
    for turn in 0..SAVES {
        let beside = folder.join(format!("beside-{turn}"));
        let answer = options().publish_file(&folder.join("saved"), |file| {
            fs::write(&beside, b"of someone else")?;
            file.write_all(b"public words")?;
            Err::<(), _>(fails())
        });
        named += usize::from(matches!(answer, Err(PublishError::LeftCopy { .. })));
        let mut granted = match WritableFolder::create(&folder.join(format!("granted-{turn}"))) {
            Ok(granted) => granted,
            Err(_) => continue, // A plain folder is refused on a volume without access rights.
        };
        let answer = granted.fill(|within| {
            within.new_file("words")?.write_all(b"public words")?;
            Err::<(), _>(fails())
        });
        named += usize::from(matches!(answer, Err(PublishError::LeftCopy { .. })));
    }
    named + remove_left().len()
}

/// How many paths are named once the copy is closed and a later file has its number.
fn later(folder: &Path) -> usize {
    let mut open = None;
    let _ = options().publish_file(&folder.join("saved"), |file| {
        file.write_all(b"public words")?;
        open = Some(file.try_clone()?);
        Err::<(), _>(fails())
    });
    println!("  while it is open: {} named", remove_left().len());
    let number = open.as_ref().unwrap().metadata().unwrap().ino();
    drop(open);
    std::thread::sleep(Duration::from_millis(300));
    let same = (0..200).map(|turn| folder.join(format!("notes-{turn}"))).find(|path: &PathBuf| {
        fs::write(path, b"a longer text of someone else").unwrap();
        fs::metadata(path).unwrap().ino() == number
    });
    println!("  a later file got its number: {}", same.is_some());
    remove_left();
    remove_left().len()
}

/// How many paths are named once eight threads are through and nothing of theirs is open.
fn threads(folder: &Path) -> usize {
    std::thread::scope(|scope| {
        for thread in 0..8 {
            scope.spawn(move || {
                for turn in 0..SAVES {
                    let mut open = None;
                    let path = folder.join(format!("saved-{thread}-{turn}"));
                    let _ = options().publish_file(&path, |file| {
                        file.write_all(b"public words")?;
                        if turn % 4 == 3 {
                            open = Some(file.try_clone()?);
                        }
                        if turn % 2 == 1 { Err(fails()) } else { Ok(()) }
                    });
                    drop(open);
                    if thread == 0 {
                        remove_left();
                    }
                }
            });
        }
    });
    std::thread::sleep(Duration::from_millis(300));
    remove_left();
    remove_left().len()
}

fn main() {
    let mut arguments = std::env::args().skip(1);
    let (case, folder) = (arguments.next().unwrap(), PathBuf::from(arguments.next().unwrap()));
    let folder = fs::canonicalize(folder).unwrap();
    let named = match &*case {
        "failed" => failed(&folder),
        "later" => later(&folder),
        "threads" => threads(&folder),
        other => panic!("{other}"),
    };
    let there = names(&folder).iter().filter(|name| name.starts_with('.')).count();
    println!("{case}: {named} answers name a copy, {there} are there");
    std::process::exit(i32::from(named != 0 || there != 0));
}
