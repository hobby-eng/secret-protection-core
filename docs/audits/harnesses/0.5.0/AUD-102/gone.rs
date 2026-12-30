//! gone CASE FOLDER: failed saves in FOLDER whose copy is gone: does an answer still name it?
//! `failed`: saves and fills that fail, beside files made at the same moment. `later`: the copy was
//! kept for who had it open, was closed, and a later file has its number. `threads`: eight threads
//! that save and fail at once, half with the copy open. Exit 1 where a copy that is gone is named, 3
//! where the volume gave no later file the number, so that `later` shows nothing, and 101 where a
//! save or a fill did not come to its writer or ended otherwise than its writer. No volume may refuse
//! a folder to fill: one without access rights gives it the modes it gives all.
#![allow(clippy::unwrap_used)]
use secret_protection_core::{PublishError, SaveOptions, WritableFolder, remove_left};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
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

/// Whether the answer of a save whose writer failed names a copy; any other end is no case of this,
/// nor is a copy that is named for another failure than the writer's.
fn names_a_copy<T>(answer: Result<T, PublishError>) -> bool {
    let error = answer.err().expect("the save went well");
    let (copy, mut why) = (matches!(error, PublishError::LeftCopy { .. }), &error);
    while let PublishError::LeftCopy { cause, .. } | PublishError::LeftReservation { cause, .. } = why {
        why = cause;
    }
    match why {
        PublishError::Io(cause) if cause.to_string() == fails().to_string() => {}
        _ => panic!("the save ended otherwise: {error:?}"),
    }
    assert!(copy || matches!(error, PublishError::Io(_)), "the name stays taken: {error:?}");
    copy
}

/// How many of the failed saves and fills name a copy, none of which is there.
fn failed(folder: &Path) -> usize {
    let (mut named, mut saves, mut fills) = (0, 0, 0);
    for turn in 0..SAVES {
        let beside = folder.join(format!("beside-{turn}"));
        let answer = options().publish_file(&folder.join("saved"), |file| {
            saves += 1;
            fs::write(&beside, b"of someone else")?;
            file.write_all(b"public words")?;
            Err::<(), _>(fails())
        });
        named += usize::from(names_a_copy(answer));
        let mut granted = WritableFolder::create(folder.join(format!("granted-{turn}"))).unwrap();
        let answer = granted.fill(|within| {
            fills += 1;
            within.new_file("words")?.write_all(b"public words")?;
            Err::<(), _>(fails())
        });
        named += usize::from(names_a_copy(answer));
    }
    println!("  writers that ran: {saves} of {SAVES} saves, {fills} of folders to fill");
    assert_eq!((saves, fills), (SAVES, SAVES));
    named + remove_left().len()
}

/// How many paths are named once the copy is closed and a later file has its number, and whether one
/// got it.
fn later(folder: &Path) -> (usize, bool) {
    let mut open = None;
    let answer = options().publish_file(&folder.join("saved"), |file| {
        file.write_all(b"public words")?;
        open = Some(file.try_clone()?);
        Err::<(), _>(fails())
    });
    println!("  the answer names a copy: {}", names_a_copy(answer));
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
    (remove_left().len(), same.is_some())
}

/// How many paths are named once eight threads are through and nothing of theirs is open.
fn threads(folder: &Path) -> usize {
    let [ran, saved, taken, named] = [const { AtomicUsize::new(0) }; 4];
    std::thread::scope(|scope| {
        for thread in 0..8 {
            let (ran, saved, taken, named) = (&ran, &saved, &taken, &named);
            scope.spawn(move || {
                for turn in 0..SAVES {
                    let mut open = None;
                    let path = folder.join(format!("saved-{thread}-{turn}"));
                    let answer = options().publish_file(&path, |file| {
                        ran.fetch_add(1, Ordering::Relaxed);
                        file.write_all(b"public words")?;
                        if turn % 4 == 3 {
                            open = Some(file.try_clone()?);
                        }
                        if turn % 2 == 1 { Err(fails()) } else { Ok(()) }
                    });
                    match answer {
                        // Named rightly here: the copy that the turn holds open, or a file that
                        // another thread made in the same moment, with the number of the copy.
                        failed if turn % 2 == 1 => {
                            named.fetch_add(names_a_copy(failed).into(), Ordering::Relaxed);
                        }
                        Ok(_) => {
                            saved.fetch_add(1, Ordering::Relaxed);
                        }
                        // The cleanup of the first thread came before the naming.
                        Err(PublishError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                            taken.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(other) => panic!("the save ended otherwise: {other:?}"),
                    }
                    drop(open);
                    if thread == 0 {
                        remove_left();
                    }
                }
            });
        }
    });
    let [ran, saved, taken, named] = [ran, saved, taken, named].map(AtomicUsize::into_inner);
    println!("  writers that ran: {ran}; saved {saved}, taken by a cleanup {taken}, named {named}");
    assert_eq!((ran, saved + taken), (8 * SAVES, 4 * SAVES));
    std::thread::sleep(Duration::from_millis(300));
    remove_left();
    remove_left().len()
}

fn main() {
    let mut arguments = std::env::args().skip(1);
    let (case, folder) = (arguments.next().unwrap(), PathBuf::from(arguments.next().unwrap()));
    let folder = fs::canonicalize(folder).unwrap();
    let (named, shown) = match &*case {
        "failed" => (failed(&folder), true),
        "later" => later(&folder),
        "threads" => (threads(&folder), true),
        other => panic!("{other}"),
    };
    let there = names(&folder).iter().filter(|name| name.starts_with('.')).count();
    println!("{case}: {named} answers name a copy, {there} are there");
    std::process::exit(match (named != 0 || there != 0, shown) {
        (true, _) => 1,
        (false, true) => 0,
        (false, false) => 3,
    });
}
