//! Saves that fail, and what their cleanup tells afterwards, through the public API alone, for
//! AUD-098-API002, FUN007 and API003.
//!
//! `cleanup kept FOLDER`: a writer that leaves a copy of its handle open, as a thread that still
//! uses it does. `cleanup saves FOLDER N`: N saves in one folder whose writers fail together.
//! `cleanup pairs FOLDER N`: N pairs of calls of `remove_left` at the same time.
use secret_protection_core::{PublishError, SaveOptions, remove_left};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Barrier;

const WORDS: &[u8] = b"public words";

fn fails() -> io::Error {
    io::Error::other("the writer fails")
}

/// The files anywhere beneath `folder` that hold what was written.
fn copies(folder: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(copies(&path));
        } else if std::fs::read(&path).unwrap() == WORDS {
            found.push(path);
        }
    }
    found
}

/// Exit 1 where a copy that the save made stays and a call of `remove_left` names nothing.
fn kept(folder: &Path) -> bool {
    let mut open = None;
    let answer =
        SaveOptions::new()
            .allow_open_volume()
            .publish_file(&folder.join("saved"), |file| {
                file.write_all(WORDS)?;
                open = Some(file.try_clone()?);
                Err(fails())
            });
    println!("the save: {}", answer.unwrap_err());
    let mut forgotten = false;
    for call in 1..=3 {
        let (named, there) = (remove_left().len(), copies(folder));
        println!("call {call} of remove_left names {named}; the words lie in {there:?}");
        forgotten |= named == 0 && !there.is_empty();
    }
    drop(open);
    let named = remove_left().len();
    let stays = std::fs::read_dir(folder).unwrap().count();
    println!("the handle closed, a call names {named}; {stays} entries stay in the folder");
    forgotten || named == 0 && stays != 0
}

fn saves(folder: &Path, count: usize) {
    let start = Barrier::new(count);
    std::thread::scope(|all| {
        for number in 0..count {
            let start = &start;
            all.spawn(move || {
                let answer = SaveOptions::new().publish_file(
                    &folder.join(format!("saved-{number}")),
                    |file| {
                        file.write_all(WORDS)?;
                        start.wait();
                        Err(fails())
                    },
                );
                match answer.unwrap_err() {
                    PublishError::LeftCopy { staging, .. } => {
                        println!("told {}", staging.display())
                    }
                    PublishError::Io(_) => println!("plain"),
                    other => panic!("{other}"),
                }
            });
        }
    });
    for path in remove_left() {
        println!("left {}", path.display());
    }
}

/// Exit 1 where a call names nothing though everything stays.
fn pairs(folder: &Path, rounds: usize) -> bool {
    let mode =
        |bits| std::fs::set_permissions(folder, std::fs::Permissions::from_mode(bits)).unwrap();
    for number in 0..20 {
        let failed =
            SaveOptions::new().publish_file(&folder.join(format!("saved-{number}")), |file| {
                file.write_all(WORDS)?;
                mode(0o500);
                Err(fails())
            });
        assert!(matches!(failed, Err(PublishError::LeftCopy { .. })));
        mode(0o700);
    }
    mode(0o500);
    let alone = remove_left().len();
    let mut empty = 0;
    for _ in 0..rounds {
        let start = Barrier::new(2);
        let call = || {
            start.wait();
            remove_left().len()
        };
        empty += std::thread::scope(|two| {
            let calls = [two.spawn(call), two.spawn(call)];
            calls
                .map(|call| usize::from(call.join().unwrap() == 0))
                .iter()
                .sum::<usize>()
        });
    }
    let after = remove_left().len();
    mode(0o700);
    println!(
        "{alone} stay, and a call alone names {alone}; of {} calls in pairs {empty} named none; a call after them names {after}",
        2 * rounds
    );
    println!("the folder allowed again: {} stay", remove_left().len());
    empty != 0
}

fn main() {
    let mut words = std::env::args().skip(1);
    let how = words.next().expect("kept, saves or pairs");
    let folder = PathBuf::from(words.next().expect("a folder"));
    let count = words
        .next()
        .and_then(|count| count.parse().ok())
        .unwrap_or(1);
    let wrong = match how.as_str() {
        "kept" => kept(&folder),
        "saves" => {
            saves(&folder, count);
            false
        }
        "pairs" => pairs(&folder, count),
        other => panic!("{other}: kept, saves or pairs"),
    };
    std::process::exit(i32::from(wrong));
}
