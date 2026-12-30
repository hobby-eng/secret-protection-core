//! AUD-083-FUN001: a save on a mount that gives each name of a file a number of its own, whose server
//! refuses to remove the second name by which the save learns that, while the file DENY is there.
//!
//!     second_name FOLDER DENY [open]
//!
//! FOLDER, of mode 0700, lies on the patched server that second-name.sh starts; with `open`, where the
//! server got that word too, the saves allow an open volume. In a private folder and beside the name:
//! the save answers `Replaced`, `remove_left` names what stays each time it is asked and removes it once
//! the server lets it, and what someone else put at the second name meanwhile stays, but on an open
//! volume, where the name alone tells it. Exits with 1 where any of that does not hold.

use std::io::Write;
use std::path::{Path, PathBuf};

use secret_protection_core::{PublishError, SaveOptions, remove_left};

const WORDS: &[u8] = b"public words";

fn files_beneath(folder: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files_beneath(&path));
        } else {
            found.push(path);
        }
    }
    found
}

fn main() {
    let mut arguments = std::env::args_os().skip(1).map(PathBuf::from);
    let folder = std::fs::canonicalize(arguments.next().expect("a folder on the mount")).unwrap();
    let deny = arguments.next().expect("the file that has the server refuse");
    let open = arguments.next().is_some();
    let plain = if open { SaveOptions::new().allow_open_volume() } else { SaveOptions::new() };
    let mut failed = 0;
    let mut check = |holds: bool, what: &str| {
        println!("{} {what}", if holds { "ok  " } else { "FAIL" });
        failed += i32::from(!holds);
    };
    for (mode, options) in [
        ("private folder", plain),
        ("beside the name", plain.stage_beside()),
    ] {
        for taken in [false, true] {
            if taken && open {
                continue;
            }
            println!("{mode}{}", if taken { ", the second name taken by another" } else { "" });
            std::fs::write(&deny, b"").unwrap();
            let name = folder.join("saved");
            let saved = options.publish_file(&name, |file| file.write_all(WORDS));
            check(matches!(saved, Err(PublishError::Replaced(_))), &format!("answer: {saved:?}"));
            std::fs::remove_file(&name).unwrap();
            let stays = files_beneath(&folder);
            check(stays.len() == 1, &format!("one second name stays: {stays:?}"));
            let second = &stays[0];
            check(std::fs::read(second).unwrap() == WORDS, "it holds what was saved");
            for turn in ["first", "second"] {
                let left = remove_left();
                let told = left.len() == 1 && second.starts_with(&left[0]);
                check(told && second.exists(), &format!("refused, the {turn} call names it: {left:?}"));
            }
            std::fs::remove_file(&deny).unwrap();
            if taken {
                // Under a name of its own, so that the server does not count it as the second one.
                std::fs::rename(second, folder.join("away")).unwrap();
                std::fs::write(second, b"theirs").unwrap();
                let left = remove_left();
                check(left.len() == 1, &format!("another's is named: {left:?}"));
                check(std::fs::read(second).unwrap() == b"theirs", "another's stays");
                std::fs::remove_file(second).unwrap();
                std::fs::remove_file(folder.join("away")).unwrap();
                if second.parent() != Some(&folder) {
                    std::fs::remove_dir(second.parent().unwrap()).unwrap();
                }
            } else {
                let left = remove_left();
                check(left.is_empty(), &format!("allowed, nothing is named: {left:?}"));
            }
            let entries = std::fs::read_dir(&folder).unwrap().count();
            check(entries == 0, &format!("entries left in the folder: {entries}"));
            for entry in std::fs::read_dir(&folder).unwrap() {
                let path = entry.unwrap().path();
                let _ = std::fs::remove_dir_all(&path).or_else(|_| std::fs::remove_file(&path));
            }
        }
    }
    println!("failed: {failed}");
    std::process::exit(i32::from(failed != 0));
}
