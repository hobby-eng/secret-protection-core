//! `remove_left` on one thread while others save, for which its rule is to be called once no save
//! is under way. A program that ends at a stop signal may break that rule: a save may fail then,
//! but one that says it went well has saved all. A program of its own, as the cleanup takes what
//! any save of the process staged.
#![cfg(any(unix, windows))]

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use secret_protection_core::{
    PublishError, SaveOptions, StagedFolder, publish_new_file, publish_new_folder, remove_left,
};

const WORDS: &[u8] = b"public words";

/// One test at a time: the cleanup of one would take what the other saves.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

fn scratch(name: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("spc-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    // A save stages beside the name only in a folder of this user alone.
    SaveOptions::new().make_folders(&folder).unwrap();
    fs::canonicalize(folder).unwrap()
}

/// What a cleanup took from a save while its writer was at work is given no name: neither a folder
/// that lacks what was made before, nor a file.
#[test]
fn what_a_cleanup_took_is_not_published() {
    let _alone = alone();
    let place = scratch("taken");
    let folder = publish_new_folder(&place.join("folder"), |staged| {
        staged.new_file("first")?.write_all(WORDS)?;
        // Open, it keeps the folder there on Windows. On Unix one that may not be written does.
        let inner = staged.new_folder("inner")?;
        inner.new_file("kept")?.write_all(WORDS)?;
        let writable = |yes: bool| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = if yes { 0o700 } else { 0o500 };
                fs::set_permissions(inner.path(), fs::Permissions::from_mode(mode)).unwrap();
            }
            let _ = yes;
        };
        writable(false);
        remove_left();
        writable(true);
        drop(inner);
        // Where the folder is gone already the save fails here.
        staged.new_file("last")?.write_all(WORDS)
    });
    let file = publish_new_file(&place.join("file"), |file| {
        file.write_all(WORDS)?;
        remove_left();
        file.write_all(WORDS)
    });
    assert!(folder.is_err());
    assert!(
        matches!(&file, Err(PublishError::Io(error)) if error.kind() == ErrorKind::NotFound),
        "{file:?}"
    );
    for name in ["folder", "file"] {
        assert!(fs::symlink_metadata(place.join(name)).is_err(), "{name}");
    }
    assert!(remove_left().is_empty());
    fs::remove_dir_all(&place).unwrap();
}

/// However a cleanup falls into a save, right at the naming too: what was saved is whole, and a save
/// that failed left nothing at the name.
#[test]
fn what_is_saved_is_whole_whenever_a_cleanup_comes() {
    const FILES: [&str; 3] = ["one", "two", "three"];
    let long = Duration::from_secs(4);
    let _alone = alone();
    let place = scratch("whole");
    let done = AtomicBool::new(false);
    let folder_with = |staged: &StagedFolder| {
        FILES
            .iter()
            .try_for_each(|name| staged.new_file(name)?.write_all(WORDS))
    };
    let is_whole = |path: &Path| fs::read(path).is_ok_and(|words| words == WORDS);
    let ways = [
        SaveOptions::new(),
        SaveOptions::new().stage_beside(),
        SaveOptions::new().reserve_name(),
    ];
    let save = |turn: usize| {
        let way = &ways[turn / 2 % ways.len()];
        let path = place.join(turn.to_string());
        if turn.is_multiple_of(2) {
            let saved = way.publish_folder(&path, folder_with).map(|_| ());
            (saved, FILES.map(|name| path.join(name)).to_vec(), path)
        } else {
            let saved = way.publish_file(&path, |file| file.write_all(WORDS));
            (saved.map(|_| ()), vec![path.clone()], path)
        }
    };
    let start = Instant::now();
    let first = 2 * ways.len();
    for turn in 0..first {
        save(turn).0.unwrap();
    }
    let a_save = start.elapsed() / u32::try_from(first).unwrap();
    std::thread::scope(|scope| {
        let cleanup = scope.spawn(|| {
            // At another moment of a save each time, and not in every one.
            for turn in 0_u32.. {
                if done.load(Ordering::Relaxed) {
                    break;
                }
                remove_left();
                std::thread::sleep(a_save * (turn * 37 % 300) / 100);
            }
        });
        let (mut saved, mut failed) = (0, 0);
        let mut wrong = Vec::new();
        let start = Instant::now();
        for turn in (first..4000).take_while(|_| start.elapsed() < long) {
            let (answer, files, path) = save(turn);
            let right = match &answer {
                Ok(()) => files.iter().all(|file| is_whole(file)),
                Err(PublishError::Io(_)) => fs::symlink_metadata(&path).is_err(),
                Err(_) => false,
            };
            match answer {
                Ok(()) => saved += 1,
                Err(_) => failed += 1,
            }
            if !right {
                wrong.push(format!("{turn}: {answer:?}"));
            }
        }
        done.store(true, Ordering::Relaxed);
        cleanup.join().unwrap();
        assert!(saved > 0 && failed > 0, "{saved} saved, {failed} failed");
        assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
    });
    // A save ends what a cleanup began.
    assert!(remove_left().is_empty());
    let beside = fs::read_dir(&place).unwrap().filter(|entry| {
        let name = entry.as_ref().unwrap().file_name();
        name.to_string_lossy().parse::<usize>().is_err()
    });
    assert_eq!(beside.count(), 0);
    fs::remove_dir_all(&place).unwrap();
}
