//! `remove_left` on one thread while others save, for which its rule is to be called once no save
//! is under way. A program that ends at a stop signal may break that rule: a save may fail then,
//! but one that says it went well has saved all. A program of its own, as the cleanup takes what
//! any save of the process staged.
#![cfg(any(unix, windows))]

use std::cell::{Cell, RefCell};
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

/// Whether nothing is at `path`: another error than that tells nothing of it.
fn is_absent(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == ErrorKind::NotFound)
}

/// What a cleanup took from a save while its writer was at work is given no name: neither a folder
/// that lacks what was made before, nor a file.
#[test]
fn what_a_cleanup_took_is_not_published() {
    let _alone = alone();
    let place = scratch("taken");
    // How far a writer came: one that fails before the cleanup fails its save too.
    let came_to = RefCell::new(Vec::new());
    let note = |what: &'static str| came_to.borrow_mut().push(what);
    let whole = ["made", "cleaned", "went on"];
    let folder = publish_new_folder(&place.join("folder"), |staged| {
        staged.new_file("first")?.write_all(WORDS)?;
        // Open, it keeps the folder there on Windows. On Unix one that may not be written does.
        let inner = staged.new_folder("inner")?;
        inner.new_file("kept")?.write_all(WORDS)?;
        let writable = |yes: bool| {
            // The cleanup takes the folder all the same for a user whom its mode does not stop.
            #[cfg(unix)]
            if fs::symlink_metadata(inner.path()).is_ok() {
                use std::os::unix::fs::PermissionsExt;
                let mode = if yes { 0o700 } else { 0o500 };
                fs::set_permissions(inner.path(), fs::Permissions::from_mode(mode)).unwrap();
            }
            let _ = yes;
        };
        note("made");
        writable(false);
        remove_left();
        note("cleaned");
        writable(true);
        drop(inner);
        // Where the folder is gone already the save fails here.
        let last = staged.new_file("last");
        let last = last.and_then(|mut file| file.write_all(WORDS));
        note("went on");
        last
    });
    assert_eq!(came_to.take(), whole, "{folder:?}");
    let file = publish_new_file(&place.join("file"), |file| {
        file.write_all(WORDS)?;
        note("made");
        remove_left();
        note("cleaned");
        let more = file.write_all(WORDS);
        note("went on");
        more
    });
    assert_eq!(came_to.take(), whole, "{file:?}");
    // A writer that fails after the cleanup has its own error told.
    let stopped = publish_new_file(&place.join("stopped"), |file| {
        file.write_all(WORDS)?;
        note("made");
        remove_left();
        note("cleaned");
        Err::<(), _>(ErrorKind::WriteZero.into())
    });
    assert_eq!(came_to.take(), whole[..2], "{stopped:?}");
    assert!(folder.is_err());
    assert!(
        matches!(&stopped, Err(PublishError::Io(error)) if error.kind() == ErrorKind::WriteZero),
        "{stopped:?}"
    );
    assert!(
        matches!(&file, Err(PublishError::Io(error)) if error.kind() == ErrorKind::NotFound),
        "{file:?}"
    );
    for name in ["folder", "file", "stopped"] {
        assert!(is_absent(&place.join(name)), "{name}");
    }
    assert!(remove_left().is_empty());
    fs::remove_dir_all(&place).unwrap();
}

/// One save and its answer.
#[derive(Debug)]
struct Saved {
    answer: Result<(), PublishError>,
    /// Whether its writer had written all, and what was to be done meanwhile was done.
    wrote: bool,
    path: PathBuf,
    /// The files that a save that went well has, with their words.
    files: Vec<PathBuf>,
}

impl Saved {
    /// Whether all is there that the save says it saved, or nothing where it failed.
    fn is_right(&self) -> bool {
        let is_whole = |path: &PathBuf| fs::read(path).is_ok_and(|words| words == WORDS);
        match &self.answer {
            Ok(()) => self.files.iter().all(is_whole),
            Err(PublishError::Io(_)) => is_absent(&self.path),
            Err(_) => false,
        }
    }
}

/// However a cleanup falls into a save, right at the naming too: what was saved is whole, also after
/// all later cleanups, and a save that failed left nothing at the name. First each way to save with
/// no cleanup, then with a whole one on another thread while the writer is at work, and again with
/// none; then many saves, with a cleanup at another moment of them each time, whose outcome is open.
#[test]
fn what_is_saved_is_whole_whenever_a_cleanup_comes() {
    const FILES: [&str; 3] = ["one", "two", "three"];
    let long = Duration::from_secs(4);
    let _alone = alone();
    let place = scratch("whole");
    let options = [
        SaveOptions::new(),
        SaveOptions::new().stage_beside(),
        SaveOptions::new().reserve_name(),
    ];
    // Each as a folder and as a file.
    let ways = 2 * options.len();
    let save = |turn: usize, meanwhile: fn()| {
        let options = &options[turn / 2 % options.len()];
        let path = place.join(turn.to_string());
        let wrote = Cell::new(false);
        let (answer, files) = if turn.is_multiple_of(2) {
            let saved = options.publish_folder(&path, |staged: &StagedFolder| {
                for name in FILES {
                    staged.new_file(name)?.write_all(WORDS)?;
                }
                meanwhile();
                wrote.set(true);
                Ok(())
            });
            let files = FILES.map(|name| path.join(name)).to_vec();
            (saved.map(|_| ()), files)
        } else {
            let saved = options.publish_file(&path, |file| {
                file.write_all(WORDS)?;
                meanwhile();
                wrote.set(true);
                Ok(())
            });
            (saved.map(|_| ()), vec![path.clone()])
        };
        Saved {
            answer,
            wrote: wrote.get(),
            path,
            files,
        }
    };
    let start = Instant::now();
    let mut all: Vec<Saved> = (0..ways).map(|turn| save(turn, || ())).collect();
    let a_save = start.elapsed() / u32::try_from(ways).unwrap();
    let cleaned = || {
        std::thread::spawn(remove_left).join().unwrap();
    };
    all.extend((ways..2 * ways).map(|turn| save(turn, cleaned)));
    all.extend((2 * ways..3 * ways).map(|turn| save(turn, || ())));
    for (turn, Saved { answer, wrote, .. }) in all.iter().enumerate() {
        let taken =
            matches!(answer, Err(PublishError::Io(error)) if error.kind() == ErrorKind::NotFound);
        let as_arranged = if turn / ways == 1 {
            taken
        } else {
            answer.is_ok()
        };
        assert!(as_arranged && *wrote, "{turn}: {answer:?}, wrote: {wrote}");
    }
    let done = AtomicBool::new(false);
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
        let start = Instant::now();
        while all.len() < 4000 && start.elapsed() < long {
            all.push(save(all.len(), || ()));
        }
        done.store(true, Ordering::Relaxed);
        cleanup.join().unwrap();
    });
    // A save ends what a cleanup began.
    assert!(remove_left().is_empty());
    let wrong: Vec<_> = all.iter().filter(|saved| !saved.is_right()).collect();
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
    // Nothing else lies there.
    let saved = all.iter().filter(|saved| saved.answer.is_ok()).count();
    assert_eq!(fs::read_dir(&place).unwrap().count(), saved);
    fs::remove_dir_all(&place).unwrap();
}
