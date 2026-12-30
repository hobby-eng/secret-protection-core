//! Saves on a real volume that keeps no access rights, such as FAT32 or exFAT, whose folder the
//! variable `SECRET_PROTECTION_CORE_OPEN_VOLUME` names: run with `--ignored` once one is mounted,
//! as the workflow does on Linux, macOS and Windows. The unit tests stand in for such a volume;
//! this one meets what a real one answers. On Linux it is mounted with this user as the owner and a
//! mask that leaves a file its execute bits, as `umask=0022` or `umask=0077` do: under one that
//! shows each file as 0600, nothing tells the volume from one that keeps modes. NTFS as ntfs-3g
//! mounts it is one too, with hard links and no rename that refuses a taken name.
#![cfg(any(unix, windows))]
#![allow(
    clippy::print_stdout,
    reason = "the run's log tells which options the real volume needed"
)]

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use secret_protection_core::{
    PathPlace, PublishError, SaveOptions, Saved, StagedFolder, WritableFolder, path_place,
    publish_new_file,
};

#[path = "support/saves.rs"]
mod saves;
use saves::{failed_by_its_writer, refuses_no_taken_name, writer_fails};

const WORDS: &[u8] = b"public words";

/// The turn of a test: `remove_left` takes what any save of the process staged, so that the test
/// which calls it runs alone.
#[expect(dead_code, reason = "held until the test ends")]
enum Turn {
    Among(RwLockReadGuard<'static, ()>),
    Alone(RwLockWriteGuard<'static, ()>),
}

static TURNS: RwLock<()> = RwLock::new(());

/// A new folder on the volume, removed with what it holds when dropped.
struct Scratch(PathBuf, #[expect(dead_code, reason = "held")] Turn);

impl Scratch {
    fn new(name: &str) -> Self {
        let turn = TURNS.read().unwrap_or_else(PoisonError::into_inner);
        Self::made(name, Turn::Among(turn))
    }

    /// For a test that calls `remove_left`.
    #[cfg(unix)]
    fn alone(name: &str) -> Self {
        let turn = TURNS.write().unwrap_or_else(PoisonError::into_inner);
        Self::made(name, Turn::Alone(turn))
    }

    fn made(name: &str, turn: Turn) -> Self {
        let volume = std::env::var_os("SECRET_PROTECTION_CORE_OPEN_VOLUME")
            .expect("SECRET_PROTECTION_CORE_OPEN_VOLUME names a folder on the volume");
        let folder = Path::new(&volume).join(format!("{name}-{}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        // As the library names it, whatever links the path given goes through.
        #[cfg(unix)]
        let folder = fs::canonicalize(folder).unwrap();
        let scratch = Self(folder, turn);
        #[cfg(target_os = "linux")]
        scratch.shows_what_it_is();
        scratch
    }

    /// Fails with what to mount instead where a file here reads back as this user's with mode 0600.
    #[cfg(target_os = "linux")]
    fn shows_what_it_is(&self) {
        use std::os::unix::fs::PermissionsExt;
        let probe = self.0.join("probe");
        fs::write(&probe, b"").unwrap();
        let mode = fs::metadata(&probe).unwrap().permissions().mode() & 0o777;
        fs::remove_file(&probe).unwrap();
        assert_ne!(
            mode, 0o600,
            "mount the volume with a mask that leaves a file its execute bits, as umask=0077"
        );
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            // macOS keeps attributes beside a file there, in one of its own.
            .filter(|name| !name.starts_with("._"))
            .collect();
        names.sort();
        names
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn save(options: SaveOptions, path: &Path) -> Result<Saved, PublishError> {
    options.publish_file(path, |file| file.write_all(WORDS))
}

/// The options that save on this volume: `reserve_name` only where a try without it answers that
/// the volume has no way to refuse a taken name.
fn options_that_save(scratch: &Scratch) -> SaveOptions {
    let open = SaveOptions::new().allow_open_volume();
    let options = match open.try_folder(&scratch.0) {
        Ok(saved) => {
            println!("the volume refuses a taken name by itself");
            assert!(!saved.is_private());
            open
        }
        Err(error) if refuses_no_taken_name(&error) => {
            println!("the volume needs a name reserved");
            let refused = save(open, &scratch.0.join("probe"));
            assert!(refused.is_err_and(|error| refuses_no_taken_name(&error)));
            let options = open.reserve_name();
            assert!(!options.try_folder(&scratch.0).unwrap().is_private());
            options
        }
        Err(error) => panic!("{error}"),
    };
    assert_eq!(scratch.names(), [""; 0]);
    options
}

/// Whether the volume that the file `saved` lies on has hard links.
fn has_hard_links(saved: &Path) -> bool {
    let link = saved.with_extension("link");
    fs::hard_link(saved, &link).is_ok_and(|()| fs::remove_file(&link).is_ok())
}

#[test]
#[ignore = "needs a volume without access rights"]
fn a_plain_save_is_refused_and_leaves_nothing() {
    let scratch = Scratch::new("plain");
    let path = scratch.0.join("words.txt");
    let refused = publish_new_file(&path, |file| file.write_all(WORDS));
    assert!(
        matches!(&refused, Err(PublishError::Io(error)) if error.kind() == ErrorKind::PermissionDenied),
        "{refused:?}"
    );
    let tried = SaveOptions::new().try_folder(&scratch.0);
    assert!(
        matches!(&tried, Err(PublishError::Io(error))
            if error.kind() == ErrorKind::PermissionDenied),
        "{tried:?}"
    );
    let reserved = SaveOptions::new().reserve_file(&path);
    assert_eq!(reserved.unwrap_err().kind(), ErrorKind::PermissionDenied);
    assert_eq!(scratch.names(), [""; 0]);
}

#[test]
#[ignore = "needs a volume without access rights"]
fn a_save_that_allows_the_volume_is_whole_and_replaces_nothing() {
    let scratch = Scratch::new("allowed");
    let options = options_that_save(&scratch);
    for (name, options) in [("a.txt", options), ("b.txt", options.stage_beside())] {
        let path = scratch.0.join(name);
        assert!(!save(options, &path).unwrap().is_private());
        assert_eq!(fs::read(&path).unwrap(), WORDS);
        let again = options.publish_file(&path, |file| file.write_all(b"other words"));
        assert!(matches!(again, Err(PublishError::Taken(_))), "{again:?}");
        assert_eq!(fs::read(&path).unwrap(), WORDS);
        let folder = scratch.0.join(format!("{name}.d"));
        let fill = |options: SaveOptions, words: &[u8]| {
            options.publish_folder(&folder, |staged| {
                staged.new_file("inner.txt")?.write_all(words)
            })
        };
        let mut options = options;
        let mut made = fill(options, WORDS);
        // A hard link refuses a taken name for a file alone: a folder may need it reserved there.
        if made.as_ref().is_err_and(refuses_no_taken_name) && has_hard_links(&path) {
            println!("a folder needs a name reserved");
            options = options.reserve_name();
            made = fill(options, WORDS);
        }
        assert!(!made.unwrap().1.is_private());
        assert_eq!(fs::read(folder.join("inner.txt")).unwrap(), WORDS);
        let again = fill(options, b"other words");
        assert!(matches!(again, Err(PublishError::Taken(_))), "{again:?}");
        assert_eq!(fs::read(folder.join("inner.txt")).unwrap(), WORDS);
        let failed = options.publish_file(&scratch.0.join("failed.txt"), |file| {
            file.write_all(WORDS)?;
            Err(writer_fails())
        });
        assert!(failed_by_its_writer(&failed), "{failed:?}");
    }
    assert_eq!(scratch.names(), ["a.txt", "a.txt.d", "b.txt", "b.txt.d"]);
}

#[test]
#[ignore = "needs a volume without access rights"]
fn a_reserved_file_is_filled_or_removed() {
    let scratch = Scratch::new("reserved");
    let open = SaveOptions::new().allow_open_volume();
    let path = scratch.0.join("words.txt");
    let mut reserved = open.reserve_file(&path).unwrap();
    assert!(!reserved.is_private());
    let again = open.reserve_file(&path);
    assert_eq!(again.unwrap_err().kind(), ErrorKind::AlreadyExists);
    reserved.fill(|file| file.write_all(WORDS)).unwrap();
    drop(reserved);
    assert_eq!(fs::read(&path).unwrap(), WORDS);
    open.reserve_file(&scratch.0.join("left.txt"))
        .unwrap()
        .remove()
        .unwrap();
    drop(open.reserve_file(&scratch.0.join("dropped.txt")).unwrap());
    let made = open.make_folders(&scratch.0.join("one/two")).unwrap();
    assert_eq!(made, [scratch.0.join("one"), scratch.0.join("one/two")]);
    assert_eq!(scratch.names(), ["one", "words.txt"]);
}

/// A save there knows its file by the number that its handle and its name both tell once it is
/// renamed, whatever number it had before.
#[cfg(unix)]
#[test]
#[ignore = "needs a volume without access rights"]
fn a_renamed_file_has_one_number() {
    use std::os::unix::fs::MetadataExt;
    let scratch = Scratch::new("numbers");
    for words in [WORDS, b""] {
        let staged = scratch.0.join(".staging-0123456789abcdef");
        let mut file = fs::File::create_new(&staged).unwrap();
        file.write_all(words).unwrap();
        file.sync_all().unwrap();
        let before = file.metadata().unwrap().ino();
        let named = scratch.0.join("words.txt");
        fs::rename(&staged, &named).unwrap();
        let held = file.metadata().unwrap().ino();
        let found = fs::symlink_metadata(&named).unwrap().ino();
        println!(
            "{} bytes: {before}, renamed {held}, by its name {found}",
            words.len()
        );
        assert_eq!(held, found);
        fs::remove_file(&named).unwrap();
    }
}

/// Where another program removes the save's private folder, or the folder being filled, while the
/// writer runs, nothing is left, and the answer does not say that a copy stays: a removed folder
/// lists nothing, as one does on Linux that a FAT volume can no longer read. Windows holds both.
#[cfg(unix)]
#[test]
#[ignore = "needs a volume without access rights"]
fn a_folder_removed_meanwhile_leaves_nothing() {
    let scratch = Scratch::new("removed");
    let remove_staged = || fs::remove_dir_all(scratch.0.join(scratch.names().pop().unwrap()));
    let open = SaveOptions::new().allow_open_volume();
    let file = open.publish_file(&scratch.0.join("words.txt"), |file| {
        file.write_all(WORDS)?;
        match remove_staged() {
            // As ntfs-3g keeps a file that is open in its folder, under another name.
            Err(error) if error.kind() == ErrorKind::DirectoryNotEmpty => {
                println!("not checked here: the private folder of a file, removed: {error}");
            }
            removed => removed?,
        }
        Err(writer_fails())
    });
    assert_eq!(scratch.names(), [""; 0]);
    let folder = open.publish_folder(&scratch.0.join("words"), |staged| {
        staged.new_file("words")?.write_all(WORDS)?;
        remove_staged()?;
        Err::<(), _>(writer_fails())
    });
    assert_eq!(scratch.names(), [""; 0]);
    for failed in [file.map(drop), folder.map(drop)] {
        // The writer's own failure alone.
        assert!(failed_by_its_writer(&failed), "{failed:?}");
    }
    let mut granted = WritableFolder::create(scratch.0.join("granted")).unwrap();
    let filled = granted.fill(|folder| {
        folder.new_file("words")?.write_all(WORDS)?;
        fs::remove_dir_all(scratch.0.join("granted"))
    });
    assert!(
        matches!(filled, Err(PublishError::Replaced(_))),
        "{filled:?}"
    );
    assert_eq!(scratch.names(), [""; 0]);
}

/// A file that the writer of a granted folder gave another name before it failed is told, though the
/// volume may tell it by another number by then: Windows takes that from the place of its entry in
/// the folder, which a longer name moves.
#[test]
#[ignore = "needs a volume without access rights"]
fn what_a_failed_writer_renamed_is_told() {
    let scratch = Scratch::new("renamed");
    for (index, (longer, replace)) in [
        ("b", false),
        ("a name that takes more of the folder's entries.txt", false),
        ("renamed with a replacement.txt", true),
    ]
    .into_iter()
    .enumerate()
    {
        let path = scratch.0.join(format!("granted-{index}"));
        let mut granted = WritableFolder::create(&path).unwrap();
        let failed = granted.fill(|folder| {
            folder.new_file("a")?.write_all(WORDS)?;
            fs::rename(path.join("a"), path.join(longer))?;
            if replace {
                fs::write(path.join("a"), b"")?;
            }
            Err::<(), _>(writer_fails())
        });
        assert!(
            matches!(&failed, Err(PublishError::LeftCopy { cause, .. }) if saves::is_the_writers(cause)),
            "{longer}: {failed:?}"
        );
        assert_eq!(fs::read(path.join(longer)).unwrap(), WORDS);
        drop(granted);
        fs::remove_dir_all(&path).unwrap();
    }
}

/// The same of a file staged beside its name, which is named until it is gone, and no longer, though
/// others lie there that were made just before, within the hundredth of a second that FAT keeps.
#[cfg(unix)]
#[test]
#[ignore = "needs a volume without access rights"]
fn what_was_staged_beside_and_renamed_is_named_until_it_is_gone() {
    let scratch = Scratch::alone("beside");
    let save = SaveOptions::new().allow_open_volume().stage_beside();
    let left = || {
        let left = secret_protection_core::remove_left().into_iter();
        Vec::from_iter(left.filter(|path| path.starts_with(&scratch.0)))
    };
    for replace in [false, true] {
        let mut staged = PathBuf::new();
        fs::create_dir(scratch.0.join("folder")).unwrap();
        fs::write(scratch.0.join("empty"), b"").unwrap();
        fs::write(scratch.0.join("theirs"), WORDS).unwrap();
        let failed = save.publish_file(&scratch.0.join("saved"), |file| {
            file.write_all(WORDS)?;
            let mut names = scratch.names().into_iter();
            let name = names.find(|name| name.starts_with(".staging-"));
            staged = scratch.0.join(name.unwrap());
            fs::rename(&staged, scratch.0.join("renamed"))?;
            if replace {
                fs::write(&staged, b"")?;
            }
            Err::<(), _>(writer_fails())
        });
        assert!(
            matches!(&failed, Err(PublishError::LeftCopy { staging, .. }) if *staging == staged),
            "{replace}: {failed:?}"
        );
        assert_eq!(left(), [&*staged], "{replace}");
        fs::rename(scratch.0.join("renamed"), scratch.0.join("once more")).unwrap();
        assert_eq!(left(), [&*staged], "{replace}");
        assert_eq!(fs::read(scratch.0.join("once more")).unwrap(), WORDS);
        fs::remove_file(scratch.0.join("once more")).unwrap();
        assert_eq!(left(), Vec::<PathBuf>::new(), "{replace}");
        assert_eq!(scratch.names(), ["empty", "folder", "theirs"], "{replace}");
        for file in ["empty", "theirs"] {
            fs::remove_file(scratch.0.join(file)).unwrap();
        }
        fs::remove_dir(scratch.0.join("folder")).unwrap();
    }
}

/// The volume is a local drive with a letter on Windows, and a folder granted for writing there
/// says whether it is this user's alone: on Linux by the mode the mount gives it, which its mask
/// decides, and nowhere else is it.
#[test]
#[ignore = "needs a volume without access rights"]
fn the_volume_is_told() {
    let scratch = Scratch::new("told");
    let place = path_place(scratch.0.join("new.txt"));
    if cfg!(windows) {
        assert_eq!(place, PathPlace::LocalDrive);
    } else {
        assert_eq!(place, PathPlace::Unsupported);
    }
    let folder = WritableFolder::create(scratch.0.join("granted")).unwrap();
    assert_eq!(
        folder.is_private(),
        shown_private(&scratch.0.join("granted"))
    );
    assert!(folder.still_new());
    folder.remove().unwrap();
    assert_eq!(scratch.names(), [""; 0]);
}

/// Whether the mount shows the folder at `path` as this user's alone, where the mode decides: macOS
/// ignores the owners of such a volume, and Windows finds no access list.
fn shown_private(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
        println!("the mount gives a folder mode {mode:o}");
        mode == 0o700
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

/// A folder made for writing there is filled, once a first writing that failed took away what it
/// had made, by the names alone where the volume changes a file's number.
#[test]
#[ignore = "needs a volume without access rights"]
fn a_granted_folder_is_filled_after_a_failure() {
    let scratch = Scratch::new("filled");
    let mut folder = WritableFolder::create(scratch.0.join("granted")).unwrap();
    let write = |folder: &StagedFolder| {
        folder.new_file("words")?.write_all(WORDS)?;
        folder.new_file("empty")?;
        let inner = folder.new_folder("inner")?;
        inner.new_file("words")?.write_all(WORDS)
    };
    let failed = folder.fill(|folder| {
        write(folder)?;
        Err::<(), _>(writer_fails())
    });
    assert!(failed_by_its_writer(&failed), "{failed:?}");
    assert!(folder.still_new());
    folder.fill(write).unwrap();
    let inner = scratch.0.join("granted").join("inner").join("words");
    assert_eq!(fs::read(inner).unwrap(), WORDS);
}
