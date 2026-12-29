//! Saves on a real volume without access rights that is taken away while they run, as a flash
//! drive pulled out: each must answer that its copy stays, and the copy must be there once the
//! drive is back. The unit tests stand in for such a drive; this one meets what a system answers of
//! a real one. Three variables name what it needs: `SECRET_PROTECTION_CORE_OPEN_VOLUME` a folder
//! on the volume, as for `open_volume.rs`, `SECRET_PROTECTION_CORE_DRIVE_GOES` a program that takes
//! the volume away, and `SECRET_PROTECTION_CORE_DRIVE_RETURNS` one that brings it back to the same
//! path. Run it with `--ignored` where they are set, as the workflow does on Linux, macOS and
//! Windows.
#![cfg(any(unix, windows))]

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use secret_protection_core::{
    PublishError, SaveOptions, StagedFolder, WritableFolder, remove_left,
};

#[path = "support/saves.rs"]
mod saves;
#[path = "support/there.rs"]
mod there;
use saves::{is_the_writers, writer_fails};

const WORDS: &[u8] = b"public words";

fn named(variable: &str) -> PathBuf {
    std::env::var_os(variable)
        .unwrap_or_else(|| panic!("{variable} is not set"))
        .into()
}

/// Runs the program that `variable` names to its end.
fn run(variable: &str) {
    let ended = std::process::Command::new(named(variable))
        .status()
        .unwrap();
    assert!(ended.success(), "{variable}: {ended}");
}

fn write(file: &mut File) -> io::Result<()> {
    file.write_all(WORDS)?;
    file.sync_all()
}

fn write_in(folder: &StagedFolder) -> io::Result<()> {
    write(&mut folder.new_file("part")?)
}

/// What each writer answers once the drive went.
fn gone<T>() -> io::Result<T> {
    Err(writer_fails())
}

/// Where `answer`, of a save whose writer failed once the drive went, says that the copy stays.
fn staying<T: std::fmt::Debug>(answer: Option<Result<T, PublishError>>) -> PathBuf {
    match answer.expect("the writer before it failed") {
        Err(PublishError::LeftCopy { staging, cause }) if is_the_writers(&cause) => staging,
        other => panic!("{other:?}"),
    }
}

fn left() -> Vec<PathBuf> {
    let mut left = remove_left();
    left.sort();
    left
}

/// On Windows `remove_left` removes what the saves left once the drive is back; on Unix, where it
/// is mounted anew, it still names them. It never knows of the folder that was being filled.
#[test]
#[ignore = "needs a volume and programs that take it away and bring it back"]
fn saves_whose_drive_is_taken_out_say_that_their_copies_stay() {
    let volume = named("SECRET_PROTECTION_CORE_OPEN_VOLUME");
    let folder = volume.join(format!("taken-out-{}", std::process::id()));
    fs::create_dir(&folder).unwrap();
    let options = SaveOptions::new().allow_open_volume();
    let mut granted = WritableFolder::create(folder.join("granted")).unwrap();

    // Each runs in the writer of the next, so that the drive goes while all five do.
    let mut filled = None;
    let mut fill = || {
        filled = Some(granted.fill(|folder| {
            write_in(folder)?;
            run("SECRET_PROTECTION_CORE_DRIVE_GOES");
            gone::<()>()
        }));
    };
    let mut exported = None;
    let mut export = || {
        exported = Some(options.publish_folder(&folder.join("export"), |staged| {
            write_in(staged)?;
            fill();
            gone::<()>()
        }));
    };
    let mut beside = None;
    let mut save_beside = || {
        let options = options.stage_beside();
        beside = Some(options.publish_file(&folder.join("beside.txt"), |file| {
            write(file)?;
            export();
            gone()
        }));
    };
    // In the volume's topmost folder, which a FAT volume that cannot be read still lists on Linux.
    let mut topmost = None;
    let mut save_topmost = || {
        let options = options.stage_beside();
        topmost = Some(options.publish_file(&volume.join("topmost.txt"), |file| {
            write(file)?;
            save_beside();
            gone()
        }));
    };
    let saved = options.publish_file(&folder.join("words.txt"), |file| {
        write(file)?;
        save_topmost();
        gone()
    });

    let (saved, exported) = (staying(Some(saved)), staying(exported));
    let (beside, topmost) = (staying(beside), staying(topmost));
    assert_eq!(staying(filled), granted.path());
    let mut copies = [&saved, &exported, &beside, &topmost].map(PathBuf::clone);
    copies.sort();
    // Twice, as a system may tell only the first of a write that failed.
    for _ in 0..2 {
        assert_eq!(left(), copies);
    }
    // Nor is the folder said to be removed, though the system may find it empty.
    let granted_at = granted.path().to_owned();
    let removed = granted.remove();
    assert!(removed.is_err(), "{}", granted_at.display());

    run("SECRET_PROTECTION_CORE_DRIVE_RETURNS");
    // Beside the name, but on Windows in a private folder all the same.
    let staged = |at: &Path, name| match cfg!(windows) {
        true => at.join(name),
        false => at.to_owned(),
    };
    for copy in [
        saved.join("words.txt"),
        exported.join("export").join("part"),
        staged(&beside, "beside.txt"),
        staged(&topmost, "topmost.txt"),
        granted_at.join("part"),
    ] {
        assert_eq!(fs::read(&copy).unwrap(), WORDS, "{}", copy.display());
    }
    if cfg!(windows) {
        assert_eq!(left(), Vec::<PathBuf>::new());
        assert!(
            copies.iter().all(|copy| !crate::there::is_there(copy)),
            "{copies:?}"
        );
    } else {
        assert_eq!(left(), copies);
        assert!(
            copies.iter().all(|copy| crate::there::is_there(copy)),
            "{copies:?}"
        );
        fs::remove_file(&topmost).unwrap();
    }
    fs::remove_dir_all(&folder).unwrap();
}
