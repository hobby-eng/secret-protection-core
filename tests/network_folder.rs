//! Saves on a real network folder, which the variable `SECRET_PROTECTION_CORE_NETWORK_FOLDER`
//! names: run with `--ignored` once one is mounted, as the workflow does with sshfs on Linux and
//! with the share of a Samba server on macOS. The unit tests stand in for what such a folder
//! answers; this one meets a real one, and fails where the folder is not of the kind it is for.
#![cfg(unix)]
#![allow(
    clippy::print_stdout,
    reason = "the run's log tells what the real folder keeps and refuses"
)]

use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use secret_protection_core::{PublishError, SaveOptions, StagedFolder, WritableFolder};

#[path = "support/saves.rs"]
mod saves;
use saves::{failed_by_its_writer, refuses_no_taken_name, writer_fails};

const WORDS: &[u8] = b"public words";

/// A new folder on the mount, removed with what it holds when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let mounted = std::env::var_os("SECRET_PROTECTION_CORE_NETWORK_FOLDER")
            .expect("SECRET_PROTECTION_CORE_NETWORK_FOLDER names a folder on the mount");
        let folder = Path::new(&mounted).join(format!("{name}-{}", std::process::id()));
        // This user's alone, whatever the umask: a save beside the name asks for that.
        let made = fs::DirBuilder::new().mode(0o700).create(&folder);
        made.unwrap();
        Self(folder)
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

/// One way to save, by its name, and whether it holds the name with an empty file or folder first.
type Way = (&'static str, SaveOptions, bool);

/// What a try of the mounted folder may find.
#[derive(Debug, PartialEq)]
enum Found {
    /// A plain save goes through.
    Saves,
    /// The library refuses a plain save, as the folder keeps no access rights.
    NoRights,
    /// The folder has no way to refuse a taken name ([`refuses_no_taken_name`]).
    NeedsAReservation,
}

/// What the `answer` of a try says of the folder, or the answer itself where it is none of what a
/// mounted folder is expected to give, as a connection that broke or a refusal of the system's.
fn found_by<T: std::fmt::Debug>(answer: &Result<T, PublishError>) -> Result<Found, String> {
    match answer {
        Ok(_) => Ok(Found::Saves),
        // The library's own words, without a number of the system's.
        Err(PublishError::Io(error))
            if error.kind() == ErrorKind::PermissionDenied && error.raw_os_error().is_none() =>
        {
            Ok(Found::NoRights)
        }
        Err(error) if refuses_no_taken_name(error) => Ok(Found::NeedsAReservation),
        Err(error) => Err(format!("{error:?}")),
    }
}

/// The ways to save here, on a folder that keeps no access rights with those allowed to be missing,
/// which a save without that must refuse.
fn ways(scratch: &Scratch) -> [Way; 4] {
    let mut base = SaveOptions::new();
    let answer = base.try_folder(&scratch.0);
    println!("a plain save tried in the folder answers {answer:?}");
    if found_by(&answer).unwrap() == Found::NoRights {
        base = base.allow_open_volume();
    }
    [
        ("by itself", base, false),
        ("beside the name", base.stage_beside(), false),
        ("name reserved", base.reserve_name(), true),
        (
            "name reserved, beside it",
            base.reserve_name().stage_beside(),
            true,
        ),
    ]
}

/// Where the folder has no way to refuse a taken name, both ways that reserve none are `refused`:
/// one alone, by itself or beside the name, was refused for how it stages.
fn refused_wherever_staged(refused: &[&str]) {
    assert!([0, 2].contains(&refused.len()), "{refused:?}");
}

/// Whether `error` of a flush says that the volume knows none of its kind, for which a save has
/// another way, and not that this one failed: the same codes as the library takes.
fn knows_no_full_flush(error: &std::io::Error) -> bool {
    let codes = [libc::EINVAL, libc::ENOTSUP, libc::ENOTTY, libc::ENOSYS];
    error
        .raw_os_error()
        .is_some_and(|code| codes.contains(&code))
}

/// A flush that failed for another reason is no sign of a volume without one.
#[test]
fn a_failed_flush_is_not_taken_for_an_unknown_one() {
    let of = std::io::Error::from_raw_os_error;
    for code in [libc::EIO, libc::ENOSPC, libc::ETIMEDOUT, libc::EBADF] {
        assert!(!knows_no_full_flush(&of(code)), "{code}");
    }
    for code in [libc::ENOTSUP, libc::EINVAL, libc::ENOTTY, libc::ENOSYS] {
        assert!(knows_no_full_flush(&of(code)), "{code}");
    }
    assert!(!knows_no_full_flush(&ErrorKind::Unsupported.into()));
}

/// Only the refusals that a mounted folder is expected to give are taken for what it is, and
/// another failure for none.
#[test]
fn a_failed_try_is_not_taken_for_what_a_folder_keeps() {
    let of = |error| found_by::<()>(&Err(PublishError::Io(error)));
    assert_eq!(found_by(&Ok(())), Ok(Found::Saves));
    assert_eq!(
        of(std::io::Error::new(
            ErrorKind::PermissionDenied,
            "no rights"
        )),
        Ok(Found::NoRights)
    );
    assert_eq!(
        of(ErrorKind::Unsupported.into()),
        Ok(Found::NeedsAReservation)
    );
    // Of the same kind, but for which `reserve_name` is no help.
    let moved = of(std::io::Error::new(ErrorKind::Unsupported, "no move here"));
    assert!(moved.is_err(), "{moved:?}");
    for code in [
        libc::EACCES,
        libc::EPERM,
        libc::EIO,
        libc::ENOTCONN,
        libc::ENOSYS,
    ] {
        let answer = of(std::io::Error::from_raw_os_error(code));
        assert!(answer.is_err(), "{code}: {answer:?}");
    }
    let taken = found_by::<()>(&Err(PublishError::Taken("name".into())));
    assert!(taken.is_err(), "{taken:?}");
}

/// What the checks here are for: on Linux a mount that gives each name of a file a number of its
/// own, as sshfs does, on macOS a share whose server offers no full flush, which is all that
/// `File::sync_all` asks for there.
#[test]
#[ignore = "needs a network folder"]
fn the_folder_is_of_the_kind_the_checks_are_for() {
    let scratch = Scratch::new("kind");
    let path = scratch.0.join("words.txt");
    let mut file = fs::File::create_new(&path).unwrap();
    file.write_all(WORDS).unwrap();
    let flushed = file.sync_all();
    println!("a full flush answers {flushed:?}");
    if cfg!(target_vendor = "apple") {
        let refused = flushed.expect_err("the server offers a full flush");
        assert!(knows_no_full_flush(&refused), "the flush failed: {refused}");
    } else {
        flushed.unwrap();
        let link = scratch.0.join("link.txt");
        fs::hard_link(&path, &link).unwrap();
        let numbers = [&path, &link].map(|name| fs::symlink_metadata(name).unwrap().ino());
        println!("one file, its two names numbered {numbers:?}");
        assert_ne!(numbers[0], numbers[1], "the names of a file share a number");
    }
}

#[test]
#[ignore = "needs a network folder"]
fn a_file_is_saved_in_every_way() {
    let scratch = Scratch::new("files");
    let mut refused = Vec::new();
    for (way, options, reserves) in ways(&scratch) {
        let path = scratch.0.join("words.txt");
        let save = |words: &[u8]| options.publish_file(&path, |file| file.write_all(words));
        let tried = options.try_folder(&scratch.0);
        let saved = save(WORDS);
        println!("a file, {way}: tried {tried:?}, saved {saved:?}");
        if tried.as_ref().is_err_and(refuses_no_taken_name) {
            // sshfs has hard links, which refuse a taken name.
            assert!(!reserves && !cfg!(target_os = "linux"), "{way}");
            assert!(saved.is_err_and(|error| refuses_no_taken_name(&error)));
            assert_eq!(scratch.names(), [""; 0], "{way}");
            refused.push(way);
            continue;
        }
        tried.unwrap();
        saved.unwrap();
        let again = save(b"other words");
        assert!(
            matches!(again, Err(PublishError::Taken(_))),
            "{way}: {again:?}"
        );
        assert_eq!(fs::read(&path).unwrap(), WORDS, "{way}");
        let failed = options.publish_file(&scratch.0.join("failed.txt"), |file| {
            file.write_all(WORDS)?;
            Err(writer_fails())
        });
        assert!(failed_by_its_writer(&failed), "{way}: {failed:?}");
        assert_eq!(scratch.names(), ["words.txt"], "{way}");
        fs::remove_file(&path).unwrap();
    }
    refused_wherever_staged(&refused);
    assert!(secret_protection_core::remove_left().is_empty());
}

/// What a writer puts into a folder. It flushes nothing: `File::sync_all` fails on a share without
/// a full flush, as the guide says.
fn fill(folder: &StagedFolder) -> std::io::Result<()> {
    folder.new_file("words")?.write_all(WORDS)?;
    folder
        .new_folder("inner")?
        .new_file("words")?
        .write_all(WORDS)
}

fn is_filled(folder: &Path) {
    for name in ["words", "inner/words"] {
        assert_eq!(fs::read(folder.join(name)).unwrap(), WORDS, "{name}");
    }
}

#[test]
#[ignore = "needs a network folder"]
fn a_folder_is_saved_in_every_way() {
    let scratch = Scratch::new("folders");
    let mut refused = Vec::new();
    for (way, options, reserves) in ways(&scratch) {
        let path = scratch.0.join("export");
        let saved = options.publish_folder(&path, fill);
        println!("a folder, {way}: {saved:?}");
        if saved.as_ref().is_err_and(refuses_no_taken_name) {
            assert!(!reserves, "{way}");
            assert_eq!(scratch.names(), [""; 0], "{way}");
            refused.push(way);
            continue;
        }
        saved.unwrap();
        is_filled(&path);
        let again = options.publish_folder(&path, |folder| {
            folder.new_file("words")?.write_all(b"other words")
        });
        assert!(
            matches!(again, Err(PublishError::Taken(_))),
            "{way}: {again:?}"
        );
        is_filled(&path);
        assert_eq!(scratch.names(), ["export"], "{way}");
        fs::remove_dir_all(&path).unwrap();
    }
    refused_wherever_staged(&refused);
    assert!(secret_protection_core::remove_left().is_empty());
}

#[test]
#[ignore = "needs a network folder"]
fn a_reserved_file_and_a_granted_folder_are_filled() {
    let scratch = Scratch::new("held");
    let (_, options, _) = ways(&scratch)[0];
    let path = scratch.0.join("words.txt");
    let mut reserved = options.reserve_file(&path).unwrap();
    reserved.fill(|file| file.write_all(WORDS)).unwrap();
    drop(reserved);
    assert_eq!(fs::read(&path).unwrap(), WORDS);
    drop(
        options
            .reserve_file(&scratch.0.join("dropped.txt"))
            .unwrap(),
    );
    let mut granted = WritableFolder::create(scratch.0.join("granted")).unwrap();
    granted.fill(fill).unwrap();
    is_filled(&scratch.0.join("granted"));
    assert_eq!(scratch.names(), ["granted", "words.txt"]);
    assert!(secret_protection_core::remove_left().is_empty());
}
