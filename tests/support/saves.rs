//! By what the checks of saves know an answer: the failure that a check's own writer gives, once it
//! wrote what it should, from one that came before, and the refusals that ask for another way to
//! save from one another. The library's unit tests take it too, so it names [`PublishError`] by
//! the module that it lies in.
#![allow(dead_code, reason = "each test program uses a part of it")]

use std::ffi::OsString;
use std::io;

use super::PublishError;

/// What a removal says that a volume, gone or no longer read, tells nothing of.
pub(crate) const UNTOLD: &str =
    "the volume no longer tells what lies on it, as once its drive was taken out";

/// What a removal says of what someone moved from its name.
pub(crate) const MOVED: &str = "a name of the save no longer leads to what the save made";

/// The names of an empty folder.
pub(crate) const NO_NAMES: [&str; 0] = [];

/// The names in `folder`, in order. A listing that breaks off fails the check: the error in it is
/// no entry, and counted as one it would stand for a file that is not there.
pub(crate) fn names_in(folder: &std::path::Path) -> Vec<String> {
    std::fs::read_dir(folder)
        .and_then(|entries| whole(entries.map(|entry| Ok(entry?.file_name()))))
        .unwrap_or_else(|error| panic!("{}: {error}", folder.display()))
}

/// The names of a listing, in order, or the error that it broke off with.
fn whole(listing: impl Iterator<Item = io::Result<OsString>>) -> io::Result<Vec<String>> {
    let mut names = listing
        .map(|name| name.map(|name| name.to_string_lossy().into_owned()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort();
    Ok(names)
}

/// What [`writer_fails`] carries, so that no other error is taken for it, whatever it says.
#[derive(Debug)]
struct WriterFails;

impl std::fmt::Display for WriterFails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the writer fails, as the check asks")
    }
}

impl std::error::Error for WriterFails {}

/// The error of a writer that fails on purpose: given last, it shows that what comes before it in
/// the writer was done.
pub(crate) fn writer_fails() -> io::Error {
    io::Error::other(WriterFails)
}

/// Whether `error` is the one that [`writer_fails`] made, and not of a step before it.
pub(crate) fn is_the_writers(error: &PublishError) -> bool {
    matches!(error, PublishError::Io(error)
        if error.get_ref().is_some_and(|inner| inner.is::<WriterFails>()))
}

/// Whether a save or a filling ended by [`writer_fails`] alone, with nothing said to stay.
pub(crate) fn failed_by_its_writer<T>(answer: &Result<T, PublishError>) -> bool {
    answer.as_ref().is_err_and(is_the_writers)
}

/// Whether the file system has no way to refuse a taken name, for which
/// `SaveOptions::reserve_name` is there: the library answers with the bare kind, while another
/// refusal of the same kind has words, or a number of the system's.
pub(crate) fn refuses_no_taken_name(error: &PublishError) -> bool {
    matches!(error, PublishError::Io(error)
        if error.kind() == io::ErrorKind::Unsupported
            && error.get_ref().is_none()
            && error.raw_os_error().is_none())
}

/// Whether the system moves no name from one folder to another, for which
/// `SaveOptions::stage_beside` is there, as the answer's words say.
pub(crate) fn moves_no_name_between_folders(error: &PublishError) -> bool {
    matches!(error, PublishError::Io(error)
        if error.kind() == io::ErrorKind::Unsupported
            && error.get_ref().is_some_and(|words| words.to_string().contains("stage_beside")))
}

/// Whether Windows refused to move or remove something because it is held open, or holds what is.
/// A name that is not there, as one that a check got wrong, is another refusal.
#[cfg(windows)]
pub(crate) fn refused_as_held(answer: io::Result<()>) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
    let code = answer.err().and_then(|error| error.raw_os_error());
    [ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION]
        .map(|held| Some(held.cast_signed()))
        .contains(&code)
}

/// Whether Windows refuses so to move `from` to `to`, where nothing is: a file system without POSIX
/// renames answers the same to a move to a folder that is there, as one that an earlier run left.
#[cfg(windows)]
pub(crate) fn move_refused_as_held(from: &std::path::Path, to: &std::path::Path) -> bool {
    let there = to.symlink_metadata().map_err(|error| error.kind());
    assert_eq!(there.err(), Some(io::ErrorKind::NotFound), "{to:?}");
    refused_as_held(std::fs::rename(from, to))
}

/// Only the writer's own failure is taken for it: none of a step before it, or of its own writing,
/// nor one with the same words, nor an answer that says that something stays.
#[test]
fn a_failure_before_the_writers_own_is_not_taken_for_it() {
    let failed = |error| failed_by_its_writer::<()>(&Err(PublishError::Io(error)));
    assert!(failed(writer_fails()));
    for other in [
        io::ErrorKind::Other.into(),
        io::ErrorKind::StorageFull.into(),
        io::Error::from_raw_os_error(5),
        io::Error::other(WriterFails.to_string()),
    ] {
        let said = format!("{other:?}");
        assert!(!failed(other), "{said}");
    }
    assert!(!failed_by_its_writer(&Ok(())));
    assert!(!failed_by_its_writer::<()>(&Err(PublishError::LeftCopy {
        staging: "copy".into(),
        cause: Box::new(PublishError::Io(writer_fails())),
    })));
}

/// An error among the entries of a folder is told, and counts as none of them.
#[test]
fn a_listing_that_breaks_off_is_no_list_of_names() {
    let entry = |name: &str| Ok(name.into());
    let listed = whole([entry("second"), entry("first")].into_iter());
    assert_eq!(listed.unwrap(), ["first", "second"]);
    let broken = whole([entry("first"), Err(io::ErrorKind::StorageFull.into())].into_iter());
    assert_eq!(broken.unwrap_err().kind(), io::ErrorKind::StorageFull);
}

/// The two refusals of the kind `Unsupported` are told apart, and from one of the system's.
#[test]
fn a_refused_move_is_not_taken_for_a_folder_that_refuses_no_name() {
    let told = |error| {
        let error = PublishError::Io(error);
        [
            refuses_no_taken_name(&error),
            moves_no_name_between_folders(&error),
        ]
    };
    let kind = io::ErrorKind::Unsupported;
    assert_eq!(told(kind.into()), [true, false]);
    let refused = "the system refuses to move a name; SaveOptions::stage_beside saves without it";
    assert_eq!(told(io::Error::new(kind, refused)), [false, true]);
    assert_eq!(told(io::Error::new(kind, "another reason")), [false; 2]);
    // ENOSYS on Linux and Apple's systems, ERROR_CALL_NOT_IMPLEMENTED on Windows.
    let code = match cfg!(windows) {
        true => 120,
        false if cfg!(target_vendor = "apple") => 78,
        false => 38,
    };
    let system = io::Error::from_raw_os_error(code);
    assert_eq!(system.kind(), kind);
    assert_eq!(told(system), [false; 2]);
}
