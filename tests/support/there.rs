//! Whether something lies at a path, for the checks that take its absence for proof. The library's
//! unit tests take it too.

use std::path::Path;

/// Whether something lies at `path`, a link followed. A look that failed, as at a path this user
/// may not search, tells neither, and ends the check.
#[track_caller]
pub(crate) fn is_there(path: impl AsRef<Path>) -> bool {
    let path = path.as_ref();
    match path.try_exists() {
        Ok(there) => there,
        Err(error) => panic!("{}: {error}", path.display()),
    }
}

/// A look beneath a file is one that failed, for root too.
#[cfg(unix)]
#[test]
fn a_look_that_failed_tells_no_absence() {
    let file = std::env::current_exe().unwrap();
    assert!(is_there(&file));
    assert!(!is_there(file.with_file_name("spc-nothing-lies-here")));
    let told = std::panic::catch_unwind(|| is_there(file.join("beneath")));
    assert!(told.is_err(), "{told:?}");
}
