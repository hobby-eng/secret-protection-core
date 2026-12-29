//! Folders granted for writing on Windows, each case in a role of its own: the public call grants a
//! folder as it was made, which then takes a new file at low integrity, and none that held
//! something before the isolation.

use std::io::Write;
use std::path::PathBuf;

use secret_protection_core::{
    Isolation, Options, Outcome, Protection, StagedFolder, WritableFolder,
};

/// The folder of the test a role works in, which the test removes after it.
const PLACE: &str = "SECRET_PROTECTION_CORE_TEST_PLACE";
/// The folder a role makes there, and the file it writes in it after the isolation.
const GRANTED: &str = "granted";
const WRITTEN: &str = "written";
/// The folder a role has filled for it after the isolation, and the one it removes then.
const FILLED: &str = "filled";
const UNUSED: &str = "unused";
const PUBLIC: &[u8] = b"public";

/// The roles of [`folders_are_granted_only_as_they_were_made`], each with whether its folder is
/// granted.
pub(crate) const ROLES: [(&str, bool); 2] =
    [("folders-windows", true), ("stale-folder-windows", false)];

/// Each role in a new folder of the test, which reads what the role wrote and removes the folder
/// whatever the role did.
pub(crate) fn folders_are_granted_only_as_they_were_made() {
    for (role, granted) in ROLES {
        let place = std::env::temp_dir().join(format!("spc-{role}-{}", std::process::id()));
        std::fs::create_dir(&place).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .env(crate::ROLE, role)
            .env(PLACE, &place)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let written = std::fs::read(place.join(GRANTED).join(WRITTEN));
        let filled = std::fs::read(place.join(FILLED).join("inner").join(WRITTEN));
        std::fs::remove_dir_all(&place).unwrap();
        crate::support::role_ended(role, output.status, &output.stderr);
        if granted {
            assert_eq!(written.unwrap(), PUBLIC, "{role}");
            assert_eq!(filled.unwrap(), PUBLIC, "{role}");
        }
    }
}

/// A role of [`ROLES`]: isolates itself with a folder it has just made, empty where it is to be
/// `granted` and with a file in it otherwise. The report says which it was, and a granted folder
/// takes a new file afterwards.
pub(crate) fn folder_role(granted: bool) {
    let place = PathBuf::from(std::env::var_os(PLACE).unwrap());
    let folder = WritableFolder::create(place.join(GRANTED)).unwrap();
    assert!(folder.is_private(), "{folder:?}");
    if !granted {
        std::fs::write(folder.path().join("put-in"), PUBLIC).unwrap();
    }
    let mut filled = WritableFolder::create(place.join(FILLED)).unwrap();
    let unused = WritableFolder::create(place.join(UNUSED)).unwrap();
    let isolation = Isolation::enter_with_folders(Options::new(), &[&folder, &filled, &unused]);
    // Low integrity itself holds either way: only the folder decides.
    assert_eq!(
        isolation.outcome(Protection::LowIntegrity),
        Outcome::Confirmed,
        "{isolation:?}"
    );
    let expected = if granted {
        Outcome::Confirmed
    } else {
        Outcome::Refused
    };
    assert_eq!(
        isolation.outcome(Protection::FolderWrites),
        expected,
        "{isolation:?}"
    );
    assert_eq!(isolation.folder_writes, granted, "{isolation:?}");
    if granted {
        std::fs::write(folder.path().join(WRITTEN), PUBLIC).unwrap();
        fill_and_remove(&mut filled, unused);
    }
    // A place without a low label takes nothing: the write above went through the grant.
    let outside = std::fs::write(place.join("outside"), PUBLIC).map_err(|error| error.kind());
    assert_eq!(outside, Err(std::io::ErrorKind::PermissionDenied));
}

/// Fills one folder at low integrity, after a first writing that failed halfway and left nothing,
/// and removes the other.
fn fill_and_remove(filled: &mut WritableFolder, unused: WritableFolder) {
    let write = |folder: &StagedFolder| {
        folder.new_file(WRITTEN)?.write_all(PUBLIC)?;
        let inner = folder.new_folder("inner")?;
        inner.new_file(WRITTEN)?.write_all(PUBLIC)
    };
    let failed = filled.fill(|folder| {
        write(folder)?;
        Err::<(), _>(crate::saves::writer_fails())
    });
    assert!(crate::saves::failed_by_its_writer(&failed), "{failed:?}");
    assert_eq!(
        crate::saves::names_in(filled.path()),
        crate::saves::NO_NAMES
    );
    filled.fill(write).unwrap();
    let path = unused.path().to_owned();
    unused.remove().unwrap();
    assert!(!crate::there::is_there(&path));
}
