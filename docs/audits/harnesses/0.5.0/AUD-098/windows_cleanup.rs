//! AUD-098: what a cleanup on Windows says of a private folder that also holds someone else's file.
//! Goes into the library's tests as `src/os/windows/place/aud098.rs`.
use super::super::folder::AWAY;
use super::*;
use crate::os::Allowed;

fn record(drive: &Path, name: &str, failure: io::Error) -> (PathBuf, Left) {
    let allowed = Allowed {
        open_volume: true,
        ..Allowed::default()
    };
    let place = Place::of(&drive.join("saved"), allowed).unwrap().0;
    let container = OsStr::new(".staging");
    let left = place.path().join(container);
    let held = place.new_container(container).unwrap();
    std::fs::write(left.join("theirs"), b"theirs").unwrap();
    if name == "saved" {
        std::fs::write(left.join(name), b"public words").unwrap();
    }
    let _failed = place.abandoned(held, container, OsStr::new(name), failure);
    let record = crate::files::noted(&left).expect("no record");
    (left, record)
}

/// The drive is away as the cleanup looks for the copy and back as it lists the folder: a copy that
/// lies there still keeps its record, whatever else lies beside it (API002).
#[test]
fn a_copy_beside_a_file_of_someone_else_is_not_forgotten() {
    let root = std::fs::canonicalize(crate::fixture_root("aud098-beside")).unwrap();
    let (drive, away) = (root.join("drive"), root.join("away"));
    std::fs::create_dir(&drive).unwrap();
    let (left, mut record) = record(&drive, "saved", io::ErrorKind::StorageFull.into());
    // No handle holds anything any more once the drive was gone.
    record.container = None;
    std::fs::rename(&drive, &away).unwrap();
    let mut looks = 0;
    let comes = move || {
        looks += 1;
        if looks == 1 {
            std::fs::rename(&away, &drive).unwrap();
            AWAY.set(false);
        }
    };
    AWAY.set(true);
    let removed = crate::os::while_looking(comes, || record.remove());
    let stays = left.join("saved").exists();
    println!("the cleanup: {removed:?}; the copy stays: {stays}");
    assert!(removed.is_err() || !stays, "forgotten");
}

/// Under a name that Windows does not take nothing was made: with someone else's file in it the
/// folder is told as under any other name (API001). What is told of it is for the library to say:
/// in the state reviewed it was named once, and now by every call as long as it stays.
#[test]
fn a_folder_of_someone_elses_is_told_alike_whatever_the_name_asked() {
    let told = ["other", "what?", "a|b"].map(|name| {
        let folder = std::fs::canonicalize(crate::fixture_root("aud098-never")).unwrap();
        let (left, record) = record(&folder, name, io::ErrorKind::InvalidFilename.into());
        let removed = record.remove().map_err(|error| error.kind());
        let there = std::fs::read_dir(&left).unwrap().count();
        println!("{name}: {removed:?}; {there} there");
        format!("{removed:?}")
    });
    assert!(told.iter().all(|one| *one == told[0]), "{told:?}");
}
