//! One fault, wherever it comes: a look that fails, or a flush that the drive refuses to another
//! save. Whatever a save made and did not remove is told all the same, and once that came back to
//! its name, and a cleanup removed it there, nothing names it any more.
use super::*;
use crate::os::{FAILS_LOOK, REFUSES_AFTER};

/// One that keeps access rights, one that keeps none, and one that knows no numbers either.
const VOLUMES: [Mount; 3] = {
    let private = Mount {
        unflushed: true,
        ..Mount::NONE
    };
    let open = Mount {
        without_modes: true,
        ..private
    };
    let fat = Mount {
        numbers_go: true,
        ..open
    };
    [private, open, fat]
};

const WORDS: &[u8] = b"public words";

/// Every way to have a writer make something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    File,
    Folder,
    FileBeside,
    FolderBeside,
    Granted,
}

const WAYS: [Way; 5] = [
    Way::File,
    Way::Folder,
    Way::FileBeside,
    Way::FolderBeside,
    Way::Granted,
];

const BESIDE: [Way; 2] = [Way::FileBeside, Way::FolderBeside];

impl Way {
    /// Has a save into `place` on `volume` fail once `then` did something in the folder that what
    /// it made lies in, with the path of that.
    fn fails(
        self,
        place: &Path,
        volume: Mount,
        then: impl FnOnce(&Path) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        let options = SaveOptions::new().allow_open_volume();
        let options = match self {
            Self::FileBeside | Self::FolderBeside => options.stage_beside(),
            _ => options,
        };
        let first_in = |folder: &Path| folder.join(&names_in(folder)[0]);
        let end = || {
            let holder = match self {
                Self::File | Self::Folder => first_in(place),
                Self::Granted => place.join("granted"),
                _ => place.to_owned(),
            };
            then(&first_in(&holder))?;
            Err::<(), _>(writer_fails())
        };
        let saved = place.join("saved");
        while_mounted(volume, || match self {
            Self::File | Self::FileBeside => {
                let write = |file: &mut File| file.write_all(WORDS).and_then(|()| end());
                options.publish_file(&saved, write).map(drop)
            }
            Self::Folder | Self::FolderBeside => {
                let write = |folder: &StagedFolder| {
                    folder.new_file("words")?.write_all(WORDS)?;
                    end()
                };
                options.publish_folder(&saved, write).map(drop)
            }
            Self::Granted => {
                let mut granted = WritableFolder::create(place.join("granted")).unwrap();
                granted.fill(|folder| {
                    folder.new_file("words")?.write_all(WORDS)?;
                    end()
                })
            }
        })
    }

    /// Has it fail with what it made under the name `renamed`: the path that it had before.
    fn renames(self, place: &Path, volume: Mount) -> (Result<(), PublishError>, PathBuf) {
        let mut made = PathBuf::new();
        let failed = self.fails(place, volume, |path| {
            path.clone_into(&mut made);
            fs::rename(path, path.with_file_name("renamed"))
        });
        (failed, made)
    }
}

fn cleaned(place: &Path, volume: Mount) -> Vec<PathBuf> {
    while_mounted(volume, || remove_left_in(place))
}

/// Has the drive of `place` refuse the flush of another save, as one full of faults may at any time.
fn refused_to_another(place: &Path, volume: Mount) {
    REFUSES_AFTER.set(Some(0));
    let other = while_mounted(volume, || {
        let options = SaveOptions::new().allow_open_volume();
        options.publish_file(&place.join("other"), |file| file.write_all(WORDS))
    });
    assert!(matches!(other, Err(PublishError::Io(_))), "{other:?}");
    assert_eq!(REFUSES_AFTER.take(), None);
}

/// Whichever look at what a save made fails, once: what its writer renamed is told while it lies
/// there, by the save and by each cleanup, and by none once it is gone.
#[test]
fn what_a_writer_renamed_is_told_whichever_look_fails() {
    for (way, volume) in each_on_each(WAYS, VOLUMES) {
        for look in 0.. {
            let told = format!("{way:?}, {volume:?}, look {look}");
            let place = scratch("failing-look");
            FAILS_LOOK.set(Some(look));
            let (failed, _) = way.renames(&place, volume);
            let none_failed = FAILS_LOOK.take().is_some();
            let stays = !files_beneath(&place).is_empty();
            match failed {
                Err(PublishError::LeftCopy { .. }) => {}
                Err(PublishError::Io(_)) => assert!(!stays, "forgotten: {told}"),
                other => panic!("{told}: {other:?}"),
            }
            assert!(stays || !none_failed, "{told}");
            let named = cleaned(&place, volume);
            assert_eq!(!named.is_empty(), stays && way != Way::Granted, "{told}");
            drop(noted_in(&place));
            fs::remove_dir_all(&place).unwrap();
            if none_failed {
                assert!(look > 1, "{told}");
                break;
            }
        }
    }
}

/// The same for the looks of a later cleanup, of what lies there and of what is gone since.
#[test]
fn a_cleanup_names_what_was_renamed_whichever_look_fails() {
    for ((way, volume), gone) in
        each_on_each(BESIDE, VOLUMES).flat_map(|each| [false, true].map(|gone| (each, gone)))
    {
        for look in 0.. {
            let told = format!("{way:?}, {volume:?}, gone: {gone}, look {look}");
            let place = scratch("failing-cleanup");
            let (failed, made) = way.renames(&place, volume);
            assert_eq!(stays_at(failed), made, "{told}");
            if gone {
                fs::remove_dir_all(place.join("renamed"))
                    .or_else(|_| fs::remove_file(place.join("renamed")))
                    .unwrap();
            }
            FAILS_LOOK.set(Some(look));
            let named = cleaned(&place, volume);
            let none_failed = FAILS_LOOK.take().is_some();
            if !gone || none_failed {
                assert_eq!(!named.is_empty(), !gone, "{told}");
            }
            assert_eq!(!cleaned(&place, volume).is_empty(), !gone, "{told}");
            drop(noted_in(&place));
            fs::remove_dir_all(&place).unwrap();
            if none_failed {
                break;
            }
        }
    }
}

/// What came back to its name is gone once a cleanup removed it there, though the drive refused a
/// flush of another save meanwhile; what never comes back may lie on that drive, and stays named.
#[test]
fn a_refusal_to_another_save_counts_until_the_copy_is_found_again() {
    for ((way, volume), comes_back) in
        each_on_each(BESIDE, VOLUMES).flat_map(|each| [false, true].map(|back| (each, back)))
    {
        let told = format!("{way:?}, {volume:?}, comes back: {comes_back}");
        let place = scratch("refused-to-another");
        let out = scratch("taken-out");
        let (failed, made) = way.renames(&place, volume);
        assert_eq!(stays_at(failed), made, "{told}");
        assert_eq!(cleaned(&place, volume), [&*made], "{told}");
        refused_to_another(&place, volume);
        let renamed = place.join("renamed");
        if comes_back {
            fs::rename(renamed, &made).unwrap();
        } else {
            fs::rename(renamed, out.join("renamed")).unwrap();
        }
        for _ in 0..3 {
            let named = cleaned(&place, volume);
            assert_eq!(named.is_empty(), comes_back, "{told}: {named:?}");
        }
        assert_eq!(names_in(&place), NO_NAMES, "{told}");
        assert_eq!(noted_in(&place).is_empty(), comes_back, "{told}");
        fs::remove_dir(&place).unwrap();
        fs::remove_dir_all(&out).unwrap();
    }
}

/// One name of the copy removed settles no other: neither one that went while the drive refused a
/// flush, as long as the file has a name somewhere, nor another file that lay at the staged name.
#[test]
fn what_comes_back_settles_nothing_but_itself() {
    if !takes_a_second_name() {
        return;
    }
    let [private, open, _] = VOLUMES;
    let place = scratch("one-of-two");
    let out_there = scratch("its-other-name");
    let out = out_there.join("words");
    let renamed = place.join("renamed");
    let (failed, made) = Way::FileBeside.renames(&place, private);
    assert_eq!(stays_at(failed), made);
    assert_eq!(cleaned(&place, private), [&*made]);
    refused_to_another(&place, private);
    // It has a name elsewhere while the one here goes, and comes back beside that.
    fs::rename(&renamed, &out).unwrap();
    fs::hard_link(&out, &made).unwrap();
    for _ in 0..3 {
        assert_eq!(cleaned(&place, private), [&*made]);
    }
    assert_eq!(names_in(&place), NO_NAMES);
    // Its last one settles it.
    fs::rename(&out, &made).unwrap();
    assert_eq!(cleaned(&place, private), Vec::<PathBuf>::new());

    // Someone's file that took the staged name, where that alone tells what was made, and a name
    // more: both are sought.
    let (failed, made) = Way::FileBeside.renames(&place, open);
    assert_eq!(stays_at(failed), made);
    let theirs = place.join("theirs");
    fs::write(&theirs, b"theirs").unwrap();
    fs::hard_link(&theirs, &made).unwrap();
    assert_eq!(cleaned(&place, open), [&*made]);
    assert_eq!(names_in(&place), ["renamed", "theirs"]);
    refused_to_another(&place, open);
    fs::remove_file(theirs).unwrap();
    fs::rename(&renamed, &made).unwrap();
    for _ in 0..3 {
        assert_eq!(cleaned(&place, open), [&*made]);
    }
    assert_eq!(names_in(&place), NO_NAMES);
    drop(noted_in(&place));
    fs::remove_dir(&place).unwrap();
    fs::remove_dir(&out_there).unwrap();
}

/// A folder that someone removed with all it held names nothing any more.
#[test]
fn a_copy_that_went_with_its_folder_is_gone() {
    for (way, volume) in each_on_each(BESIDE, VOLUMES) {
        let place = scratch("went-with-it");
        let (failed, made) = way.renames(&place, volume);
        assert_eq!(stays_at(failed), made);
        assert_eq!(cleaned(&place, volume), [&*made]);
        fs::remove_dir_all(&place).unwrap();
        let named = cleaned(&place, volume);
        assert_eq!(named, Vec::<PathBuf>::new(), "{way:?}, {volume:?}");
    }
}
