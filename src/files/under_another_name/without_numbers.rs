//! The same on volumes that know no numbers, as FAT and exFAT, where a file is told by the hundredth
//! of a second it was made in, and one that the save holds by the number it has right then.
use super::*;

/// A writer can replace its own name outside the grant. Removing that empty replacement
/// does not account for the original contents, even if both entries look identical.
#[test]
fn an_empty_replacement_in_the_same_tick_does_not_hide_a_renamed_file() {
    let place = scratch("same-tick");
    let path = place.join("granted");
    let mut granted = WritableFolder::create(&path).unwrap();
    let drive = Mount {
        without_modes: true,
        numbers_go: true,
        empties: Empties::One,
        same_birth: true,
        ..Mount::NONE
    };
    let failed = while_mounted(drive, || {
        granted.fill(|folder| {
            folder.new_file("first")?.write_all(b"public words")?;
            fs::rename(path.join("first"), path.join("renamed"))?;
            fs::write(path.join("first"), b"")?;
            Err::<(), _>(writer_fails())
        })
    });
    assert_eq!(names_in(&path), ["renamed"]);
    assert_eq!(fs::read(path.join("renamed")).unwrap(), b"public words");
    assert!(
        matches!(&failed, Err(PublishError::LeftCopy { cause, .. }) if crate::saves::is_the_writers(cause)),
        "{failed:?}"
    );
    assert_eq!(stays_at(failed), path);
    drop(granted);
    fs::remove_dir_all(place).unwrap();
}

/// Files made one after the other bear one time on FAT, which keeps hundredths of a second: another
/// file that lies there is none of the save, nor is the folder itself, whose list names it too.
#[test]
fn a_file_made_at_the_same_time_is_not_taken_for_what_a_failed_save_removed() {
    for empties in [Empties::Lasting, Empties::MadeUp, Empties::One] {
        let place = scratch("neighbours");
        fs::write(place.join("theirs"), b"theirs").unwrap();
        fs::write(place.join("empty"), b"").unwrap();
        fs::create_dir(place.join("folder")).unwrap();
        let drive = Mount {
            without_modes: true,
            numbers_go: true,
            empties,
            same_birth: true,
            ..Mount::NONE
        };
        let open = SaveOptions::new().allow_open_volume();
        let target = place.join("saved");
        for save in [open, open.stage_beside()] {
            for words in [&b"public words"[..], b""] {
                let failed = while_mounted(drive, || {
                    save.publish_file(&target, |file| {
                        file.write_all(words)?;
                        Err::<(), _>(writer_fails())
                    })
                });
                assert!(failed_by_its_writer(&failed), "{failed:?}, {empties:?}");
                let failed = while_mounted(drive, || {
                    save.publish_folder(&target, |folder| {
                        folder.new_file("words")?.write_all(words)?;
                        Err::<(), _>(writer_fails())
                    })
                });
                assert!(failed_by_its_writer(&failed), "{failed:?}, {empties:?}");
            }
        }
        assert_eq!(names_in(&place), ["empty", "folder", "theirs"]);
        assert!(while_mounted(drive, || remove_left_in(&place)).is_empty());
        let path = place.join("granted");
        let mut granted = WritableFolder::create(&path).unwrap();
        let write = |folder: &crate::StagedFolder| {
            folder.new_file("words")?.write_all(b"public words")?;
            folder.new_file("empty")?;
            let inner = folder.new_folder("inner")?;
            inner.new_file("words")?.write_all(b"public words")
        };
        let failed = while_mounted(drive, || {
            granted.fill(|folder| {
                write(folder)?;
                Err::<(), _>(writer_fails())
            })
        });
        assert!(failed_by_its_writer(&failed), "{failed:?}, {empties:?}");
        while_mounted(drive, || granted.fill(write)).unwrap();
        drop(granted);
        fs::remove_dir_all(place).unwrap();
    }
}

/// What the writer renamed beside such files is named until it is gone, whatever it is renamed to
/// meanwhile, and no longer: with a file put in its place, and with none.
#[test]
fn a_copy_renamed_beside_files_of_the_same_time_is_named_until_it_is_gone() {
    for (empties, replaced) in [Empties::Lasting, Empties::MadeUp, Empties::One]
        .into_iter()
        .flat_map(|empties| [(empties, true), (empties, false)])
    {
        let place = scratch("renamed-neighbours");
        fs::write(place.join("theirs"), b"theirs").unwrap();
        let drive = Mount {
            without_modes: true,
            numbers_go: true,
            empties,
            same_birth: true,
            ..Mount::NONE
        };
        let save = SaveOptions::new().allow_open_volume().stage_beside();
        let mut staged = PathBuf::new();
        let failed = while_mounted(drive, || {
            save.publish_file(&place.join("saved"), |file| {
                file.write_all(b"public words")?;
                let names = names_in(&place);
                let name = names.into_iter().find(|name| name != "theirs").unwrap();
                staged = place.join(name);
                fs::rename(&staged, place.join("renamed"))?;
                if replaced {
                    fs::write(&staged, b"")?;
                }
                Err::<(), _>(writer_fails())
            })
        });
        assert_eq!(stays_at(failed), staged, "{empties:?}, {replaced}");
        for (from, to) in [("renamed", "again"), ("again", "once more")] {
            fs::rename(place.join(from), place.join(to)).unwrap();
            let named = while_mounted(drive, || remove_left_in(&place));
            assert_eq!(named, [&*staged], "{empties:?}, {replaced}");
        }
        fs::remove_file(place.join("once more")).unwrap();
        let named = while_mounted(drive, || remove_left_in(&place));
        assert!(named.is_empty(), "{named:?}, {empties:?}, {replaced}");
        assert_eq!(names_in(&place), ["theirs"]);
        fs::remove_dir_all(place).unwrap();
    }
}

/// Staging beside the destination needs the same check as filling a granted folder.
#[test]
fn a_staged_file_renamed_before_an_empty_replacement_is_still_reported() {
    let place = scratch("staged-tick");
    let drive = Mount {
        without_modes: true,
        numbers_go: true,
        empties: Empties::One,
        same_birth: true,
        ..Mount::NONE
    };
    let renamed = place.join("renamed");
    let save = SaveOptions::new().allow_open_volume().stage_beside();
    let failed = while_mounted(drive, || {
        save.publish_file(&place.join("saved"), |file| {
            file.write_all(b"public words")?;
            let staged = place.join(&names_in(&place)[0]);
            fs::rename(&staged, &renamed)?;
            fs::write(&staged, b"")?;
            Err::<(), _>(writer_fails())
        })
    });
    assert_eq!(names_in(&place), ["renamed"]);
    assert!(
        matches!(&failed, Err(PublishError::LeftCopy { cause, .. }) if crate::saves::is_the_writers(cause)),
        "{failed:?}"
    );
    let reported = stays_at(failed);
    for _ in 0..2 {
        assert_eq!(
            while_mounted(drive, || remove_left_in(&place)),
            [reported.as_path()]
        );
        assert_eq!(fs::read(&renamed).unwrap(), b"public words");
    }
    fs::remove_file(renamed).unwrap();
    assert!(while_mounted(drive, || remove_left_in(&place)).is_empty());
    fs::remove_dir(place).unwrap();
}

/// What the writer renamed is told where only its name tells what it made, also where numbers do not
/// last, as on FAT, and where first bytes change them, as on macOS; whether the name went to the
/// next file made in the folder, also one still empty, or to one that the writer put there by
/// itself, at the same time or not. What it did not rename is gone once it is removed: a file made later is not taken for it.
#[test]
fn what_a_writer_renamed_is_told_where_numbers_go() {
    let place = scratch("numbers-go");
    let told = fs::metadata(&place).unwrap().created().is_ok();
    let path = place.join("granted");
    let volumes = [
        (false, Empties::Lasting),
        (true, Empties::Lasting),
        (true, Empties::MadeUp),
        (true, Empties::One),
    ];
    let nexts = [
        None,
        Some("in the folder"),
        Some("empty"),
        Some("by itself"),
    ];
    for (numbers_go, empties) in volumes {
        for next in nexts {
            let mut granted = WritableFolder::create(&path).unwrap();
            let mount = Mount {
                without_modes: true,
                numbers_go,
                empties,
                // As closely as FAT keeps them.
                times_in: Some(10_000_000),
                ..Mount::NONE
            };
            let failed = while_mounted(mount, || {
                granted.fill(|folder| {
                    folder.new_file("first")?.write_all(b"public words")?;
                    if next.is_some() {
                        fs::rename(path.join("first"), path.join("renamed"))?;
                    }
                    match next {
                        Some("in the folder") => {
                            folder.new_file("first")?.write_all(b"public words")?;
                        }
                        Some("empty") => drop(folder.new_file("first")?),
                        Some(_) => fs::write(path.join("first"), b"public words")?,
                        None => {}
                    }
                    std::thread::sleep(std::time::Duration::from_millis(30));
                    fs::write(path.join("theirs"), b"theirs")?;
                    Err::<(), _>(writer_fails())
                })
            });
            let left = names_in(&path);
            if next.is_none() {
                assert_eq!(left, ["theirs"]);
                assert!(matches!(failed, Err(PublishError::Io(_))), "{failed:?}");
            } else {
                assert_eq!(left, ["renamed", "theirs"]);
                if empties != Empties::Lasting && !told {
                    crate::os::not_checked("what a writer renamed, by when it was made");
                } else {
                    assert_eq!(stays_at(failed), path, "{next:?}, {mount:?}");
                }
            }
            drop(granted);
            fs::remove_dir_all(&path).unwrap();
        }
    }
    fs::remove_dir_all(place).unwrap();
}

/// Nor is what a cleanup removed taken for another empty file, where all of those show one number:
/// such a volume knows no second name that it could have.
#[test]
fn a_replacement_that_was_removed_is_not_found_in_another_empty_file() {
    let place = scratch("empty-neighbour");
    fs::write(place.join("empty"), b"").unwrap();
    let drive = Mount {
        without_modes: true,
        numbers_go: true,
        empties: Empties::One,
        same_birth: true,
        ..Mount::NONE
    };
    let save = SaveOptions::new().allow_open_volume().stage_beside();
    let failed = while_mounted(drive, || {
        save.publish_file(&place.join("saved"), |file| {
            file.write_all(b"public words")?;
            let names = names_in(&place);
            let staged = place.join(names.into_iter().find(|name| name != "empty").unwrap());
            fs::remove_file(&staged)?;
            fs::write(&staged, b"")?;
            Err::<(), _>(writer_fails())
        })
    });
    assert!(failed_by_its_writer(&failed), "{failed:?}");
    assert_eq!(names_in(&place), ["empty"]);
    fs::remove_dir_all(place).unwrap();
}
