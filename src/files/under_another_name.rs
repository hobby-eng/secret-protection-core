//! What a file system or a writer keeps under another name than the save gave it: every way to save
//! tells of it, and a cleanup names it until it is gone. And what a cleanup needs for that: how few
//! descriptors, and how many it keeps.
use super::*;
use crate::WritableFolder;
#[cfg(target_os = "linux")]
use crate::os::LOOKS;
use crate::os::{Empties, MOUNT, Mount};
use crate::saves::{NO_NAMES, names_in, writer_fails};
use crate::there::is_there;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;

/// What keeps a removed file that is still open, as NFS and many FUSE file systems do, and the name
/// that it gives such a file: one that is known, and one that no list has, on a file system that
/// does not tell when a file was made either.
const KEEPS_OPEN: [(Mount, &str); 2] = [
    (
        Mount {
            keeps_open: true,
            ..Mount::NONE
        },
        name_of(Mount::KEPT),
    ),
    (
        Mount {
            keeps_open: true,
            unknown_driver: true,
            ..Mount::NONE
        },
        name_of(Mount::UNKNOWN_KEPT),
    ),
];

const fn name_of(name: &'static std::ffi::CStr) -> &'static str {
    match name.to_str() {
        Ok(name) => name,
        Err(_) => panic!("no text"),
    }
}

/// A place that only this user may change, by its real path.
fn scratch(name: &str) -> PathBuf {
    let folder = fs::canonicalize(crate::fixture_root(&format!("another-{name}"))).unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    folder
}

fn while_mounted<T>(mount: Mount, work: impl FnOnce() -> T) -> T {
    MOUNT.set(mount);
    let done = work();
    MOUNT.set(Mount::default());
    done
}

/// Whether a file takes a second name here, which Android refuses a program. Where none does, a save
/// renames what it staged, and no copy is left to be told.
fn takes_a_second_name() -> bool {
    let place = scratch("second-name");
    fs::write(place.join("one"), b"").unwrap();
    let given = fs::hard_link(place.join("one"), place.join("two"));
    fs::remove_dir_all(&place).unwrap();
    if let Err(error) = &given {
        assert!(crate::os::no_hard_links(error), "{error}");
        crate::os::not_checked(&format!("a second name: {error}"));
    }
    given.is_ok()
}

/// The path that `failed` says something may stay at.
fn stays_at<T: std::fmt::Debug>(failed: Result<T, PublishError>) -> PathBuf {
    match failed {
        Err(PublishError::LeftCopy { staging, .. }) => staging,
        other => panic!("{other:?}"),
    }
}

/// The files in `folder` and beneath it, by their last names.
fn files_beneath(folder: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files_beneath(&path));
        } else {
            found.push(path);
        }
    }
    found
}

/// Each of `these` with each of `those`.
fn each_on_each<A: Copy, B: Copy, const N: usize, const M: usize>(
    these: [A; N],
    those: [B; M],
) -> impl Iterator<Item = (A, B)> {
    (these.into_iter()).flat_map(move |this| those.map(|that| (this, that)))
}

/// Has a save into `place` fail while the file it wrote is open still: its answer, and the file.
type Save = fn(&Path) -> (Result<(), PublishError>, File);

fn file_with(options: SaveOptions, place: &Path) -> (Result<(), PublishError>, File) {
    let mut open = None;
    let failed = options.publish_file(&place.join("saved"), |file| {
        file.write_all(b"public words")?;
        open = Some(file.try_clone()?);
        Err(writer_fails())
    });
    (failed.map(drop), open.unwrap())
}

fn folder_with(options: SaveOptions, place: &Path) -> (Result<(), PublishError>, File) {
    let mut open = None;
    let failed = options.publish_folder(&place.join("saved"), |folder| {
        let mut file = folder.new_file("words")?;
        file.write_all(b"public words")?;
        open = Some(file);
        Err::<(), _>(writer_fails())
    });
    (failed.map(drop), open.unwrap())
}

const SAVES: [(&str, Save); 4] = [
    ("a file", |place| file_with(SaveOptions::new(), place)),
    ("a file beside the name", |place| {
        file_with(SaveOptions::new().stage_beside(), place)
    }),
    ("a folder", |place| folder_with(SaveOptions::new(), place)),
    ("a folder beside the name", |place| {
        folder_with(SaveOptions::new().stage_beside(), place)
    }),
];

#[test]
fn a_cleanup_waits_for_another_in_a_process_of_its_own() {
    crate::os::alone(module_path!(), "a_cleanup_waits_for_another");
}

/// Where one is at work, a second would try the same, or say that nothing stays of what the first
/// has yet to remove.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_cleanup_waits_for_another() {
    let at_work = locked(&CLEANING);
    std::thread::scope(|scope| {
        let (seen, second) = crate::os::waiting_thread(scope, remove_left);
        let waits = seen.waits();
        drop(at_work);
        assert_eq!(second.join().unwrap(), Vec::<PathBuf>::new());
        assert!(waits, "the second cleanup came back beside the first");
    });
}

/// A failed save says that its copy stays where the file system keeps it for who has it open, and
/// each cleanup names it until it is closed, by every way to stage it.
#[test]
fn a_copy_kept_for_who_has_it_open_is_named_until_it_is_closed() {
    for ((way, save), (keeps_open, name)) in each_on_each(SAVES, KEEPS_OPEN) {
        let place = scratch("open");
        let (failed, open) = while_mounted(keeps_open, || save(&place));
        let staging = stays_at(failed);
        assert_eq!(staging.parent(), Some(&*place), "{way}");
        let kept = files_beneath(&place);
        assert_eq!(kept.len(), 1, "{way}: {kept:?}");
        assert_eq!(kept[0].file_name(), Some(OsStr::new(name)), "{way}");
        for _ in 0..2 {
            let named = while_mounted(keeps_open, || remove_left_in(&place));
            assert_eq!(named, [&*staging], "{way}");
            assert_eq!(fs::read(&kept[0]).unwrap(), b"public words", "{way}");
        }
        // Nor is it gone once its folder cannot be read.
        fs::set_permissions(&place, fs::Permissions::from_mode(0o300)).unwrap();
        let named = while_mounted(keeps_open, || remove_left_in(&place));
        assert_eq!(named, [&*staging], "{way}");
        fs::set_permissions(&place, fs::Permissions::from_mode(0o700)).unwrap();
        // As the file system does once the last one closes it.
        drop(open);
        fs::remove_file(&kept[0]).unwrap();
        assert_eq!(remove_left_in(&place), Vec::<PathBuf>::new(), "{way}");
        assert_eq!(names_in(&place), NO_NAMES, "{way}");
        fs::remove_dir(&place).unwrap();
    }
}

/// A save that went through says so too where the copy staged stays for who has it open, and
/// otherwise takes neither the saved file nor another name that someone gave it for that copy.
#[test]
fn a_copy_kept_after_the_save_is_told() {
    let options = [SaveOptions::new(), SaveOptions::new().stage_beside()];
    let linked = takes_a_second_name();
    for (options, (keeps_open, name)) in each_on_each(options, KEEPS_OPEN) {
        for open in [false, true] {
            let place = scratch("saved");
            let (path, mut kept) = (place.join("saved"), None);
            let saved = while_mounted(keeps_open, || {
                options.publish_file(&path, |file| {
                    file.write_all(b"public words")?;
                    kept = open.then(|| file.try_clone()).transpose()?;
                    Ok(())
                })
            });
            let staging = match saved {
                Ok(_) if !open || !linked => {
                    assert_eq!(names_in(&place), ["saved"]);
                    fs::remove_dir_all(&place).unwrap();
                    continue;
                }
                Err(PublishError::LeftStagingLink { staging, .. }) if open => staging,
                other => panic!("{options:?}, {open}: {other:?}"),
            };
            for _ in 0..2 {
                let named = while_mounted(keeps_open, || remove_left_in(&place));
                assert_eq!(named, [&*staging], "{options:?}");
            }
            drop(kept);
            let hidden = files_beneath(&place);
            let mut hidden = hidden.iter().filter(|kept| kept.ends_with(name));
            fs::remove_file(hidden.next().unwrap()).unwrap();
            assert_eq!(hidden.next(), None);
            assert_eq!(remove_left_in(&place), Vec::<PathBuf>::new());
            assert_eq!(names_in(&place), ["saved"], "{options:?}");
            assert_eq!(fs::read(&path).unwrap(), b"public words");
            fs::remove_dir_all(&place).unwrap();
        }
    }
}

/// The number of what was removed is no sign of it: a file system gives it to the next file, which
/// someone makes in the place meanwhile, or the writer in the folder it fills.
#[cfg(target_os = "linux")]
#[test]
fn a_file_made_since_is_not_taken_for_a_copy() {
    use crate::os::BEFORE_FLUSH;
    use std::os::unix::fs::MetadataExt;
    /// Has `place` hold a new file by the next flush, with the number of `removed` and its length.
    fn made_since(place: &Path, removed: &File) -> io::Result<()> {
        let (other, removed) = (place.join("other"), removed.metadata()?.ino());
        BEFORE_FLUSH.set(Some(Box::new(move |_| {
            File::create(&other).unwrap();
            let made = fs::metadata(&other).unwrap().ino();
            MOUNT.set(Mount {
                reused: Some((made, removed)),
                ..MOUNT.get()
            });
        })));
        Ok(())
    }
    fn ended(place: &Path, failed: &Result<(), PublishError>) {
        BEFORE_FLUSH.set(None);
        assert!(matches!(failed, Err(PublishError::Io(_))), "{failed:?}");
        assert_eq!(names_in(place), ["other"]);
        assert_eq!(remove_left_in(place), Vec::<PathBuf>::new());
        MOUNT.set(Mount::default());
    }
    // By the time it was made, or where that is not told by the one it was last written; and where
    // the file system counts the names of a file by that alone, as the times may say nothing.
    let by_time = |unknown_driver| Mount {
        unknown_driver,
        slow_clock: true,
        counts_names: Some(false),
        ..Mount::NONE
    };
    let counted = |unknown_driver| Mount {
        times_in: Some(1_000_000_000),
        counts_names: Some(true),
        ..by_time(unknown_driver)
    };
    for mount in [false, true]
        .map(|told| [by_time(told), counted(told)])
        .concat()
    {
        let place = scratch("since");
        let mount = || MOUNT.set(mount);
        mount();
        let beside = SaveOptions::new().stage_beside();
        let failed = beside.publish_file(&place.join("saved"), |file| {
            made_since(&place, file)?;
            Err(writer_fails())
        });
        ended(&place, &failed.map(drop));
        fs::remove_file(place.join("other")).unwrap();
        mount();
        let failed = beside.publish_folder(&place.join("saved"), |_| {
            let staged = fs::read_dir(&place).unwrap().next().unwrap().unwrap();
            made_since(&place, &File::open(staged.path())?)?;
            Err::<(), _>(writer_fails())
        });
        ended(&place, &failed.map(drop));
        mount();
        let filled = place.join("granted");
        let mut granted = WritableFolder::create(&filled).unwrap();
        let failed = granted.fill(|folder| {
            made_since(&filled, &folder.new_file("words")?)?;
            Err::<(), _>(writer_fails())
        });
        ended(&filled, &failed);
        drop(granted);
        fs::remove_dir_all(&place).unwrap();
    }
}

/// What lies beside what a save stages is not asked anything: a mount there may answer no look, as
/// one whose server is gone. A volume that refuses the name stands in for it.
#[cfg(target_os = "linux")]
#[test]
fn what_someone_else_keeps_in_the_place_is_not_asked() {
    use std::os::unix::ffi::OsStrExt;
    let place = scratch("asked");
    for (name, folder) in [(&b"file-\xff"[..], false), (&b"folder-\xff"[..], true)] {
        let theirs = place.join(OsStr::from_bytes(name));
        if folder {
            fs::create_dir(theirs).unwrap();
        } else {
            fs::write(theirs, b"theirs").unwrap();
        }
    }
    let silent = Mount {
        refuses_name: Some(libc::EIO),
        ..Mount::NONE
    };
    // Nor for longer than a look: one may wait for that server without end.
    LOOKS.set(0);
    for (way, save) in SAVES {
        let (failed, _open) = while_mounted(silent, || save(&place));
        assert!(
            matches!(failed, Err(PublishError::Io(_))),
            "{way}: {failed:?}"
        );
    }
    let beside = SaveOptions::new().stage_beside();
    let folder = while_mounted(silent, || {
        beside.publish_folder(&place.join("folder"), |folder| {
            folder.new_file("words").map(drop)
        })
    });
    assert!(folder.is_ok(), "{folder:?}");
    let file = while_mounted(silent, || {
        beside.publish_file(&place.join("file"), |_| Ok(()))
    });
    assert!(file.is_ok(), "{file:?}");
    assert_eq!(LOOKS.get(), 0);
    fs::remove_dir_all(&place).unwrap();
}

/// What someone made of the copy while the save was at work, another name for it or one more, holds
/// it still once the save removed its own: that is told, and named until it is gone.
#[test]
fn a_copy_that_someone_else_named_is_told_until_it_is_gone() {
    let options = SaveOptions::new().stage_beside();
    let linked = takes_a_second_name();
    for (way, of_folder, renamed) in [
        ("a file renamed", false, true),
        ("a file linked", false, false),
        ("a folder renamed", true, true),
    ] {
        if !renamed && !linked {
            continue;
        }
        let place = scratch("named");
        let (path, theirs) = (place.join("saved"), place.join("theirs"));
        let mut staged = PathBuf::new();
        let named = |staged: &mut PathBuf| {
            *staged = place.join(&names_in(&place)[0]);
            if renamed {
                fs::rename(&staged, &theirs)
            } else {
                fs::hard_link(&staged, &theirs)
            }
        };
        let failed = if of_folder {
            let failed = options.publish_folder(&path, |folder| {
                folder.new_file("words")?.write_all(b"public words")?;
                named(&mut staged)?;
                Err::<(), _>(writer_fails())
            });
            failed.map(drop)
        } else {
            let failed = options.publish_file(&path, |file| {
                file.write_all(b"public words")?;
                named(&mut staged)?;
                Err(writer_fails())
            });
            failed.map(drop)
        };
        assert_eq!(names_in(&place), ["theirs"], "{way}");
        assert_eq!(stays_at(failed), staged, "{way}");
        for _ in 0..2 {
            assert_eq!(remove_left_in(&place), [&*staged], "{way}");
        }
        if of_folder {
            fs::remove_dir_all(&theirs).unwrap();
        } else {
            fs::remove_file(&theirs).unwrap();
        }
        assert_eq!(remove_left_in(&place), Vec::<PathBuf>::new(), "{way}");
        fs::remove_dir(&place).unwrap();
    }
}

/// A saved file is no copy, also once someone renames it while the copy staged for it is kept.
#[test]
fn a_saved_file_that_someone_renames_is_no_copy() {
    if !takes_a_second_name() {
        return;
    }
    for (keeps_open, name) in KEEPS_OPEN {
        let (place, mut open) = (scratch("renamed"), None);
        let saved = while_mounted(keeps_open, || {
            let beside = SaveOptions::new().stage_beside();
            beside.publish_file(&place.join("saved"), |file| {
                open = Some(file.try_clone()?);
                Ok(())
            })
        });
        let Err(PublishError::LeftStagingLink { staging, .. }) = saved else {
            panic!("{name}: {saved:?}");
        };
        fs::rename(place.join("saved"), place.join("another")).unwrap();
        for _ in 0..2 {
            let named = while_mounted(keeps_open, || remove_left_in(&place));
            assert_eq!(named, [&*staging], "{name}");
        }
        drop(open);
        fs::remove_file(place.join(name)).unwrap();
        let named = while_mounted(keeps_open, || remove_left_in(&place));
        assert_eq!(named, Vec::<PathBuf>::new(), "{name}");
        assert_eq!(names_in(&place), ["another"]);
        fs::remove_dir_all(&place).unwrap();
    }
}

/// A drive that counts names has no hidden copy once the second link is gone. A user
/// can give the saved file a name that a network file system might use itself.
#[cfg(target_os = "linux")]
#[test]
fn a_single_saved_name_counts_once_even_if_it_begins_with_cifs() {
    let place = scratch("saved-prefix");
    let saved = place.join("saved");
    let extra = place.join("extra");
    let drive = Mount {
        counts_names: Some(true),
        ..Mount::NONE
    };
    let result = while_mounted(drive, || {
        SaveOptions::new()
            .stage_beside()
            .publish_file(&saved, |file| {
                file.write_all(b"public words")?;
                fs::hard_link(place.join(&names_in(&place)[0]), &extra)
            })
    });
    let Err(PublishError::LeftStagingLink { staging, .. }) = result else {
        panic!("{result:?}");
    };
    let renamed = place.join("cifs-report.txt");
    fs::rename(saved, &renamed).unwrap();
    assert_eq!(while_mounted(drive, || remove_left_in(&place)), [&*staging]);
    fs::remove_file(extra).unwrap();
    assert!(while_mounted(drive, || remove_left_in(&place)).is_empty());
    assert_eq!(fs::read(renamed).unwrap(), b"public words");
    fs::remove_dir_all(place).unwrap();
}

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

/// A private folder that someone moved with a copy in it is not forgotten: it is named until that
/// goes.
#[test]
fn a_private_folder_that_was_moved_is_named_while_it_holds_something() {
    if !crate::os::modes_refuse("a private folder moved with a copy in it") {
        return;
    }
    let place = scratch("moved");
    for of_folder in [false, true] {
        leaves(&place, of_folder);
        let private = place.join(&names_in(&place)[0]);
        let (copy, moved) = (Path::new("renamed"), place.join("moved"));
        fs::rename(private.join(&names_in(&private)[0]), private.join(copy)).unwrap();
        fs::rename(&private, &moved).unwrap();
        for _ in 0..2 {
            assert_eq!(remove_left_in(&place), [&*private], "{of_folder}");
        }
        if of_folder {
            fs::remove_dir_all(moved.join(copy)).unwrap();
        } else {
            fs::remove_file(moved.join(copy)).unwrap();
        }
        assert_eq!(remove_left_in(&place), Vec::<PathBuf>::new(), "{of_folder}");
        fs::remove_dir(moved).unwrap();
    }
    fs::remove_dir(&place).unwrap();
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

/// What the file system keeps in a filled folder for who has it open is told too, which the writer
/// may close no more once its folder failed.
#[test]
fn a_file_kept_in_a_filled_folder_is_told() {
    for (keeps_open, name) in KEEPS_OPEN {
        let place = scratch("filled");
        let path = place.join("granted");
        let mut granted = WritableFolder::create(&path).unwrap();
        let mut open = None;
        let failed = while_mounted(keeps_open, || {
            granted.fill(|folder| {
                let mut file = folder.new_file("words")?;
                file.write_all(b"public words")?;
                open = Some(file);
                Err::<(), _>(writer_fails())
            })
        });
        assert_eq!(names_in(&path), [name]);
        assert_eq!(stays_at(failed), path, "{name}");
        drop((open, granted));
        fs::remove_dir_all(&place).unwrap();
    }
}

/// Makes the private folder of the save under way in `place` refuse a removal.
fn refuse_removals(place: &Path) -> PathBuf {
    let private = fs::read_dir(place).unwrap().next().unwrap().unwrap().path();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o500)).unwrap();
    private
}

/// Has a save into `place`, of a folder or of a file, fail and leave its copy, which nothing keeps
/// any more then.
fn leaves(place: &Path, of_folder: bool) {
    let (options, target) = (SaveOptions::new(), place.join("saved"));
    let mut private = PathBuf::new();
    let failed = if of_folder {
        let failed = options.publish_folder(&target, |folder| {
            folder.new_file("words")?.write_all(b"public words")?;
            private = refuse_removals(place);
            Err::<(), _>(writer_fails())
        });
        failed.map(drop)
    } else {
        let failed = options.publish_file(&target, |file| {
            file.write_all(b"public words")?;
            private = refuse_removals(place);
            Err(writer_fails())
        });
        failed.map(drop)
    };
    assert_eq!(stays_at(failed), private);
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn a_cleanup_needs_few_descriptors() {
    crate::os::alone(module_path!(), "a_cleanup_with_few_descriptors_left");
}

/// A cleanup removes a file, and says so, where one descriptor is left, and a folder with two, as
/// the folder has to be read: the ones that make its answer surer are let go for that. With fewer it
/// says that all stays.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_cleanup_with_few_descriptors_left() {
    use crate::os::with_descriptors_left;
    if !crate::os::is_alone() {
        return;
    }
    if !crate::os::modes_refuse("a cleanup with few descriptors left") {
        return;
    }
    for of_folder in [false, true] {
        for left in 0..4 {
            let place = scratch("few");
            leaves(&place, of_folder);
            let named = with_descriptors_left(left, || remove_left_in(&place));
            let enough = left >= if of_folder { 2 } else { 1 };
            assert_eq!(named.is_empty(), enough, "folder: {of_folder}, {left} left");
            assert_eq!(names_in(&place) == NO_NAMES, enough, "{of_folder}, {left}");
            assert_eq!(remove_left_in(&place), Vec::<PathBuf>::new());
            fs::remove_dir(&place).unwrap();
        }
    }
    // The staged folder stays open while its child is opened and listed.
    for left in [2, 3] {
        let place = scratch("nested");
        leaves(&place, true);
        let private = place.join(&names_in(&place)[0]);
        let staged = private.join(&names_in(&private)[0]);
        fs::create_dir(staged.join("child")).unwrap();
        let named = with_descriptors_left(left, || remove_left_in(&place));
        if left == 2 {
            assert_eq!(named, [private]);
            assert!(staged.join("child").is_dir());
        } else {
            assert!(named.is_empty());
            assert!(names_in(&place).is_empty());
        }
        assert!(remove_left_in(&place).is_empty());
        fs::remove_dir(&place).unwrap();
    }
    for left in 1..3 {
        let place = scratch("few");
        let path = place.join("reserved");
        let reserved = SaveOptions::new().reserve_file(&path).unwrap();
        with_descriptors_left(left, || reserved.remove()).unwrap();
        assert!(!is_there(&path));
        let mut granted = WritableFolder::create(place.join("granted")).unwrap();
        // The writer holds one, and what is left after it is all that the removal has.
        let failed = with_descriptors_left(left + 1, || {
            let mut full = Vec::new();
            let failed = granted.fill(|folder| {
                folder.new_file("words")?.write_all(b"public words")?;
                while let Ok(file) = File::open("/dev/null") {
                    full.push(file);
                }
                full.truncate(full.len() - left);
                Err::<(), _>(writer_fails())
            });
            drop(full);
            failed
        });
        assert!(matches!(failed, Err(PublishError::Io(_))), "{failed:?}");
        assert_eq!(names_in(&place.join("granted")), NO_NAMES);
        drop(granted);
        fs::remove_dir_all(&place).unwrap();
    }
}

#[test]
fn what_stays_in_one_folder_holds_it_once() {
    crate::os::alone(module_path!(), "what_stays_holds_its_folder_once");
}

/// However many saves leave something in a folder, that is held once for all of them: each keeps a
/// descriptor for its private folder alone, and none beside the name.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn what_stays_holds_its_folder_once() {
    if !crate::os::is_alone() {
        return;
    }
    let open = || crate::os::listed_descriptors().unwrap().len();
    for (options, each) in [
        (SaveOptions::new(), 1),
        (SaveOptions::new().stage_beside(), 0),
    ] {
        let place = scratch("held");
        let before = open();
        for saves in 1..6 {
            let failed = options.publish_file(&place.join("saved"), |file| {
                file.write_all(b"public words")?;
                MOUNT.set(Mount {
                    unwritten: true,
                    ..Mount::default()
                });
                Err(writer_fails())
            });
            MOUNT.set(Mount::default());
            stays_at(failed);
            assert_eq!(open() - before, 1 + saves * each, "{options:?}");
        }
        assert_eq!(noted_in(&place).len(), 5);
        assert_eq!(open(), before);
        fs::remove_dir_all(&place).unwrap();
    }
}
