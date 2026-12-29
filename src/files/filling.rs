//! What fills a folder that is at its name already ([`crate::WritableFolder::fill`]): its writer
//! makes files and folders at the names they keep, each recorded as made, so that a failure takes
//! those away again and nothing else.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use super::{PublishError, StagedFolder, stopped};
use crate::os::{Noted, Within};

/// A file or folder the writer made: its path from the folder filled, and what it was made as.
struct Made {
    name: PathBuf,
    made: As,
    folder: bool,
}

/// What a file or folder of the writer was made as, or what its refusal left.
pub(super) enum As {
    Made(Noted),
    /// Refused as it was made, and not removed then: its writer, or someone else, may have removed
    /// it since.
    Refused,
}

/// What the writer has made so far, in the order it made it, as each folder of it records that.
#[derive(Default)]
pub(super) struct Record {
    /// This folder's path from the folder filled, empty for that one.
    at: PathBuf,
    all: Arc<Mutex<Vec<Made>>>,
}

impl Record {
    pub(super) fn add(&self, name: &OsStr, made: As, folder: bool) {
        self.all
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Made {
                name: self.at.join(name),
                made,
                folder,
            });
    }

    /// The record as the folder `name`, made in this one, goes on with it.
    pub(super) fn beneath(&self, name: &OsStr) -> Self {
        Self {
            at: self.at.join(name),
            all: Arc::clone(&self.all),
        }
    }
}

/// Has `write` fill the folder `within`, and removes what it made after a failure. The writer uses
/// that folder held open. On Unix it can move during the write,
/// so `still_there` checks the path again if the writer succeeds and the stop check passes.
pub(crate) fn fill<T>(
    within: Within,
    path: &Path,
    still_there: impl Fn() -> bool,
    write: impl FnOnce(&StagedFolder) -> io::Result<T>,
) -> Result<T, PublishError> {
    let record = Record::default();
    let all = Arc::clone(&record.all);
    let folder = StagedFolder {
        within,
        record: Some(record),
    };
    // A panic of `write` closes what it holds and then unwinds past the removal below.
    let guard = Unwinding(&folder, &all);
    // What the writer returned goes before anything is removed: it may hold a file open, which
    // Windows then removes.
    let filled = write(&folder)
        .map_err(PublishError::Io)
        .and_then(|value| stopped().map(|()| value))
        .and_then(|value| {
            if still_there() {
                Ok(value)
            } else {
                Err(PublishError::Replaced(path.to_owned()))
            }
        });
    std::mem::forget(guard);
    filled.map_err(|failure| match take_away(&folder, &all) {
        Ok(()) => failure,
        Err(_) => PublishError::LeftCopy {
            staging: path.to_owned(),
            cause: Box::new(failure),
        },
    })
}

/// Removes what the writer made, the last first, so that a folder comes after what was made in
/// it: every one is tried, and the first that stays is the error, or that the drive may still hold
/// what is gone here, as one taken out meanwhile.
fn take_away(folder: &StagedFolder, all: &Mutex<Vec<Made>>) -> io::Result<()> {
    let all = std::mem::take(&mut *all.lock().unwrap_or_else(PoisonError::into_inner));
    if all.is_empty() {
        return Ok(());
    }
    folder.within.taking_away(|| {
        let (mut outcome, mut all_found) = (Ok(()), true);
        for made in all.iter().rev() {
            let found = match made.made {
                As::Made(noted) => folder.within.take_away(&made.name, noted, made.folder),
                As::Refused if folder.within.nothing_at(&made.name) => Ok(false),
                As::Refused => Err(io::ErrorKind::PermissionDenied.into()),
            };
            match found {
                Ok(found) => all_found &= found,
                Err(error) => outcome = outcome.and(Err(error)),
            }
        }
        outcome.map(|()| all_found)
    })
}

/// Removes what the writer made where it unwinds; forgotten once it returned.
struct Unwinding<'a>(&'a StagedFolder, &'a Mutex<Vec<Made>>);

impl Drop for Unwinding<'_> {
    fn drop(&mut self) {
        let _ = take_away(self.0, self.1);
    }
}

#[cfg(test)]
#[cfg(any(unix, windows))]
mod tests {
    use super::*;
    use crate::WritableFolder;
    use crate::panics::panic_of;
    #[cfg(windows)]
    use crate::saves::{MOVED, move_refused_as_held, refused_as_held};
    use crate::saves::{NO_NAMES, failed_by_its_writer, is_the_writers, names_in, writer_fails};
    use crate::there::is_there;
    use std::fs;
    use std::io::Write;

    fn granted(name: &str) -> (PathBuf, WritableFolder) {
        let place = crate::fixture_root(&format!("filling-{name}"));
        let folder = WritableFolder::create(place.join("results")).unwrap();
        (place, folder)
    }

    /// The writer of a folder filled before, or no longer at its path, which no filling calls.
    fn not_written(folder: &StagedFolder) -> io::Result<()> {
        panic!("a folder is written that no filling is for: {folder:?}")
    }

    /// Two files, one of them two folders deep.
    fn two_files(folder: &StagedFolder) -> io::Result<()> {
        folder.new_file("first")?.write_all(b"public words")?;
        let inner = folder.new_folder("inner")?.new_folder("deeper")?;
        inner.new_file("second")?.write_all(b"more of them")
    }

    /// A folder filled keeps what the writer made, private, and is neither filled again nor
    /// removed; what the writer returns may hold a file open.
    #[test]
    fn a_granted_folder_is_filled_once() {
        let (place, mut folder) = granted("once");
        let path = place.join("results");
        let mut open = folder
            .fill(|folder| {
                two_files(folder)?;
                folder.new_file("open")
            })
            .unwrap();
        open.write_all(b"written later").unwrap();
        drop(open);
        assert_eq!(names_in(&path), ["first", "inner", "open"]);
        let second = path.join("inner").join("deeper").join("second");
        assert_eq!(fs::read(&second).unwrap(), b"more of them");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&second), mode(&path.join("inner"))), (0o600, 0o700));
        }
        let again = folder.fill(not_written);
        assert!(matches!(again, Err(PublishError::Taken(_))), "{again:?}");
        folder.remove().unwrap();
        assert_eq!(names_in(&path), ["first", "inner", "open"]);
        for (name, words) in [
            (path.join("first"), &b"public words"[..]),
            (second, b"more of them"),
            (path.join("open"), b"written later"),
        ] {
            assert_eq!(fs::read(name).unwrap(), words);
        }
        fs::remove_dir_all(&place).unwrap();
    }

    /// What a writer renamed in the folder before it failed, as one that puts a file whole at its
    /// name, stays and is told, also in a folder renamed or out of one. What someone else put in is
    /// none of it, nor is what the writer itself removed.
    #[test]
    fn what_a_failed_writer_renamed_is_told() {
        tells_what_was_renamed();
    }

    /// Also on FAT32 and exFAT, where Windows tells a file by the place of its entry in the folder,
    /// which may be another once it was renamed.
    #[cfg(windows)]
    #[test]
    fn what_a_failed_writer_renamed_is_told_where_only_an_index_tells_a_file() {
        crate::os::tell_by_name(true);
        tells_what_was_renamed();
        // The same creation tick is deliberately inconclusive, even for an unrelated file.
        let (place, mut folder) = granted("same-birth");
        let path = place.join("results");
        let failed = folder.fill(|folder| {
            two_files(folder)?;
            unrelated(&path, true)?;
            Err::<(), _>(writer_fails())
        });
        crate::os::tell_by_name(false);
        assert!(
            matches!(failed, Err(PublishError::LeftCopy { ref cause, .. }) if is_the_writers(cause)),
            "{failed:?}"
        );
        assert_eq!(names_in(&path), ["theirs"]);
        assert_eq!(fs::read(path.join("theirs")).unwrap(), b"theirs");
        drop(folder);
        fs::remove_dir_all(place).unwrap();
    }

    // On Windows the test can force identification by creation time. Set that time
    // explicitly so a fast drive cannot turn the distinct-file case into a collision.
    #[cfg(windows)]
    fn unrelated(path: &Path, same_tick: bool) -> io::Result<()> {
        use std::os::windows::fs::FileTimesExt;
        let first = fs::metadata(path.join("first"))?.created()?;
        let when = if same_tick {
            first
        } else {
            first - std::time::Duration::from_secs(60)
        };
        let mut file = fs::File::create_new(path.join("theirs"))?;
        file.write_all(b"theirs")?;
        file.set_times(fs::FileTimes::new().set_created(when))?;
        assert_eq!(file.metadata()?.created()?, when);
        Ok(())
    }

    fn tells_what_was_renamed() {
        type Write = fn(&StagedFolder, &Path) -> io::Result<()>;
        let writers: [(Write, &[&str], bool); 6] = [
            (
                |folder, path| {
                    folder.new_file("new")?.write_all(b"public words")?;
                    fs::rename(path.join("new"), path.join("words"))
                },
                &["words"],
                true,
            ),
            // Another one gets its place in the folder.
            (
                |folder, path| {
                    folder.new_file("new")?;
                    fs::rename(path.join("new"), path.join("words"))?;
                    folder.new_file("new").map(drop)
                },
                &["words"],
                true,
            ),
            (
                |folder, path| {
                    two_files(folder)?;
                    fs::rename(path.join("inner"), path.join("outer"))
                },
                &["outer"],
                true,
            ),
            (
                |folder, path| {
                    two_files(folder)?;
                    fs::rename(path.join("inner/deeper/second"), path.join("words"))
                },
                &["words"],
                true,
            ),
            (
                |folder, path| {
                    two_files(folder)?;
                    #[cfg(windows)]
                    return unrelated(path, false);
                    #[cfg(not(windows))]
                    fs::write(path.join("theirs"), b"theirs")
                },
                &["theirs"],
                false,
            ),
            (
                |folder, path| {
                    two_files(folder)?;
                    fs::remove_file(path.join("first"))
                },
                &NO_NAMES,
                false,
            ),
        ];
        for (write, stay, told) in writers {
            let (place, mut folder) = granted("renamed");
            let path = place.join("results");
            let failed = folder.fill(|folder| {
                write(folder, &path)?;
                Err::<(), _>(writer_fails())
            });
            assert_eq!(names_in(&path), stay);
            match failed {
                Err(PublishError::LeftCopy { staging, cause }) => {
                    assert!(is_the_writers(&cause), "{cause:?}");
                    assert!(told && fs::canonicalize(staging).unwrap().ends_with("results"));
                }
                Err(error) if is_the_writers(&error) => assert!(!told, "{stay:?}"),
                other => panic!("{other:?}"),
            }
            drop(folder);
            fs::remove_dir_all(&place).unwrap();
        }
    }

    /// A writer that fails or panics leaves nothing it made, whatever it holds open, and what
    /// someone else put in stays; the folder can be filled after.
    #[test]
    fn a_failed_writer_leaves_what_others_put_in() {
        let (place, mut folder) = granted("failed");
        let path = place.join("results");
        let failed = folder.fill(|folder| {
            two_files(folder)?;
            #[cfg(windows)]
            unrelated(&path, false)?;
            #[cfg(not(windows))]
            fs::write(path.join("theirs"), b"theirs")?;
            let _open = folder.new_file("open")?;
            // A name taken already is refused, and not taken away as the writer's.
            folder.new_file("theirs").map(|_| ())
        });
        assert!(
            matches!(failed, Err(PublishError::Io(ref error))
                if error.kind() == io::ErrorKind::AlreadyExists),
            "{failed:?}"
        );
        assert_eq!(names_in(&path), ["theirs"]);
        let said = panic_of(|| {
            folder.fill(|folder| -> io::Result<()> {
                let _open = folder.new_file("open")?;
                two_files(folder)?;
                panic!("the caller's own")
            })
        });
        assert_eq!(said.as_deref(), Some("the caller's own"));
        assert_eq!(names_in(&path), ["theirs"]);
        assert_eq!(fs::read(path.join("theirs")).unwrap(), b"theirs");
        folder.fill(two_files).unwrap();
        assert_eq!(names_in(&path), ["first", "inner", "theirs"]);
        drop(folder);
        fs::remove_dir_all(&place).unwrap();
    }

    /// Where another file lies at a name the writer made, or a folder it made holds someone
    /// else's, those stay, the rest goes, and the answer says that something stays.
    #[test]
    fn what_became_someone_elses_stays() {
        let (place, mut folder) = granted("others");
        let path = place.join("results");
        let failed = folder.fill(|folder| {
            two_files(folder)?;
            let theirs = place.join("theirs");
            fs::write(&theirs, b"theirs")?;
            fs::rename(&theirs, path.join("first"))?;
            fs::write(path.join("inner").join("put in"), b"theirs")?;
            Err::<(), _>(writer_fails())
        });
        match failed {
            Err(PublishError::LeftCopy { staging, cause }) => {
                assert_eq!(staging, path);
                assert!(is_the_writers(&cause), "{cause:?}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(names_in(&path), ["first", "inner"]);
        assert_eq!(fs::read(path.join("first")).unwrap(), b"theirs");
        assert_eq!(names_in(&path.join("inner")), ["put in"]);
        // It holds something, so it is not removed.
        let kept = folder.remove().map_err(|error| error.kind());
        assert_eq!(kept, Err(io::ErrorKind::DirectoryNotEmpty));
        fs::remove_dir_all(&place).unwrap();
    }

    /// Has `folder` make the file or folder `refused`, refuse it and leave it there: its answer.
    fn refused_in(folder: &StagedFolder, of_folder: bool) -> io::Result<()> {
        crate::os::refuse_what_is_made(true);
        let refused = if of_folder {
            folder.new_folder("refused").map(drop)
        } else {
            folder.new_file("refused").map(drop)
        };
        crate::os::refuse_what_is_made(false);
        refused
    }

    /// Removes the file or empty folder at `path`.
    fn remove(path: &Path) -> io::Result<()> {
        fs::remove_file(path).or_else(|_| fs::remove_dir(path))
    }

    /// What was made for the writer and refused, and that the writer removed itself, is not told as
    /// something that stays.
    #[test]
    fn what_was_refused_and_the_writer_removed_is_not_told() {
        let (place, mut folder) = granted("refused-removed");
        let path = place.join("results");
        for of_folder in [false, true] {
            let failed = folder.fill(|folder| {
                let refused = refused_in(folder, of_folder);
                remove(&path.join("refused"))?;
                refused
            });
            assert!(
                matches!(&failed, Err(PublishError::Io(error))
                    if error.kind() == io::ErrorKind::PermissionDenied),
                "{failed:?}"
            );
            assert_eq!(names_in(&path), NO_NAMES);
        }
        // Held on Windows until then.
        drop(folder);
        fs::remove_dir_all(&place).unwrap();
    }

    /// What was made for the writer, refused and could not be removed again is told as something
    /// that stays, whatever error the writer ends with; what else it made goes.
    #[test]
    fn what_was_refused_and_stays_is_told() {
        let (place, mut folder) = granted("refused");
        let path = place.join("results");
        for of_folder in [false, true] {
            for of_the_writer in [false, true] {
                let failed = folder.fill(|folder| {
                    two_files(folder)?;
                    let refused = refused_in(folder, of_folder);
                    if of_the_writer {
                        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
                        return Err(writer_fails());
                    }
                    refused
                });
                match failed {
                    Err(PublishError::LeftCopy { staging, cause }) => {
                        assert_eq!(staging, path);
                        let refused = matches!(&*cause, PublishError::Io(error)
                            if error.kind() == io::ErrorKind::PermissionDenied);
                        let own = is_the_writers(&cause);
                        assert_eq!((refused, own), (!of_the_writer, of_the_writer), "{cause:?}");
                    }
                    other => panic!("{other:?}"),
                }
                assert_eq!(names_in(&path), ["refused"]);
                remove(&path.join("refused")).unwrap();
            }
        }
        folder.fill(two_files).unwrap();
        drop(folder);
        fs::remove_dir_all(&place).unwrap();
    }

    /// What the writer itself took away again is no failure of the removal.
    #[test]
    fn what_is_gone_already_counts_as_removed() {
        let (place, mut folder) = granted("gone");
        let path = place.join("results");
        let failed = folder.fill(|folder| {
            two_files(folder)?;
            fs::remove_dir_all(path.join("inner"))?;
            fs::remove_file(path.join("first"))?;
            Err::<(), _>(writer_fails())
        });
        assert!(failed_by_its_writer(&failed), "{failed:?}");
        folder.remove().unwrap();
        assert!(!is_there(&path));
        fs::remove_dir_all(&place).unwrap();
    }

    /// Where the drive is taken out while the folder is filled, what a look no longer finds may lie
    /// on it still, and the answer says so; a writer that had made nothing leaves nothing.
    #[cfg(unix)]
    #[test]
    fn a_folder_whose_drive_is_taken_out_is_said_to_keep_something() {
        use crate::os::{MOUNT, Mount};
        let (place, mut folder) = granted("taken-out");
        let path = place.join("results");
        let unread = Mount {
            unread: true,
            ..Mount::default()
        };
        let unwritten = Mount {
            unwritten: true,
            ..Mount::default()
        };
        let finds_nothing = Mount {
            finds_nothing: true,
            ..Mount::default()
        };
        for mount in [unread, unwritten, finds_nothing] {
            for makes in [true, false] {
                let failed = folder.fill(|folder| {
                    if makes {
                        two_files(folder)?;
                    }
                    MOUNT.set(mount);
                    Err::<(), _>(writer_fails())
                });
                MOUNT.set(Mount::default());
                let case = format!("{mount:?} {makes}: {failed:?}");
                match failed {
                    Err(PublishError::LeftCopy { staging, cause }) if makes => {
                        assert_eq!(staging, path, "{case}");
                        assert!(is_the_writers(&cause), "{case}");
                    }
                    Err(ref error) if !makes && is_the_writers(error) => {}
                    _ => panic!("{case}"),
                }
                for name in names_in(&path) {
                    let name = path.join(name);
                    let _ = fs::remove_file(&name).or_else(|_| fs::remove_dir_all(&name));
                }
            }
        }
        folder.fill(two_files).unwrap();
        fs::remove_dir_all(&place).unwrap();
    }

    /// A folder that may lie on a drive taken out still is not said to be removed: where the system
    /// removes it in its memory alone, where it finds nothing in the folder above, and where it
    /// finds nothing at all. `NotFound` says that nothing is at its path, on a drive that is there.
    #[cfg(unix)]
    #[test]
    fn a_folder_on_a_drive_taken_out_is_not_said_to_be_removed() {
        use crate::os::{MOUNT, Mount};
        let there = Mount::default();
        let unread = Mount {
            unread: true,
            ..there
        };
        let unwritten = Mount {
            unwritten: true,
            ..there
        };
        let finds_nothing = Mount {
            finds_nothing: true,
            ..there
        };
        for (mount, gone_before, ends) in [
            (there, false, Ok(())),
            (there, true, Err(io::ErrorKind::NotFound)),
            (unread, false, Err(io::ErrorKind::Other)),
            (unread, true, Err(io::ErrorKind::Other)),
            (
                unwritten,
                true,
                Err(io::Error::from_raw_os_error(libc::EIO).kind()),
            ),
            (
                unwritten,
                false,
                Err(io::Error::from_raw_os_error(libc::EIO).kind()),
            ),
            (finds_nothing, false, Err(io::ErrorKind::Other)),
        ] {
            let (place, folder) = granted("unremoved");
            if gone_before {
                fs::remove_dir(place.join("results")).unwrap();
            }
            MOUNT.set(mount);
            let removed = folder.remove().map_err(|error| error.kind());
            MOUNT.set(there);
            assert_eq!(removed, ends, "{gone_before} {mount:?}");
            fs::remove_dir_all(&place).unwrap();
        }
    }

    /// Nor where another volume shows at the path of its drive, or of the folder above it: there
    /// is nothing at the path, but not as its own drive would tell.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_volume_in_the_place_of_the_drive_tells_of_no_folder() {
        for within in ["results", "above/results"] {
            let Some(drive) = crate::os::SecondDrive::new("folder") else {
                return;
            };
            let path = drive.path().join(within);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let folder = WritableFolder::create(&path).unwrap();
            drive.take_out();
            let removed = folder.remove().map_err(|error| error.kind());
            assert_eq!(removed, Err(io::ErrorKind::Other), "{within}");
        }
    }

    /// What the filling of a folder answers that another program removes meanwhile, on a volume
    /// that is as `mount` from then on.
    #[cfg(unix)]
    fn removed_meanwhile(mount: crate::os::Mount) -> Result<(), PublishError> {
        use crate::os::{MOUNT, Mount};
        let (place, mut folder) = granted("removed");
        let filled = folder.fill(|folder| {
            two_files(folder)?;
            fs::remove_dir_all(place.join("results"))?;
            MOUNT.set(mount);
            Ok(())
        });
        MOUNT.set(Mount::default());
        assert_eq!(names_in(&place), NO_NAMES);
        fs::remove_dir_all(&place).unwrap();
        filled
    }

    /// What the writer was refused, where a look finds it no more and the drive did not confirm
    /// that, may stay, though the drive takes every flush after that one: in the folder filled, and
    /// in one that the writer made there.
    #[cfg(unix)]
    #[test]
    fn what_was_refused_and_not_confirmed_is_told_to_stay() {
        use crate::os::{MOUNT, Mount, Put, REFUSES_AFTER};
        for (refuses, within) in [(false, false), (true, false), (false, true), (true, true)] {
            let (place, mut folder) = granted("unconfirmed");
            let filled = folder.fill(|folder| {
                let inner = within.then(|| folder.new_folder("inner")).transpose()?;
                let folder = inner.as_ref().unwrap_or(folder);
                MOUNT.set(Mount {
                    put: Some(Put::Nothing),
                    ..Mount::default()
                });
                REFUSES_AFTER.set(refuses.then_some(0));
                let refused = folder.new_folder("in").map(drop);
                MOUNT.set(Mount::default());
                assert_eq!(REFUSES_AFTER.take(), None);
                refused
            });
            let stays = matches!(filled, Err(PublishError::LeftCopy { .. }));
            assert_eq!(stays, refuses, "within: {within}, {filled:?}");
            fs::remove_dir_all(&place).unwrap();
        }
    }

    /// Where another program removes the folder while it is filled, all the writer made in it is
    /// gone with it, and the answer does not say that something stays: also on a FAT volume, where
    /// Linux lists nothing in a removed folder, as it does in one it can no longer read, and on a
    /// FUSE one that finds a removed folder no more, as it does all once what it shows is gone.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_someone_removed_keeps_nothing() {
        use crate::os::Mount;
        // What the seams show of such volumes is Linux's alone.
        let on_linux = cfg!(any(target_os = "linux", target_os = "android"));
        let lists_nothing = Mount {
            unread: on_linux,
            removed_alone: true,
            ..Mount::default()
        };
        let finds_nothing = Mount {
            finds_nothing: on_linux,
            removed_alone: true,
            ..Mount::default()
        };
        for mount in [Mount::default(), lists_nothing, finds_nothing] {
            let filled = removed_meanwhile(mount);
            assert!(
                matches!(filled, Err(PublishError::Replaced(_))),
                "{mount:?}: {filled:?}"
            );
        }
    }

    /// Where the drive is taken out before it took such a removal, what the writer made may lie on
    /// it still, and the answer says so.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_folder_removed_as_the_drive_went_is_said_to_keep_something() {
        let filled = removed_meanwhile(crate::os::Mount {
            unwritten: true,
            ..crate::os::Mount::default()
        });
        assert!(
            matches!(&filled, Err(PublishError::LeftCopy { cause, .. })
                if matches!(**cause, PublishError::Replaced(_))),
            "{filled:?}"
        );
    }

    /// A folder whose path leads elsewhere, before the writing or after it, keeps nothing the
    /// writer made, and what took its path stays as it is.
    #[cfg(unix)]
    #[test]
    fn a_folder_no_longer_at_its_path_keeps_nothing() {
        let (place, mut folder) = granted("moved");
        let (path, moved) = (place.join("results"), place.join("moved"));
        let during = folder.fill(|folder| {
            two_files(folder)?;
            fs::rename(&path, &moved)?;
            fs::create_dir(&path)?;
            fs::write(path.join("first"), b"theirs")
        });
        assert!(
            matches!(during, Err(PublishError::Replaced(_))),
            "{during:?}"
        );
        assert_eq!(names_in(&moved), NO_NAMES);
        let before = folder.fill(not_written);
        assert!(
            matches!(before, Err(PublishError::Replaced(_))),
            "{before:?}"
        );
        let refused = folder.remove().unwrap_err().to_string();
        assert_eq!(refused, "the path leads to another folder");
        assert_eq!(names_in(&path), ["first"]);
        assert_eq!(names_in(&moved), NO_NAMES);
        fs::remove_dir_all(&place).unwrap();
    }

    /// On Windows no one can move or remove the folder while it is filled.
    #[cfg(windows)]
    #[test]
    fn a_folder_is_held_while_it_is_filled() {
        let (place, mut folder) = granted("held");
        let path = place.join("results");
        folder
            .fill(|folder| {
                assert!(move_refused_as_held(&path, &place.join("moved")));
                assert!(refused_as_held(fs::remove_dir(&path)));
                two_files(folder)
            })
            .unwrap();
        fs::rename(&path, place.join("moved")).unwrap();
        drop(folder);
        // Another folder at its path is not filled, nor removed.
        let mut folder = WritableFolder::create(&path).unwrap();
        fs::rename(&path, place.join("away")).unwrap();
        fs::create_dir(&path).unwrap();
        let replaced = folder.fill(not_written);
        assert!(
            matches!(replaced, Err(PublishError::Replaced(_))),
            "{replaced:?}"
        );
        assert_eq!(folder.remove().unwrap_err().to_string(), MOVED);
        assert!(is_there(&path));
        fs::remove_dir_all(&place).unwrap();
    }
}
