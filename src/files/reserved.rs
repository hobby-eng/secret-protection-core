//! [`ReservedFile`]: a file made at its name before an isolation, and filled once it holds.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use super::{PublishError, Saved, file_shaped, not_there, stopped, written_by};
use crate::os::{Allowed, Drive, LeftAtName, Place, remove_reserved, still_at};

/// A new file at a name chosen before the program isolates itself, empty and held open, to be
/// filled when no file may be made any more ([`crate::SaveOptions::reserve_file`]). Unlike a
/// published file it is at its name before it is whole: on Unix others can read it there, empty or
/// half written, until [`ReservedFile::fill`] returns, and on Windows, which shares it with no one,
/// it cannot be opened until this value is dropped.
///
/// One that no `fill` succeeded for is removed when it is dropped, or by [`ReservedFile::remove`],
/// which says whether it went: an isolation that lets the program change no folder refuses that on
/// Unix, and the file stays. It is empty then, unless a `fill` wrote to it and could not empty it
/// again, as one that ends with [`PublishError::LeftCopy`], or by a panic, which tells nothing. The
/// file stays open over the isolation, and a strict check is given its number as the program's own
/// ([`ReservedFile::channel`]).
pub struct ReservedFile {
    file: File,
    /// As given, for messages.
    path: PathBuf,
    /// Where it lies, through the folder's real path: a later change of directory has no say.
    real: PathBuf,
    saved: Saved,
    /// Its drive, as it stood before the file was made.
    drive: Drive,
    filled: bool,
    /// The last emptying was refused, by the system or by the drive, which may hold what was
    /// written before it though the file reads as empty.
    refused: bool,
}

impl ReservedFile {
    pub(super) fn make(path: &Path, allowed: Allowed) -> io::Result<Self> {
        file_shaped(path)?;
        not_there(path)?;
        let (place, name): (Place, OsString) = Place::of(
            path,
            Allowed {
                open_volume: allowed.open_volume,
                ..Allowed::default()
            },
        )?;
        Ok(Self {
            file: place.make_file(&name).map_err(LeftAtName::untold)?,
            path: path.to_owned(),
            real: place.path().join(name),
            saved: Saved::in_place(&place),
            drive: place.drive(),
            filled: false,
            refused: false,
        })
    }

    /// The path it was made at.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether only this user may open it, as [`Saved::is_private`] says.
    pub const fn is_private(&self) -> bool {
        self.saved.is_private()
    }

    /// The number under which [`crate::open_channels`] lists the file held open, to name among the
    /// expected channels of [`crate::OpenChannels::only`]: a descriptor, or on Windows a handle,
    /// for [`crate::OpenChannels::only_since`].
    pub fn channel(&self) -> Option<i32> {
        crate::os::number_of(&self.file)
    }

    /// Writes to the reserved file and flushes it to disk. A second call after success
    /// returns `Taken` and leaves the file intact. `write` gets a copy of the file's handle, one
    /// descriptor more while it runs: whatever it leaves there, the reserved file is the one
    /// flushed, looked for at its name and emptied.
    ///
    /// On Unix the name is checked first. If that fails, `Replaced` leaves both the held file and
    /// the current directory entry untouched, and `write` is not called. On Windows the open handle
    /// keeps the name in place.
    ///
    /// After `write` come the flush, the look for a stop signal that came meanwhile (`Stopped`) and
    /// on Unix a second check of the name (`Replaced`). The first failure, one of `write` too, is
    /// the answer, and the steps after it are left out: on Unix an `Io` or `Stopped` does not tell
    /// where the name leads by then. The file is emptied again, and can be filled once more. Where
    /// it could not be emptied, as on a drive taken out, `LeftCopy` wraps the error, and the next
    /// call empties it before it calls `write`. If the name leads elsewhere by then, the cause is
    /// `Replaced` and nothing is touched: what lies there is someone else's or, on Unix, the
    /// reserved file itself on its drive mounted anew. Look at it before you delete it by its path.
    /// [`crate::remove_left`] does not handle reserved files.
    ///
    /// During unwinding, cleanup runs without reporting failure to the caller. If the
    /// process aborts without unwinding, written bytes may remain.
    pub fn fill(
        &mut self,
        write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> Result<Saved, PublishError> {
        if self.filled {
            return Err(PublishError::Taken(self.path.clone()));
        }
        if let Err(replaced) = self.named() {
            // One that lies elsewhere now is not touched: someone may have written to it there.
            return Err(self.unless_left(replaced));
        }
        let emptying = Emptying(self);
        let written = emptying.0.write(write);
        match written {
            Ok(()) => {
                emptying.0.filled = true;
                std::mem::forget(emptying);
                Ok(self.saved)
            }
            Err(failure) => {
                let _ = emptying.0.empty(true);
                std::mem::forget(emptying);
                Err(self.unless_left(failure))
            }
        }
    }

    /// `failure`, or `LeftCopy` for it where something written may lie on the drive.
    fn unless_left(&self, failure: PublishError) -> PublishError {
        if self.refused {
            PublishError::LeftCopy {
                staging: self.path.clone(),
                cause: Box::new(failure),
            }
        } else {
            failure
        }
    }

    fn write(
        &mut self,
        write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> Result<(), PublishError> {
        self.empty(false)?;
        written_by(&self.drive, &self.file, write)?;
        stopped()?;
        self.named()
    }

    /// The file emptied, on its drive too, and its position back at the start. One that reads as
    /// empty is left as it is, but not once its last emptying was `refused`, nor where a writer
    /// `ran`, who may have emptied it on a drive that did not take that. It is cut to nothing again
    /// then, so that the flush has something to write: a system tells a failed write once. What
    /// macOS's sandbox says of cutting an empty file does not count, as it asks about that and not
    /// about a write to a file open already.
    fn empty(&mut self, ran: bool) -> io::Result<()> {
        let reads_as_empty = self.file.metadata().is_ok_and(|found| found.len() == 0);
        if ran || self.refused || !reads_as_empty {
            let forbidden = |error: &io::Error| error.kind() == io::ErrorKind::PermissionDenied;
            let was_refused = std::mem::replace(&mut self.refused, true);
            self.drive
                .takes_where_it_flushes(&self.file, || match cut(&self.file) {
                    Err(error) if reads_as_empty && !was_refused && forbidden(&error) => Ok(()),
                    done => done,
                })?;
            self.refused = false;
        }
        self.file.seek(SeekFrom::Start(0)).map(|_| ())
    }

    fn named(&self) -> Result<(), PublishError> {
        match still_at(&self.file, &self.real) {
            Ok(true) => Ok(()),
            _ => Err(PublishError::Replaced(self.path.clone())),
        }
    }

    /// Removes the file from the name it was reserved under, where no [`ReservedFile::fill`]
    /// succeeded, and only while that name still leads to it. `Ok` says that it is not at that name
    /// any more, on Windows once every copy of its handle is closed too, as one that a writer kept:
    /// a file that someone gave another name meanwhile, as by a hard link, stays under that one,
    /// and so does one that NFS and many FUSE file systems keep under another name while a copy of
    /// its handle is open; the answer tells of neither. An error where it stays at its name, was
    /// moved from it, or may stay, as on a drive taken out: with what a failed `fill` wrote, where
    /// that answered `LeftCopy`. A filled one stays, and that is no error.
    pub fn remove(mut self) -> io::Result<()> {
        self.take_away()
    }

    fn take_away(&mut self) -> io::Result<()> {
        if std::mem::replace(&mut self.filled, true) {
            return Ok(());
        }
        remove_reserved(&self.file, &self.real, &self.drive)
    }
}

/// Cuts `file` to nothing.
fn cut(file: &File) -> io::Result<()> {
    #[cfg(all(test, unix))]
    if crate::os::MOUNT.get().uncut {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    file.set_len(0)
}

/// Empties the file again where the caller's writing unwinds; forgotten once it returned.
struct Emptying<'a>(&'a mut ReservedFile);

impl Drop for Emptying<'_> {
    fn drop(&mut self) {
        let _ = self.0.empty(true);
    }
}

impl Drop for ReservedFile {
    fn drop(&mut self) {
        let _ = self.take_away();
    }
}

impl std::fmt::Debug for ReservedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReservedFile")
            .field("path", &self.path)
            .field("private", &self.is_private())
            .field("filled", &self.filled)
            .finish_non_exhaustive()
    }
}

#[cfg(unix)]
impl std::os::fd::AsFd for ReservedFile {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.file.as_fd()
    }
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for ReservedFile {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.file.as_raw_fd()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsHandle for ReservedFile {
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.file.as_handle()
    }
}

#[cfg(test)]
#[cfg(any(unix, windows))]
mod tests {
    use super::*;
    use crate::SaveOptions;
    use crate::panics::panic_of;
    #[cfg(unix)]
    use crate::saves::{MOVED, is_the_writers};
    use crate::saves::{failed_by_its_writer, writer_fails};
    #[cfg(windows)]
    use crate::saves::{move_refused_as_held, refused_as_held};
    use crate::there::is_there;
    use std::fs;
    use std::io::Write;

    fn reserved(name: &str) -> (PathBuf, ReservedFile) {
        let folder = crate::fixture_root(&format!("reserved-{name}"));
        let file = SaveOptions::new()
            .reserve_file(&folder.join("saved"))
            .unwrap();
        (folder, file)
    }

    /// How a filling failed.
    #[cfg(unix)]
    #[derive(Debug, PartialEq)]
    enum Failed {
        /// By [`writer_fails`], and the file was emptied again.
        ByItsWriter,
        /// By [`writer_fails`], and the copy is said to stay, as the emptying after it was refused.
        ByItsWriterAndStays,
        /// Before its writer ran: the emptying before it was refused, by this kind of error and the
        /// system's number for it, and the copy is said to stay.
        Unemptied(io::ErrorKind, Option<i32>),
    }

    /// Has `write` fill the `file`, and says how that failed. A `write` that comes to its end fails
    /// by [`writer_fails`]; no other failure is taken for one of [`Failed`], such as one of its
    /// steps or of the look at the name.
    #[cfg(unix)]
    fn how_it_fails(
        file: &mut ReservedFile,
        write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> Failed {
        let path = file.path().to_owned();
        let mut ran = false;
        let filled = file.fill(|file| {
            ran = true;
            write(file)?;
            Err(writer_fails())
        });
        let failed = match &filled {
            Err(PublishError::LeftCopy { staging, cause }) => {
                assert_eq!(*staging, path);
                let stays = format!("may stay at {}", path.display());
                let told = filled.as_ref().unwrap_err().to_string();
                assert!(told.ends_with(&stays), "{told}");
                match &**cause {
                    cause if is_the_writers(cause) => Failed::ByItsWriterAndStays,
                    PublishError::Io(error) if !ran => {
                        Failed::Unemptied(error.kind(), error.raw_os_error())
                    }
                    _ => panic!("{filled:?}"),
                }
            }
            filled if failed_by_its_writer(filled) => Failed::ByItsWriter,
            _ => panic!("{filled:?}"),
        };
        assert_eq!(ran, !matches!(failed, Failed::Unemptied(..)), "{filled:?}");
        failed
    }

    /// How a filling fails that the system refuses by its error number `code`.
    #[cfg(unix)]
    fn unemptied(code: i32) -> Failed {
        Failed::Unemptied(io::Error::from_raw_os_error(code).kind(), Some(code))
    }

    /// The inventory lists the file, and a granted folder, under the number each tells.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_reserved_file_and_a_granted_folder_tell_their_numbers() {
        use crate::ChannelKind::{Directory, File};
        let (folder, file) = reserved("channel");
        let granted = crate::WritableFolder::create(folder.join("granted")).unwrap();
        let open = crate::open_channels().unwrap();
        for (number, kind) in [(file.channel(), File), (granted.channel(), Directory)] {
            let listed = (open.channels.iter()).find(|c| Some(c.descriptor) == number);
            assert_eq!(listed.map(|c| c.kind), Some(kind), "{number:?} of {open:?}");
        }
        drop((file, granted));
        fs::remove_dir_all(folder).unwrap();
    }

    /// A file reserved is there, empty and private; filled, it holds what was written alone, stays,
    /// and is filled no second time.
    #[test]
    fn a_reserved_file_is_filled_once() {
        let (folder, mut file) = reserved("filled");
        let path = folder.join("saved");
        assert_eq!((file.path(), file.is_private()), (path.as_path(), true));
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        assert_eq!(
            SaveOptions::new()
                .reserve_file(&path)
                .map(|_| ())
                .map_err(|error| error.kind()),
            Err(io::ErrorKind::AlreadyExists)
        );
        assert!(
            file.fill(|file| file.write_all(b"public words"))
                .unwrap()
                .is_private()
        );
        let again = file.fill(|file| file.write_all(b"other"));
        assert!(matches!(again, Err(PublishError::Taken(_))), "{again:?}");
        // The words hold for a file that is no longer at its name too, where the system lets it go.
        let moved = folder.join("moved");
        if cfg!(unix) {
            fs::rename(&path, &moved).unwrap();
            let again = file.fill(|_| panic!("a filled file is written again"));
            let said = again.unwrap_err().to_string();
            let words = "exists already, or was saved there before; nothing was replaced";
            assert_eq!(said, format!("{} {words}", path.display()));
            fs::rename(&moved, &path).unwrap();
        }
        file.remove().unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"public words");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A writing that fails or panics leaves the file empty, and it can be filled after; unused, it
    /// goes with its value.
    #[test]
    fn a_failed_writing_leaves_a_reserved_file_empty() {
        let (folder, mut file) = reserved("failed");
        let path = folder.join("saved");
        let failed = file.fill(|file| {
            file.write_all(b"more than what follows")?;
            Err(writer_fails())
        });
        assert!(failed_by_its_writer(&failed), "{failed:?}");
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        let said = panic_of(|| {
            file.fill(|file| {
                file.write_all(b"more than what follows")?;
                panic!("the caller's own")
            })
        });
        assert_eq!(said.as_deref(), Some("the caller's own"));
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        file.fill(|file| file.write_all(b"whole")).unwrap();
        drop(file);
        assert_eq!(fs::read(&path).unwrap(), b"whole");
        let unused = folder.join("unused");
        drop(SaveOptions::new().reserve_file(&unused).unwrap());
        assert!(!is_there(&unused));
        SaveOptions::new()
            .reserve_file(&unused)
            .unwrap()
            .remove()
            .unwrap();
        assert!(!is_there(&unused));
        fs::remove_dir_all(&folder).unwrap();
    }

    /// While it is filled, a reserved file can be read at its name on Unix, as far as it is
    /// written, and not opened on Windows until it is let go.
    #[test]
    fn a_reserved_file_is_seen_half_written_on_unix_alone() {
        let (folder, mut file) = reserved("half-written");
        let path = folder.join("saved");
        let seen = |whole: &[u8]| match fs::read(&path) {
            Ok(read) => assert!(cfg!(unix) && read == whole, "{read:?}"),
            // ERROR_SHARING_VIOLATION.
            Err(error) => assert!(cfg!(windows) && error.raw_os_error() == Some(32), "{error}"),
        };
        seen(b"");
        let filled = file.fill(|file| {
            file.write_all(b"public ")?;
            seen(b"public ");
            file.write_all(b"words")
        });
        assert!(filled.is_ok(), "{filled:?}");
        seen(b"public words");
        drop(file);
        assert_eq!(fs::read(&path).unwrap(), b"public words");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A writer that puts another file in the handle it was given changes nothing of what follows:
    /// the reserved file is the one emptied where the writing fails or panics, filled after, and
    /// flushed, and the other keeps what it holds.
    #[test]
    fn a_writer_may_leave_another_handle_in_a_reserved_file() {
        let (folder, mut file) = reserved("another-handle");
        let (path, other) = (folder.join("saved"), folder.join("other"));
        fs::write(&other, b"theirs").unwrap();
        let swap = |file: &mut File| {
            file.write_all(b"public words")?;
            *file = File::options().read(true).write(true).open(&other)?;
            Ok::<_, io::Error>(())
        };
        let failed = file.fill(|file| {
            swap(file)?;
            Err(writer_fails())
        });
        assert!(failed_by_its_writer(&failed), "{failed:?}");
        let held = || [&path, &other].map(|path| fs::metadata(path).unwrap().len());
        assert_eq!(held(), [0, 6]);
        let said = panic_of(|| {
            file.fill(|file| {
                swap(file)?;
                panic!("the caller's own")
            })
        });
        assert_eq!(said.as_deref(), Some("the caller's own"));
        assert_eq!(held(), [0, 6]);
        let filled = file.fill(swap);
        assert!(filled.is_ok(), "{filled:?}");
        drop(file);
        assert_eq!(fs::read(&path).unwrap(), b"public words");
        assert_eq!(fs::read(&other).unwrap(), b"theirs");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A file whose name leads elsewhere, before the writing or after it, holds nothing of what was
    /// written, and what took the name stays as it is.
    #[cfg(unix)]
    #[test]
    fn a_reserved_file_whose_name_is_taken_holds_nothing() {
        let (folder, mut file) = reserved("replaced");
        let (path, moved) = (folder.join("saved"), folder.join("moved"));
        let during = file.fill(|written| {
            written.write_all(b"public words")?;
            fs::rename(&path, &moved)?;
            fs::write(&path, b"theirs")
        });
        assert!(
            matches!(during, Err(PublishError::Replaced(_))),
            "{during:?}"
        );
        let before = file.fill(|_| panic!("a file no longer at its name is written"));
        assert!(
            matches!(before, Err(PublishError::Replaced(_))),
            "{before:?}"
        );
        assert_eq!(fs::metadata(&moved).unwrap().len(), 0);
        // Lying elsewhere, it keeps what someone writes to it there, and it is not gone.
        fs::write(&moved, b"theirs too").unwrap();
        let before = file.fill(|_| panic!("a file no longer at its name is written"));
        assert!(
            matches!(before, Err(PublishError::Replaced(_))),
            "{before:?}"
        );
        assert_eq!(file.remove().unwrap_err().to_string(), MOVED);
        assert_eq!(fs::read(&moved).unwrap(), b"theirs too");
        assert_eq!(fs::read(&path).unwrap(), b"theirs");
        fs::remove_file(&path).unwrap();
        let file = SaveOptions::new().reserve_file(&path).unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"theirs").unwrap();
        file.remove().unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"theirs");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A removal takes the file from the name it was reserved under and from no other: one that
    /// someone linked to it stays, and the file under it.
    #[test]
    fn a_removal_takes_the_name_reserved_alone() {
        let (folder, file) = reserved("two-names");
        let link = folder.join("link");
        if let Err(error) = fs::hard_link(folder.join("saved"), &link) {
            // Held as it is on Windows, it would keep its folder.
            drop(file);
            fs::remove_dir_all(&folder).unwrap();
            // Android refuses every hard link to an app and to its shell.
            assert!(crate::os::no_hard_links(&error), "{error}");
            crate::os::not_checked(&format!("a reserved file with two names: {error}"));
            return;
        }
        file.remove().unwrap();
        assert_eq!(crate::saves::names_in(&folder), ["link"]);
        // The file itself: it takes and gives what is written to it.
        fs::write(&link, b"theirs").unwrap();
        assert_eq!(fs::read(&link).unwrap(), b"theirs");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Where the drive is taken out while the file is filled, it is not said to be empty again, nor
    /// to be removed: not by a later filling either, whatever that writes, until the drive took an
    /// emptying.
    #[cfg(unix)]
    #[test]
    fn a_reserved_file_whose_drive_is_taken_out_is_said_to_stay() {
        use crate::os::{MOUNT, Mount};
        let (folder, mut file) = reserved("taken-out");
        let taken_out = Mount {
            unwritten: true,
            ..Mount::default()
        };
        let mut fail = |words: &[u8], during, after| {
            let failed = how_it_fails(&mut file, |file| {
                file.write_all(words)?;
                MOUNT.set(during);
                Ok(())
            });
            MOUNT.set(after);
            failed
        };
        let there = Mount::default();
        let and_stays = Failed::ByItsWriterAndStays;
        assert_eq!(fail(b"public words", taken_out, taken_out), and_stays);
        // The next filling empties it first, which the drive refuses before the writer runs.
        assert_eq!(fail(b"", taken_out, there), unemptied(libc::EIO));
        // A drive that is there takes it.
        assert_eq!(fail(b"", there, there), Failed::ByItsWriter);
        assert_eq!(fail(b"public words", there, there), Failed::ByItsWriter);
        assert_eq!(fail(b"public words", taken_out, taken_out), and_stays);
        // The file reads as empty, and one that is to be empty is no less refused.
        assert_eq!(how_it_fails(&mut file, |_| Ok(())), unemptied(libc::EIO));
        // The drive mounted anew at the same path shows another file there, with what it held.
        let (path, dead) = (folder.join("saved"), folder.join("dead"));
        fs::rename(&path, &dead).unwrap();
        fs::write(&path, b"public words").unwrap();
        let filled = file.fill(|_| Ok(()));
        match filled {
            Err(PublishError::LeftCopy { staging, cause }) => {
                assert_eq!(staging, path);
                assert!(matches!(*cause, PublishError::Replaced(_)), "{cause:?}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(file.remove().unwrap_err().to_string(), MOVED);
        MOUNT.set(there);
        fs::remove_file(&path).unwrap();
        let mut file = SaveOptions::new().reserve_file(&path).unwrap();
        MOUNT.set(taken_out);
        let removed = file.remove();
        MOUNT.set(there);
        assert_eq!(removed.unwrap_err().raw_os_error(), Some(libc::EIO));
        file = SaveOptions::new()
            .reserve_file(&folder.join("filled"))
            .unwrap();
        let failed = how_it_fails(&mut file, |file| {
            file.write_all(b"public words")?;
            MOUNT.set(taken_out);
            Ok(())
        });
        MOUNT.set(there);
        assert_eq!(failed, and_stays);
        file.fill(|file| file.write_all(b"whole")).unwrap();
        file.remove().unwrap();
        assert_eq!(fs::read(folder.join("filled")).unwrap(), b"whole");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A file that cannot be removed stays, whether [`ReservedFile::remove`] tells it or a drop
    /// passes over it: empty where nothing was written or a failed filling emptied it, and with
    /// what was written where that could not be cut either.
    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_go_stays_with_what_could_not_be_emptied() {
        use crate::os::{MOUNT, Mount};
        use std::os::unix::fs::PermissionsExt;
        if !crate::os::modes_refuse("a reserved file that cannot go") {
            return;
        }
        for (name, words, uncut, stays) in [
            ("unfilled", None, false, &b""[..]),
            ("emptied-again", Some(Failed::ByItsWriter), false, b""),
            (
                "not-emptied",
                Some(Failed::ByItsWriterAndStays),
                true,
                b"public words",
            ),
        ] {
            for told in [true, false] {
                let (folder, mut file) = reserved(name);
                if let Some(fails) = &words {
                    MOUNT.set(Mount {
                        uncut,
                        ..Mount::default()
                    });
                    let failed = how_it_fails(&mut file, |file| file.write_all(b"public words"));
                    MOUNT.set(Mount::default());
                    assert_eq!(failed, *fails, "{name}");
                }
                fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
                if told {
                    let kind = file.remove().map_err(|error| error.kind());
                    assert_eq!(kind, Err(io::ErrorKind::PermissionDenied), "{name}");
                } else {
                    drop(file);
                }
                fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
                assert_eq!(fs::read(folder.join("saved")).unwrap(), stays, "{name}");
                fs::remove_dir_all(&folder).unwrap();
            }
        }
    }

    /// A writer that empties the file itself and then fails leaves it as any other does: empty
    /// where the drive takes that, and else its copy is said to stay.
    #[cfg(unix)]
    #[test]
    fn a_file_that_its_writer_emptied_is_flushed_too() {
        use crate::os::{MOUNT, Mount};
        let (folder, mut file) = reserved("emptied");
        for (unwritten, fails) in [
            (false, Failed::ByItsWriter),
            (true, Failed::ByItsWriterAndStays),
        ] {
            let failed = how_it_fails(&mut file, |file| {
                file.write_all(b"public words")?;
                file.sync_all()?;
                MOUNT.set(Mount {
                    unwritten,
                    ..Mount::default()
                });
                file.set_len(0)
            });
            MOUNT.set(Mount::default());
            assert_eq!(failed, fails);
        }
        file.fill(|file| file.write_all(b"whole")).unwrap();
        assert_eq!(fs::read(folder.join("saved")).unwrap(), b"whole");
        drop(file);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// What macOS's sandbox says of cutting a file does not count where the file reads as empty: a
    /// writer that fails before it wrote anything leaves no copy. One that wrote does.
    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_cut_counts_as_empty_where_nothing_was_written() {
        use crate::os::{MOUNT, Mount};
        let (folder, mut file) = reserved("uncut");
        // Once a cut was refused with something in the file, one more counts, empty or not.
        // It is asked for before the writer runs then, and refused.
        let uncut = Failed::Unemptied(io::ErrorKind::PermissionDenied, None);
        for (words, fails) in [
            (&b""[..], Failed::ByItsWriter),
            (b"public words", Failed::ByItsWriterAndStays),
            (b"", uncut),
        ] {
            MOUNT.set(Mount {
                uncut: true,
                ..Mount::default()
            });
            let failed = how_it_fails(&mut file, |file| file.write_all(words));
            MOUNT.set(Mount::default());
            assert_eq!(failed, fails);
            fs::write(folder.join("saved"), b"").unwrap();
        }
        file.fill(|file| file.write_all(b"whole")).unwrap();
        assert_eq!(fs::read(folder.join("saved")).unwrap(), b"whole");
        drop(file);
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A reserved file whose folder went, with another volume at its path since, as where a drive
    /// was mounted: that one cannot tell what the drive took, and the file is said to stay.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_volume_in_the_place_of_the_drive_does_not_tell_of_it() {
        let Some(drive) = crate::os::SecondDrive::new("reserved") else {
            return;
        };
        let reserved = SaveOptions::new().reserve_file(&drive.path().join("saved"));
        let file = reserved.unwrap();
        drive.take_out();
        assert_eq!(file.remove().unwrap_err().to_string(), crate::saves::UNTOLD);
        // Nor where it went between the removal and the look for what the drive took.
        let Some(drive) = crate::os::SecondDrive::new("reserved-goes") else {
            return;
        };
        let reserved = SaveOptions::new().reserve_file(&drive.path().join("saved"));
        let file = reserved.unwrap();
        let drive = std::rc::Rc::new(drive);
        let goes = std::rc::Rc::clone(&drive);
        crate::os::REMOVED.set(Some(Box::new(move || goes.take_out())));
        assert_eq!(file.remove().unwrap_err().to_string(), crate::saves::UNTOLD);
    }

    /// A reserved file that another program removed is said to be gone once the drive took that:
    /// its folder tells, or, where that went with it, the one above.
    #[cfg(unix)]
    #[test]
    fn a_reserved_file_removed_as_the_drive_went_is_said_to_stay() {
        use crate::os::{MOUNT, Mount};
        let there = Mount::default();
        let unwritten = Mount {
            unwritten: true,
            ..there
        };
        let unread = Mount {
            unread: true,
            ..there
        };
        let finds_nothing = Mount {
            finds_nothing: true,
            ..there
        };
        // The drive's own refusal to take the removal, and none where only nothing is told of it.
        let refused = io::Error::from_raw_os_error(libc::EIO).to_string();
        let untold = Some(crate::saves::UNTOLD);
        let folder = crate::fixture_root("reserved-removed");
        let within = folder.join("within");
        for with_its_folder in [false, true] {
            for (mount, refused) in [
                (there, None),
                (unwritten, Some(refused.as_str())),
                (unread, untold),
                (finds_nothing, untold),
            ] {
                fs::create_dir(&within).unwrap();
                let path = within.join("saved");
                let file = SaveOptions::new().reserve_file(&path).unwrap();
                fs::remove_file(&path).unwrap();
                if with_its_folder {
                    fs::remove_dir(&within).unwrap();
                }
                MOUNT.set(mount);
                let removed = file.remove();
                MOUNT.set(there);
                let removed = removed.err().map(|error| error.to_string());
                assert_eq!(removed.as_deref(), refused, "{with_its_folder} {mount:?}");
                let _ = fs::remove_dir(&within);
            }
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// An emptying that the system refused is asked for again by the next filling, though the file
    /// reads as empty by then.
    #[cfg(unix)]
    #[test]
    fn a_refused_emptying_is_asked_for_again() {
        let (folder, mut file) = reserved("refused");
        let path = folder.join("saved");
        // Nothing is emptied through a handle that only reads.
        let writable = std::mem::replace(&mut file.file, File::open(&path).unwrap());
        // The second is refused its emptying before its writer runs.
        for fails in [Failed::ByItsWriterAndStays, unemptied(libc::EINVAL)] {
            let failed = how_it_fails(&mut file, |_| fs::write(&path, b"public words"));
            assert_eq!(failed, fails);
            fs::write(&path, b"").unwrap();
        }
        file.file = writable;
        file.fill(|file| file.write_all(b"whole")).unwrap();
        drop(file);
        assert_eq!(fs::read(&path).unwrap(), b"whole");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// With nothing at its name a reserved file is said to be gone only where it is: one that lies
    /// elsewhere now, as on a drive taken out, stays, and the answer says so.
    #[cfg(unix)]
    #[test]
    fn a_reserved_file_that_lies_elsewhere_is_not_said_to_be_gone() {
        let (folder, file) = reserved("elsewhere");
        let (path, moved) = (folder.join("saved"), folder.join("moved"));
        fs::rename(&path, &moved).unwrap();
        let stays = file.remove().map_err(|error| error.kind());
        assert_eq!(stays, Err(io::ErrorKind::NotFound));
        assert_eq!(fs::metadata(&moved).unwrap().len(), 0);
        let file = SaveOptions::new().reserve_file(&path).unwrap();
        fs::remove_file(&path).unwrap();
        file.remove().unwrap();
        fs::remove_dir_all(&folder).unwrap();
    }

    /// On Windows no one can move or remove a file reserved, nor its folder.
    #[cfg(windows)]
    #[test]
    fn a_reserved_file_is_held_at_its_name() {
        let (folder, mut file) = reserved("held");
        let path = folder.join("saved");
        assert!(move_refused_as_held(&path, &folder.join("moved")));
        assert!(refused_as_held(fs::remove_file(&path)));
        let moved = folder.with_extension("moved");
        assert!(move_refused_as_held(&folder, &moved));
        file.fill(|file| file.write_all(b"public words")).unwrap();
        drop(file);
        assert_eq!(fs::read(&path).unwrap(), b"public words");
        fs::remove_dir_all(&folder).unwrap();
    }
}
