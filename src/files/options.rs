//! [`SaveOptions`]: a save where [`publish_new_file`](super::publish_new_file) would refuse, on
//! what its caller allows, and what a program makes or tries before it saves.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use super::{PublishError, ReservedFile, StagedFolder, save_file, save_folder, staged_name};
use crate::os::{Allowed, MadeAs, Place};

/// How a program saves where a plain save is refused. Each option allows one thing that
/// [`crate::publish_new_file`] and [`crate::publish_new_folder`] do not do; without any, a save is
/// theirs.
#[derive(Clone, Copy, Debug, Default)]
#[must_use]
pub struct SaveOptions(Allowed);

/// What a save tells of the file or folder it made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Saved {
    private: bool,
}

impl Saved {
    pub(super) const fn in_place(place: &Place) -> Self {
        Self {
            private: place.is_private(),
        }
    }

    /// Whether it is this user's alone, as every save without
    /// [`SaveOptions::allow_open_volume`] is. False on a volume that keeps no access rights:
    /// whoever may open the volume, on this computer or the next one it is put into, reads and
    /// changes what lies there, and a program tells its user so.
    pub const fn is_private(self) -> bool {
        self.private
    }
}

impl SaveOptions {
    /// Allows nothing more than a plain save.
    pub const fn new() -> Self {
        Self(Allowed {
            open_volume: false,
            reserved_name: false,
            beside: false,
        })
    }

    /// Allows a volume that keeps no access rights, as FAT32 and exFAT, most flash drives, keep
    /// none, a mount that gives every file its own owner and mode, and on macOS a volume that
    /// ignores owners. Whether the volume is one is seen on an empty file made there, under a name
    /// of its own (`.staging-` and 16 digits), and removed, which refuses the save where it stays
    /// ([`crate::remove_left`] tries it again); on Windows by what the volume says of itself: on a
    /// volume that does keep rights everything stays as without this option. [`Saved::is_private`]
    /// answers which it was.
    pub const fn allow_open_volume(mut self) -> Self {
        self.0.open_volume = true;
        self
    }

    /// Allows a save where the file system has neither hard links nor a rename that refuses a taken
    /// name, as some FUSE file systems, and on macOS FAT and the SMB shares of a Samba server, and
    /// that of a folder, which takes no hard link, wherever there is no such rename, as on NTFS
    /// mounted with ntfs-3g: an empty file, or folder, takes the name first, which a taken one
    /// refuses, and what was staged is renamed over it only while the name still leads to it. A
    /// file that another program puts at the name in the moment between that look and the rename is
    /// replaced, and one it puts there as a failed rename's empty file is removed goes with it; for
    /// a folder, only an empty one could. Windows always refuses a taken name, and needs no such
    /// step.
    pub const fn reserve_name(mut self) -> Self {
        self.0.reserved_name = true;
        self
    }

    /// Stages beside the name, under a name of its own (`.staging-` and 16 digits), rather than in
    /// a private folder of the save: no name moves between folders then, which a Landlock layer of
    /// ABI 1 (Linux 5.13 to 5.18) refuses even beneath a `WritableFolder`. Only in a folder
    /// that is this user's alone, mode 0700, as a `WritableFolder` and what is made
    /// private beneath it are, or on a volume [`SaveOptions::allow_open_volume`] allows:
    /// `PermissionDenied` elsewhere. Windows stages in a private folder all the same.
    pub const fn stage_beside(mut self) -> Self {
        self.0.beside = true;
        self
    }

    /// [`crate::publish_new_file`] with these options.
    pub fn publish_file(
        self,
        path: &Path,
        write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> Result<Saved, PublishError> {
        save_file(path, self.0, write)
    }

    /// [`crate::publish_new_folder`] with these options.
    pub fn publish_folder<T>(
        self,
        target: &Path,
        write: impl FnOnce(&StagedFolder) -> io::Result<T>,
    ) -> Result<(T, Saved), PublishError> {
        save_folder(target, self.0, write)
    }

    /// Makes the new, empty file `path`, held open for [`ReservedFile::fill`]: for a program that
    /// may make no file once its isolation holds, and knows before it where it will save.
    /// `AlreadyExists` where something is there, also in a folder that takes no new file. Of these
    /// options [`SaveOptions::allow_open_volume`] alone matters here.
    pub fn reserve_file(self, path: &Path) -> io::Result<ReservedFile> {
        ReservedFile::make(path, self.0)
    }

    /// Creates missing folders along `path` and returns their paths, outermost first.
    /// Existing folders keep their permissions. New folders are private unless
    /// [`Self::allow_open_volume`] permits a volume that cannot enforce this.
    /// A folder that another program makes meanwhile is taken as it is. One that the call made and
    /// then refused is an error, also where it could not be removed. On error the call tries to
    /// remove the empty folders it made, checking their identities where the volume keeps access
    /// rights.
    pub fn make_folders(self, path: &Path) -> io::Result<Vec<PathBuf>> {
        let missing: Vec<&Path> = path
            .ancestors()
            .take_while(|folder| !folder.as_os_str().is_empty() && !folder.is_dir())
            .collect();
        let mut made: Vec<(PathBuf, MadeAs)> = Vec::new();
        for folder in missing.into_iter().rev() {
            #[cfg(all(test, any(unix, windows)))]
            tests::meanwhile(folder, tests::Before::TheLook);
            let new = match self.place_of(folder) {
                Ok((place, name)) => {
                    #[cfg(all(test, any(unix, windows)))]
                    tests::meanwhile(folder, tests::Before::TheMaking);
                    let new = place.make_folder(&name);
                    let theirs = |error: &io::Error| error.kind() == io::ErrorKind::AlreadyExists;
                    if new.as_ref().is_err_and(theirs) && folder.is_dir() {
                        // Made meanwhile by someone else.
                        continue;
                    }
                    // Any other error is the call's, whatever lies there now: it may be the very
                    // folder that was made here, refused, and that could not be removed.
                    new
                }
                // Made meanwhile by someone else, or a path that goes back up (`..`): nothing was
                // made here yet.
                Err(_) if folder.is_dir() => continue,
                Err(error) => Err(error),
            };
            match new {
                Ok(as_made) => made.push((folder.to_owned(), as_made)),
                Err(error) => {
                    for (folder, as_made) in made.iter().rev() {
                        let _ = Place::of(folder, Allowed::default())
                            .and_then(|(place, name)| place.unmake_folder(&name, *as_made));
                    }
                    return Err(error);
                }
            }
        }
        Ok(made.into_iter().map(|(folder, _)| folder).collect())
    }

    /// Where a new folder at `path` goes, and its name there; nothing is made at that name yet.
    fn place_of(self, path: &Path) -> io::Result<(Place, OsString)> {
        super::not_there(path)?;
        // Nothing is staged, so nothing lies beside the name.
        let allowed = Allowed {
            open_volume: self.0.open_volume,
            ..Allowed::default()
        };
        Place::of(path, allowed)
    }

    /// Whether this program may save a file in `folder` as things are now, its own isolation
    /// counted: it saves an empty one there, under a name of its own (`.staging-` and 16 digits),
    /// and removes it again, as no look at the permissions tells what a sandbox, a mount or the
    /// file system refuses. The answer is what a save of a file there would give; that of a folder
    /// can still need [`Self::reserve_name`]. `LeftCopy` where it went through and the empty file
    /// may stay, as it could not be removed or the drive did not confirm that. The file goes too
    /// where the save failed after it gave the name, or a look at the name failed; where it stays
    /// then, the answer is the save's own failure alone.
    /// What stays, the empty file and what it was staged with, [`crate::remove_left`] tries again
    /// either way. A nonempty file or another kind of entry at the trial name stays untouched
    /// and is not queued for removal. A network server can create the file but report a
    /// failure. If the save cannot confirm creation, cleanup has no record of the file.
    pub fn try_folder(self, folder: &Path) -> Result<Saved, PublishError> {
        // Asked before the name is made, which takes the process's number: WebAssembly has none,
        // and the standard library ends the program there rather than say so.
        if !cfg!(any(unix, windows)) {
            return Err(PublishError::Io(io::ErrorKind::Unsupported.into()));
        }
        let path = folder.join(staged_name());
        let saved = self.publish_file(&path, |_| Ok(()));
        after_trial(path, saved)
    }
}

/// The answer of a trial save at `path` that ended as `saved`, with the empty file removed where
/// the save gave it that name, also one that failed after that; one that stays is recorded for
/// [`crate::remove_left`].
fn after_trial(path: PathBuf, saved: Result<Saved, PublishError>) -> Result<Saved, PublishError> {
    if saved.as_ref().is_err_and(|error| !may_be_named(error)) {
        return saved;
    }
    match super::remove_empty(&path) {
        Err(error) => {
            let staging = super::note_tried(path);
            // A failure of the save itself comes first.
            saved.and(Err(PublishError::LeftCopy {
                staging,
                cause: Box::new(PublishError::Io(error)),
            }))
        }
        Ok(_) => saved.map_err(without_the_name),
    }
}

/// Whether a save that failed so may have left an empty file under its name: the one it saved, or
/// the one it had taken the name with, also where a look at the name failed, and where the name was
/// found taken, as by a link a network's file server made and did not tell of.
fn may_be_named(error: &PublishError) -> bool {
    match error {
        PublishError::LeftStagingLink { .. }
        | PublishError::LeftReservation { .. }
        | PublishError::Replaced(_)
        | PublishError::Taken(_) => true,
        PublishError::LeftCopy { cause, .. } => may_be_named(cause),
        _ => false,
    }
}

/// `error` once the empty file that took the name is gone.
fn without_the_name(error: PublishError) -> PublishError {
    match error {
        PublishError::LeftReservation { cause, .. } => *cause,
        PublishError::LeftCopy { staging, cause } => PublishError::LeftCopy {
            staging,
            cause: Box::new(without_the_name(*cause)),
        },
        error => error,
    }
}

#[cfg(test)]
#[cfg(any(unix, windows))]
mod tests {
    use super::*;
    use crate::saves::names_in;
    #[cfg(unix)]
    use crate::saves::{failed_by_its_writer, is_the_writers, writer_fails};
    use std::fs;
    use std::io::Write;

    fn scratch(name: &str) -> PathBuf {
        crate::fixture_root(&format!("options-{name}"))
    }

    fn entries(folder: &Path) -> usize {
        names_in(folder).len()
    }

    fn save_both(options: SaveOptions, folder: &Path) -> [Result<Saved, PublishError>; 2] {
        [
            options.publish_file(&folder.join("saved"), |file| {
                file.write_all(b"public words")
            }),
            options
                .publish_folder(&folder.join("export"), |staging| {
                    staging.new_file("a")?.write_all(b"one")?;
                    staging.new_folder("b")?.new_file("c")?.write_all(b"two")
                })
                .map(|((), saved)| saved),
        ]
    }

    fn saved_whole(folder: &Path) {
        assert_eq!(fs::read(folder.join("saved")).unwrap(), b"public words");
        let export = folder.join("export");
        assert_eq!(fs::read(export.join("a")).unwrap(), b"one");
        assert_eq!(fs::read(export.join("b").join("c")).unwrap(), b"two");
        assert_eq!(entries(folder), 2);
    }

    /// Every option on a volume that needs none of them changes nothing of a save: it is whole,
    /// private and alone, and a taken name is refused.
    #[test]
    fn options_change_nothing_where_a_plain_save_works() {
        let folder = scratch("plain");
        let all = SaveOptions::new()
            .allow_open_volume()
            .reserve_name()
            .stage_beside();
        for options in [SaveOptions::new(), all] {
            let inside = folder.join("inside");
            assert_eq!(options.make_folders(&inside).unwrap(), vec![inside.clone()]);
            assert!(options.try_folder(&inside).unwrap().is_private());
            assert_eq!(entries(&inside), 0);
            for saved in save_both(options, &inside) {
                assert!(saved.unwrap().is_private());
            }
            saved_whole(&inside);
            for again in save_both(options, &inside) {
                assert!(matches!(again, Err(PublishError::Taken(_))), "{again:?}");
            }
            saved_whole(&inside);
            fs::remove_dir_all(&inside).unwrap();
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A folder deeper than the 260 units to which Windows holds a path as given is taken by every
    /// call: made, tried, saved in, reserved in, made writable in and opened from.
    #[test]
    fn a_folder_deeper_than_windows_takes_a_path_is_taken() {
        let folder = scratch("deep");
        let mut deep = folder.clone();
        while deep.as_os_str().len() < 300 {
            deep.push("a folder with a long name");
        }
        let options = SaveOptions::new();
        assert_eq!(options.make_folders(&deep).unwrap().last(), Some(&deep));
        assert!(options.try_folder(&deep).unwrap().is_private());
        for saved in save_both(options, &deep) {
            assert!(saved.unwrap().is_private());
        }
        saved_whole(&deep);
        assert!(crate::open_regular_file(deep.join("saved")).is_ok());
        let reserved = options.reserve_file(&deep.join("reserved")).unwrap();
        reserved.remove().unwrap();
        crate::WritableFolder::create(deep.join("granted")).unwrap();
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Missing folders are made private, the outermost first, and one that is there is taken as it
    /// is; where one cannot be made, those made for it go again.
    #[test]
    fn missing_folders_are_made_private() {
        let folder = scratch("folders");
        let (outer, inner) = (folder.join("cards"), folder.join("cards").join("2026"));
        let options = SaveOptions::new();
        assert_eq!(
            options.make_folders(&inner).unwrap(),
            vec![outer.clone(), inner.clone()]
        );
        #[cfg(unix)]
        for made in [&outer, &inner] {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(made).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{}", made.display());
        }
        assert!(options.make_folders(&inner).unwrap().is_empty());
        let up = folder.join("other").join("..").join("side");
        options.make_folders(&up).unwrap();
        assert!(folder.join("side").is_dir());
        fs::write(folder.join("file"), b"").unwrap();
        assert!(
            options
                .make_folders(&folder.join("file").join("in"))
                .is_err()
        );
        let long = "n".repeat(300);
        assert!(
            options
                .make_folders(&folder.join("new").join(long))
                .is_err()
        );
        assert!(!folder.join("new").exists());
        fs::remove_dir_all(&folder).unwrap();
    }

    /// The moment in the making of a folder at which something else may happen.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Before {
        /// Before anything is looked at for it.
        TheLook,
        /// Right before it is made.
        TheMaking,
    }

    type Meanwhile = Box<dyn Fn(&Path, Before)>;

    thread_local! {
        /// What a test has happen while this thread's call makes a folder.
        static MEANWHILE: std::cell::RefCell<Option<Meanwhile>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Has happen to `folder` what a test asks for at this moment.
    pub(super) fn meanwhile(folder: &Path, now: Before) {
        MEANWHILE.with_borrow(|happens| {
            if let Some(happens) = happens {
                happens(folder, now);
            }
        });
    }

    /// Makes the missing folders of `path` while `happens` does what it does to each.
    fn made_while(
        path: &Path,
        happens: impl Fn(&Path, Before) + 'static,
    ) -> io::Result<Vec<PathBuf>> {
        MEANWHILE.set(Some(Box::new(happens)));
        let made = SaveOptions::new().make_folders(path);
        MEANWHILE.set(None);
        made
    }

    /// Lets `folder` take no new one, or lets it again; Unix alone has such a mode.
    fn close(folder: &Path, closed: bool) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if closed { 0o500 } else { 0o700 };
            fs::set_permissions(folder, fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(windows)]
        let _ = (folder, closed);
    }

    /// A folder that another program makes while the call does is taken as it is, whenever that
    /// comes and whether or not the folder above still takes a new one; the answer names those the
    /// call made alone, also of a path that goes back up.
    #[test]
    fn a_folder_made_meanwhile_by_another_is_taken() {
        let folder = scratch("meanwhile");
        let first = folder.join("first");
        let paths = [
            first.clone(),
            first.join("second"),
            first.join("second").join("third"),
        ];
        for theirs in &paths {
            for when in [Before::TheLook, Before::TheMaking] {
                for closed in [false, true] {
                    let case = format!("{} {when:?} {closed}", theirs.display());
                    let name = theirs.clone();
                    let made = made_while(&paths[2], move |folder, now| {
                        if folder == name && now == when {
                            fs::create_dir(folder).unwrap();
                            close(folder.parent().unwrap(), closed);
                        }
                    });
                    close(theirs.parent().unwrap(), false);
                    let ours: Vec<_> = paths.iter().filter(|path| *path != theirs).collect();
                    assert_eq!(made.unwrap().iter().collect::<Vec<_>>(), ours, "{case}");
                    fs::remove_dir_all(&first).unwrap();
                }
            }
        }
        // Windows takes a name and the `..` after it out of the path without looking either up.
        let up = first.join("..").join("second");
        let made = SaveOptions::new().make_folders(&up).unwrap();
        if cfg!(windows) {
            assert_eq!(made, [up]);
            assert_eq!(names_in(&folder), ["second"]);
        } else {
            assert_eq!(made, [first, up]);
            assert_eq!(names_in(&folder), ["first", "second"]);
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A folder that the call made and then refused is an error, also where one stays at its name,
    /// as another program's lies there by then: a folder is there, but not one that was there
    /// before. The folder made before it goes again where nothing stays in it.
    #[cfg(unix)]
    #[test]
    fn a_new_folder_refused_is_an_error_where_one_stays_at_its_name() {
        use crate::os::{MOUNT, Mount, Put};
        let folder = scratch("refused-stays");
        let (one, two) = (folder.join("one"), folder.join("one").join("two"));
        let open = Mount {
            without_modes: true,
            ..Mount::default()
        };
        let swapped = Mount {
            swapped: true,
            ..open
        };
        let filled = Mount {
            put: Some(Put::Filled),
            ..Mount::default()
        };
        // Not the inner one swapped too: the removal of the outer one would meet the same.
        for (mount, stays, which) in [
            (open, false, [&one, &two].as_slice()),
            (swapped, true, &[&one]),
            (filled, true, &[&one, &two]),
        ] {
            for &refused in which {
                let case = format!("{mount:?} {}", refused.display());
                let name = refused.clone();
                let made = made_while(&two, move |folder, _| {
                    MOUNT.set(if folder == name {
                        mount
                    } else {
                        Mount::default()
                    });
                });
                MOUNT.set(Mount::default());
                let kind = made.map_err(|error| error.kind());
                assert_eq!(kind, Err(io::ErrorKind::PermissionDenied), "{case}");
                assert_eq!(refused.is_dir(), stays, "{case}");
                assert_eq!(entries(&folder) > 0, stays, "{case}");
                fs::remove_dir_all(&folder).unwrap();
                fs::create_dir(&folder).unwrap();
            }
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// On a volume that gives every file its own rights a save is refused and leaves nothing, and
    /// is made, told as not private, only where the caller allows it.
    #[cfg(unix)]
    #[test]
    fn an_open_volume_is_saved_on_only_where_allowed() {
        use crate::os::{MOUNT, Mount};
        let folder = scratch("open");
        let allowed = SaveOptions::new().allow_open_volume();
        let refused = |error: io::Error| assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        for plain_renames in [false, true] {
            MOUNT.set(Mount {
                without_modes: true,
                plain_renames,
                ..Mount::default()
            });
            for failed in save_both(SaveOptions::new().reserve_name(), &folder) {
                match failed {
                    Err(PublishError::Io(error)) => refused(error),
                    other => panic!("{other:?}"),
                }
            }
            refused(
                SaveOptions::new()
                    .reserve_file(&folder.join("kept"))
                    .unwrap_err(),
            );
            refused(
                SaveOptions::new()
                    .make_folders(&folder.join("made"))
                    .unwrap_err(),
            );
            assert!(SaveOptions::new().try_folder(&folder).is_err());
            assert_eq!(entries(&folder), 0);
            for options in [
                allowed.reserve_name(),
                allowed.reserve_name().stage_beside(),
            ] {
                assert!(!options.try_folder(&folder).unwrap().is_private());
                assert_eq!(entries(&folder), 0);
                for saved in save_both(options, &folder) {
                    assert!(!saved.unwrap().is_private());
                }
                saved_whole(&folder);
                fs::remove_file(folder.join("saved")).unwrap();
                fs::remove_dir_all(folder.join("export")).unwrap();
            }
            let made = folder.join("made");
            assert_eq!(allowed.make_folders(&made).unwrap(), vec![made.clone()]);
            fs::remove_dir(&made).unwrap();
        }
        // A failure leaves nothing there either.
        let failed = allowed.publish_file(&folder.join("saved"), |file| {
            file.write_all(b"half")?;
            Err(writer_fails())
        });
        assert!(failed_by_its_writer(&failed), "{failed:?}");
        assert_eq!(entries(&folder), 0);
        MOUNT.set(Mount::default());
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Where the file system can refuse a taken name neither by a link nor by a rename, a save is
    /// refused, or takes its name with an empty file or folder first, which a taken one refuses.
    #[cfg(unix)]
    #[test]
    fn a_name_is_reserved_where_nothing_else_refuses_a_taken_one() {
        use crate::os::{MOUNT, Mount};
        let folder = scratch("reserved-name");
        MOUNT.set(Mount {
            plain_renames: true,
            ..Mount::default()
        });
        let tried = [SaveOptions::new().try_folder(&folder)];
        for failed in save_both(SaveOptions::new(), &folder).iter().chain(&tried) {
            assert!(
                failed
                    .as_ref()
                    .is_err_and(crate::saves::refuses_no_taken_name),
                "{failed:?}"
            );
        }
        assert_eq!(entries(&folder), 0);
        let options = SaveOptions::new().reserve_name();
        assert!(options.try_folder(&folder).unwrap().is_private());
        assert_eq!(entries(&folder), 0);
        for saved in save_both(options, &folder) {
            assert!(saved.unwrap().is_private());
        }
        saved_whole(&folder);
        // One that takes the name while the save is written is not replaced.
        let late = folder.join("late");
        let taken = options.publish_file(&late, |file| {
            fs::write(&late, b"theirs")?;
            file.write_all(b"ours")
        });
        assert!(matches!(taken, Err(PublishError::Taken(_))), "{taken:?}");
        assert_eq!(fs::read(&late).unwrap(), b"theirs");
        fs::remove_file(&late).unwrap();
        fs::remove_file(folder.join("saved")).unwrap();
        fs::remove_dir_all(folder.join("export")).unwrap();
        // Nor is one put there just after the name was reserved.
        MOUNT.set(Mount {
            plain_renames: true,
            taken_over: Some(0),
            ..Mount::default()
        });
        for (taken, name) in save_both(options, &folder).iter().zip(["saved", "export"]) {
            assert!(matches!(taken, Err(PublishError::Taken(_))), "{taken:?}");
            assert_eq!(fs::read(folder.join(name)).unwrap(), b"theirs");
        }
        assert_eq!(entries(&folder), 2);
        MOUNT.set(Mount::default());
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Where the answer to the rename over a name reserved was lost, or the rename refused, and no
    /// look can tell which, the answer says that what the save made may be there, empty or whole,
    /// and not that nothing was saved. A result that is itself empty looks the same both ways.
    #[cfg(unix)]
    #[test]
    fn a_name_that_no_look_can_tell_may_hold_what_was_saved() {
        use crate::os::{MOUNT, Mount, Unanswered};
        let folder = scratch("reservation-unanswered");
        let options = SaveOptions::new().reserve_name();
        let save_empty = |folder: &Path| {
            let file = options.publish_file(&folder.join("saved"), |_| Ok(()));
            let made = options.publish_folder(&folder.join("export"), |_| Ok(()));
            [file, made.map(|((), saved)| saved)]
        };
        for (given, empty) in [(true, false), (false, false), (true, true), (false, true)] {
            // The number of an error that came before, which is no cause of this one.
            assert!(fs::File::open(folder.join("missing")).is_err());
            MOUNT.set(Mount {
                plain_renames: true,
                // So that no number tells the save's own from anything else.
                one_number: true,
                stuck: !given,
                link_unanswered: given.then_some(Unanswered::Unseen),
                unseen: Some(1),
                ..Mount::default()
            });
            let saved = if empty {
                save_empty(&folder)
            } else {
                save_both(options, &folder)
            };
            MOUNT.set(Mount::default());
            for (saved, name) in saved.into_iter().zip(["saved", "export"]) {
                let path = folder.join(name);
                let error = saved.unwrap_err();
                let told = error.to_string();
                assert!(
                    matches!(&error, PublishError::LeftReservation { reserved, .. } if *reserved == path),
                    "{given} {error:?}"
                );
                let PublishError::LeftReservation { cause, .. } = &error else {
                    unreachable!()
                };
                let code = if given { libc::EIO } else { libc::EBADF };
                assert!(
                    matches!(&**cause, PublishError::Io(cause) if cause.raw_os_error() == Some(code)),
                    "{given} {cause:?}"
                );
                let may_stay = format!("may stay at {}, empty or whole", path.display());
                assert!(told.ends_with(&may_stay), "{told}");
            }
            if given && !empty {
                saved_whole(&folder);
            } else {
                assert_eq!(fs::read(folder.join("saved")).unwrap(), b"");
                assert_eq!(entries(&folder.join("export")), 0);
            }
            fs::remove_file(folder.join("saved")).unwrap();
            fs::remove_dir_all(folder.join("export")).unwrap();
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A name reserved goes again where the rename over it failed, but only where a look tells that
    /// it is the save's still: another's file stays as it is, and where a look fails the answer
    /// says that what the save made may stay there.
    #[cfg(unix)]
    #[test]
    fn a_reservation_that_no_look_can_tell_is_said_to_stay() {
        use crate::os::{MOUNT, Mount};
        #[derive(Debug, PartialEq)]
        enum Ends {
            Saved,
            Taken,
            Failed,
            MayStay,
        }
        let folder = scratch("reservation-looks");
        let options = SaveOptions::new().reserve_name();
        for (stuck, unseen, taken_over, ends) in [
            (false, None, None, Ends::Saved),
            (false, Some(1), None, Ends::Saved),
            (false, Some(0), None, Ends::MayStay),
            (true, Some(0), None, Ends::MayStay),
            (true, Some(1), None, Ends::MayStay),
            (true, None, None, Ends::Failed),
            (true, None, Some(1), Ends::Failed),
            (true, Some(1), Some(1), Ends::MayStay),
            (true, None, Some(0), Ends::Taken),
            (false, None, Some(0), Ends::Taken),
        ] {
            MOUNT.set(Mount {
                plain_renames: true,
                stuck,
                unseen,
                taken_over,
                ..Mount::default()
            });
            for (saved, name) in save_both(options, &folder)
                .into_iter()
                .zip(["saved", "export"])
            {
                let path = folder.join(name);
                let case = format!("{stuck} {unseen:?} {taken_over:?} {name}: {saved:?}");
                let ended = match saved {
                    Ok(_) => Ends::Saved,
                    Err(PublishError::Taken(_)) => Ends::Taken,
                    Err(PublishError::Io(_)) => Ends::Failed,
                    Err(PublishError::LeftReservation { reserved, cause }) => {
                        assert_eq!(reserved, path, "{case}");
                        assert!(matches!(*cause, PublishError::Io(_)), "{case}");
                        Ends::MayStay
                    }
                    Err(_) => panic!("{case}"),
                };
                assert_eq!(ended, ends, "{case}");
                if taken_over.is_some() {
                    assert_eq!(fs::read(&path).unwrap(), b"theirs", "{case}");
                    fs::remove_file(&path).unwrap();
                } else if ends == Ends::Failed {
                    assert!(!path.exists(), "{case}");
                } else if path.is_dir() {
                    assert_eq!(entries(&path) == 0, ends == Ends::MayStay, "{case}");
                    fs::remove_dir_all(&path).unwrap();
                } else {
                    let empty = fs::metadata(&path).unwrap().len() == 0;
                    assert_eq!(empty, ends == Ends::MayStay, "{case}");
                    fs::remove_file(&path).unwrap();
                }
            }
            // Nothing staged stays, and a trial takes away what may stay of its own.
            assert_eq!(entries(&folder), 0);
            if ends != Ends::Taken && taken_over.is_none() {
                let tried = options.try_folder(&folder);
                assert_eq!(tried.is_ok(), ends == Ends::Saved, "{tried:?}");
                assert_eq!(entries(&folder), 0, "{tried:?}");
            }
        }
        MOUNT.set(Mount::default());
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Where the drive goes once a new folder has taken the name, both what was staged and that
    /// empty one may stay on it: one answer carries the other.
    #[cfg(unix)]
    #[test]
    fn a_copy_and_a_name_that_both_stay_are_both_told() {
        use crate::os::{MOUNT, Mount};
        let folder = scratch("both-stay");
        let path = folder.join("export");
        let saved = SaveOptions::new()
            .reserve_name()
            .publish_folder(&path, |staged| {
                staged.new_file("part")?.write_all(b"public words")?;
                MOUNT.set(Mount {
                    plain_renames: true,
                    stuck: true,
                    unwritten: true,
                    ..Mount::default()
                });
                Ok(())
            });
        MOUNT.set(Mount::default());
        let Err(PublishError::LeftCopy { staging, cause }) = saved else {
            panic!("{saved:?}")
        };
        assert!(crate::files::noted(&staging).is_some(), "{staging:?}");
        let PublishError::LeftReservation { reserved, cause } = *cause else {
            panic!("{cause:?}")
        };
        assert_eq!(reserved, path);
        assert!(matches!(*cause, PublishError::Io(_)), "{cause:?}");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// On a mount where each name of a file has a number of its own, as with sshfs, no save is said
    /// to be replaced, whichever option it has, and nothing stays beside what it saved, also where
    /// the answer to the second name that shows those numbers was lost. Where the numbers do tell a
    /// file, another put at the name just after it was given is told.
    #[cfg(unix)]
    #[test]
    fn a_file_is_saved_where_each_of_its_names_has_a_number_of_its_own() {
        use crate::os::{MOUNT, Mount, Unanswered};
        let folder = scratch("own-numbers");
        let plain = SaveOptions::new();
        for (options, link_unanswered) in [
            (plain, None),
            (plain, Some(Unanswered::Seen)),
            (plain.allow_open_volume(), None),
            (plain.reserve_name(), None),
            (plain.stage_beside(), None),
            (plain.stage_beside(), Some(Unanswered::Seen)),
        ] {
            let numbered = Mount {
                own_numbers: true,
                ..Mount::default()
            };
            MOUNT.set(numbered);
            let tried = options.try_folder(&folder);
            MOUNT.set(Mount {
                link_unanswered,
                ..numbered
            });
            let both = save_both(options, &folder);
            MOUNT.set(Mount::default());
            for saved in both.iter().chain([&tried]) {
                assert!(saved.is_ok(), "{options:?}: {saved:?}");
            }
            saved_whole(&folder);
            fs::remove_file(folder.join("saved")).unwrap();
            fs::remove_dir_all(folder.join("export")).unwrap();
            MOUNT.set(Mount {
                swapped: true,
                ..Mount::default()
            });
            let [swapped, _] = save_both(options, &folder);
            MOUNT.set(Mount::default());
            assert!(
                matches!(swapped, Err(PublishError::Replaced(_))),
                "{options:?}: {swapped:?}"
            );
            for (name, holds) in [("saved", &b"theirs"[..]), ("moved", b"public words")] {
                assert_eq!(fs::read(folder.join(name)).unwrap(), holds);
                fs::remove_file(folder.join(name)).unwrap();
            }
            fs::remove_dir_all(folder.join("export")).unwrap();
            assert_eq!(entries(&folder), 0, "{options:?}");
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// On an SMB share set up for Macs, macOS numbers a file or folder by its name, anew at a
    /// rename, and shows the new number to who holds it too: no save is said to be replaced there,
    /// whichever way it gives the name. A saved file moved away for another on that Mac is told all
    /// the same, and so is another's file at the name while that is reserved, which stays as it is.
    #[cfg(unix)]
    #[test]
    fn a_save_is_found_where_a_rename_gives_another_number() {
        use crate::os::{MOUNT, Mount};
        let folder = scratch("renumbered");
        let plain = SaveOptions::new();
        for (options, plain_renames) in [
            (plain, false),
            (plain.reserve_name(), true),
            (plain.reserve_name().stage_beside(), true),
            (plain.reserve_name().allow_open_volume(), true),
        ] {
            let renumbers = Mount {
                renumbers: true,
                plain_renames,
                ..Mount::default()
            };
            MOUNT.set(renumbers);
            let tried = options.try_folder(&folder);
            let both = save_both(options, &folder);
            MOUNT.set(Mount::default());
            for saved in both.iter().chain([&tried]) {
                assert!(saved.is_ok(), "{options:?}: {saved:?}");
            }
            saved_whole(&folder);
            fs::remove_file(folder.join("saved")).unwrap();
            fs::remove_dir_all(folder.join("export")).unwrap();
            if !plain_renames {
                // A file had two names here, by a hard link, which such a share does not have.
                continue;
            }
            MOUNT.set(Mount {
                swapped: true,
                ..renumbers
            });
            let [swapped, _] = save_both(options, &folder);
            MOUNT.set(Mount::default());
            assert!(
                matches!(swapped, Err(PublishError::Replaced(_))),
                "{options:?}: {swapped:?}"
            );
            for (name, holds) in [("saved", &b"theirs"[..]), ("moved", b"public words")] {
                assert_eq!(fs::read(folder.join(name)).unwrap(), holds);
                fs::remove_file(folder.join(name)).unwrap();
            }
            fs::remove_dir_all(folder.join("export")).unwrap();
            assert_eq!(entries(&folder), 0, "{options:?}");
            MOUNT.set(Mount {
                taken_over: Some(0),
                ..renumbers
            });
            let [taken, _] = save_both(options, &folder);
            MOUNT.set(Mount::default());
            assert!(
                matches!(taken, Err(PublishError::Taken(_))),
                "{options:?}: {taken:?}"
            );
            assert_eq!(fs::read(folder.join("saved")).unwrap(), b"theirs");
            fs::remove_file(folder.join("saved")).unwrap();
            fs::remove_file(folder.join("export")).unwrap();
            assert_eq!(entries(&folder), 0, "{options:?}");
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A writer that puts another file in the handle it was given has its own save flushed, named
    /// and found all the same, and the other file is left as it is, also where that takes no flush.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_writer_may_leave_another_handle() {
        let folder = scratch("another-handle");
        let other = folder.join("other");
        fs::write(&other, b"other").unwrap();
        let ordinary = || fs::File::open(&other);
        // A flush of these fails: a pipe has no disk, and NUL is opened to read alone.
        #[cfg(unix)]
        let unflushed = || {
            let (reader, _writer) = io::pipe()?;
            Ok(fs::File::from(std::os::fd::OwnedFd::from(reader)))
        };
        #[cfg(windows)]
        let unflushed = || fs::File::open("NUL");
        assert!(unflushed().unwrap().sync_all().is_err());
        let leaves: [&dyn Fn() -> io::Result<fs::File>; 2] = [&ordinary, &unflushed];
        for (case, left) in leaves.into_iter().enumerate() {
            let saved = SaveOptions::new().publish_file(&folder.join("saved"), |file| {
                file.write_all(b"public words")?;
                *file = left()?;
                Ok(())
            });
            assert!(saved.is_ok(), "{case}: {saved:?}");
            assert_eq!(fs::read(folder.join("saved")).unwrap(), b"public words");
            assert_eq!(fs::read(&other).unwrap(), b"other");
            fs::remove_file(folder.join("saved")).unwrap();
            assert_eq!(entries(&folder), 1);
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Where a server gave the name and its answer was lost, a look tells what lies there: the save
    /// went through, whole and with nothing beside it, and so did a trial, while a name that was
    /// taken before is still refused.
    #[cfg(unix)]
    #[test]
    fn a_name_given_without_an_answer_is_found() {
        use crate::os::{MOUNT, Mount, Unanswered};
        let folder = scratch("unanswered");
        let plain = SaveOptions::new();
        let reserved = plain.reserve_name();
        for (options, plain_renames) in [
            (plain, false),
            (reserved, false),
            (reserved, true),
            (plain.stage_beside(), false),
        ] {
            MOUNT.set(Mount {
                link_unanswered: Some(Unanswered::Seen),
                plain_renames,
                ..Mount::default()
            });
            let tried = options.try_folder(&folder);
            let left = entries(&folder);
            let both = save_both(options, &folder);
            let again = save_both(options, &folder);
            MOUNT.set(Mount::default());
            assert!(tried.is_ok(), "{options:?}: {tried:?}");
            assert_eq!(left, 0, "{options:?}");
            for saved in both {
                assert!(saved.is_ok(), "{options:?}: {saved:?}");
            }
            for taken in again {
                assert!(matches!(taken, Err(PublishError::Taken(_))), "{taken:?}");
            }
            saved_whole(&folder);
            fs::remove_file(folder.join("saved")).unwrap();
            fs::remove_dir_all(folder.join("export")).unwrap();
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A server that shows one number for everything tells no file from another: a name taken while
    /// the save was written is refused there too, and what took it stays.
    #[cfg(unix)]
    #[test]
    fn a_name_taken_meanwhile_is_refused_where_all_numbers_are_one() {
        use crate::os::{MOUNT, Mount};
        let folder = scratch("one-number");
        let (file, export) = (folder.join("saved"), folder.join("export"));
        let plain = SaveOptions::new();
        for options in [plain, plain.reserve_name(), plain.stage_beside()] {
            MOUNT.set(Mount {
                one_number: true,
                ..Mount::default()
            });
            let saved = options.publish_file(&file, |to| {
                fs::write(&file, b"theirs").unwrap();
                to.write_all(b"ours")
            });
            let exported = options.publish_folder(&export, |within| {
                fs::create_dir(&export).unwrap();
                fs::write(export.join("theirs"), b"theirs").unwrap();
                within.new_file("ours").map(drop)
            });
            MOUNT.set(Mount::default());
            for taken in [saved, exported.map(|(_, saved)| saved)] {
                assert!(
                    matches!(taken, Err(PublishError::Taken(_))),
                    "{options:?}: {taken:?}"
                );
            }
            assert_eq!(fs::read(&file).unwrap(), b"theirs");
            assert_eq!(entries(&export), 1);
            assert_eq!(entries(&folder), 2, "{options:?}");
            fs::remove_file(&file).unwrap();
            fs::remove_dir_all(&export).unwrap();
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Where the second name that shows how such a mount numbers files cannot be removed, the save
    /// does not say that all went well, as that name leads to what was saved, too, and the cleanup
    /// knows of it, in the private folder and beside the name, also where the server's answer to
    /// its making was lost, and where the look at it failed too: it names what stays, keeps what it
    /// could not remove for a later try, leaves alone what took the name meanwhile where a look had
    /// told what was made, and leaves nothing once it may remove it.
    #[cfg(unix)]
    #[test]
    fn a_second_name_that_stays_is_told_and_removed_later() {
        use crate::os::{MOUNT, Mount, Unanswered};
        use std::os::unix::fs::PermissionsExt;
        let folder = fs::canonicalize(scratch("second-name")).unwrap();
        let plain = SaveOptions::new();
        let refuses = crate::os::modes_refuse("a second name that cannot go yet");
        for options in [plain, plain.stage_beside()] {
            // Whether the second name was made after all, where no look could tell.
            for (link_unanswered, made) in [
                (None, true),
                (Some(Unanswered::Seen), true),
                (Some(Unanswered::Unseen), true),
                (Some(Unanswered::Unseen), false),
            ] {
                MOUNT.set(Mount {
                    own_numbers: true,
                    link_unanswered,
                    trial_stays: Some(io::ErrorKind::PermissionDenied),
                    ..Mount::default()
                });
                let saved = options.publish_file(&folder.join("saved"), |file| {
                    file.write_all(b"public words")
                });
                MOUNT.set(Mount::default());
                assert!(matches!(saved, Err(PublishError::Replaced(_))), "{saved:?}");
                fs::remove_file(folder.join("saved")).unwrap();
                let one_in = |folder: &Path| {
                    let mut names = fs::read_dir(folder).unwrap();
                    let one = names.next().unwrap().unwrap().path();
                    assert!(names.next().is_none());
                    one
                };
                let left = one_in(&folder);
                let second = match options.0.beside {
                    true => left.clone(),
                    false => one_in(&left),
                };
                assert_eq!(fs::read(&second).unwrap(), b"public words");
                let mut records = vec![crate::files::noted(&left).expect("no record")];
                if !made {
                    fs::remove_file(&second).unwrap();
                }
                if refuses && made {
                    let holder = second.parent().unwrap();
                    fs::set_permissions(holder, fs::Permissions::from_mode(0o500)).unwrap();
                    for _ in 0..2 {
                        let (stay, again) = crate::files::remove_listed(records);
                        assert_eq!((stay, again.len()), (vec![left.clone()], 1));
                        assert!(second.exists());
                        records = again;
                    }
                    fs::set_permissions(holder, fs::Permissions::from_mode(0o700)).unwrap();
                }
                if link_unanswered != Some(Unanswered::Unseen) {
                    let away = folder.join("away");
                    fs::rename(&second, &away).unwrap();
                    fs::write(&second, b"theirs").unwrap();
                    assert!(!records[0].remove().unwrap());
                    assert_eq!(fs::read(&second).unwrap(), b"theirs");
                    fs::rename(&away, &second).unwrap();
                }
                let (stay, again) = crate::files::remove_listed(records);
                assert_eq!((stay, again.len()), (Vec::new(), 0));
                assert_eq!(entries(&folder), 0, "{options:?}");
            }
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A volume that knows no full flush, as macOS says of an SMB share whose server offers none,
    /// takes every save all the same, by a plain one; where the drive refuses that, or the full one
    /// for another reason, nothing is said to be saved.
    #[cfg(unix)]
    #[test]
    fn a_volume_without_a_full_flush_is_saved_on() {
        use crate::os::{MOUNT, Mount};
        // By its real path, by which a save records what it staged.
        let folder = fs::canonicalize(scratch("no-full-flush")).unwrap();
        let options = SaveOptions::new();
        // What was staged on a drive that confirms nothing stays recorded, its descriptors open.
        let emptied = || {
            drop(crate::files::noted_in(&folder));
            fs::remove_dir_all(&folder).unwrap();
        };
        let save = |mount| {
            let mut reserved = options.reserve_file(&folder.join("reserved")).unwrap();
            MOUNT.set(mount);
            let saved = options.publish_file(&folder.join("saved"), |file| {
                file.write_all(b"public words")
            });
            let tried = options.try_folder(&folder);
            let filled = reserved.fill(|file| file.write_all(b"public words"));
            MOUNT.set(Mount::default());
            [("saved", saved), ("tried", tried), ("reserved", filled)]
        };
        for answer in [libc::ENOTSUP, libc::ENOTTY, libc::EINVAL] {
            let plain = Mount {
                no_full_flush: Some(answer),
                ..Mount::default()
            };
            for (name, saved) in save(plain) {
                assert!(saved.is_ok(), "{answer} {name}: {saved:?}");
            }
            for name in ["saved", "reserved"] {
                assert_eq!(fs::read(folder.join(name)).unwrap(), b"public words");
                fs::remove_file(folder.join(name)).unwrap();
            }
            let taken_out = Mount {
                unwritten: true,
                ..plain
            };
            for (name, saved) in save(taken_out) {
                assert!(saved.is_err(), "{answer} {name}: {saved:?}");
            }
            assert!(!folder.join("saved").exists());
            emptied();
            fs::create_dir(&folder).unwrap();
        }
        let refused = save(Mount {
            no_full_flush: Some(libc::EIO),
            ..Mount::default()
        });
        for (name, saved) in refused {
            assert!(saved.is_err(), "{name}: {saved:?}");
        }
        emptied();
        #[cfg(target_os = "linux")]
        assert!(!held_open_in(&folder), "a descriptor of a save stays open");
    }

    /// Whether this process holds `folder` open or something that lies, or lay, in it. The kernel
    /// puts a word behind the path of what was removed, the folder's own path too.
    #[cfg(target_os = "linux")]
    fn held_open_in(folder: &Path) -> bool {
        let mut removed = folder.as_os_str().to_owned();
        removed.push(" (deleted)");
        fs::read_dir("/proc/self/fd").unwrap().any(|number| {
            fs::read_link(number.unwrap().path())
                .is_ok_and(|held| held.starts_with(folder) || held == *removed)
        })
    }

    /// Whether this process holds what lies at `path` open.
    #[cfg(target_os = "linux")]
    fn held_open(path: &Path) -> bool {
        fs::read_dir("/proc/self/fd")
            .unwrap()
            .any(|number| fs::read_link(number.unwrap().path()).is_ok_and(|held| held == path))
    }

    /// Where the drive is taken out while a save runs, the save that then fails says that its copy
    /// stays, and a later cleanup keeps its record until it could remove it: on a volume that can
    /// no longer be read, as a FAT one on Linux, on one that takes a removal in memory alone, and
    /// on one that finds nothing any more, not even the folder held.
    #[cfg(unix)]
    #[test]
    fn a_save_whose_drive_is_taken_out_says_that_its_copy_stays() {
        use crate::os::{MOUNT, Mount};
        // By its real path, as macOS reaches the temporary folder through a link.
        let folder = fs::canonicalize(scratch("taken-out")).unwrap();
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
        let mounts = [unread, unwritten, finds_nothing];
        let plain = SaveOptions::new();
        for (mount, options, of_folder) in mounts.into_iter().flat_map(|mount| {
            [plain, plain.stage_beside()]
                .into_iter()
                .flat_map(move |options| [(mount, options, false), (mount, options, true)])
        }) {
            let taken_out = || {
                MOUNT.set(mount);
                writer_fails()
            };
            let failed = if of_folder {
                options.publish_folder(&folder.join("export"), |staging| {
                    staging.new_file("a")?.write_all(b"one")?;
                    Err::<(), _>(taken_out())
                })
            } else {
                let saved = options.publish_file(&folder.join("saved"), |file| {
                    file.write_all(b"public words")?;
                    Err(taken_out())
                });
                saved.map(|saved| ((), saved))
            };
            let case = format!("{mount:?} {options:?} {of_folder}: {failed:?}");
            let left = match failed {
                Err(PublishError::LeftCopy { staging, cause }) => {
                    assert!(is_the_writers(&cause), "{case}");
                    staging
                }
                _ => panic!("{case}"),
            };
            let record = crate::files::noted(&left).expect("no record");
            // Linux forgets a name that no one holds, and a FAT volume it cannot read finds it no
            // more then. What lay beside the name is gone in memory where only the flush failed.
            #[cfg(target_os = "linux")]
            assert!(held_open(&left) || !left.exists(), "{case}");
            for _ in 0..2 {
                assert!(record.remove().is_err(), "{case}");
            }
            MOUNT.set(Mount::default());
            if mount.unwritten {
                // A system tells once that a write failed: the next flush has nothing to write and
                // succeeds, while the drive still holds what a look no longer finds.
                for _ in 0..2 {
                    assert!(record.remove().is_err(), "{case}");
                }
                let _ = fs::remove_dir(&left);
            } else {
                assert!(record.remove().unwrap(), "{case}");
            }
            assert_eq!(entries(&folder), 0, "{case}");
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A copy whose removal the drive refused, and that a look finds at its name again, as where
    /// the system reads the drive anew, is removed for good then: its private folder goes too,
    /// also by a later call where it could not at once.
    #[cfg(unix)]
    #[test]
    fn a_copy_that_comes_back_is_removed_for_good() {
        use crate::os::{MOUNT, Mount};
        use std::os::unix::fs::PermissionsExt;
        let folder = fs::canonicalize(scratch("comes-back")).unwrap();
        // The name alone tells what was staged there, so that a file put back is taken for it.
        let mounted = Mount {
            without_modes: true,
            ..Mount::default()
        };
        let open = SaveOptions::new().allow_open_volume();
        for options in [open, open.stage_beside()] {
            MOUNT.set(mounted);
            let failed = options.publish_file(&folder.join("saved"), |file| {
                file.write_all(b"public words")?;
                MOUNT.set(Mount {
                    unwritten: true,
                    ..mounted
                });
                Err(writer_fails())
            });
            MOUNT.set(mounted);
            let Err(PublishError::LeftCopy { staging, cause }) = failed else {
                panic!("{failed:?}");
            };
            assert!(is_the_writers(&cause), "{cause:?}");
            let record = crate::files::noted(&staging).expect("no record");
            assert!(record.remove().is_err());
            let copy = if options.0.beside {
                staging.clone()
            } else {
                staging.join("saved")
            };
            fs::write(&copy, b"public words").unwrap();
            if !options.0.beside
                && crate::os::modes_refuse("a private folder that goes once its copy is gone")
            {
                let mode = |mode| fs::set_permissions(&folder, fs::Permissions::from_mode(mode));
                mode(0o500).unwrap();
                let kept = record.remove().map_err(|error| error.kind());
                mode(0o700).unwrap();
                assert_eq!(kept, Err(io::ErrorKind::PermissionDenied));
                assert!(!copy.exists() && staging.is_dir());
            }
            assert!(record.remove().unwrap());
            assert_eq!(entries(&folder), 0);
        }
        MOUNT.set(Mount::default());
        fs::remove_dir_all(&folder).unwrap();
    }

    /// What the save of a file and that of a folder answer whose private folder another program
    /// removes while the writer runs, which then fails, on a volume that is as `mount` from then
    /// on.
    #[cfg(unix)]
    fn removed_meanwhile(folder: &Path, mount: crate::os::Mount) -> [Result<(), PublishError>; 2] {
        use crate::os::{MOUNT, Mount};
        let removed = || {
            let staged = fs::read_dir(folder)?.next().unwrap()?.path();
            fs::remove_dir_all(staged)?;
            MOUNT.set(mount);
            Err(writer_fails())
        };
        let options = SaveOptions::new();
        let file = options.publish_file(&folder.join("saved"), |file| {
            file.write_all(b"public words")?;
            removed()
        });
        MOUNT.set(Mount::default());
        let export = options.publish_folder(&folder.join("export"), |staging| {
            staging.new_file("a")?.write_all(b"one")?;
            removed()
        });
        MOUNT.set(Mount::default());
        assert_eq!(entries(folder), 0);
        [file.map(drop), export.map(|((), _)| ())]
    }

    /// Where another program removes the save's private folder while its writer runs, nothing of
    /// the save is left, and its answer says no more than why it failed: also on a FAT volume,
    /// where Linux lists nothing in a removed folder, as it does in one it can no longer read, and
    /// on a FUSE one that finds a removed folder no more, as it does all once what it shows is
    /// gone.
    #[cfg(unix)]
    #[test]
    fn a_private_folder_that_someone_removed_leaves_nothing() {
        use crate::os::Mount;
        let folder = fs::canonicalize(scratch("removed-meanwhile")).unwrap();
        // What the seams show of such volumes is Linux's alone.
        let on_linux = cfg!(any(target_os = "linux", target_os = "android"));
        let lists_nothing = Mount {
            unread: on_linux,
            ..Mount::default()
        };
        let finds_nothing = Mount {
            finds_nothing: on_linux,
            ..Mount::default()
        };
        for mount in [Mount::default(), lists_nothing, finds_nothing] {
            for failed in removed_meanwhile(&folder, mount) {
                assert!(failed_by_its_writer(&failed), "{mount:?}: {failed:?}");
            }
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Where the drive is taken out before it took such a removal, the copy may lie on it still,
    /// and the answer and its record say so.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_private_folder_removed_as_the_drive_went_is_said_to_stay() {
        let folder = fs::canonicalize(scratch("removed-unwritten")).unwrap();
        let unwritten = crate::os::Mount {
            unwritten: true,
            ..crate::os::Mount::default()
        };
        for failed in removed_meanwhile(&folder, unwritten) {
            match failed {
                Err(PublishError::LeftCopy { staging, cause }) => {
                    assert!(is_the_writers(&cause), "{cause:?}");
                    let record = crate::files::noted(&staging).expect("no record");
                    assert!(record.remove().is_err());
                }
                _ => panic!("{failed:?}"),
            }
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// The empty file that shows what the volume keeps, where it cannot be removed, is told by its
    /// path in every call that makes one, and a later cleanup removes it and nothing else.
    #[cfg(unix)]
    #[test]
    fn a_volume_trial_that_stays_is_told_and_removed_later() {
        use crate::os::{MOUNT, Mount};
        // By its real path, as macOS reaches the temporary folder through a link.
        let folder = fs::canonicalize(scratch("volume-trial")).unwrap();
        fs::write(folder.join("theirs"), b"").unwrap();
        let granted = folder.join("granted");
        let mut writable = crate::WritableFolder::create(&granted).unwrap();
        let options = SaveOptions::new().allow_open_volume();
        // Refused, and answered as if it were gone already, as on a drive just taken out.
        let kinds = [io::ErrorKind::PermissionDenied, io::ErrorKind::NotFound];
        let set = |trial_stays| {
            MOUNT.set(Mount {
                trial_stays,
                ..Mount::default()
            });
        };
        // The one name in `within` that is a trial's, and the error's word of it.
        let left = |within: &Path, said: &str| {
            let mut trials = (fs::read_dir(within).unwrap())
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.to_string_lossy().contains(".staging-"));
            let trial = trials.next().expect("no trial stays");
            assert_eq!(trials.next(), None);
            assert!(said.contains(&*trial.to_string_lossy()), "{said}");
            trial
        };
        let copy = |error: PublishError| match &error {
            PublishError::LeftCopy { staging, cause } => {
                assert!(matches!(**cause, PublishError::Io(_)), "{error:?}");
                staging.to_string_lossy().into_owned()
            }
            _ => panic!("{error:?}"),
        };
        let mut calls: [(&Path, &mut dyn FnMut() -> String); 5] = [
            (&folder, &mut || {
                copy(options.try_folder(&folder).unwrap_err())
            }),
            (&folder, &mut || {
                let saved = options.publish_file(&folder.join("saved"), |_| Ok(()));
                copy(saved.unwrap_err())
            }),
            (&folder, &mut || {
                let reserved = options.reserve_file(&folder.join("reserved")).unwrap_err();
                assert_eq!(Some(reserved.kind()), MOUNT.get().trial_stays);
                reserved.to_string()
            }),
            (&folder, &mut || {
                let made = options.make_folders(&folder.join("made")).unwrap_err();
                made.to_string()
            }),
            (&granted, &mut || {
                copy(writable.fill(|_| Ok(())).unwrap_err())
            }),
        ];
        for kind in kinds {
            for (within, call) in &mut calls {
                set(Some(kind));
                let said = call();
                set(None);
                let trial = left(within, &said);
                let mut tried = crate::files::TRIED.lock().unwrap();
                let at = tried.iter().position(|tried| *tried == trial).unwrap();
                let recorded = tried.remove(at);
                drop(tried);
                let gone = crate::files::remove_tried(vec![recorded]);
                assert_eq!(gone, (Vec::new(), Vec::new()));
                assert!(!trial.exists());
            }
        }
        assert_eq!(entries(&granted), 0);
        assert_eq!(entries(&folder), 2);
        writable.fill(|_| Ok(())).unwrap();
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A name longer than the file system takes is refused, before the writer runs where it is
    /// staged under that name, and leaves nothing, no private folder either; the longest one is
    /// saved.
    #[test]
    fn a_name_too_long_leaves_nothing() {
        let folder = scratch("long-name");
        // 255 on most file systems, fewer on some.
        let longest = (1..=300).rev().find(|&length| {
            let path = folder.join("n".repeat(length));
            fs::write(&path, b"").is_ok_and(|()| fs::remove_file(&path).is_ok())
        });
        let longest = longest.unwrap();
        let plain = SaveOptions::new();
        for options in [plain, plain.stage_beside(), plain.allow_open_volume()] {
            for (length, taken) in [(longest, true), (longest + 1, false)] {
                let path = folder.join("n".repeat(length));
                let wrote = std::cell::Cell::new(0);
                let writes = || {
                    wrote.set(wrote.get() + 1);
                    Ok(())
                };
                let file = options.publish_file(&path, |_| writes());
                assert_eq!(file.is_ok(), taken, "{options:?} {length}: {file:?}");
                if taken {
                    fs::remove_file(&path).unwrap();
                }
                let saved = options.publish_folder(&path, |_| writes());
                assert_eq!(saved.is_ok(), taken, "{options:?} {length}: {saved:?}");
                // Beside the name, on Unix, it is staged under a name of its own.
                let early = !taken && (cfg!(windows) || !options.0.beside);
                assert_eq!(wrote.get(), if early { 0 } else { 2 }, "{options:?}");
                if taken {
                    fs::remove_dir(&path).unwrap();
                } else {
                    for failed in [file.map(drop), saved.map(drop)] {
                        assert!(matches!(failed, Err(PublishError::Io(_))), "{failed:?}");
                    }
                }
                assert_eq!(entries(&folder), 0, "{options:?} {length}");
            }
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A folder's path may end with a separator or `.`: the name before it is taken or free all the
    /// same, by a file, a folder or, on Unix, a link, and nothing there changes.
    #[test]
    fn a_folder_is_named_the_same_however_its_path_ends() {
        let folder = scratch("endings");
        fs::write(folder.join("file"), b"theirs").unwrap();
        fs::create_dir(folder.join("folder")).unwrap();
        #[cfg(unix)]
        for (link, to) in [("to-folder", "folder"), ("to-nothing", "nowhere")] {
            std::os::unix::fs::symlink(to, folder.join(link)).unwrap();
        }
        let names: &[&str] = if cfg!(unix) {
            &["file", "folder", "to-folder", "to-nothing"]
        } else {
            &["file", "folder"]
        };
        let before = entries(&folder);
        for options in [SaveOptions::new(), SaveOptions::new().allow_open_volume()] {
            for ending in ["", "/", "/.", "//./"] {
                for name in names {
                    let path = folder.join(format!("{name}{ending}"));
                    let saved = options.publish_folder(&path, |_| -> io::Result<()> {
                        panic!("the writer runs for a taken name")
                    });
                    let case = format!("{options:?} {name}{ending}: {saved:?}");
                    assert!(matches!(saved, Err(PublishError::Taken(_))), "{case}");
                    let made = options.make_folders(&path).map_err(|error| error.kind());
                    // A folder that is there is taken as it is, also through a link.
                    match *name {
                        "folder" | "to-folder" => assert_eq!(made, Ok(Vec::new()), "{case}"),
                        _ => assert_eq!(made, Err(io::ErrorKind::AlreadyExists), "{case}"),
                    }
                }
                let free = folder.join(format!("free{ending}"));
                options.publish_folder(&free, |_| Ok(())).unwrap();
                fs::remove_dir(folder.join("free")).unwrap();
                assert_eq!(options.make_folders(&free).unwrap().len(), 1);
                fs::remove_dir(folder.join("free")).unwrap();
                assert_eq!(entries(&folder), before);
            }
        }
        assert_eq!(fs::read(folder.join("file")).unwrap(), b"theirs");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A taken name is `AlreadyExists` and a new one refused, in a folder that takes no new file,
    /// whether or not the volume is looked at first, and however a folder's path ends; nothing
    /// changes there.
    #[cfg(unix)]
    #[test]
    fn a_taken_name_is_told_in_a_folder_that_takes_no_file() {
        use std::os::unix::fs::PermissionsExt;
        if !crate::os::modes_refuse("a taken name in a folder that takes no file") {
            return;
        }
        let folder = scratch("read-only");
        fs::write(folder.join("present"), b"theirs").unwrap();
        std::os::unix::fs::symlink("nowhere", folder.join("link")).unwrap();
        let mode = |mode| fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
        mode(0o500);
        let options = SaveOptions::new();
        for options in [options, options.allow_open_volume()] {
            for (name, kind) in [
                ("present", io::ErrorKind::AlreadyExists),
                ("link", io::ErrorKind::AlreadyExists),
                ("missing", io::ErrorKind::PermissionDenied),
            ] {
                let path = folder.join(name);
                let reserved = options.reserve_file(&path).unwrap_err();
                assert_eq!(reserved.kind(), kind, "{options:?} {name}");
                for ending in ["", "/", "/."] {
                    let path = folder.join(format!("{name}{ending}"));
                    let made = options.make_folders(&path).unwrap_err();
                    assert_eq!(made.kind(), kind, "{options:?} {name}{ending}");
                    let saved = options.publish_folder(&path, |_| Ok(())).unwrap_err();
                    let told = match &saved {
                        PublishError::Taken(_) => io::ErrorKind::AlreadyExists,
                        PublishError::Io(error) => error.kind(),
                        _ => panic!("{saved:?}"),
                    };
                    assert_eq!(told, kind, "{options:?} {name}{ending}: {saved:?}");
                }
            }
        }
        mode(0o700);
        assert_eq!(entries(&folder), 2);
        assert_eq!(fs::read(folder.join("present")).unwrap(), b"theirs");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// The empty file of a trial save goes whenever the save gave it its name, also where the save
    /// then failed, and what the save says stays is still said; one that cannot be removed is
    /// recorded for `remove_left`.
    #[test]
    fn a_trial_that_failed_after_its_name_leaves_no_file() {
        let folder = scratch("trial");
        let path = folder.join("tried");
        let io = || Box::new(PublishError::Io(io::ErrorKind::StorageFull.into()));
        let link = || PublishError::LeftStagingLink {
            saved: path.clone(),
            staging: folder.join("staged"),
        };
        let reservation = || PublishError::LeftReservation {
            reserved: path.clone(),
            cause: io(),
        };
        let both = || PublishError::LeftCopy {
            staging: folder.join("staged"),
            cause: Box::new(reservation()),
        };
        fs::write(&path, b"").unwrap();
        let linked = after_trial(path.clone(), Err(link()));
        assert!(matches!(linked, Err(PublishError::LeftStagingLink { .. })));
        let staging = folder.join("staged");
        assert_eq!(
            link().to_string(),
            format!(
                "{} was saved, and a leftover of the save may stay at {}",
                path.display(),
                staging.display()
            )
        );
        assert!(!path.exists());
        fs::write(&path, b"").unwrap();
        let reserved = after_trial(path.clone(), Err(reservation()));
        assert!(matches!(reserved, Err(PublishError::Io(_))), "{reserved:?}");
        assert!(!path.exists());
        fs::write(&path, b"").unwrap();
        let copied = after_trial(path.clone(), Err(both()));
        assert!(
            matches!(&copied, Err(PublishError::LeftCopy { cause, .. })
                if matches!(**cause, PublishError::Io(_))),
            "{copied:?}"
        );
        assert!(!path.exists());
        // A name that a failed look took for another's: what is empty goes, all else stays.
        for error in [PublishError::Taken, PublishError::Replaced] {
            for (found, stays) in [(&b""[..], false), (b"theirs", true)] {
                fs::write(&path, found).unwrap();
                let answer = after_trial(path.clone(), Err(error(path.clone()))).unwrap_err();
                assert_eq!(answer.to_string(), error(path.clone()).to_string());
                assert_eq!(path.exists(), stays);
            }
        }
        // A save that never had the name looks at nothing there.
        fs::write(&path, b"").unwrap();
        assert!(after_trial(path.clone(), Err(*io())).is_err());
        assert!(path.exists());
        #[cfg(unix)]
        if crate::os::modes_refuse("an empty file of a trial that stays") {
            use std::os::unix::fs::PermissionsExt;
            let mode = |mode| fs::set_permissions(&folder, fs::Permissions::from_mode(mode));
            for error in [link(), reservation()] {
                mode(0o500).unwrap();
                let said = error.to_string();
                let failed = after_trial(path.clone(), Err(error)).unwrap_err();
                mode(0o700).unwrap();
                assert_eq!(failed.to_string(), said);
                let mut tried = crate::files::TRIED.lock().unwrap();
                let at = tried.iter().position(|tried| *tried == path).unwrap();
                let recorded = tried.remove(at);
                drop(tried);
                let gone = crate::files::remove_tried(vec![recorded]);
                assert_eq!(gone, (Vec::new(), Vec::new()));
                assert!(!path.exists());
                fs::write(&path, b"").unwrap();
            }
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// A shared folder rules out adjacent staging before the save stages any data.
    /// The volume check may already have created and removed an empty trial file.
    /// Creating a folder needs no staging. The new private folder can host an adjacent save.
    #[cfg(unix)]
    #[test]
    fn nothing_is_staged_beside_a_name_others_may_change() {
        use std::os::unix::fs::PermissionsExt;
        let folder = scratch("beside");
        for mode in [0o755, 0o777, 0o770] {
            fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
            for options in [SaveOptions::new(), SaveOptions::new().allow_open_volume()] {
                for failed in save_both(options.stage_beside(), &folder) {
                    assert!(
                        matches!(
                            failed,
                            Err(PublishError::Io(ref error))
                                if error.kind() == io::ErrorKind::PermissionDenied
                        ),
                        "{failed:?}"
                    );
                }
            }
            assert_eq!(entries(&folder), 0);
            let options = SaveOptions::new().stage_beside();
            // 0755 lets others read there and change nothing: the words claim no more.
            let refused = options.try_folder(&folder).unwrap_err().to_string();
            let why = "was not found to be this user's alone, with mode 0700";
            assert!(refused.contains(why), "{refused}");
            let made = folder.join("cards");
            assert_eq!(options.make_folders(&made).unwrap(), vec![made.clone()]);
            assert!(options.try_folder(&made).unwrap().is_private());
            fs::remove_dir(&made).unwrap();
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_umask_that_takes_the_users_own_rights_is_not_called_the_volumes_doing_alone() {
        crate::os::alone(
            module_path!(),
            "a_umask_that_takes_the_users_own_rights_is_told_as_it_is",
        );
    }

    /// Under a umask that takes one of the user's own rights, what is made reads back with another
    /// mode than asked for and is refused, on a volume that keeps every mode: the refusal says what
    /// was found and names the umask beside the volume. Apart from the check above, as the umask is
    /// the process's.
    #[cfg(unix)]
    #[test]
    #[ignore = "run in a process of its own by the check above"]
    fn a_umask_that_takes_the_users_own_rights_is_told_as_it_is() {
        if !crate::os::is_alone() {
            return;
        }
        let folder = scratch("umask");
        for (umask, refused) in [(0o077, false), (0o277, true)] {
            let answers = crate::os::under_umask(umask, || {
                [
                    crate::new_private_file(&folder.join("file")).map(drop),
                    crate::new_private_folder(&folder.join("folder")),
                    SaveOptions::new()
                        .make_folders(&folder.join("made"))
                        .map(drop),
                ]
            });
            for answer in answers {
                let Err(error) = answer else {
                    assert!(!refused, "{umask:o}");
                    continue;
                };
                assert!(refused, "{umask:o}: {error}");
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                let said = error.to_string();
                assert!(
                    said.contains("was not found to be this user's alone"),
                    "{said}"
                );
                assert!(said.contains("umask"), "{said}");
            }
            assert_eq!(entries(&folder), if refused { 0 } else { 3 });
            for name in ["folder", "made"] {
                let _ = fs::remove_dir(folder.join(name));
            }
            let _ = fs::remove_file(folder.join("file"));
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Beneath a Landlock rule of ABI 1, which refuses every move between folders, a save staged
    /// beside its name goes through, where a plain one is refused.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_save_staged_beside_its_name_works_under_landlock_abi_1() {
        let folder = scratch("landlock-v1");
        let saved = crate::files::tests::beneath_landlock_abi_1(&folder, |inside| {
            assert!(
                save_both(SaveOptions::new(), inside)
                    .iter()
                    .all(Result::is_err)
            );
            assert!(SaveOptions::new().try_folder(inside).is_err());
            let beside = SaveOptions::new().stage_beside().try_folder(inside);
            assert!(beside.unwrap().is_private());
            save_both(SaveOptions::new().stage_beside(), inside)
        });
        if let Some(saved) = saved {
            for saved in saved {
                assert!(saved.unwrap().is_private());
            }
            saved_whole(&folder);
        }
        fs::remove_dir_all(&folder).unwrap();
    }
}
