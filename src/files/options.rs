//! [`SaveOptions`]: a save where [`publish_new_file`](super::publish_new_file) would refuse, on
//! what its caller allows, and what a program makes or tries before it saves.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use super::{PublishError, ReservedFile, StagedFolder, save_file, save_folder, staged_name};
use crate::os::{Allowed, LeftAtName, MadeAs, Parent, Place};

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
    /// `AlreadyExists` where something is there, also in a folder that takes no new file. A file
    /// made and then refused is removed again; where that fails, it stays, empty, and the error
    /// does not say so. Of these options [`SaveOptions::allow_open_volume`] alone matters here.
    pub fn reserve_file(self, path: &Path) -> io::Result<ReservedFile> {
        ReservedFile::make(path, self.0)
    }

    /// Creates missing folders along `path` and returns their paths, outermost first.
    /// Existing folders keep their permissions. New folders are private unless
    /// [`Self::allow_open_volume`] permits a volume that cannot enforce this.
    /// A folder that another program makes meanwhile is taken as it is. One that the call made and
    /// then refused is an error, also where it could not be removed, which the error does not say.
    /// The empty file of [`Self::allow_open_volume`] is an error where it stays, whoever made the
    /// folder: the error names it, and [`crate::remove_left`] tries it again. On error the call
    /// tries to remove the empty folders it made, checking their identities where the volume keeps
    /// access rights.
    pub fn make_folders(self, path: &Path) -> io::Result<Vec<PathBuf>> {
        let missing: Vec<&Path> = path
            .ancestors()
            .take_while(|folder| !folder.as_os_str().is_empty() && !folder.is_dir())
            .collect();
        let mut made: Vec<(PathBuf, MadeAs)> = Vec::new();
        for folder in missing.into_iter().rev() {
            #[cfg(all(test, any(unix, windows)))]
            tests::meanwhile(folder, tests::Before::Look);
            let new = match self.place_of(folder) {
                Ok((place, name)) => {
                    #[cfg(all(test, any(unix, windows)))]
                    tests::meanwhile(folder, tests::Before::Making);
                    let new = place.make_folder(&name);
                    if new.as_ref().is_err_and(super::name_taken) && folder.is_dir() {
                        // Made meanwhile by someone else.
                        continue;
                    }
                    // Any other error is the call's, whatever lies there now: it may be the very
                    // folder that was made here, refused, and that could not be removed.
                    new
                }
                // Made meanwhile by someone else, or a path that goes back up (`..`): nothing was
                // made here yet, unless the error tells of a trial file that stays, which counts
                // whoever made the folder.
                Err(error) if folder.is_dir() && !super::tells_of_a_leftover(&error) => continue,
                Err(error) => Err(error),
            };
            match new {
                Ok(as_made) => made.push((folder.to_owned(), as_made)),
                Err(error) => {
                    for (folder, as_made) in made.iter().rev() {
                        let _ = Place::of(folder, Allowed::default())
                            .and_then(|(place, name)| place.unmake_folder(&name, *as_made));
                    }
                    return Err(LeftAtName::untold(error));
                }
            }
        }
        Ok(made.into_iter().map(|(folder, _)| folder).collect())
    }

    /// Where a new folder at `path` goes, and its name there; nothing is made at that name yet.
    fn place_of(self, path: &Path) -> io::Result<(Place, OsString)> {
        super::not_there(path)?;
        #[cfg(all(test, any(unix, windows)))]
        tests::meanwhile(path, tests::Before::Trial);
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
        let place = super::file_place(&path, self.0)?;
        let made_in = place.0.as_parent();
        let saved = super::save_file_in(place, &path, |_| Ok(()));
        after_trial(path, made_in, saved)
    }
}

/// The answer of a trial save at `path`, in the folder `made_in`, that ended as `saved`, with the
/// empty file removed where the save gave it that name, also one that failed after that; one that
/// stays is recorded for [`crate::remove_left`].
fn after_trial(
    path: PathBuf,
    made_in: Parent,
    saved: Result<Saved, PublishError>,
) -> Result<Saved, PublishError> {
    if saved.as_ref().is_err_and(|error| !may_be_named(error)) {
        return saved;
    }
    #[cfg(all(test, any(unix, windows)))]
    tests::meanwhile(&path, tests::Before::Removal);
    let mut empty = super::Empty {
        path,
        folder: false,
        made_in,
    };
    match super::remove_empty(&mut empty, &[]) {
        Err(error) => {
            let staging = super::note_empty(empty.path, false, empty.made_in);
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
    use crate::os::while_looking;
    use crate::saves::names_in;
    #[cfg(unix)]
    use crate::saves::{UNTOLD, failed_by_its_writer, is_the_writers, writer_fails};
    use crate::there::is_there;
    use std::fs;
    use std::io::Write;

    fn scratch(name: &str) -> PathBuf {
        crate::fixture_root(&format!("options-{name}"))
    }

    fn entries(folder: &Path) -> usize {
        names_in(folder).len()
    }

    fn save_both(options: SaveOptions, folder: &Path) -> [Result<Saved, PublishError>; 2] {
        save_words(options, folder, ["public words", "one", "two"])
    }

    /// The saves of [`save_both`] with other words, for what [`saved_whole`] then finds changed.
    fn save_others(options: SaveOptions, folder: &Path) -> [Result<Saved, PublishError>; 2] {
        save_words(options, folder, ["other words", "three", "four"])
    }

    fn save_words(
        options: SaveOptions,
        folder: &Path,
        [words, a, c]: [&str; 3],
    ) -> [Result<Saved, PublishError>; 2] {
        [
            options.publish_file(&folder.join("saved"), |file| {
                file.write_all(words.as_bytes())
            }),
            options
                .publish_folder(&folder.join("export"), |staging| {
                    staging.new_file("a")?.write_all(a.as_bytes())?;
                    let inner = staging.new_folder("b")?;
                    inner.new_file("c")?.write_all(c.as_bytes())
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
            for again in save_others(options, &inside) {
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
        let refused = |path: PathBuf| options.make_folders(&path).unwrap_err().kind();
        let beneath_a_file = refused(folder.join("file").join("in"));
        assert_eq!(beneath_a_file, io::ErrorKind::AlreadyExists);
        let too_long = refused(folder.join("new").join("n".repeat(300)));
        assert_eq!(too_long, io::ErrorKind::InvalidFilename);
        assert!(!is_there(folder.join("new")));
        fs::remove_dir_all(&folder).unwrap();
    }

    /// The moment in a call at which something else may happen.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Before {
        /// Before anything is looked at for it.
        Look,
        /// Once nothing was found at its name, before its place is held and the volume is tried.
        Trial,
        /// Right before it is made.
        Making,
        /// Before the empty file of a trial save is removed.
        Removal,
    }

    type Meanwhile = Box<dyn Fn(&Path, Before)>;

    thread_local! {
        /// What a test has happen while a call of this thread runs.
        static MEANWHILE: std::cell::RefCell<Option<Meanwhile>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Has happen to what lies at a path, or is to, what a test asks for at this moment.
    pub(super) fn meanwhile(path: &Path, now: Before) {
        MEANWHILE.with_borrow(|happens| {
            if let Some(happens) = happens {
                happens(path, now);
            }
        });
    }

    /// Makes the missing folders of `path` with `options` while `happens` does what it does to
    /// each.
    fn made_while(
        options: SaveOptions,
        path: &Path,
        happens: impl Fn(&Path, Before) + 'static,
    ) -> io::Result<Vec<PathBuf>> {
        while_it(happens, || options.make_folders(path))
    }

    /// Does `call` while `happens` does what it does at each of its moments.
    fn while_it<T>(happens: impl Fn(&Path, Before) + 'static, call: impl FnOnce() -> T) -> T {
        MEANWHILE.set(Some(Box::new(happens)));
        let answer = call();
        MEANWHILE.set(None);
        answer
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
    /// comes and whether or not the folder above still takes a new one, or the empty file that
    /// tries the volume; the answer names those the call made alone, also of a path that goes back
    /// up.
    #[test]
    fn a_folder_made_meanwhile_by_another_is_taken() {
        let folder = scratch("meanwhile");
        let first = folder.join("first");
        let paths = [
            first.clone(),
            first.join("second"),
            first.join("second").join("third"),
        ];
        let plain = SaveOptions::new();
        for (theirs, options) in (paths.iter())
            .flat_map(|theirs| [plain, plain.allow_open_volume()].map(|options| (theirs, options)))
        {
            for when in [Before::Look, Before::Trial, Before::Making] {
                for closed in [false, true] {
                    let case = format!("{} {options:?} {when:?} {closed}", theirs.display());
                    let name = theirs.clone();
                    let made = made_while(options, &paths[2], move |folder, now| {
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
                let made = made_while(SaveOptions::new(), &two, move |folder, _| {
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
            match SaveOptions::new().try_folder(&folder) {
                Err(PublishError::Io(error)) => refused(error),
                other => panic!("{other:?}"),
            }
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
            let before = fs::File::open(folder.join("missing")).unwrap_err();
            assert_eq!(before.kind(), io::ErrorKind::NotFound);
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
                    assert!(!is_there(&path), "{case}");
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
            let again = save_others(options, &folder);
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
                        assert!(is_there(&second));
                        records = again;
                    }
                    fs::set_permissions(holder, fs::Permissions::from_mode(0o700)).unwrap();
                }
                if link_unanswered != Some(Unanswered::Unseen) {
                    let away = folder.join("away");
                    fs::rename(&second, &away).unwrap();
                    fs::write(&second, b"theirs").unwrap();
                    assert!(records[0].remove().is_err());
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
                assert!(not_taken(&saved), "{answer} {name}: {saved:?}");
            }
            assert!(!is_there(folder.join("saved")));
            emptied();
            fs::create_dir(&folder).unwrap();
        }
        let refused = save(Mount {
            no_full_flush: Some(libc::EIO),
            ..Mount::default()
        });
        for (name, saved) in refused {
            assert!(not_taken(&saved), "{name}: {saved:?}");
        }
        emptied();
        #[cfg(target_os = "linux")]
        assert!(!held_open_in(&folder), "a descriptor of a save stays open");
    }

    /// The path of everything this process holds open, as /proc/self/fd tells it.
    #[cfg(target_os = "linux")]
    fn open_now() -> Vec<PathBuf> {
        open_by(|link| fs::read_link(link)).unwrap()
    }

    /// As [`open_now`], with each link read by `read`. One that is there no more was closed since
    /// the listing, as by a test beside this one; any other error leaves what is open untold.
    #[cfg(target_os = "linux")]
    fn open_by(read: impl Fn(&Path) -> io::Result<PathBuf>) -> io::Result<Vec<PathBuf>> {
        let mut open = Vec::new();
        for link in fs::read_dir("/proc/self/fd")? {
            match read(&link?.path()) {
                Err(closed) if closed.kind() == io::ErrorKind::NotFound => {}
                leads_to => open.push(leads_to?),
            }
        }
        Ok(open)
    }

    /// Whether this process holds `folder` open or something that lies, or lay, in it. The kernel
    /// puts a word behind the path of what was removed, the folder's own path too.
    #[cfg(target_os = "linux")]
    fn held_open_in(folder: &Path) -> bool {
        let mut removed = folder.as_os_str().to_owned();
        removed.push(" (deleted)");
        open_now()
            .iter()
            .any(|held| held.starts_with(folder) || *held == *removed)
    }

    /// Whether a save failed as the drive took no more, whatever it says of what may stay there.
    #[cfg(unix)]
    fn not_taken(saved: &Result<Saved, PublishError>) -> bool {
        let failed = match saved {
            Err(PublishError::LeftCopy { cause, .. }) => cause,
            Err(failed) => failed,
            Ok(_) => return false,
        };
        matches!(failed, PublishError::Io(error) if error.raw_os_error() == Some(libc::EIO))
    }

    /// What a refused removal of what a save left says.
    #[cfg(unix)]
    fn refused(record: &crate::files::Left) -> String {
        record.remove().unwrap_err().to_string()
    }

    /// Whether this process holds what lies at `path` open.
    #[cfg(target_os = "linux")]
    fn held_open(path: &Path) -> bool {
        open_now().iter().any(|held| held == path)
    }

    /// What is open is found by its path, once it was removed too, and not after its close, though
    /// that comes behind the listing; a link that cannot be read is no answer that nothing is.
    #[cfg(target_os = "linux")]
    #[test]
    fn what_is_open_is_told_or_the_check_has_no_answer() {
        use std::os::fd::AsRawFd;
        let folder = fs::canonicalize(scratch("held-open")).unwrap();
        let path = folder.join("file");
        let file = fs::File::create(&path).unwrap();
        let link = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        assert!(held_open(&path) && held_open_in(&folder));
        for code in [libc::EIO, libc::EACCES] {
            let untold = open_by(|asked| {
                if asked == link {
                    return Err(io::Error::from_raw_os_error(code));
                }
                fs::read_link(asked)
            });
            assert_eq!(untold.unwrap_err().raw_os_error(), Some(code));
        }
        fs::remove_file(&path).unwrap();
        assert!(!held_open(&path) && held_open_in(&folder), "removed");
        let file = std::cell::Cell::new(Some(file));
        let closed = open_by(|asked| {
            if asked == link {
                drop(file.take());
            }
            fs::read_link(asked)
        });
        assert!(file.take().is_none(), "its number was not listed");
        let in_it = |held: &PathBuf| held.starts_with(&folder);
        assert!(!closed.unwrap().iter().any(in_it), "closed meanwhile");
        let held = fs::File::open(&folder).unwrap();
        assert!(held_open(&folder) && held_open_in(&folder));
        fs::remove_dir(&folder).unwrap();
        assert!(held_open_in(&folder), "a folder removed");
        drop(held);
        assert!(!held_open_in(&folder));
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
            assert!(held_open(&left) || !is_there(&left), "{case}");
            for _ in 0..2 {
                assert_eq!(refused(&record), UNTOLD, "{case}");
            }
            MOUNT.set(Mount::default());
            if mount.unwritten {
                // A system tells once that a write failed: the next flush has nothing to write and
                // succeeds, while the drive still holds what a look no longer finds.
                for _ in 0..2 {
                    assert_eq!(refused(&record), UNTOLD, "{case}");
                }
                let _ = fs::remove_dir(&left);
            } else {
                assert!(record.remove().is_ok(), "{case}");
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
            assert_eq!(refused(&record), UNTOLD);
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
                assert!(!is_there(&copy) && staging.is_dir());
            }
            record.remove().unwrap();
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
            removed_alone: true,
            ..Mount::default()
        };
        let finds_nothing = Mount {
            finds_nothing: on_linux,
            removed_alone: true,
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
                    assert_eq!(refused(&record), UNTOLD);
                }
                _ => panic!("{failed:?}"),
            }
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// The one empty file or folder in `within` whose name a save made up: `said` tells its path,
    /// its record is kept, and a later cleanup removes it.
    #[cfg(unix)]
    fn what_is_told_goes_later(within: &Path, said: &str) {
        let mut stay = (fs::read_dir(within).unwrap())
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.to_string_lossy().contains(".staging-"));
        let stays = stay.next().expect("nothing stays");
        assert_eq!(stay.next(), None);
        assert!(said.contains(&*stays.to_string_lossy()), "{said}");
        goes_later(&stays);
    }

    /// Removes the empty file or folder at `path` by the record of it, as a later cleanup does.
    fn goes_later(path: &Path) {
        let (left, again) = crate::files::remove_noted(vec![recorded(path)]);
        assert!(left.is_empty() && again.is_empty(), "{left:?}");
        assert!(!is_there(path));
    }

    /// Moves `folder` to `away`, as with its drive. Its path then leads to `other`, with a file of
    /// someone else's in it: a new folder there, or through a link one of another drive, which only
    /// root could mount there; to nothing for `None`.
    fn taken_away(folder: &Path, away: &Path, other: Option<&Path>) {
        fs::rename(folder, away).unwrap();
        let Some(other) = other else { return };
        if other == folder {
            fs::create_dir(folder).unwrap();
        } else {
            #[cfg(unix)]
            std::os::unix::fs::symlink(other, folder).unwrap();
        }
        fs::write(folder.join("theirs"), b"theirs").unwrap();
    }

    /// Undoes [`taken_away`]; what lay in the place of `folder` is all that lies there still.
    fn brought_back(folder: &Path, away: &Path, other: Option<&Path>) {
        if let Some(other) = other {
            assert_eq!(names_in(other), ["theirs"]);
            fs::remove_file(other.join("theirs")).unwrap();
            let link = other != folder;
            let removed = if link {
                fs::remove_file(folder)
            } else {
                fs::remove_dir(folder)
            };
            removed.unwrap();
        }
        fs::rename(away, folder).unwrap();
    }

    /// Makes the empty file or `folder` at `path` that a drive put back shows there.
    fn shown_again(path: &Path, folder: bool) {
        if folder {
            fs::create_dir(path).unwrap();
        } else {
            fs::write(path, b"").unwrap();
        }
    }

    /// Takes the only record of the empty file or folder at `path` out.
    fn recorded(path: &Path) -> crate::files::Empty {
        crate::files::with_empty(|noted| {
            let at = noted.iter().position(|empty| empty.path == path).unwrap();
            let recorded = noted.remove(at);
            assert!(!noted.iter().any(|empty| empty.path == path));
            recorded
        })
    }

    /// What `failed` says stays.
    fn staying<T: std::fmt::Debug>(failed: Result<T, PublishError>) -> PathBuf {
        match failed {
            Err(PublishError::LeftCopy { staging, .. }) => staging,
            other => panic!("{other:?}"),
        }
    }

    /// The path of what a save with `options` made in `folder`, refused and could not remove.
    fn left_by(options: SaveOptions, folder: &Path) -> PathBuf {
        crate::os::refuse_what_is_made(true);
        let saved = options.publish_file(&folder.join("saved"), |_| Ok(()));
        crate::os::refuse_what_is_made(false);
        staying(saved)
    }

    /// A way to leave an empty file, or a `folder`, in a folder that is this user's alone.
    struct Leaving {
        what: &'static str,
        folder: bool,
        leaves: fn(&Path) -> PathBuf,
    }

    impl Leaving {
        /// Leaves one in `folder`, and tells its path and its record: of the kind that this way
        /// is for, as a look at it shows.
        fn one_in(&self, folder: &Path) -> (PathBuf, crate::files::Empty) {
            let stays = (self.leaves)(folder);
            assert_eq!(stays.parent(), Some(folder), "{}", self.what);
            let (found, record) = (fs::symlink_metadata(&stays).unwrap(), recorded(&stays));
            assert_eq!(
                (found.is_dir(), found.is_file(), record.folder),
                (self.folder, !self.folder, self.folder),
                "{}",
                self.what
            );
            (stays, record)
        }
    }

    /// Every such way.
    fn leaving() -> Vec<Leaving> {
        fn staying_trial<T>(call: impl FnOnce() -> T) -> T {
            crate::os::let_trials_stay(Some(io::ErrorKind::PermissionDenied));
            let answer = call();
            crate::os::let_trials_stay(None);
            answer
        }
        // The one that shows what the volume keeps, which comes first where a save asks for it.
        #[cfg(unix)]
        fn trial<T>(call: impl FnOnce(SaveOptions) -> T) -> T {
            let answer = staying_trial(|| call(SaveOptions::new().allow_open_volume()));
            assert!(crate::os::the_volumes_stayed(), "another trial stayed");
            answer
        }
        let way = |what, folder, leaves| Leaving {
            what,
            folder,
            leaves,
        };
        let ways = vec![
            way("a folder to stage in", true, |folder| {
                left_by(SaveOptions::new(), folder)
            }),
            // Windows stages in a private folder all the same.
            way("what is staged beside the name", cfg!(windows), |folder| {
                left_by(SaveOptions::new().stage_beside(), folder)
            }),
            way("the empty file of a trial save", false, |folder| {
                // Without a look at the volume, whose own file would stay instead.
                let stays = staying_trial(|| staying(SaveOptions::new().try_folder(folder)));
                #[cfg(unix)]
                assert!(
                    !crate::os::the_volumes_stayed(),
                    "the volume's trial stayed"
                );
                stays
            }),
        ];
        #[cfg(unix)]
        let ways = {
            let trials = vec![
                way("the volume's trial, of a file", false, |folder| {
                    staying(trial(|options| {
                        options.publish_file(&folder.join("saved"), |_| Ok(()))
                    }))
                }),
                way("the volume's trial, of a folder", false, |folder| {
                    staying(trial(|options| {
                        options.publish_folder(&folder.join("saved"), |_| Ok(()))
                    }))
                }),
                way("the volume's trial, of folders made", false, |folder| {
                    let made = trial(|options| options.make_folders(&folder.join("made")));
                    staying(made.map_err(PublishError::from))
                }),
                way("the volume's trial, of a file reserved", false, |folder| {
                    let made = trial(|options| options.reserve_file(&folder.join("reserved")));
                    staying(made.map(drop).map_err(PublishError::from))
                }),
                way("the volume's trial, of a folder filled", false, |folder| {
                    fs::remove_dir(folder).unwrap();
                    let mut granted = crate::WritableFolder::create(folder).unwrap();
                    staying(trial(|_| granted.fill(|_| Ok(()))))
                }),
            ];
            Vec::from_iter(ways.into_iter().chain(trials))
        };
        ways
    }

    /// An empty file or folder that stayed is gone only where the folder it was made in says so.
    /// While nothing, another folder or another drive lies at its path, as once its own drive was
    /// taken out, it is returned each time and stays recorded, and what lies there is left alone;
    /// it goes once its folder is back.
    #[test]
    fn what_stayed_is_not_taken_for_gone_where_another_folder_lies_at_its_path() {
        let root = fs::canonicalize(scratch("another-drive")).unwrap();
        let (folder, away) = (root.join("drive"), root.join("away"));
        let others = [None, Some(&*folder)];
        #[cfg(target_os = "linux")]
        let another = crate::os::SecondDrive::new("another-drive");
        #[cfg(target_os = "linux")]
        let others = Vec::from_iter(
            (others.into_iter()).chain(another.as_ref().map(|drive| Some(drive.path()))),
        );
        for way in leaving() {
            let what = way.what;
            for &other in &others {
                SaveOptions::new().make_folders(&folder).unwrap();
                let (stays, record) = way.one_in(&folder);
                let mut again = vec![record];
                taken_away(&folder, &away, other);
                for call in ["the first", "a later one"] {
                    let left;
                    (left, again) = crate::files::remove_noted(again);
                    assert_eq!(left, [&*stays], "{what}, {other:?}, {call}");
                    assert_eq!(again.len(), 1, "{what}, {other:?}, {call}");
                }
                brought_back(&folder, &away, other);
                assert!(fs::symlink_metadata(&stays).is_ok(), "{what}, {other:?}");
                let (left, again) = crate::files::remove_noted(again);
                assert!(left.is_empty() && again.is_empty(), "{what}, {other:?}");
                // Empty, as nothing else was left in it.
                fs::remove_dir(&folder).unwrap();
            }
        }
        fs::remove_dir(&root).unwrap();
    }

    /// What `happens` before the look that comes after `earlier` others, and once.
    fn at_look(earlier: usize, happens: impl Fn() + 'static) -> impl FnMut() + 'static {
        let mut looks = 0;
        move || {
            if looks == earlier {
                happens();
            }
            looks += 1;
        }
    }

    /// However often the folder of what stayed goes from its path and comes back while a call looks
    /// for that, before the first of its looks or between any two, the call that leaves it there
    /// names it and keeps its record, and the next one, with the folder back, removes it.
    #[test]
    fn what_stayed_is_not_forgotten_however_its_folder_comes_and_goes() {
        /// More than a call takes: Windows, which holds no folder open between two calls, opens
        /// those of the records too.
        const LOOKS: u32 = if cfg!(windows) { 8 } else { 6 };
        let root = fs::canonicalize(scratch("comes-and-goes")).unwrap();
        let (folder, away) = (root.join("drive"), root.join("away"));
        let mut most = 0;
        for way in leaving() {
            let what = way.what;
            // Bit by bit whether the folder goes, or comes back, before a look.
            crate::os::in_each_way(LOOKS, |moves| {
                SaveOptions::new().make_folders(&folder).unwrap();
                let (stays, record) = way.one_in(&folder);
                let noted = vec![record];
                let looks = std::rc::Rc::new(std::cell::Cell::new(0));
                let (looked, paths) = (looks.clone(), [folder.clone(), away.clone()]);
                let moved = move || {
                    let [folder, away] = &paths;
                    if moves >> looked.replace(looked.get() + 1) & 1 == 1 {
                        let (from, to) = match is_there(folder) {
                            true => (folder, away),
                            false => (away, folder),
                        };
                        fs::rename(from, to).unwrap();
                    }
                };
                let (left, noted) = while_looking(moved, || crate::files::remove_noted(noted));
                most = most.max(looks.get());
                let case = format!("{what}, {moves:b}, {} looks", looks.get());
                if is_there(&away) {
                    fs::rename(&away, &folder).unwrap();
                }
                if is_there(&stays) {
                    assert_eq!((left, noted.len()), (vec![stays.clone()], 1), "{case}");
                }
                let (left, noted) = crate::files::remove_noted(noted);
                assert!(left.is_empty() && noted.is_empty(), "{case}: {left:?}");
                assert!(!is_there(&stays), "{case}");
                fs::remove_dir(&folder).unwrap();
                looks.get()
            });
        }
        assert!(most < LOOKS, "{most}");
        fs::remove_dir(&root).unwrap();
    }

    /// Once a call found the empty file or folder on the drive put back, which Unix mounts anew,
    /// that one tells that it is gone, and not the folder of the mount that went, which may show it
    /// still: also where the call could not remove it. Where the drive did not take the removal,
    /// no folder tells that: it is named until it is found again and removed.
    #[cfg(unix)]
    #[test]
    fn a_drive_put_back_tells_that_what_stayed_is_gone() {
        use crate::os::{MOUNT, Mount};
        use std::os::unix::fs::PermissionsExt;
        if !crate::os::modes_refuse("a removal refused on the drive put back") {
            return;
        }
        let root = fs::canonicalize(scratch("put-back")).unwrap();
        let (folder, away) = (root.join("drive"), root.join("away"));
        let mode = |mode| fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
        for way in leaving() {
            let what = way.what;
            for refused in [true, false] {
                SaveOptions::new().make_folders(&folder).unwrap();
                let (stays, record) = way.one_in(&folder);
                let noted = vec![record];
                let remove = |path: &Path| match way.folder {
                    true => fs::remove_dir(path).unwrap(),
                    false => fs::remove_file(path).unwrap(),
                };
                // Mounted anew, the drive shows what it holds in another folder.
                fs::rename(&folder, &away).unwrap();
                fs::create_dir(&folder).unwrap();
                shown_again(&stays, way.folder);
                if refused {
                    mode(0o500);
                }
                MOUNT.set(Mount {
                    unwritten: !refused,
                    ..Mount::default()
                });
                let (left, noted) = crate::files::remove_noted(noted);
                MOUNT.set(Mount::default());
                mode(0o700);
                assert_eq!(left, [&*stays], "{what}, {refused}");
                assert_eq!(is_there(&stays), refused, "{what}");
                let noted = if refused {
                    remove(&stays);
                    noted
                } else {
                    let (left, noted) = crate::files::remove_noted(noted);
                    assert_eq!((left, noted.len()), (vec![stays.clone()], 1), "{what}");
                    shown_again(&stays, way.folder);
                    noted
                };
                let (left, noted) = crate::files::remove_noted(noted);
                assert!(
                    left.is_empty() && noted.is_empty(),
                    "{what}, {refused}: {left:?}"
                );
                assert!(!is_there(&stays), "{what}, {refused}");
                fs::remove_dir(&folder).unwrap();
                fs::remove_dir_all(&away).unwrap();
            }
        }
        fs::remove_dir(&root).unwrap();
    }

    /// A drive mounted anew may bear the numbers of the mount that went, on macOS: its folder is
    /// taken for the one to ask all the same, as the other one, still held, answers no more.
    #[cfg(unix)]
    #[test]
    fn a_drive_put_back_under_the_same_numbers_tells_that_what_stayed_is_gone() {
        use std::os::unix::fs::PermissionsExt;
        if !crate::os::modes_refuse("a drive put back under the same numbers") {
            return;
        }
        let root = fs::canonicalize(scratch("same-numbers")).unwrap();
        let (folder, away) = (root.join("drive"), root.join("away"));
        let mode = |path: &Path, mode| {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        };
        SaveOptions::new().make_folders(&folder).unwrap();
        let stays = left_by(SaveOptions::new().stage_beside(), &folder);
        let mut empty = recorded(&stays);
        fs::rename(&folder, &away).unwrap();
        fs::create_dir(&folder).unwrap();
        fs::write(&stays, b"").unwrap();
        empty.made_in = empty
            .made_in
            .numbered_as(&crate::os::Opened::at(&folder).unwrap().as_parent());
        // Asked for a name, the folder of the mount that went fails, and this one keeps its file. A
        // file system may answer for one that still lies there without asking the folder.
        fs::remove_file(away.join(stays.file_name().unwrap())).unwrap();
        mode(&away, 0);
        mode(&folder, 0o500);
        let (left, noted) = crate::files::remove_noted(vec![empty]);
        mode(&folder, 0o700);
        assert_eq!((left, noted.len()), (vec![stays.clone()], 1));
        fs::remove_file(&stays).unwrap();
        let (left, noted) = crate::files::remove_noted(noted);
        mode(&away, 0o700);
        assert!(left.is_empty() && noted.is_empty(), "{left:?}");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A drive put back between two looks of one call: the folder that was at the path before it
    /// never held what stayed, and does not tell later that it is gone.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_folder_that_never_held_what_stayed_does_not_tell_of_it() {
        use std::os::unix::fs::PermissionsExt;
        if !crate::os::modes_refuse("a drive put back between two looks") {
            return;
        }
        let root = fs::canonicalize(scratch("never-held")).unwrap();
        let [folder, away, other] = ["drive", "away", "other"].map(|name| root.join(name));
        SaveOptions::new().make_folders(&folder).unwrap();
        let stays = left_by(SaveOptions::new().stage_beside(), &folder);
        fs::rename(&folder, &away).unwrap();
        fs::create_dir(&folder).unwrap();
        let paths = [folder.clone(), away.clone(), other.clone()];
        let put_back = move || {
            let [folder, away, other] = &paths;
            fs::rename(folder, other).unwrap();
            fs::rename(away, folder).unwrap();
            fs::set_permissions(folder, fs::Permissions::from_mode(0o500)).unwrap();
        };
        let (left, noted) = while_looking(at_look(1, put_back), || {
            crate::files::remove_noted(vec![recorded(&stays)])
        });
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!((left, noted.len()), (vec![stays.clone()], 1));
        fs::rename(&folder, &away).unwrap();
        fs::rename(&other, &folder).unwrap();
        let (left, noted) = crate::files::remove_noted(noted);
        assert_eq!((left, noted.len()), (vec![stays.clone()], 1));
        fs::remove_dir(&folder).unwrap();
        fs::rename(&away, &folder).unwrap();
        let (left, noted) = crate::files::remove_noted(noted);
        assert!(left.is_empty() && noted.is_empty(), "{left:?}");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A drive mounted anew between two looks of one call: nothing is removed there while the
    /// folder that was at the path before it is asked, and the next call removes it.
    #[test]
    fn what_stayed_on_a_drive_mounted_between_two_looks_goes_with_the_next_call() {
        let root = fs::canonicalize(scratch("between-looks")).unwrap();
        let [folder, away, point] = ["drive", "away", "point"].map(|name| root.join(name));
        for way in leaving() {
            let what = way.what;
            SaveOptions::new().make_folders(&folder).unwrap();
            let (stays, record) = way.one_in(&folder);
            // The mount that went still shows it, held as it is; its path, an empty folder.
            fs::rename(&folder, &away).unwrap();
            fs::create_dir(&folder).unwrap();
            let (paths, of_folder) = ([folder.clone(), point.clone(), stays.clone()], way.folder);
            let mounted = move || {
                let [folder, point, anew] = &paths;
                fs::rename(folder, point).unwrap();
                fs::create_dir(folder).unwrap();
                shown_again(anew, of_folder);
            };
            let (left, noted) = while_looking(at_look(1, mounted), || {
                crate::files::remove_noted(vec![record])
            });
            assert_eq!((left, noted.len()), (vec![stays.clone()], 1), "{what}");
            assert!(is_there(&stays), "{what}");
            let (left, noted) = crate::files::remove_noted(noted);
            assert!(left.is_empty() && noted.is_empty(), "{what}: {left:?}");
            assert!(!is_there(&stays), "{what}");
            for emptied in [&folder, &point] {
                fs::remove_dir(emptied).unwrap();
            }
            fs::remove_dir_all(&away).unwrap();
        }
        fs::remove_dir(&root).unwrap();
    }

    /// The folder of a new leftover is not taken for that of an older one by its numbers alone,
    /// which a drive put back may bear on macOS: the older one, still held, answers no more. Nor is
    /// that taken for a folder without the leftover, as one that went meanwhile lies in none.
    #[cfg(unix)]
    #[test]
    fn a_new_leftover_is_not_recorded_with_a_folder_that_never_held_it() {
        use std::os::unix::fs::PermissionsExt;
        if !crate::os::modes_refuse("a leftover beside one of a mount that went") {
            return;
        }
        let root = fs::canonicalize(scratch("noted-beside")).unwrap();
        let (folder, away) = (root.join("drive"), root.join("away"));
        let options = SaveOptions::new().stage_beside();
        SaveOptions::new().make_folders(&folder).unwrap();
        let mut old = recorded(&left_by(options, &folder));
        fs::rename(&folder, &away).unwrap();
        SaveOptions::new().make_folders(&folder).unwrap();
        old.made_in = old
            .made_in
            .numbered_as(&crate::os::Opened::at(&folder).unwrap().as_parent());
        let went = old.path.clone();
        fs::remove_file(away.join(went.file_name().unwrap())).unwrap();
        fs::set_permissions(&away, fs::Permissions::from_mode(0o0)).unwrap();
        crate::files::with_empty(|noted| noted.push(old));
        let stays = left_by(options, &folder);
        let while_there = recorded(&stays);
        fs::remove_file(&stays).unwrap();
        let made_in = while_there.made_in.clone();
        crate::files::note_empty(stays.clone(), false, made_in);
        let once_gone = recorded(&stays);
        let (left, noted) = crate::files::remove_noted(vec![while_there, once_gone]);
        drop(recorded(&went));
        fs::set_permissions(&away, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(left.is_empty() && noted.is_empty(), "{left:?}");
        fs::remove_dir_all(&root).unwrap();
    }

    /// A file at the path of its folder says no more of what stayed than nothing there does: the
    /// folder tells whether it is gone.
    #[cfg(unix)]
    #[test]
    fn a_file_at_the_path_of_its_folder_does_not_keep_what_is_gone_recorded() {
        let root = fs::canonicalize(scratch("file-there")).unwrap();
        let (folder, away) = (root.join("drive"), root.join("away"));
        SaveOptions::new().make_folders(&folder).unwrap();
        let stays = left_by(SaveOptions::new().stage_beside(), &folder);
        fs::rename(&folder, &away).unwrap();
        fs::write(&folder, b"theirs").unwrap();
        let (left, noted) = crate::files::remove_noted(vec![recorded(&stays)]);
        assert_eq!(left, [&*stays]);
        fs::remove_file(away.join(stays.file_name().unwrap())).unwrap();
        let (left, noted) = crate::files::remove_noted(noted);
        assert!(left.is_empty() && noted.is_empty(), "{left:?}");
        assert_eq!(fs::read(&folder).unwrap(), b"theirs");
        fs::remove_dir_all(&root).unwrap();
    }

    /// What stayed in two folders, one after the other at the same path as two drives come, is told
    /// for each by its own: the record of the second takes nothing over from that of the first.
    #[test]
    fn what_stayed_in_two_folders_at_one_path_is_told_for_each() {
        let root = fs::canonicalize(scratch("two-drives")).unwrap();
        let folder = root.join("drive");
        let mut stay = Vec::new();
        for away in ["first", "second"] {
            SaveOptions::new().make_folders(&folder).unwrap();
            stay.push((left_by(SaveOptions::new(), &folder), root.join(away)));
            fs::rename(&folder, root.join(away)).unwrap();
        }
        // Both records stood side by side until here.
        for (stays, away) in stay {
            let (left, again) = crate::files::remove_noted(vec![recorded(&stays)]);
            assert_eq!(left, [&*stays], "{away:?}");
            fs::rename(&away, &folder).unwrap();
            let (left, again) = crate::files::remove_noted(again);
            assert!(left.is_empty() && again.is_empty(), "{away:?}: {left:?}");
            fs::remove_dir(&folder).unwrap();
        }
        fs::remove_dir(&root).unwrap();
    }

    /// The folder that empty files and folders stayed in is held open once, however many they are,
    /// and until the last of them went.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_folder_of_what_stayed_is_held_once_and_until_the_last_went() {
        let root = fs::canonicalize(scratch("held-once")).unwrap();
        let folder = root.join("drive");
        SaveOptions::new().make_folders(&folder).unwrap();
        let held = || open_now().iter().filter(|held| **held == folder).count();
        let (plain, mut stay) = (SaveOptions::new(), Vec::new());
        for options in [plain, plain.stage_beside(), plain, plain.stage_beside()] {
            assert_eq!(held(), usize::from(!stay.is_empty()));
            stay.push(left_by(options, &folder));
        }
        for stays in stay {
            assert_eq!(held(), 1);
            goes_later(&stays);
        }
        assert_eq!(held(), 0);
        fs::remove_dir(&folder).unwrap();
        fs::remove_dir(&root).unwrap();
    }

    /// What saves staged there and could not remove has a list of its own, so a folder with some of
    /// both is held twice, as docs/API.md says: however many there are, and after each cleanup that
    /// removes none, until the last of each went.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_folder_with_empty_and_staged_leftovers_is_held_twice() {
        use std::os::unix::fs::PermissionsExt;
        if !crate::os::modes_refuse("staged files that cannot be removed beside empty ones") {
            return;
        }
        let folder = fs::canonicalize(scratch("held-twice")).unwrap();
        let mode = |mode| fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
        let held = || open_now().iter().filter(|held| **held == folder).count();
        let options = SaveOptions::new().stage_beside();
        let mut stay = Vec::from_iter((0..2).map(|_| left_by(options, &folder)));
        assert_eq!(held(), 1);
        for _ in 0..2 {
            let failed = options.publish_file(&folder.join("saved"), |_| {
                mode(0o500);
                Err::<(), _>(io::Error::other("the writer fails"))
            });
            mode(0o700);
            stay.push(staying(failed));
            assert_eq!(held(), 2);
        }
        stay.sort();
        mode(0o500);
        for _ in 0..3 {
            let mut left = crate::files::remove_left_in(&folder);
            left.sort();
            assert_eq!((left, held()), (stay.clone(), 2));
        }
        mode(0o700);
        assert!(crate::files::remove_left_in(&folder).is_empty());
        assert_eq!(held(), 0);
        fs::remove_dir(&folder).unwrap();
    }

    /// So it is where every removal went through and the drive confirmed none of them, which no
    /// look at the folder tells later: each is named until it is found again and removed.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_folder_whose_removals_are_not_confirmed_is_held_once() {
        let folder = fs::canonicalize(scratch("unconfirmed")).unwrap();
        let noted = Vec::from_iter((0..4).map(|_| recorded(&unconfirmed(&folder))));
        assert!(noted.iter().all(|empty| !is_there(&empty.path)));
        // Each was recorded beside none here, so that one more is noted beside all of them.
        for empty in noted {
            crate::files::note_empty(empty.path, empty.folder, empty.made_in);
        }
        let last = unconfirmed(&folder);
        let held = || open_now().iter().filter(|held| **held == folder).count();
        assert_eq!(held(), 1);
        let within = |empty: &mut crate::files::Empty| empty.path.starts_with(&folder);
        let noted: Vec<_> =
            crate::files::with_empty(|noted| noted.extract_if(.., within).collect());
        assert!(noted.len() == 5 && noted.iter().any(|empty| empty.path == last));
        let (left, noted) = crate::files::remove_noted(noted);
        assert_eq!((left.len(), noted.len(), held()), (5, 5, 1));
        for path in left {
            shown_again(&path, false);
        }
        let (left, noted) = crate::files::remove_noted(noted);
        assert!(left.is_empty() && noted.is_empty(), "{left:?}");
        assert_eq!(held(), 0);
        fs::remove_dir(&folder).unwrap();
    }

    /// A save, also one that leaves something, waits for no cleanup that waits for its drive, and
    /// what it leaves meanwhile is there for the next one.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_save_does_not_wait_for_a_cleanup_whose_drive_takes_its_time() {
        crate::os::alone(module_path!(), "a_save_while_a_cleanup_waits");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "run in a process of its own by the check above"]
    fn a_save_while_a_cleanup_waits() {
        use std::sync::mpsc::channel;
        use std::time::Duration;
        if !crate::os::is_alone() {
            return;
        }
        let root = fs::canonicalize(scratch("beside-a-cleanup")).unwrap();
        let (slow, other) = (root.join("slow"), root.join("other"));
        for folder in [&slow, &other] {
            SaveOptions::new().make_folders(folder).unwrap();
        }
        let failed = crate::publish_new_file(&slow.join("saved"), |_| {
            let private = fs::read_dir(&slow).unwrap().next().unwrap()?;
            fs::write(private.path().join("theirs"), b"theirs")?;
            Err(writer_fails())
        });
        let staged = staying(failed);
        let empty = left_by(SaveOptions::new().stage_beside(), &slow);
        let (waits, waiting) = channel();
        let (go, goes) = channel::<()>();
        let cleanup = std::thread::spawn(move || {
            let turns = std::cell::Cell::new(2);
            crate::os::BEFORE_FLUSH.set(Some(Box::new(move |_| {
                if turns.get() > 0 {
                    turns.set(turns.get() - 1);
                    waits.send(()).unwrap();
                    goes.recv_timeout(2 * crate::patience::COMING).unwrap();
                }
            })));
            crate::remove_left()
        });
        let long = crate::patience::COMING;
        // Once for each of the two, which are kept on lists of their own: what comes in the first
        // turn is on the second list by the time that is tried.
        let mut left = Vec::new();
        let (second, answer) = channel();
        for turn in ["staged", "empty"] {
            waiting.recv_timeout(long).unwrap();
            let (told, tells) = channel();
            let (into, again) = (other.clone(), empty.clone());
            std::thread::spawn(move || {
                let saved = crate::publish_new_file(&into.join(turn), |_| Ok(()));
                let left = left_by(SaveOptions::new().stage_beside(), &into);
                // One may even bear the path of another that is tried right now.
                let made_in = crate::os::Parent::at(again.parent().unwrap()).unwrap();
                let _ = told.send((saved, left, crate::files::note_empty(again, false, made_in)));
            });
            let (saved, stays, _) = tells.recv_timeout(long).expect("waits for the cleanup");
            saved.unwrap();
            left.push(stays);
            if turn == "staged" {
                // Another cleanup does wait, and tells then what is left.
                let (tells, told) = (second.clone(), &answer);
                std::thread::spawn(move || tells.send(crate::remove_left()));
                assert!(told.recv_timeout(Duration::from_millis(300)).is_err());
            }
            go.send(()).unwrap();
        }
        assert_eq!(cleanup.join().unwrap(), std::slice::from_ref(&staged));
        assert_eq!(
            answer.recv_timeout(long).unwrap(),
            std::slice::from_ref(&staged)
        );
        let paths = || {
            crate::files::with_empty(|noted| {
                noted.iter().map(|one| one.path.clone()).collect::<Vec<_>>()
            })
        };
        // What came after the first of them had begun was kept for the other.
        assert!(!is_there(&left[0]) && !is_there(&left[1]));
        assert_eq!(paths(), Vec::<PathBuf>::new());
        fs::remove_file(staged.join("theirs")).unwrap();
        assert_eq!(crate::remove_left(), Vec::<PathBuf>::new());
        assert_eq!(paths(), Vec::<PathBuf>::new());
        assert_eq!(names_in(&slow), Vec::<String>::new());
        assert_eq!(names_in(&other), ["empty", "staged"]);
        fs::remove_dir_all(&root).unwrap();
    }

    /// What a drive did not confirm is named by a cleanup too where something else stayed in the
    /// same folder before it, whose record it shares: that one goes, and the drive takes it.
    #[cfg(unix)]
    #[test]
    fn what_is_not_confirmed_is_named_beside_what_stayed_before_it() {
        let folder = fs::canonicalize(scratch("unconfirmed-beside")).unwrap();
        let before = left_by(SaveOptions::new(), &folder);
        let refused = unconfirmed(&folder);
        for _ in 0..2 {
            assert_eq!(
                crate::files::remove_left_in(&folder),
                std::slice::from_ref(&refused)
            );
        }
        assert!(!is_there(before));
        shown_again(&refused, false);
        assert_eq!(crate::files::remove_left_in(&folder), Vec::<PathBuf>::new());
        fs::remove_dir(&folder).unwrap();
    }

    /// A folder can list no names while the system refuses a lookup in it. After a failed flush,
    /// neither that listing nor a later successful lookup of an absent name confirms the removal.
    #[cfg(unix)]
    #[test]
    fn a_failed_lookup_keeps_the_unconfirmed_copy_on_the_list() {
        use crate::os::REFUSES_AFTER;
        use std::os::unix::fs::PermissionsExt;
        if !crate::os::modes_refuse("a copy whose name cannot be looked up") {
            return;
        }
        let folder = fs::canonicalize(scratch("unconfirmed-lookup")).unwrap();
        let target = folder.join("saved");
        for directory in [false, true] {
            let fail = || {
                REFUSES_AFTER.set(Some(0));
                Err::<(), _>(io::Error::from(io::ErrorKind::StorageFull))
            };
            let result = if directory {
                crate::publish_new_folder(&target, |_| fail())
            } else {
                crate::publish_new_file(&target, |_| fail())
            };
            assert_eq!(REFUSES_AFTER.take(), None);
            let Err(PublishError::LeftCopy { staging, .. }) = result else {
                panic!("{result:?}");
            };
            let alone = std::slice::from_ref(&staging);
            assert_eq!(crate::files::remove_left_in(&folder), alone);
            let mode = |bits| {
                fs::set_permissions(&staging, fs::Permissions::from_mode(bits)).unwrap();
            };
            mode(0o400);
            let lookup = fs::symlink_metadata(staging.join("saved")).unwrap_err();
            assert_eq!(lookup.kind(), io::ErrorKind::PermissionDenied);
            assert!(fs::read_dir(&staging).unwrap().next().is_none());
            assert_eq!(crate::files::remove_left_in(&folder), alone);
            mode(0o700);
            assert_eq!(crate::files::remove_left_in(&folder), alone);
            assert_eq!(crate::files::noted_in(&folder).len(), 1);
            fs::remove_dir(staging).unwrap();
        }
        fs::remove_dir(folder).unwrap();
    }

    /// A drive tells once that it did not take a removal: whichever flush of a call it refuses, and
    /// it refuses none after that, what the call said may stay is named by every later cleanup too,
    /// though a look finds nothing, and goes once it was found again. Each call asks for as many
    /// flushes as there are folders it took something from, and one for a file's own.
    #[cfg(unix)]
    #[test]
    fn what_a_drive_did_not_confirm_is_named_until_it_was_found_again() {
        use crate::os::{MOUNT, Mount, Put, REFUSES_AFTER};
        let folder = fs::canonicalize(scratch("told-once")).unwrap();
        let options = SaveOptions::new();
        let tried = |options: SaveOptions| options.try_folder(&folder).map(drop);
        let failing = |_: &mut File| Err(io::ErrorKind::StorageFull.into());
        let renamed = Mount {
            plain_renames: true,
            ..Mount::default()
        };
        let stuck = Mount {
            stuck: true,
            ..renamed
        };
        let removed = Mount {
            put: Some(Put::Nothing),
            ..Mount::default()
        };
        type Call<'a> = (
            &'a str,
            Mount,
            usize,
            &'a dyn Fn() -> Result<(), PublishError>,
        );
        let calls: [Call; 8] = [
            ("a trial", Mount::default(), 2, &|| tried(options)),
            ("a trial beside", Mount::default(), 2, &|| {
                tried(options.stage_beside())
            }),
            ("a trial over a reservation", renamed, 2, &|| {
                tried(options.reserve_name())
            }),
            ("a trial that is not named", stuck, 4, &|| {
                tried(options.reserve_name())
            }),
            ("a trial whose folder goes", removed, 1, &|| tried(options)),
            ("a file's writer that fails", Mount::default(), 2, &|| {
                options
                    .publish_file(&folder.join("saved"), failing)
                    .map(drop)
            }),
            ("a folder's writer that fails", Mount::default(), 2, &|| {
                let failing = |_: &StagedFolder| Err::<(), _>(io::ErrorKind::StorageFull.into());
                options
                    .publish_folder(&folder.join("saved"), failing)
                    .map(drop)
            }),
            ("a folder to stage that goes", removed, 1, &|| {
                let beside = options.stage_beside();
                beside
                    .publish_folder(&folder.join("saved"), |_| Ok(()))
                    .map(drop)
            }),
        ];
        for (what, mount, flushes, call) in calls {
            for after in 0.. {
                MOUNT.set(mount);
                REFUSES_AFTER.set(Some(after));
                let answer = call();
                let asked_less = REFUSES_AFTER.take().is_some();
                MOUNT.set(Mount::default());
                if asked_less {
                    assert_eq!(
                        (after, crate::files::remove_left_in(&folder).len()),
                        (flushes, 0),
                        "{what}"
                    );
                    break;
                }
                let named = crate::files::remove_left_in(&folder);
                // Each path that the answer names, and no other.
                let mut told = answer.as_ref().err().map_or(Vec::new(), all_told);
                told.sort();
                let mut sorted = named.clone();
                sorted.sort();
                assert_eq!(sorted, told, "{what}, {after}: {answer:?}");
                assert_eq!(
                    crate::files::remove_left_in(&folder),
                    named,
                    "{what}, {after}, once more"
                );
                // A private folder whose copy went is empty, and goes with its record here: no
                // other file at the copy's name is the one that was staged.
                for left in crate::files::noted_in(&folder) {
                    if is_there(left.path()) {
                        fs::remove_dir(left.path()).unwrap();
                    }
                }
                // The drive shows an empty file or folder again.
                let again = crate::files::with_empty(|noted| {
                    let within = noted
                        .iter()
                        .filter(|empty| empty.path.parent() == Some(&*folder));
                    Vec::from_iter(within.map(|empty| (empty.path.clone(), empty.folder)))
                });
                for (path, of_folder) in again {
                    shown_again(&path, of_folder);
                }
                assert_eq!(
                    crate::files::remove_left_in(&folder),
                    Vec::<PathBuf>::new(),
                    "{what}, {after}"
                );
                assert!(
                    !names_in(&folder)
                        .iter()
                        .any(|name| name.starts_with(".staging"))
                );
                let _ = fs::remove_file(folder.join("saved"));
            }
        }
        fs::remove_dir(&folder).unwrap();
    }

    /// Every path that `error` says something may stay at.
    #[cfg(unix)]
    fn all_told(error: &PublishError) -> Vec<PathBuf> {
        let (path, cause) = match error {
            PublishError::LeftCopy { staging, cause } => (staging, cause),
            PublishError::LeftReservation { reserved, cause } => (reserved, cause),
            _ => return Vec::new(),
        };
        let mut told = all_told(cause);
        told.push(path.clone());
        told
    }

    /// The empty file of a trial in `folder` whose removal its drive did not confirm.
    #[cfg(unix)]
    fn unconfirmed(folder: &Path) -> PathBuf {
        use crate::os::{MOUNT, Mount};
        let goes = |_: &Path, now| {
            if now == Before::Removal {
                MOUNT.set(Mount {
                    unwritten: true,
                    ..Mount::default()
                });
            }
        };
        let tried = while_it(goes, || SaveOptions::new().try_folder(folder));
        MOUNT.set(Mount::default());
        staying(tried)
    }

    /// So it is where one of two was left there before the drive was put back and the other one
    /// after it, whichever a call comes to first.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_folder_is_held_once_whichever_of_two_leftovers_comes_first() {
        use std::os::unix::fs::PermissionsExt;
        if !crate::os::modes_refuse("removals refused beside one another") {
            return;
        }
        let root = fs::canonicalize(scratch("held-by-two")).unwrap();
        let options = SaveOptions::new().stage_beside();
        for turned in [false, true] {
            let (folder, away) = (root.join("drive"), root.join("away"));
            SaveOptions::new().make_folders(&folder).unwrap();
            let before = recorded(&left_by(options, &folder));
            fs::rename(&folder, &away).unwrap();
            SaveOptions::new().make_folders(&folder).unwrap();
            fs::write(&before.path, b"").unwrap();
            let mut noted = vec![before, recorded(&left_by(options, &folder))];
            if turned {
                noted.reverse();
            }
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
            let (_, noted) = crate::files::remove_noted(noted);
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
            let held = open_now().iter().filter(|held| **held == folder).count();
            assert_eq!((noted.len(), held), (2, 1), "{turned}");
            drop(noted);
            fs::remove_dir_all(&folder).unwrap();
            fs::remove_dir_all(&away).unwrap();
        }
        fs::remove_dir(&root).unwrap();
    }

    /// The folder of a drive mounted anew is held once too, by however many were found in it and
    /// could not be removed, and that of the mount that went no more.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_folder_of_a_drive_put_back_is_held_once() {
        use std::os::unix::fs::PermissionsExt;
        if !crate::os::modes_refuse("removals refused on the drive put back") {
            return;
        }
        let root = fs::canonicalize(scratch("held-anew")).unwrap();
        let (folder, away) = (root.join("drive"), root.join("away"));
        SaveOptions::new().make_folders(&folder).unwrap();
        let options = SaveOptions::new().stage_beside();
        let noted = Vec::from_iter((0..4).map(|_| recorded(&left_by(options, &folder))));
        fs::rename(&folder, &away).unwrap();
        fs::create_dir(&folder).unwrap();
        for empty in &noted {
            fs::write(&empty.path, b"").unwrap();
        }
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
        let (_, noted) = crate::files::remove_noted(noted);
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(noted.len(), 4);
        let held = |of: &Path| open_now().iter().filter(|held| **held == of).count();
        assert_eq!((held(&folder), held(&away)), (1, 0));
        let (left, noted) = crate::files::remove_noted(noted);
        assert!(left.is_empty() && noted.is_empty(), "{left:?}");
        assert_eq!(held(&folder), 0);
        fs::remove_dir_all(&root).unwrap();
    }

    /// Where the drive goes before a trial save's empty file is removed, whatever lies at its path
    /// then, the trial says that the file stays, and a later cleanup removes it.
    #[cfg(unix)]
    #[test]
    fn a_trial_whose_drive_goes_before_its_file_is_removed_says_that_it_stays() {
        let root = fs::canonicalize(scratch("trial-goes")).unwrap();
        let (folder, away) = (root.join("drive"), root.join("away"));
        for replaced in [false, true] {
            SaveOptions::new().make_folders(&folder).unwrap();
            let went = [folder.clone(), away.clone()];
            let goes = move |_: &Path, now| {
                if now == Before::Removal {
                    taken_away(&went[0], &went[1], replaced.then_some(&went[0]));
                }
            };
            let stays = staying(while_it(goes, || SaveOptions::new().try_folder(&folder)));
            brought_back(&folder, &away, replaced.then_some(&folder));
            goes_later(&stays);
            fs::remove_dir(&folder).unwrap();
        }
        fs::remove_dir(&root).unwrap();
    }

    /// What a save makes to stage something in or beside the name, refuses and cannot remove again
    /// is told by its path, and a later cleanup removes it.
    #[test]
    fn what_a_save_made_and_refused_is_told_where_it_stays() {
        // By its real path, as macOS reaches the temporary folder through a link.
        let folder = fs::canonicalize(scratch("made-and-refused")).unwrap();
        let inside = folder.join("inside");
        let plain = SaveOptions::new();
        // This user's alone, as staging beside the name asks for.
        plain.make_folders(&inside).unwrap();
        for options in [plain, plain.stage_beside()] {
            crate::os::refuse_what_is_made(true);
            let saves = save_both(options, &inside);
            crate::os::refuse_what_is_made(false);
            for saved in saves {
                let failed = saved.unwrap_err();
                let PublishError::LeftCopy { staging, cause } = &failed else {
                    panic!("{failed:?}");
                };
                assert!(
                    matches!(&**cause, PublishError::Io(error)
                        if error.kind() == io::ErrorKind::PermissionDenied),
                    "{failed:?}"
                );
                let stays = staging.starts_with(&inside) && is_there(staging);
                assert!(stays, "{failed}");
                goes_later(staging);
            }
            assert_eq!(entries(&inside), 0);
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// The empty file or folder that takes the name of a save, where it is refused and cannot be
    /// removed again, is told as what holds the name; the staged copy goes.
    #[cfg(unix)]
    #[test]
    fn a_reservation_made_and_refused_is_told_where_it_stays() {
        use crate::os::{MOUNT, Mount};
        let folder = scratch("reservation-stays");
        let path = folder.join("saved");
        let options = SaveOptions::new().reserve_name();
        for of_folder in [false, true] {
            // Once the writer is called, everything is staged and only the name is to be taken.
            let refuse = || {
                MOUNT.set(Mount {
                    plain_renames: true,
                    without_modes: true,
                    refused_stays: true,
                    ..Mount::default()
                });
                Ok(())
            };
            let saved = if of_folder {
                options.publish_folder(&path, |_| refuse()).map(drop)
            } else {
                options.publish_file(&path, |_| refuse()).map(drop)
            };
            MOUNT.set(Mount::default());
            let failed = saved.unwrap_err();
            let PublishError::LeftReservation { reserved, cause } = &failed else {
                panic!("{failed:?}");
            };
            assert_eq!(reserved, &path);
            assert!(
                matches!(&**cause, PublishError::Io(error)
                    if error.kind() == io::ErrorKind::PermissionDenied),
                "{failed:?}"
            );
            assert_eq!(names_in(&folder), ["saved"]);
            assert_eq!(path.is_dir(), of_folder);
            fs::remove_file(&path)
                .or_else(|_| fs::remove_dir(&path))
                .unwrap();
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// The empty file that shows what the volume keeps is refused where it gets the number of a
    /// closed standard stream and no other is left; where it cannot be removed then, the calls
    /// that make it tell its path.
    #[cfg(unix)]
    #[test]
    fn a_volume_trial_that_no_descriptor_is_left_for_is_told_where_it_stays() {
        crate::os::alone(module_path!(), "a_volume_trial_with_no_descriptor_left");
    }

    #[cfg(unix)]
    #[ignore = "run in a process of its own by the check above"]
    #[test]
    fn a_volume_trial_with_no_descriptor_left() {
        use crate::os::{MOUNT, Mount};
        if !crate::os::is_alone() {
            return;
        }
        let folder = fs::canonicalize(scratch("no-descriptor")).unwrap();
        let options = SaveOptions::new().allow_open_volume();
        let calls: [&dyn Fn() -> io::Result<()>; 2] = [
            &|| options.make_folders(&folder.join("made")).map(drop),
            &|| options.reserve_file(&folder.join("reserved")).map(drop),
        ];
        for call in calls {
            for refused_stays in [false, true] {
                MOUNT.set(Mount {
                    refused_stays,
                    ..Mount::default()
                });
                let made = crate::os::with_one_descriptor_left(call);
                MOUNT.set(Mount::default());
                let failed = made.unwrap_err();
                if refused_stays {
                    what_is_told_goes_later(&folder, &failed.to_string());
                } else {
                    assert_eq!(failed.raw_os_error(), Some(libc::EMFILE), "{failed}");
                }
                assert_eq!(entries(&folder), 0);
            }
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Where another program makes the folder just as the empty file that shows what the volume
    /// keeps cannot be removed, the call still tells of that file: the folder is there, and so is
    /// something of the call's. Told once it is gone, the call takes the folder as it is.
    #[cfg(unix)]
    #[test]
    fn a_volume_trial_that_stays_is_told_where_the_folder_is_made_meanwhile() {
        use crate::os::{MOUNT, Mount};
        // By its real path, as macOS reaches the temporary folder through a link.
        let folder = fs::canonicalize(scratch("trial-meanwhile")).unwrap();
        let first = folder.join("first");
        let second = first.join("second");
        let options = SaveOptions::new().allow_open_volume();
        // A name taken is no reason to pass this error over either.
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::NotFound,
            io::ErrorKind::AlreadyExists,
        ] {
            for theirs in [&first, &second] {
                let name = theirs.clone();
                let made = made_while(options, &second, move |folder, now| {
                    let here = folder == name && now == Before::Trial;
                    if here {
                        fs::create_dir(folder).unwrap();
                    }
                    MOUNT.set(Mount {
                        trial_stays: here.then_some(kind),
                        ..Mount::default()
                    });
                });
                MOUNT.set(Mount::default());
                let case = format!("{} {kind:?}", theirs.display());
                let refused = made.expect_err(&case);
                assert_eq!(refused.kind(), kind, "{case}");
                what_is_told_goes_later(theirs.parent().unwrap(), &refused.to_string());
                assert!(theirs.is_dir(), "{case}");
                assert_eq!(is_there(&second), *theirs == second, "{case}");
                let missing = usize::from(*theirs == first);
                assert_eq!(options.make_folders(&second).unwrap().len(), missing);
                fs::remove_dir_all(&first).unwrap();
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
                what_is_told_goes_later(within, &said);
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
        let after_trial = |path, saved| {
            after_trial(
                path,
                crate::os::Opened::at(&folder).unwrap().as_parent(),
                saved,
            )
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
        assert!(!is_there(&path));
        fs::write(&path, b"").unwrap();
        let reserved = after_trial(path.clone(), Err(reservation()));
        assert!(matches!(reserved, Err(PublishError::Io(_))), "{reserved:?}");
        assert!(!is_there(&path));
        fs::write(&path, b"").unwrap();
        let copied = after_trial(path.clone(), Err(both()));
        assert!(
            matches!(&copied, Err(PublishError::LeftCopy { cause, .. })
                if matches!(**cause, PublishError::Io(_))),
            "{copied:?}"
        );
        assert!(!is_there(&path));
        // A name that a failed look took for another's: what is empty goes, all else stays.
        for error in [PublishError::Taken, PublishError::Replaced] {
            for (found, stays) in [(&b""[..], false), (b"theirs", true)] {
                fs::write(&path, found).unwrap();
                let answer = after_trial(path.clone(), Err(error(path.clone()))).unwrap_err();
                assert_eq!(answer.to_string(), error(path.clone()).to_string());
                assert_eq!(is_there(&path), stays);
            }
        }
        // A save that never had the name looks at nothing there.
        fs::write(&path, b"").unwrap();
        assert!(after_trial(path.clone(), Err(*io())).is_err());
        assert!(is_there(&path));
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
                goes_later(&path);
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
            let moves_none = crate::saves::moves_no_name_between_folders;
            for refused in save_both(SaveOptions::new(), inside) {
                assert!(refused.as_ref().is_err_and(moves_none), "{refused:?}");
            }
            let refused = SaveOptions::new().try_folder(inside);
            assert!(refused.as_ref().is_err_and(moves_none), "{refused:?}");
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
