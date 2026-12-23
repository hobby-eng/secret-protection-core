//! [`SaveOptions`]: a save where [`publish_new_file`](super::publish_new_file) would refuse, on
//! what its caller allows, and what a program makes or tries before it saves.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use super::{PublishError, ReservedFile, StagedFolder, save_file, save_folder, staged_name};
use crate::os::{Allowed, Place};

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
    /// ignores owners. Whether the volume is one is seen on an empty file made there and removed,
    /// on Windows by what the volume says of itself: on a volume that does keep rights everything
    /// stays as without this option. [`Saved::is_private`] answers which it was.
    pub const fn allow_open_volume(mut self) -> Self {
        self.0.open_volume = true;
        self
    }

    /// Allows a save where the file system has neither hard links nor a rename that refuses a
    /// taken name, as some FUSE file systems and FAT on macOS: an empty file, or folder, takes the
    /// name first, which a taken one refuses, and what was staged is renamed over it only while the
    /// name still leads to it. A file that another program puts at the name in the moment between
    /// that look and the rename is replaced, and one it puts there as a failed rename's empty file
    /// is removed goes with it; for a folder, only an empty one could. Windows always refuses a
    /// taken name, and needs no such step.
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
    /// `AlreadyExists` where something is there. Of these options
    /// [`SaveOptions::allow_open_volume`] alone matters here.
    pub fn reserve_file(self, path: &Path) -> io::Result<ReservedFile> {
        ReservedFile::make(path, self.0)
    }

    /// Makes the folder `path` with every missing folder above it, each new one private as
    /// [`crate::new_private_folder`] makes one, and gives those it made, the outermost first. A
    /// folder that is there is taken as it is, whoever may open it. On an error those it made are
    /// removed again, where they are still empty.
    pub fn make_folders(self, path: &Path) -> io::Result<Vec<PathBuf>> {
        let missing: Vec<&Path> = path
            .ancestors()
            .take_while(|folder| !folder.as_os_str().is_empty() && !folder.is_dir())
            .collect();
        let mut made: Vec<PathBuf> = Vec::new();
        for folder in missing.into_iter().rev() {
            match self.make_folder(folder) {
                Ok(()) => made.push(folder.to_owned()),
                // Made meanwhile by someone else, or a path that goes back up (`..`).
                Err(_) if folder.is_dir() => {}
                Err(error) => {
                    for folder in made.iter().rev() {
                        let _ = fs::remove_dir(folder);
                    }
                    return Err(error);
                }
            }
        }
        Ok(made)
    }

    fn make_folder(self, path: &Path) -> io::Result<()> {
        // Nothing is staged, so nothing lies beside the name.
        let allowed = Allowed {
            open_volume: self.0.open_volume,
            ..Allowed::default()
        };
        let (place, name) = Place::of(path, allowed)?;
        place.make_folder(&name)
    }

    /// Whether this program may save a file in `folder` as things are now, its own isolation
    /// counted: it saves an empty one there, under a name of its own (`.staging-` and 16 digits),
    /// and removes it again, as no look at the permissions tells what a sandbox, a mount or the
    /// file system refuses. The answer is what a save there would give; `LeftCopy` where the empty
    /// file could not be removed. It is removed too where the save failed after it gave the name,
    /// or a look at the name failed. What stays, the empty file and what it was staged with,
    /// [`crate::remove_left`] tries again.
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
            // Whole, so that a later change of directory has no say.
            let staging = std::path::absolute(&path).unwrap_or(path);
            super::TRIED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(staging.clone());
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
/// the one it had taken the name with, also where a look at the name failed and it was taken for
/// another's.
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
    use std::io::Write;

    fn scratch(name: &str) -> PathBuf {
        crate::fixture_root(&format!("options-{name}"))
    }

    fn entries(folder: &Path) -> usize {
        fs::read_dir(folder).unwrap().count()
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
            Err(io::Error::other("the disk is full"))
        });
        assert!(matches!(failed, Err(PublishError::Io(_))), "{failed:?}");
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
                matches!(
                    failed,
                    Err(PublishError::Io(error)) if error.kind() == io::ErrorKind::Unsupported
                ),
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
            taken_over: true,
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
                "{} was saved, and a leftover of the save stays at {}",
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
        // Root may change a folder whatever its mode, so there the refusal cannot be made.
        #[cfg(unix)]
        if std::os::unix::fs::MetadataExt::uid(&fs::metadata(&folder).unwrap()) != 0 {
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

    /// Staging beside the name is for a folder only this user may change: elsewhere the save is
    /// refused before anything is made. A folder is made there all the same, as nothing is staged
    /// for it, and takes such a save itself.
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
            assert!(options.try_folder(&folder).is_err());
            let made = folder.join("cards");
            assert_eq!(options.make_folders(&made).unwrap(), vec![made.clone()]);
            assert!(options.try_folder(&made).unwrap().is_private());
            fs::remove_dir(&made).unwrap();
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Beneath a Landlock rule of ABI 1, which refuses every move between folders, a save staged
    /// beside its name goes through, where a plain one is refused.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_save_staged_beside_its_name_works_under_landlock_abi_1() {
        use landlock::{
            ABI, Access, AccessFs, PathBeneath, Ruleset, RulesetAttr, RulesetCreatedAttr,
            RulesetStatus,
        };
        let folder = scratch("landlock-v1");
        let inside = folder.clone();
        let saved = std::thread::spawn(move || {
            let rights = AccessFs::from_all(ABI::V1);
            let held = File::open(&inside).unwrap();
            let status = Ruleset::default()
                .handle_access(rights)
                .and_then(Ruleset::create)
                .and_then(|ruleset| ruleset.add_rule(PathBeneath::new(&held, rights)))
                .and_then(|ruleset| ruleset.restrict_self())
                .unwrap();
            (status.ruleset != RulesetStatus::NotEnforced).then(|| {
                assert!(
                    save_both(SaveOptions::new(), &inside)
                        .iter()
                        .all(Result::is_err)
                );
                assert!(SaveOptions::new().try_folder(&inside).is_err());
                let beside = SaveOptions::new().stage_beside().try_folder(&inside);
                assert!(beside.unwrap().is_private());
                save_both(SaveOptions::new().stage_beside(), &inside)
            })
        })
        .join()
        .unwrap();
        if let Some(saved) = saved {
            for saved in saved {
                assert!(saved.unwrap().is_private());
            }
            saved_whole(&folder);
        }
        fs::remove_dir_all(&folder).unwrap();
    }
}
