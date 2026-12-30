//! What a save answers where more than one thing goes wrong while its writer runs: the first of
//! them in the order in which the save looks for them, and nothing of what was written stays. In a
//! process of its own, as a stop signal recorded ends every save of the process.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use secret_protection_core::{
    PublishError, SaveOptions, StagedFolder, WritableFolder, forget_cancel, publish_new_file,
    publish_new_folder, record_cancel,
};

use super::saves::{NO_NAMES, is_the_writers, names_in, writer_fails};

const PUBLIC: &[u8] = b"public words";

/// What comes over a save while its writer runs, in the order in which the save looks for it.
#[derive(Clone, Copy, Debug)]
struct Meanwhile {
    /// The writer fails, after everything else came.
    fails: bool,
    /// A stop signal is recorded.
    stopped: bool,
    /// What is filled is moved away from its path.
    moved: bool,
}

impl Meanwhile {
    /// Each set of them, none and all included. On Windows what is filled is held at its path.
    fn each() -> impl Iterator<Item = Self> {
        (0..8_u8)
            .map(|set| Self {
                fails: set & 1 != 0,
                stopped: set & 2 != 0,
                moved: set & 4 != 0,
            })
            .filter(|meanwhile| cfg!(unix) || !meanwhile.moved)
    }

    /// Brings them over what lies at `path`, `away` from which it is moved, as the writer's last
    /// step.
    fn come(self, path: &Path, away: &Path) -> io::Result<()> {
        if self.moved {
            fs::rename(path, away)?;
        }
        if self.stopped {
            record_cancel();
        }
        if self.fails {
            return Err(writer_fails());
        }
        Ok(())
    }

    /// Whether `answer` names the first of them, or with none of them says that it is saved.
    fn is_told<T>(self, answer: &Result<T, PublishError>) -> bool {
        match answer {
            Ok(_) => !(self.fails || self.stopped || self.moved),
            Err(error) if self.fails => is_the_writers(error),
            Err(PublishError::Stopped) => self.stopped,
            Err(PublishError::Replaced(_)) => self.moved && !self.stopped,
            Err(_) => false,
        }
    }
}

/// The `first-failure` role: each way to save, with each set of what may come over it.
pub(super) fn first_failure_role() {
    let place = std::env::temp_dir().join(format!("spc-first-failure-{}", std::process::id()));
    for meanwhile in Meanwhile::each() {
        for save in [a_reserved_file, a_granted_folder, a_new_file, a_new_folder] {
            fs::create_dir(&place).unwrap();
            save(&place, meanwhile);
            forget_cancel();
            fs::remove_dir_all(&place).unwrap();
        }
    }
}

fn a_reserved_file(place: &Path, meanwhile: Meanwhile) {
    let (path, away) = (place.join("saved"), place.join("away"));
    let mut file = SaveOptions::new().reserve_file(&path).unwrap();
    let filled = file.fill(|file| {
        file.write_all(PUBLIC)?;
        meanwhile.come(&path, &away)
    });
    assert!(meanwhile.is_told(&filled), "{meanwhile:?}: {filled:?}");
    // While the file is held, Windows tells its length and opens it for no one.
    let lies = if meanwhile.moved { away } else { path };
    let holds = usize::try_from(fs::metadata(lies).unwrap().len()).unwrap();
    let expected = if filled.is_ok() { PUBLIC.len() } else { 0 };
    assert_eq!(holds, expected, "{meanwhile:?}: {filled:?}");
}

fn a_granted_folder(place: &Path, meanwhile: Meanwhile) {
    let (path, away) = (place.join("saved"), place.join("away"));
    let mut folder = WritableFolder::create(&path).unwrap();
    let filled = folder.fill(|folder| {
        two_files(folder)?;
        meanwhile.come(&path, &away)
    });
    assert!(meanwhile.is_told(&filled), "{meanwhile:?}: {filled:?}");
    let holds = names_in(if meanwhile.moved { &away } else { &path });
    if filled.is_ok() {
        assert_eq!(holds, ["inner", "words"], "{meanwhile:?}");
    } else {
        assert_eq!(holds, NO_NAMES, "{meanwhile:?}: {filled:?}");
    }
}

fn a_new_file(place: &Path, meanwhile: Meanwhile) {
    published(place, meanwhile, |path| {
        publish_new_file(path, |file| {
            file.write_all(PUBLIC)?;
            meanwhile.come(path, path)
        })
        .map(|_| ())
    });
}

fn a_new_folder(place: &Path, meanwhile: Meanwhile) {
    published(place, meanwhile, |path| {
        publish_new_folder(path, |folder| {
            two_files(folder)?;
            meanwhile.come(path, path)
        })
        .map(|_| ())
    });
}

/// Has `publish` save at a path of `place`, which nothing lies at until then, so that nothing can
/// be moved away from it.
fn published(
    place: &Path,
    meanwhile: Meanwhile,
    publish: impl FnOnce(&Path) -> Result<(), PublishError>,
) {
    if meanwhile.moved {
        return;
    }
    let answer = publish(&place.join("saved"));
    assert!(meanwhile.is_told(&answer), "{meanwhile:?}: {answer:?}");
    let names = names_in(place);
    if answer.is_ok() {
        assert_eq!(names, ["saved"], "{meanwhile:?}");
    } else {
        assert_eq!(names, NO_NAMES, "{meanwhile:?}: {answer:?}");
    }
}

fn two_files(folder: &StagedFolder) -> io::Result<()> {
    folder.new_file("words")?.write_all(PUBLIC)?;
    let inner = folder.new_folder("inner")?;
    inner.new_file("words")?.write_all(PUBLIC)
}
