//! Public Linux file API checks for AUD-090. Run in a dedicated build directory.
#![forbid(unsafe_code)]

use secret_protection_core::{PublishError, SaveOptions};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;

type Check = Result<(), Box<dyn std::error::Error>>;
const SENTINEL: &[u8] = b"second public fixture";
const CONTENT: &[u8] = b"all public bytes";

fn identity(file: &File) -> io::Result<(u64, u64)> {
    let metadata = file.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

fn change_writer(slot: &mut File, other: &File, text: &[u8]) -> io::Result<()> {
    slot.write_all(text)?;
    *slot = other.try_clone()?;
    Ok(())
}

fn published(folder: &Path, other: &File, options: SaveOptions) -> Check {
    let saved = folder.join("saved");
    let mut expected = None;
    options.publish_file(&saved, |file| {
        expected = Some(identity(file)?);
        change_writer(file, other, CONTENT)
    })?;
    let original = File::open(&saved)?;
    assert_eq!(Some(identity(&original)?), expected);
    assert_ne!(identity(&original)?, identity(other)?);
    assert_eq!(fs::read(&saved)?, CONTENT);
    let taken = options.publish_file(&saved, |file| change_writer(file, other, b"later"));
    assert!(matches!(taken, Err(PublishError::Taken(_))), "{taken:?}");
    assert_eq!(fs::read(&saved)?, CONTENT);
    fs::remove_file(saved)?;
    Ok(())
}

fn reserved(folder: &Path, other: &File, options: SaveOptions) -> Check {
    let path = folder.join("reserved");
    let mut reservation = options.reserve_file(&path)?;
    let held = File::open(&path)?;
    let number = identity(&held)?;
    let failed = reservation.fill(|file| {
        change_writer(file, other, b"unfinished")?;
        Err(io::Error::other("public fixture"))
    });
    assert!(matches!(failed, Err(PublishError::Io(_))), "{failed:?}");
    assert_eq!(held.metadata()?.len(), 0);
    #[cfg(panic = "unwind")]
    {
        use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
        let result = catch_unwind(AssertUnwindSafe(|| {
            reservation.fill(|file| {
                change_writer(file, other, b"unwinding")?;
                resume_unwind(Box::new(7_u32))
            })
        }));
        let payload = result.expect_err("the writer should have unwound");
        assert_eq!(payload.downcast_ref::<u32>(), Some(&7));
        assert_eq!(held.metadata()?.len(), 0);
    }
    reservation.fill(|file| change_writer(file, other, CONTENT))?;
    assert_eq!(identity(&File::open(&path)?)?, number);
    assert_eq!(fs::read(&path)?, CONTENT);
    assert!(matches!(
        reservation.fill(|_| unreachable!()),
        Err(PublishError::Taken(_))
    ));
    drop(reservation);
    assert_eq!(fs::read(&path)?, CONTENT);
    fs::remove_file(path)?;
    Ok(())
}

fn main() -> Check {
    let folder = std::env::current_dir()?.join(format!("aud090-public-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&folder)?;
    let second = folder.join("other");
    let other = File::create_new(&second)?;
    (&other).write_all(SENTINEL)?;
    let default = SaveOptions::new();
    for options in [
        default,
        default.stage_beside(),
        default.reserve_name(),
        default.stage_beside().reserve_name(),
    ] {
        published(&folder, &other, options)?;
        assert_eq!(fs::read(&second)?, SENTINEL);
        reserved(&folder, &other, options)?;
        assert_eq!(fs::read(&second)?, SENTINEL);
        assert_eq!(fs::read_dir(&folder)?.count(), 1);
    }
    fs::remove_file(second)?;
    fs::remove_dir(folder)?;
    println!(
        "All four save modes passed. Unwind checked = {}",
        cfg!(panic = "unwind")
    );
    Ok(())
}
