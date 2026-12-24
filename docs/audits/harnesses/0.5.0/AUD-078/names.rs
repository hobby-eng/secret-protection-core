//! Check public name errors on a standard Linux filesystem with NAME_MAX = 255.
#![forbid(unsafe_code)]
#![deny(warnings)]

use secret_protection_core::{PublishError, SaveOptions, remove_left};
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn ending(dir: &Path) -> io::Result<usize> {
    fs::write(dir.join("present"), b"example")?;
    let original = fs::metadata(dir)?.permissions();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o500))?;
    let mut count = 0;
    for options in [SaveOptions::new(), SaveOptions::new().allow_open_volume()] {
        for name in ["present", "present/", "present/."] {
            let dest = dir.join(name);
            let made = options.make_folders(&dest).err().map(|e| e.kind());
            let published = options.publish_folder(&dest, |_| Ok(())).err();
            let taken = matches!(published, Some(PublishError::Taken(_)));
            count += usize::from(made != Some(ErrorKind::AlreadyExists)) + usize::from(!taken);
            println!("{options:?} {name:?} creation {made:?}, publication taken {taken}");
        }
    }
    fs::set_permissions(dir, original)?;
    assert_eq!(fs::read(dir.join("present"))?, b"example");
    assert_eq!(fs::read_dir(dir)?.count(), 1);
    Ok(count)
}

fn staging(dir: &Path, folder: bool) -> io::Result<usize> {
    let mut failed = 0;
    for length in [255, 256] {
        let target = dir.join("a".repeat(length));
        let options = SaveOptions::new();
        let before = fs::read_dir(dir)?.count();
        let mut called = false;
        let result = if folder {
            options
                .publish_folder(&target, |_| {
                    called = true;
                    Ok(())
                })
                .map(|(_, info)| info)
        } else {
            options.publish_file(&target, |_| {
                called = true;
                Ok(())
            })
        };
        let entries = fs::read_dir(dir)?.count() - before;
        let once = remove_left();
        let twice = remove_left();
        println!(
            "length {length}, folder {folder}, wrote {called}, ok {}, new entries {entries}, cleanup counts {} and {}",
            result.is_ok(),
            once.len(),
            twice.len()
        );
        if length == 255 {
            assert!(result.is_ok() && called && entries == 1);
        } else {
            assert!(result.is_err() && !called);
            if let Err(PublishError::LeftCopy { cause, staging }) = result {
                println!(
                    "cause {cause}, container is empty {}",
                    fs::read_dir(staging)?.count() == 0
                );
            }
            failed += usize::from(entries != 0 || !once.is_empty() || !twice.is_empty());
        }
    }
    Ok(failed)
}

fn main() -> io::Result<()> {
    let dir = std::env::var_os("PUBLIC_TRIAL").ok_or(ErrorKind::NotFound)?;
    let dir = Path::new(&dir);
    assert_eq!(fs::read_dir(dir)?.count(), 0);
    let failed = match std::env::args().nth(1).as_deref() {
        Some("ending") => ending(dir)?,
        Some("file") => staging(dir, false)?,
        Some("folder") => staging(dir, true)?,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    if failed != 0 {
        return Err(io::Error::other(format!("{failed} discrepancies")));
    }
    Ok(())
}
