//! Compare the error reported by reserve_file in a read-only directory on Unix.
//! Only newly created files in the supplied, empty audit directory are used.
#![forbid(unsafe_code)]

use secret_protection_core::SaveOptions;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn main() -> io::Result<()> {
    let root = std::env::var_os("PUBLIC_TRIAL").ok_or(ErrorKind::NotFound)?;
    let dir = Path::new(&root).join("ordinary");
    fs::create_dir(&dir)?;
    let existing = dir.join("present.txt");
    let missing = dir.join("missing.txt");
    fs::write(&existing, b"example")?;
    let original = fs::metadata(&dir)?.permissions();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500))?;
    let ordinary = SaveOptions::new();
    let with_probe = ordinary.allow_open_volume();
    let mut mismatches = 0;
    for (method, options) in [("ordinary", ordinary), ("probe", with_probe)] {
        for (p, expected) in [
            (&missing, ErrorKind::PermissionDenied),
            (&existing, ErrorKind::AlreadyExists),
        ] {
            let result = options.reserve_file(p).err().map(|e| e.kind());
            println!("{method} expected {expected:?}, received {result:?}");
            mismatches += usize::from(result != Some(expected));
        }
    }
    fs::set_permissions(&dir, original)?;
    if missing.exists() || fs::read(existing)? != b"example" {
        return Err(io::Error::other("fixture was changed"));
    }
    if mismatches != 0 {
        return Err(io::Error::other(format!(
            "{mismatches} mismatches in four cases"
        )));
    }
    Ok(())
}
