//! Exercise the documented X10 grid using only public characters and a new output directory.
#![forbid(unsafe_code)]

use secret_protection_core::{ControlKeys, LineEnd, SaveOptions, fuzzing};
use std::{fs, io, path::Path};

fn empty_outputs(folder: &Path) -> io::Result<()> {
    let options = SaveOptions::new().reserve_name();
    let file = folder.join("empty-file");
    let dir = folder.join("empty-folder");
    options.publish_file(&file, |_| Ok(())).unwrap();
    options.publish_folder(&dir, |_| Ok(())).unwrap();
    assert!(fs::read(&file)?.is_empty());
    assert!(dir.read_dir()?.next().is_none());
    println!("The two successful publications are empty.");
    fs::remove_file(file)?;
    fs::remove_dir(dir)
}

fn read_line(bytes: &[u8], expected: &str) {
    let (end, line) = fuzzing::edit_utf8(bytes, 32, ControlKeys::Refuse);
    assert!(matches!(end, Ok(LineEnd::Entered)), "{bytes:?} {end:?}");
    assert_eq!(line, expected, "{bytes:?}");
}

fn main() -> io::Result<()> {
    let folder = std::env::current_dir()?.join(format!("aud092-{}", std::process::id()));
    fs::create_dir(&folder)?;
    empty_outputs(&folder)?;
    fs::remove_dir(folder)?;
    for key in [8, 127] {
        read_line(&[b'a', key, b'\r'], "");
    }
    let mut places = 0;
    for column in 162..=191 {
        for row in 96..=159 {
            // The old mouse protocol adds 32 to one-based coordinates.
            let prefix = [b'a', 27, b'[', b'M', b' ', column + 32, row + 32];
            for (key, line) in [(8, ""), (127, "a"), (b'q', "a"), (b'\r', "a")] {
                let mut bytes = prefix.to_vec();
                bytes.extend([key, b'\r']);
                read_line(&bytes, line);
            }
            places += 1;
        }
    }
    assert_eq!(places, 1920);
    println!("{places} coordinate pairs with four keys each and two ordinary backspaces passed.");
    Ok(())
}
