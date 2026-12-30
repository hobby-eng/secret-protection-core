//! Only ordinary public examples. The editor module is enabled at compile time.
#![forbid(unsafe_code)]

use secret_protection_core::{ControlKeys, LineEnd, SaveOptions, fuzzing};
use std::{fs, io};

fn empty_saves() -> io::Result<()> {
    let dir = std::env::current_dir()?.join(format!("aud091-empty-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let file = dir.join("file");
    let folder = dir.join("folder");
    let options = SaveOptions::new().reserve_name();
    options.publish_file(&file, |_| Ok(())).unwrap();
    options.publish_folder(&folder, |_| Ok(())).unwrap();
    assert_eq!(file.metadata()?.len(), 0);
    assert!(folder.read_dir()?.next().is_none());
    println!("Both successful reservations can have empty final content.");
    fs::remove_file(file)?;
    fs::remove_dir(folder)?;
    fs::remove_dir(dir)
}

fn main() -> io::Result<()> {
    empty_saves()?;
    let mut different = 0;
    for prefix in [b"a".as_slice(), b"a\x1b[M \xc2\x80"] {
        for key in [8, 127] {
            let mut input = prefix.to_vec();
            input.extend([key, b'\r']);
            let (result, line) = fuzzing::edit_utf8(&input, 32, ControlKeys::Refuse);
            assert!(matches!(result, Ok(LineEnd::Entered)));
            println!(
                "prefix length {}, key {key}, result length {}",
                prefix.len(),
                line.len()
            );
            different += usize::from(!line.is_empty());
        }
    }
    assert_eq!(
        different, 0,
        "the described editing key should erase the letter"
    );
    Ok(())
}
