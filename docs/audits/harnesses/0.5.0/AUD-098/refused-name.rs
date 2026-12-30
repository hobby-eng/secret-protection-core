//! Saves a file and a folder under a name that the file system refuses, then cleans up three times.
//! Usage: refused-name FOLDER NAME-IN-HEX. Exit 0 where nothing stays, 1 where something does.
use std::ffi::OsString;
use std::io::Write;
use std::os::unix::ffi::OsStringExt;
use std::path::Path;
fn main() {
    let mut args = std::env::args().skip(1);
    let folder = args.next().unwrap();
    let hex = args.next().unwrap();
    let name = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    let folder = Path::new(&folder);
    let target = folder.join(OsString::from_vec(name));
    println!(
        "plain create: {:?}",
        std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&target)
            .map(drop)
    );
    println!(
        "plain lookup: {:?}",
        std::fs::symlink_metadata(&target).map(drop)
    );
    let options = secret_protection_core::SaveOptions::new()
        .allow_open_volume()
        .reserve_name();
    println!(
        "file: {:?}",
        options.publish_file(&target, |file| file.write_all(b"public words"))
    );
    println!(
        "folder: {:?}",
        options.publish_folder(&target, |_| Ok(())).map(drop)
    );
    let mut left = 0;
    for _ in 0..3 {
        let named = secret_protection_core::remove_left();
        println!("remove_left: {named:?}");
        left = named.len();
    }
    let lies: Vec<_> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    println!("the folder holds: {lies:?}");
    std::process::exit(i32::from(left > 0 || !lies.is_empty()));
}
