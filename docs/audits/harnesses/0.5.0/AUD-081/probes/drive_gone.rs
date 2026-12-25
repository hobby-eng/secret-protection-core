// What a save answers whose drive goes away while its writer runs. Public data only.
// drive_gone FOLDER MARK folder|file|fill: the writer makes MARK and waits until MARK.gone is there, by
// when whoever watches has taken the drive of FOLDER away; then the writer fails.
use secret_protection_core::{SaveOptions, WritableFolder, remove_left};
use std::io::Write;
use std::path::{Path, PathBuf};

fn until_gone(mark: &Path) -> std::io::Error {
    std::fs::write(mark, b"").unwrap();
    let gone = mark.with_extension("gone");
    for _ in 0..200 {
        if gone.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(gone.exists(), "nobody took the drive away");
    std::io::Error::other("the writer fails")
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let folder = PathBuf::from(args.next().unwrap());
    let mark = PathBuf::from(args.next().unwrap());
    let kind = args.next().unwrap();
    let options = SaveOptions::new().allow_open_volume();
    let answer = if kind == "folder" {
        options
            .publish_folder(&folder.join("saved"), |staged| -> std::io::Result<()> {
                staged.new_file(std::ffi::OsStr::new("part"))?.write_all(b"public")?;
                Err(until_gone(&mark))
            })
            .map(drop)
    } else if kind == "fill" {
        let mut granted = WritableFolder::create(folder.join("granted")).unwrap();
        granted.fill(|staged| -> std::io::Result<()> {
            staged.new_file(std::ffi::OsStr::new("part"))?.write_all(b"public")?;
            Err(until_gone(&mark))
        })
    } else {
        options
            .publish_file(&folder.join("saved"), |file| {
                file.write_all(b"public")?;
                Err(until_gone(&mark))
            })
            .map(drop)
    };
    println!("{}: answer {answer:?}", kind.display());
    println!("{}: remove_left {:?}", kind.display(), remove_left());
    println!("{}: the folder is seen now: {}", kind.display(), folder.exists());
}
