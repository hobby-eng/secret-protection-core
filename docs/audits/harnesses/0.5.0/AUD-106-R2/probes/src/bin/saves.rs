//! saves FOLDER KIND: one save of its kind in FOLDER, for saves.py, which ends it by SIGKILL. Two
//! odd calls of `getpriority` mark where the save begins and ends. `saves FOLDER left` only asks
//! `remove_left` and says what it names. Made-up bytes only.
use std::io::Write as _;
use std::path::PathBuf;

use secret_protection_core::{
    SaveOptions, StagedFolder, WritableFolder, publish_new_file, publish_new_folder, remove_left,
};

const HALF: &[u8] = b"first half, ";
const REST: &[u8] = b"second half";

fn mark(which: libc::id_t) {
    unsafe { libc::getpriority(libc::PRIO_PROCESS, 0x7ead_0000 + which) };
}

fn words(file: &mut std::fs::File) -> std::io::Result<()> {
    file.write_all(HALF)?;
    // `saves.py pause` ends the program here, by a plain `kill -9`.
    if let Some(at) = std::env::var_os("PAUSE_AT") {
        std::fs::write(at, "half").unwrap();
        std::thread::sleep(std::time::Duration::from_secs(20));
    }
    file.write_all(REST)
}

fn fill(folder: &StagedFolder) -> std::io::Result<()> {
    words(&mut folder.new_file("one")?)?;
    words(&mut folder.new_folder("inner")?.new_file("two")?)
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let root = PathBuf::from(args.next().expect("a folder"));
    let kind = args.next().expect("a kind").into_string().unwrap();
    let path = root.join("saved");
    let plain = SaveOptions::new();
    let mut granted = (kind == "fill").then(|| WritableFolder::create(&path).unwrap());
    let mut reserved = (kind == "reserved-file").then(|| plain.reserve_file(&path).unwrap());
    mark(1);
    let answer = match kind.as_str() {
        "left" => format!("{:?}", remove_left()),
        "file" => format!("{:?}", publish_new_file(&path, words)),
        "folder" => format!("{:?}", publish_new_folder(&path, fill)),
        "file-reserve-name" => format!("{:?}", plain.reserve_name().publish_file(&path, words)),
        "folder-reserve-name" => format!("{:?}", plain.reserve_name().publish_folder(&path, fill)),
        "file-beside" => format!("{:?}", plain.stage_beside().publish_file(&path, words)),
        "folder-beside" => format!("{:?}", plain.stage_beside().publish_folder(&path, fill)),
        "file-beside-reserve-name" => format!("{:?}", plain.stage_beside().reserve_name().publish_file(&path, words)),
        "folder-beside-reserve-name" => {
            format!("{:?}", plain.stage_beside().reserve_name().publish_folder(&path, fill))
        }
        "file-open-volume" => format!("{:?}", plain.allow_open_volume().publish_file(&path, words)),
        "folder-open-volume" => format!("{:?}", plain.allow_open_volume().publish_folder(&path, fill)),
        "try-folder" => format!("{:?}", plain.try_folder(&root)),
        "make-folders" => format!("{:?}", plain.allow_open_volume().make_folders(&path.join("a").join("b"))),
        "reserved-file" => format!("{:?}", reserved.as_mut().unwrap().fill(words)),
        "fill" => format!("{:?}", granted.as_mut().unwrap().fill(fill)),
        other => panic!("{other}"),
    };
    mark(2);
    println!("{answer}");
    std::mem::forget((granted, reserved));
}
