//! One save, for a driver that makes a call of the system fail or ends the process at it. Between
//! the two marks (`getpriority` with odd arguments) lies the save alone.
use std::io::Write;
use std::path::PathBuf;

use secret_protection_core::{
    PublishError, SaveOptions, StagedFolder, WritableFolder, publish_new_file, publish_new_folder,
    remove_left,
};

const WORDS: &[u8] = b"public words";

fn mark(which: libc::id_t) {
    unsafe { libc::getpriority(libc::PRIO_PROCESS, 0x7ead_0000 + which) };
}

fn fill(folder: &StagedFolder) -> std::io::Result<()> {
    folder.new_file("words")?.write_all(WORDS)?;
    folder.new_folder("inner")?.new_file("words")?.write_all(WORDS)
}

fn told<T: std::fmt::Debug>(answer: &Result<T, PublishError>) -> String {
    format!("{answer:?}")
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let root = PathBuf::from(args.next().expect("a folder"));
    let what = args.next().expect("a kind").into_string().unwrap();
    let path = root.join("saved");
    let mut granted = None;
    let mut reserved = None;
    match what.as_str() {
        "granted" => granted = Some(WritableFolder::create(&path).unwrap()),
        "reserved" | "reserved-dropped" => {
            reserved = Some(SaveOptions::new().reserve_file(&path).unwrap());
        }
        _ => {}
    }
    mark(1);
    let options = SaveOptions::new();
    let answer = match what.as_str() {
        "file" => told(&publish_new_file(&path, |file| file.write_all(WORDS))),
        "folder" => told(&publish_new_folder(&path, fill)),
        "open-file" => told(&options.allow_open_volume().publish_file(&path, |file| file.write_all(WORDS))),
        "beside-file" => told(&options.stage_beside().publish_file(&path, |file| file.write_all(WORDS))),
        "beside-folder" => told(&options.stage_beside().publish_folder(&path, fill)),
        "failing-file" => told(&publish_new_file(&path, |file| {
            file.write_all(WORDS)?;
            Err::<(), _>(std::io::Error::other("the writer fails"))
        })),
        "try" => told(&options.try_folder(&root)),
        "make" => format!("{:?}", options.make_folders(&path.join("one").join("two"))),
        "granted" => told(&granted.as_mut().unwrap().fill(fill)),
        "reserved" => told(&reserved.as_mut().unwrap().fill(|file| file.write_all(WORDS))),
        "reserved-dropped" => format!("{:?}", reserved.take().unwrap().remove()),
        other => panic!("{other}"),
    };
    mark(2);
    println!("answer: {answer}");
    if let Some(reserved) = reserved {
        println!("removed: {:?}", reserved.remove());
    }
    if let Some(granted) = granted {
        println!("removed: {:?}", granted.remove());
    }
    println!("left: {:?}", remove_left());
}
