//! `leftovers CASE FOLDER`: what saves and cleanups answer of a folder that others use, for
//! `leftovers.sh`. Each case tells one line and ends with 1 where an answer is wrong.
use secret_protection_core::{PublishError, SaveOptions, WritableFolder, remove_left};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::thread;
use std::time::{Duration, Instant};

fn beside() -> SaveOptions {
    SaveOptions::new().stage_beside().allow_open_volume()
}

fn words(file: &mut File) -> io::Result<()> {
    file.write_all(b"made-up words")
}

fn fails<T>() -> io::Result<T> {
    Err(io::Error::other("the writer fails"))
}

fn names(folder: &Path) -> Vec<String> {
    let all = fs::read_dir(folder).unwrap();
    all.map(|one| one.unwrap().file_name().into_string().unwrap()).collect()
}

fn stays<T>(answer: &Result<T, PublishError>) -> bool {
    matches!(answer, Err(PublishError::LeftCopy { .. } | PublishError::LeftStagingLink { .. }))
}

/// Failed saves among good ones of other threads: nothing of them stays, so none may say so.
fn threads(root: &Path) -> (bool, String) {
    static GO: AtomicBool = AtomicBool::new(true);
    let others = [0, 1, 2, 3].map(|own| {
        let root = root.to_owned();
        thread::spawn(move || {
            for round in 0_u32.. {
                let at = root.join(format!("good-{own}-{round}"));
                beside().publish_file(&at, words).unwrap();
                fs::remove_file(at).unwrap();
                if !GO.load(SeqCst) {
                    return;
                }
            }
        })
    });
    let mut wrong = 0;
    for _ in 0..100 {
        let answer = beside().publish_file(&root.join("failed"), |file| {
            words(file)?;
            fails()
        });
        wrong += usize::from(stays(&answer));
    }
    GO.store(false, SeqCst);
    for other in others {
        other.join().unwrap();
    }
    let named = remove_left().len();
    (wrong + named > 0, format!("100 failed saves, {wrong} said to stay, {named} named for good"))
}

/// The writer removes its own file, and another program makes one: nothing of the writer's stays.
fn number(root: &Path) -> (bool, String) {
    let path = root.join("granted");
    let mut folder = WritableFolder::create(&path).unwrap();
    let answer = folder.fill(|inside| {
        words(&mut inside.new_file("part")?)?;
        fs::remove_file(path.join("part"))?;
        thread::sleep(Duration::from_millis(20));
        fs::write(path.join("theirs"), b"theirs")?;
        fails::<()>()
    });
    (stays(&answer), format!("a failed fill, its file gone before: {:?}", names(&path)))
}

/// A save in a folder with an entry that answers no look.
fn entry(root: &Path) -> (bool, String) {
    let answer = beside().publish_folder(&root.join("saved"), |inside| {
        words(&mut inside.new_file("words")?)
    });
    let left = remove_left();
    (answer.is_err() || !left.is_empty(), format!("{answer:?}, named {left:?}"))
}

/// The staged file open in another program while it is saved, then the saved file renamed: once
/// that program closes it, only the saved file is there.
fn renamed(root: &Path) -> (bool, String) {
    let mut held = None;
    let answer = beside().publish_file(&root.join("words"), |file| {
        words(file)?;
        let staged = names(root).into_iter().find(|name| name.starts_with(".staging"));
        held = Some(File::open(root.join(staged.unwrap()))?);
        Ok(())
    });
    drop(held);
    thread::sleep(Duration::from_millis(500));
    fs::rename(root.join("words"), root.join("renamed")).unwrap();
    let left = remove_left();
    let there = names(root);
    (there != ["renamed"] || !left.is_empty(), format!("{answer:?}, there {there:?}, named {left:?}"))
}

/// A failed save whose copy a program has open: named on every call while the file system keeps it,
/// under whatever name, and no more once it is closed.
fn kept(root: &Path) -> (bool, String) {
    let mut held = None;
    let answer = beside().publish_file(&root.join("words"), |file| {
        words(file)?;
        held = Some(file.try_clone()?);
        fails()
    });
    let there = names(root);
    let named = [remove_left().len(), remove_left().len()];
    drop(held);
    thread::sleep(Duration::from_millis(500));
    let after = (names(root), remove_left().len());
    let is = usize::from(!there.is_empty());
    let right = stays(&answer) == (is == 1) && named == [is; 2] && after == (Vec::new(), 0);
    (!right, format!("{answer:?}, there {there:?}, named {named:?}, once closed {after:?}"))
}

/// The same of a file in a folder that was granted.
fn filled(root: &Path) -> (bool, String) {
    let path = root.join("granted");
    let (mut folder, mut held) = (WritableFolder::create(&path).unwrap(), None);
    let answer = folder.fill(|inside| {
        let mut file = inside.new_file("part")?;
        words(&mut file)?;
        held = Some(file);
        fails::<()>()
    });
    let there = names(&path);
    (stays(&answer) == there.is_empty(), format!("{answer:?}, there {there:?}"))
}

/// Another program copies files of its own there, with the times they had, right after the writer
/// removed its one, whose number the file system may give again.
fn copied(root: &Path) -> (bool, String) {
    use std::os::unix::fs::MetadataExt;
    let path = root.join("granted");
    let mut folder = WritableFolder::create(&path).unwrap();
    let (mut again, mut wrong) = (0, 0);
    for index in 0..20 {
        let answer = folder.fill(|inside| {
            words(&mut inside.new_file("part")?)?;
            let number = fs::metadata(path.join("part"))?.ino();
            fs::remove_file(path.join("part"))?;
            let theirs = path.join(format!("theirs-{index}"));
            let mut file = File::create(&theirs)?;
            file.write_all(b"theirs")?;
            file.set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))?;
            again += usize::from(fs::metadata(theirs)?.ino() == number);
            fails::<()>()
        });
        wrong += usize::from(stays(&answer));
    }
    (wrong > 0, format!("20 failed fills, the number given again {again} times, {wrong} said to stay"))
}

/// The private folder, with the copy in it that a program has open, moved by someone.
fn moved(root: &Path) -> (bool, String) {
    let mut held = None;
    let _ = SaveOptions::new().allow_open_volume().publish_file(&root.join("words"), |file| {
        words(file)?;
        held = Some(file.try_clone()?);
        fails()
    });
    let Some(staged) = names(root).pop() else {
        return (false, "the file system keeps no name of a file still open".to_owned());
    };
    fs::rename(root.join(staged), root.join("moved")).unwrap();
    let left = remove_left();
    let there = names(&root.join("moved"));
    (left.is_empty() && !there.is_empty(), format!("moved holds {there:?}, named {left:?}"))
}

/// A save beside 100,000 entries of others: none of them has to be looked at.
fn cost(root: &Path) -> (bool, String) {
    for index in 0..100_000 {
        File::create(root.join(format!("entry-{index}"))).unwrap();
    }
    let times: Vec<_> = (0..5)
        .map(|index| {
            let start = Instant::now();
            beside().publish_folder(&root.join(format!("saved-{index}")), |_| Ok(())).unwrap();
            start.elapsed()
        })
        .collect();
    let least = times.iter().min().unwrap();
    (*least > Duration::from_millis(50), format!("a folder saved in {least:?} at best"))
}

fn main() {
    let words: Vec<String> = std::env::args().collect();
    let root = PathBuf::from(&words[2]);
    let case = match words[1].as_str() {
        "threads" => threads,
        "number" => number,
        "entry" => entry,
        "renamed" => renamed,
        "moved" => moved,
        "kept" => kept,
        "filled" => filled,
        "copied" => copied,
        "cost" => cost,
        other => panic!("{other}"),
    };
    let (wrong, said) = case(&root);
    println!("{}: {}: {said}", if wrong { "WRONG" } else { "right" }, words[1]);
    std::process::exit(i32::from(wrong));
}
