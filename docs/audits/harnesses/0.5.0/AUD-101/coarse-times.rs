//! `coarse-times CASE FOLDER`: what failed saves say stayed, in a folder where other threads make and
//! remove files of the same length, for `coarse-times.sh`. Ends with 1 where one names a copy that is gone.
use secret_protection_core::{PublishError, SaveOptions, WritableFolder, remove_left};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

const ROUNDS: usize = 100;

fn words(file: &mut File) -> io::Result<()> {
    file.write_all(b"made-up words")
}

fn fails<T>() -> io::Result<T> {
    Err(io::Error::other("the writer fails"))
}

fn stays<T>(answer: &Result<T, PublishError>) -> bool {
    matches!(answer, Err(PublishError::LeftCopy { .. } | PublishError::LeftStagingLink { .. }))
}

/// How many of the `ROUNDS` calls of `save` say that something stays, while others use `folder`.
fn beside_others(folder: &Path, mut save: impl FnMut() -> bool) -> usize {
    let go = AtomicBool::new(true);
    std::thread::scope(|scope| {
        for own in 0..3 {
            let go = &go;
            scope.spawn(move || {
                let mut round = 0;
                while go.load(SeqCst) {
                    let at = folder.join(format!("theirs-{own}-{round}"));
                    fs::write(&at, b"made-up words").unwrap();
                    // Some stay, so that a later look can find them.
                    if round % 3 != 0 || round > 3000 {
                        fs::remove_file(at).unwrap();
                    }
                    round += 1;
                }
            });
        }
        let said = (0..ROUNDS).filter(|_| save()).count();
        go.store(false, SeqCst);
        said
    })
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (case, root) = (args.next().unwrap(), args.next().unwrap());
    let root = Path::new(&root);
    let said = match case.as_str() {
        "beside" => beside_others(root, || {
            let save = SaveOptions::new().stage_beside();
            stays(&save.publish_file(&root.join("failed"), |file| {
                words(file)?;
                fails()
            }))
        }),
        "fill" => {
            let path = root.join("granted");
            let mut folder = WritableFolder::create(&path).unwrap();
            beside_others(&path, || {
                let failed = folder.fill(|inside| {
                    for name in ["a", "b", "c"] {
                        words(&mut inside.new_file(name)?)?;
                    }
                    fails::<()>()
                });
                stays(&failed)
            })
        }
        other => panic!("{other}"),
    };
    let named = remove_left().len();
    println!("{case}: {said} of {ROUNDS} failed saves say that a copy stays, {named} named after");
    std::process::exit(i32::from(said + named > 0));
}
