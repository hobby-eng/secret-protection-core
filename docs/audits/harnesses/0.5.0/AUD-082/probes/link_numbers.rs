//! FUN009: saves one file in the folder that the argument names in each way there is, and prints the answer
//! and whether the words lie at the name after it. On the FUSE server of this audit (path_fuse.py), patched with
//! own_numbers.patch and started with the word `numbers`, each answer is `Replaced` though the words are there;
//! without that word each is `Ok`.
use std::io::Write;
use std::path::PathBuf;

use secret_protection_core::SaveOptions;

const WORDS: &[u8] = b"public words";

fn main() {
    let folder = PathBuf::from(std::env::args_os().nth(1).expect("a folder on the mount"));
    let plain = SaveOptions::new();
    for (name, options) in [
        ("plain.txt", plain),
        ("open.txt", plain.allow_open_volume()),
        ("reserved.txt", plain.allow_open_volume().reserve_name()),
    ] {
        let path = folder.join(name);
        let answer = options.publish_file(&path, |file| file.write_all(WORDS));
        let there = std::fs::read(&path).is_ok_and(|read| read == WORDS);
        println!("{name}: {answer:?}; the words lie at the name: {there}");
    }
    println!("try_folder: {:?}", plain.try_folder(&folder));
    let names: Vec<_> = std::fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    println!("the folder lists {names:?}");
}
