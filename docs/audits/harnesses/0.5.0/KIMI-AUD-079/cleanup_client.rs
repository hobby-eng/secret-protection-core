use secret_protection_core::new_private_file;
use std::path::{Path, PathBuf};

fn main() {
    let target = PathBuf::from(std::env::var_os("RACE_TARGET").unwrap());
    let original = PathBuf::from(std::env::var_os("RACE_ORIGINAL").unwrap());
    let mark = PathBuf::from(std::env::var_os("RACE_MARK").unwrap());
    let refused = new_private_file(&target);
    assert!(
        refused.is_err(),
        "the umask must make the privacy check fail"
    );
    let replacement_written = mark.exists();
    let original_preserved = original.exists();
    let replacement_removed = !target.exists();
    println!(
        "replacement_written={replacement_written}, original_preserved={original_preserved}, \
         replacement_removed={replacement_removed}"
    );
    assert!(replacement_written && original_preserved && replacement_removed);
    std::fs::remove_file(original).unwrap();
    std::fs::remove_file(mark).unwrap();
    std::fs::remove_dir(Path::new(&target).parent().unwrap()).unwrap();
}
