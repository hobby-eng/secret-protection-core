//! Run each mode in a fresh Linux process with public fixtures.
use secret_protection_core::{
    Isolation, Outcome, Protection, Secret, new_private_file, publish_new_file, unlocked_counts,
    write_secret_to_stderr,
};
use std::{
    fs,
    io::{self, Write},
    os::fd::AsRawFd,
    path::Path,
};
fn main() {
    match std::env::args().nth(1).unwrap().as_str() {
        "eof" => count(),
        "name" => status(),
        "private" => file(true),
        "publish" => file(false),
        _ => panic!("unknown mode"),
    }
}
fn count() {
    let before = unlocked_counts().buffers;
    let unwound = std::panic::catch_unwind(|| {
        let held = Secret::read_from(io::empty(), 8, &[]).unwrap();
        assert!(!held.is_locked());
        assert!(held.as_bytes().is_empty());
        panic!("after EOF");
    });
    assert_eq!(
        unwound.unwrap_err().downcast_ref::<&str>(),
        Some(&"after EOF")
    );
    let after = unlocked_counts().buffers;
    println!("empty input, unlocked buffers before {before}, after {after}");
    assert_eq!(before, after);
}
fn status() {
    fs::write("/proc/thread-self/comm", "ssssssssssssssé").unwrap();
    let raw = fs::read("/proc/thread-self/status").unwrap();
    let flags = raw
        .split(|b| *b == b'\n')
        .find_map(|line| line.strip_prefix(b"x86_Thread_features:"))
        .expect("kernel must report shadow stack support");
    let expected = if flags.split(u8::is_ascii_whitespace).any(|s| s == b"shstk") {
        Outcome::Confirmed
    } else {
        Outcome::Refused
    };
    let observed = Isolation::enter_for_window().outcome(Protection::ProtectedReturns);
    println!(
        "valid UTF-8 {}, observed {observed:?}, expected {expected:?}",
        std::str::from_utf8(&raw).is_ok()
    );
    assert_eq!(observed, expected);
}
fn file(direct: bool) {
    let name = Path::new("public.txt");
    assert!(!name.exists());
    let mut log = fs::File::create_new("result.txt").unwrap();
    assert!(log.as_raw_fd() > 2);
    unsafe extern "C" {
        fn close(fd: i32) -> i32;
    }
    for fd in if direct { 2..=2 } else { 0..=2 } {
        // SAFETY: This single-threaded probe owns its standard streams. Only the call
        // under test writes to a standard descriptor after it has been closed.
        assert_eq!(unsafe { close(fd) }, 0);
    }
    let mut write = |out: &mut fs::File| {
        let result = write_secret_to_stderr("diagnostic");
        writeln!(log, "fd {} stderr {result:?}", out.as_raw_fd())?;
        out.write_all(b"public")
    };
    if direct {
        write(&mut new_private_file(name).unwrap()).unwrap();
    } else {
        publish_new_file(name, write).unwrap();
    }
    let saved = fs::read(name).unwrap();
    writeln!(log, "saved {}", String::from_utf8_lossy(&saved)).unwrap();
    assert_eq!(saved, b"public");
}
