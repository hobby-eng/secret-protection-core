//! This process's threads of a name, for the checks that count the library's own. The library's
//! unit tests take it too.

use std::io;
use std::path::{Path, PathBuf};

/// The folder in /proc of each thread of this process named `name`.
pub(crate) fn threads_named(name: &str) -> Vec<PathBuf> {
    named_by(name, |thread| std::fs::read(thread.join("comm"))).unwrap()
}

/// As [`threads_named`], with each thread's name read by `read`. One that ended since the listing
/// is none of them: its folder is gone, or answers `ESRCH`. Any other error leaves untold how many
/// there are.
fn named_by(name: &str, read: impl Fn(&Path) -> io::Result<Vec<u8>>) -> io::Result<Vec<PathBuf>> {
    let ended = |error: &io::Error| {
        error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
    };
    let mut named = Vec::new();
    for thread in std::fs::read_dir("/proc/self/task")? {
        let thread = thread?.path();
        match read(&thread) {
            Err(error) if ended(&error) => {}
            its_own => {
                if its_own?.strip_suffix(b"\n") == Some(name.as_bytes()) {
                    named.push(thread);
                }
            }
        }
    }
    Ok(named)
}

/// A thread is found by its name; one that ended meanwhile is passed over, and one whose name
/// cannot be read is not.
#[test]
fn a_thread_is_found_by_its_name_or_nothing_is_told() {
    let name = "spc-named";
    let (end, ended) = std::sync::mpsc::channel::<()>();
    let (begins, begun) = std::sync::mpsc::channel();
    let thread = std::thread::Builder::new().name(name.to_owned());
    let thread = thread.spawn(move || {
        begins.send(()).unwrap();
        ended.recv()
    });
    begun.recv().unwrap();
    let found = threads_named(name);
    let by = |code| {
        let read = |thread: &Path| {
            if found.contains(&thread.to_owned()) {
                return Err(io::Error::from_raw_os_error(code));
            }
            std::fs::read(thread.join("comm"))
        };
        named_by(name, read).map_err(|error| error.raw_os_error())
    };
    let told = [libc::ENOENT, libc::ESRCH, libc::EIO, libc::EACCES].map(by);
    drop(end);
    assert!(thread.unwrap().join().unwrap().is_err());
    assert_eq!(found.len(), 1);
    let untold = [libc::EIO, libc::EACCES].map(|code| Err(Some(code)));
    assert_eq!(told[..2], [Ok(Vec::new()), Ok(Vec::new())]);
    assert_eq!(told[2..], untold);
}
