// Linux. The library's own `new_private_folder`, called over and over while another thread, in the
// place of another user who may change the entries of the folder above, exchanges what was made
// for a named pipe made before, in one call (renameat2, RENAME_EXCHANGE). A watcher tells an open that waits: opening the pipe for writing
// without waiting works only where a reader waits in its open, and lets that reader go.
use std::ffi::CString;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::raw::{c_char, c_int, c_uint};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};
unsafe extern "C" {
    fn mkfifo(name: *const c_char, mode: c_uint) -> c_int;
    fn open(name: *const c_char, flags: c_int, ...) -> c_int;
    fn renameat2(a: c_int, from: *const c_char, b: c_int, to: *const c_char, flags: c_uint) -> c_int;
}
fn main() {
        // The scratch folder, which must not be there.
    let root = PathBuf::from(std::env::args_os().nth(1).unwrap());
    std::fs::create_dir(&root).unwrap();
    let (name, away) = (root.join("made"), root.join("away"));
    let c = CString::new(name.to_str().unwrap()).unwrap();
    let pipe = CString::new(away.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { mkfifo(pipe.as_ptr(), 0o666) }, 0);
    let (done, waited, longest) = (AtomicBool::new(false), AtomicUsize::new(0), AtomicUsize::new(0));
    let calls = std::thread::scope(|scope| {
        scope.spawn(|| while !done.load(SeqCst) {
            unsafe { renameat2(-100, c.as_ptr(), -100, pipe.as_ptr(), 2) };
        });
        scope.spawn(|| while !done.load(SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
            let writer = unsafe { open(c.as_ptr(), 0o1 | 0o4000 | 0o400000) }; // WRONLY NONBLOCK NOFOLLOW
            if writer >= 0 { waited.fetch_add(1, SeqCst); drop(unsafe { OwnedFd::from_raw_fd(writer) }); }
        });
        let end = Instant::now() + Duration::from_secs(4);
        let mut calls = 0;
        while Instant::now() < end {
            let start = Instant::now();
            let _ = secret_protection_core::new_private_folder(&name);
            longest.fetch_max(start.elapsed().as_micros() as usize, SeqCst);
            calls += 1;
            // Both names as before the call: the folder gone, the pipe at its own name.
            let _ = std::fs::remove_dir(&name);
            let _ = std::fs::remove_dir(&away);
            let _ = std::fs::rename(&name, &away);
        }
        done.store(true, SeqCst);
        calls
    });
    println!("{calls} calls, {} waited in the open until the watcher let them go, longest {} us", waited.load(SeqCst), longest.load(SeqCst));
    std::fs::remove_dir_all(&root).unwrap();
    std::process::exit(i32::from(waited.load(SeqCst) > 0));
}
