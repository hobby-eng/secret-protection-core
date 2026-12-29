//! What `TerminalState::save` keeps while a reading or a hidden echo has the terminal, for
//! AUD-098-FUN001, on a pseudo-terminal of its own: `terminal save-reading`, `terminal save-echo`.
//! Exit 1 where its restore leaves other settings than the terminal had before; a save refused with
//! `ResourceBusy` leaves nothing to restore.
use secret_protection_core as p;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

fn pty() -> (OwnedFd, OwnedFd) {
    unsafe {
        let c = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(c >= 0);
        assert_eq!(libc::grantpt(c), 0);
        assert_eq!(libc::unlockpt(c), 0);
        let t = libc::open(libc::ptsname(c), libc::O_RDWR | libc::O_NOCTTY);
        assert!(t >= 0);
        (OwnedFd::from_raw_fd(c), OwnedFd::from_raw_fd(t))
    }
}
fn get(fd: i32) -> libc::termios {
    unsafe {
        let mut s: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(fd, &mut s), 0);
        s
    }
}
fn say(what: &str, fd: i32) {
    let s = get(fd);
    println!(
        "{what}: ECHO {} ICANON {} ISIG {} VMIN {}",
        s.c_lflag & libc::ECHO != 0,
        s.c_lflag & libc::ICANON != 0,
        s.c_lflag & libc::ISIG != 0,
        s.c_cc[libc::VMIN]
    );
}
fn take(t: &OwnedFd) -> OwnedFd {
    unsafe {
        let saved = libc::dup(2);
        assert_eq!(libc::dup2(t.as_raw_fd(), 0), 0);
        assert_eq!(libc::dup2(t.as_raw_fd(), 2), 2);
        OwnedFd::from_raw_fd(saved)
    }
}

/// Puts back what was saved; a refusal is `ResourceBusy` and leaves nothing to put back.
fn put_back(saved: std::io::Result<p::TerminalState>) {
    match saved {
        Ok(saved) => println!("restore: {:?}", saved.restore()),
        Err(error) => {
            assert_eq!(error.kind(), std::io::ErrorKind::ResourceBusy);
            println!("the save was refused: {error}");
        }
    }
}

fn main() {
    let mode = std::env::args().nth(1).unwrap();
    let (c, t) = pty();
    let _err = take(&t);
    let mut ctl = std::fs::File::from(c.try_clone().unwrap());
    let before = get(0).c_lflag;
    match mode.as_str() {
        "save-reading" => {
            say("before", 0);
            let (go, wait) = std::sync::mpsc::channel::<()>();
            let (up, is_up) = std::sync::mpsc::channel::<()>();
            let reader = std::thread::spawn(move || {
                let mut keys = p::HiddenInput::open(p::CtrlC::Key).unwrap();
                up.send(()).unwrap();
                wait.recv().unwrap();
                let _ = keys.key_within(std::time::Duration::ZERO);
                keys.restore().unwrap();
            });
            is_up.recv().unwrap();
            let saved = p::TerminalState::save();
            println!(
                "save during the reading: {:?}",
                saved.as_ref().map(|_| ()).map_err(|e| e.kind())
            );
            go.send(()).unwrap();
            reader.join().unwrap();
            say("after the reading's own restore", 0);
            put_back(saved);
            say("after TerminalState::restore", 0);
        }
        "save-echo" => {
            say("before", 0);
            let echo = p::HiddenEcho::hide().unwrap();
            let saved = p::TerminalState::save();
            echo.restore().unwrap();
            say("after the echo's own restore", 0);
            put_back(saved);
            say("after TerminalState::restore", 0);
        }
        other => panic!("{other}: save-reading or save-echo"),
    }
    unsafe { libc::fcntl(c.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
    let mut b = [0; 4096];
    let n = ctl.read(&mut b).unwrap_or(0);
    println!("shown {:?}", String::from_utf8_lossy(&b[..n]));
    std::process::exit(i32::from(get(0).c_lflag != before));
}
