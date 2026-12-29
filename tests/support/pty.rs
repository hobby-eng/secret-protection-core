//! A pseudo-terminal for the checks, what they read in a terminal's settings, and reads that do
//! not wait: for the isolation tests, those of the worker and the library's own.
#![allow(dead_code, reason = "each test program uses a part of it")]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Mutex, PoisonError};

/// A new pseudo-terminal: its controller, and the terminal end, which is no controlling terminal
/// of this process; `None` where the system has none to give. Its reads of single keys would wait
/// for more of them, and for another time, than any reading sets: what comes back after a reading
/// is told by that from what the reading left.
pub(crate) fn pseudo_terminal() -> Option<(OwnedFd, OwnedFd)> {
    // The name lives in the C library's one buffer: checks that run at once take turns at it.
    static NAMING: Mutex<()> = Mutex::new(());
    let turn = NAMING.lock().unwrap_or_else(PoisonError::into_inner);
    // SAFETY: posix_openpt opens a new controller, owned once here; grantpt and unlockpt take its
    // descriptor; ptsname gives a NUL-terminated name that open reads at once, in this turn, and
    // what open made is owned once here too.
    let (controller, terminal) = unsafe {
        let controller = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        if controller < 0 {
            return None;
        }
        let controller = OwnedFd::from_raw_fd(controller);
        assert_eq!(libc::grantpt(controller.as_raw_fd()), 0);
        assert_eq!(libc::unlockpt(controller.as_raw_fd()), 0);
        let name = libc::ptsname(controller.as_raw_fd());
        assert!(!name.is_null());
        let terminal = libc::open(name, libc::O_RDWR | libc::O_NOCTTY);
        assert!(terminal >= 0);
        (controller, OwnedFd::from_raw_fd(terminal))
    };
    drop(turn);
    let mut own = settings(terminal.as_raw_fd());
    (own.c_cc[libc::VMIN], own.c_cc[libc::VTIME]) = (3, 7);
    set(terminal.as_raw_fd(), &own);
    assert_eq!(as_set(&settings(terminal.as_raw_fd())), as_set(&own));
    Some((controller, terminal))
}

/// The settings of the terminal on `descriptor`.
pub(crate) fn settings(descriptor: libc::c_int) -> libc::termios {
    // SAFETY: an all-zero termios is valid, and tcgetattr fills it.
    unsafe {
        let mut settings: libc::termios = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(descriptor, &raw mut settings), 0);
        settings
    }
}

/// Gives the terminal on `descriptor` these `settings`, whole.
pub(crate) fn set(descriptor: libc::c_int, settings: &libc::termios) {
    // SAFETY: a termios that lives for the call.
    let set = unsafe { libc::tcsetattr(descriptor, libc::TCSANOW, settings) };
    assert_eq!(set, 0, "{}", io::Error::last_os_error());
}

/// What programs set of the settings `now`: the flags and the control characters, without PENDIN
/// and FLUSHO, the terminal's own state, as macOS sets PENDIN when line editing comes back on. The
/// speeds are left out, and Linux's line discipline, which nothing here changes.
pub(crate) fn as_set(now: &libc::termios) -> impl Copy + PartialEq + std::fmt::Debug + use<> {
    let local = now.c_lflag & !(libc::PENDIN | libc::FLUSHO);
    (now.c_iflag, now.c_oflag, now.c_cflag, local, now.c_cc)
}

/// Whether a reading of keys has switched all that it switches: echo and line editing are off, and
/// a read waits for one key. It sets that last: until the keys typed before it are dropped, its
/// reads wait for none.
pub(crate) const fn gives_keys(now: &libc::termios) -> bool {
    now.c_lflag & (libc::ECHO | libc::ICANON) == 0 && now.c_cc[libc::VMIN] == 1
}

/// The flags `descriptor` is open with. A call that fails answers -1, which has every flag set.
pub(crate) fn open_flags(descriptor: libc::c_int) -> libc::c_int {
    // SAFETY: fcntl with F_GETFL takes integers and only asks.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
    assert!(flags >= 0, "F_GETFL: {}", io::Error::last_os_error());
    flags
}

/// Sets whether what is read or written through `descriptor` `waits`. A check that went on where
/// this failed would hang, or take a wait for the end it looks for.
pub(crate) fn set_waiting(descriptor: libc::c_int, waits: bool) {
    let flags = match waits {
        true => open_flags(descriptor) & !libc::O_NONBLOCK,
        false => open_flags(descriptor) | libc::O_NONBLOCK,
    };
    // SAFETY: fcntl with F_SETFL takes integers.
    let set = unsafe { libc::fcntl(descriptor, libc::F_SETFL, flags) };
    assert_eq!(set, 0, "F_SETFL: {}", io::Error::last_os_error());
}

/// All there is to read on `descriptor` now, which is set not to wait for more, and what ended
/// it: `None` for the end of a file or a pipe, else the error of the last read, `WouldBlock` where
/// nothing more waits.
pub(crate) fn read_now(descriptor: libc::c_int) -> (Vec<u8>, Option<io::Error>) {
    set_waiting(descriptor, false);
    let mut all = Vec::new();
    let mut buffer = [0_u8; 256];
    loop {
        // SAFETY: read writes at most the buffer's length into it.
        let read = unsafe { libc::read(descriptor, buffer.as_mut_ptr().cast(), buffer.len()) };
        match usize::try_from(read) {
            Ok(0) => return (all, None),
            Ok(read) => all.extend_from_slice(&buffer[..read]),
            Err(_) => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return (all, Some(error));
                }
            }
        }
    }
}

/// What the terminal showed: all its `controller` can read now, up to where nothing waits or no
/// one has the terminal open any more, which Linux tells by EIO.
pub(crate) fn shown(controller: &impl AsRawFd) -> String {
    let (shown, ended) = read_now(controller.as_raw_fd());
    let shown = String::from_utf8_lossy(&shown).into_owned();
    let told = ended.as_ref().and_then(io::Error::raw_os_error);
    let whole = matches!(told, None | Some(libc::EAGAIN | libc::EIO));
    assert!(whole, "the terminal showed {shown:?}, then: {ended:?}");
    shown
}
