//! The private screen on Unix ([`crate::PrivateScreen`]): a descriptor of its own of the terminal
//! it was entered on, kept for the session that opened it, with `write` alone, which a signal
//! handler may call.
#![allow(
    unsafe_code,
    reason = "isatty, fstat, poll, pselect, ttyname_r, open, close and write are foreign functions"
)]

use std::io;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use super::terminal::{Busy, SignalsBlocked};

/// The private screen's own descriptor of the terminal it was entered on: that terminal opened anew
/// by its name, without waiting (O_NONBLOCK), a description no other holder shares; else a copy of
/// standard error's, which waits, as where isolation refuses the open. -1 while there is none.
static OUTPUT: AtomicI32 = AtomicI32::new(-1);
/// The session [`OUTPUT`] was opened for, 0 for none: only that session's leave closes it.
static OWNER: AtomicUsize = AtomicUsize::new(0);
/// Whether [`OUTPUT`] is the copy that waits for room.
static WAITS: AtomicBool = AtomicBool::new(false);
/// Threads between a look at [`OUTPUT`] and the end of their write to it, whom a close waits for.
static WRITING: Busy = Busy::new();
/// The turn of opening and closing [`OUTPUT`], which ordinary threads take; a handler only writes.
static ENDPOINT: Mutex<()> = Mutex::new(());

/// The most the copy that waits takes in one write, each after `pselect` reported room: a
/// terminal that reports room takes that much at once unless its buffer is all but full.
const CHUNK: usize = 64;

/// Opens the descriptor the session `id` writes to, refusing unless standard error is a terminal;
/// one a session a handler left still holds is closed.
pub(crate) fn screen_open(id: usize) -> io::Result<()> {
    let node = terminal_node(libc::STDERR_FILENO)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "standard error is no terminal"))?;
    let (descriptor, waits) = match open_anew(node) {
        Some(descriptor) => (descriptor, false),
        None => {
            // SAFETY: F_DUPFD_CLOEXEC takes a descriptor and a number and makes a new descriptor.
            let copy = unsafe { libc::fcntl(libc::STDERR_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
            if copy < 0 {
                return Err(io::Error::last_os_error());
            }
            (copy, true)
        }
    };
    let _turn = ENDPOINT.lock().unwrap_or_else(PoisonError::into_inner);
    // The owner is named only once the descriptor is in place: a handler looks at it first.
    OWNER.store(0, Ordering::SeqCst);
    WAITS.store(waits, Ordering::SeqCst);
    let old = OUTPUT.swap(descriptor, Ordering::SeqCst);
    OWNER.store(id, Ordering::SeqCst);
    close_when_free(old);
    Ok(())
}

/// Standard error's terminal opened anew by its name, for writing without waiting, where the node
/// opened is the very one; `None` where it cannot be, as where a sandbox refuses the open.
fn open_anew(node: (libc::dev_t, libc::ino_t, libc::dev_t)) -> Option<libc::c_int> {
    let mut name = [0 as libc::c_char; 256];
    // SAFETY: ttyname_r writes a NUL-terminated name of at most the buffer's length into it.
    if unsafe { libc::ttyname_r(libc::STDERR_FILENO, name.as_mut_ptr(), name.len()) } != 0 {
        return None;
    }
    let flags = libc::O_WRONLY | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: the name is NUL-terminated (above), and open only reads it.
    let descriptor = unsafe { libc::open(name.as_ptr(), flags) };
    if descriptor < 0 {
        return None;
    }
    if terminal_node(descriptor) == Some(node) {
        return Some(descriptor);
    }
    // SAFETY: the descriptor just opened, which nothing else holds.
    unsafe { libc::close(descriptor) };
    None
}

/// Writes `bytes` whole to the session's terminal while `session` holds, which is asked before
/// each write, with every signal but SIGTTOU blocked and once the descriptor is loaded: a handler
/// of this thread runs only while the write waits for room, never between the look and the write.
pub(crate) fn screen_write(bytes: &[u8], session: impl Fn() -> bool) -> io::Result<()> {
    let waits = WAITS.load(Ordering::SeqCst);
    let mut rest = bytes;
    while !rest.is_empty() {
        let blocked = SignalsBlocked::for_output()?;
        // A signal that ended the wait is no room: look at the session and wait again.
        if waits && !wait_writable(&blocked)? {
            continue;
        }
        let length = if waits {
            rest.len().min(CHUNK)
        } else {
            rest.len()
        };
        WRITING.enter();
        let written = write_once(rest.get(..length).unwrap_or(rest), &session);
        WRITING.leave();
        match written {
            Ok(written) => rest = rest.get(written..).unwrap_or_default(),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                wait_writable(&blocked)?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Writes `text` whole to the session's terminal, as [`screen_write`].
pub(crate) fn screen_text(text: &str, session: impl Fn() -> bool) -> io::Result<()> {
    screen_write(text.as_bytes(), session)
}

/// One write of `bytes` to the session's descriptor, where `session` holds once it is loaded;
/// the caller counts itself in [`WRITING`] around it.
fn write_once(bytes: &[u8], session: &impl Fn() -> bool) -> io::Result<usize> {
    let descriptor = OUTPUT.load(Ordering::SeqCst);
    if descriptor < 0 {
        return Err(io::ErrorKind::NotConnected.into());
    }
    if !session() {
        return Err(io::Error::other("the private screen was left"));
    }
    // SAFETY: write reads at most `bytes.len()` bytes of `bytes`, which live for the call.
    let written = unsafe { libc::write(descriptor, bytes.as_ptr().cast(), bytes.len()) };
    match usize::try_from(written) {
        Ok(0) => Err(io::ErrorKind::WriteZero.into()),
        Ok(written) => Ok(written),
        Err(_) => Err(io::Error::last_os_error()),
    }
}

/// Waits until the session's descriptor takes output, with the signals that `blocked` found
/// unblocked for the wait alone, and whether it does: `false` where a signal ended the wait.
fn wait_writable(blocked: &SignalsBlocked) -> io::Result<bool> {
    let descriptor = OUTPUT.load(Ordering::SeqCst);
    let Ok(index) = usize::try_from(descriptor) else {
        return Err(io::ErrorKind::NotConnected.into());
    };
    if index >= libc::FD_SETSIZE {
        return Err(io::Error::other(
            "the screen's descriptor is beyond pselect's reach",
        ));
    }
    // SAFETY: an all-zero fd_set is valid and FD_ZERO clears it again; the descriptor is between 0
    // and FD_SETSIZE (above); pselect reads and writes the set and reads the mask, which live for
    // it.
    let ready = unsafe {
        let mut writable: libc::fd_set = std::mem::zeroed();
        libc::FD_ZERO(&mut writable);
        libc::FD_SET(descriptor, &mut writable);
        libc::pselect(
            descriptor + 1,
            std::ptr::null_mut(),
            &mut writable,
            std::ptr::null_mut(),
            std::ptr::null(),
            &raw const blocked.before,
        )
    };
    if ready == -1 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
        return Err(io::Error::last_os_error());
    }
    Ok(ready > 0)
}

/// For a signal handler: writes the clearing `bytes` whole to the endpoint of the session `id`,
/// while `session` holds, and whether it went out whole; not where the terminal takes part or
/// none, as one whose output is stopped (Ctrl+S), which leaves the screen up for a later leave. It
/// never waits on the descriptor it opened; the copy is written only where `poll` reports room,
/// and less room than the clearing, or another thread's write taking the terminal first, holds it.
pub(crate) fn screen_leave_now(bytes: &[u8], id: usize, session: impl Fn() -> bool) -> bool {
    WRITING.enter();
    let written = write_now(bytes, id, &session);
    WRITING.leave();
    written
}

fn write_now(bytes: &[u8], id: usize, session: &impl Fn() -> bool) -> bool {
    if OWNER.load(Ordering::SeqCst) != id {
        return false;
    }
    let descriptor = OUTPUT.load(Ordering::SeqCst);
    if descriptor < 0 || !session() {
        return false;
    }
    if WAITS.load(Ordering::SeqCst) && !takes_output_now(descriptor) {
        return false;
    }
    let mut rest = bytes;
    for _ in 0..8 {
        if rest.is_empty() {
            break;
        }
        // SAFETY: write reads at most `rest.len()` bytes of `rest`, which lives for the call.
        let written = unsafe { libc::write(descriptor, rest.as_ptr().cast(), rest.len()) };
        match usize::try_from(written) {
            Ok(0) => return false,
            Ok(written) => rest = rest.get(written..).unwrap_or_default(),
            Err(_) if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    rest.is_empty()
}

/// Whether the terminal on `descriptor` takes output now, asked of poll without waiting.
fn takes_output_now(descriptor: libc::c_int) -> bool {
    let mut entry = libc::pollfd {
        fd: descriptor,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: poll reads and writes the one entry, which lives for the call, and does not wait.
    let ready = unsafe { libc::poll(&raw mut entry, 1, 0) };
    ready == 1 && entry.revents & libc::POLLOUT != 0
}

/// Nothing to put back on Unix.
pub(crate) const fn screen_mode_back(_id: usize) -> bool {
    true
}

/// Closes the descriptor of the session `id`, where it is still that session's.
pub(crate) fn screen_close(id: usize) {
    let _turn = ENDPOINT.lock().unwrap_or_else(PoisonError::into_inner);
    if OWNER
        .compare_exchange(id, 0, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        close_when_free(OUTPUT.swap(-1, Ordering::SeqCst));
    }
}

/// Closes `descriptor`, where it is one, once no thread of this process that may have loaded it
/// writes to it: such a write does not wait, or found room for its few bytes.
fn close_when_free(descriptor: libc::c_int) {
    if descriptor < 0 {
        return;
    }
    while WRITING.busy() {
        std::thread::yield_now();
    }
    // SAFETY: the descriptor this module opened, which nothing else holds.
    unsafe { libc::close(descriptor) };
}

/// Whether standard output and standard error are one terminal: the same device node, by its file
/// system, its inode and the device it names, as two pseudo-terminals of separate `devpts` mounts
/// can have one device number.
pub(crate) fn output_on_screen() -> bool {
    same_terminal(libc::STDOUT_FILENO, libc::STDERR_FILENO)
}

/// Whether two descriptors are one terminal's node.
fn same_terminal(one: libc::c_int, other: libc::c_int) -> bool {
    terminal_node(one).is_some_and(|node| Some(node) == terminal_node(other))
}

/// The node of the terminal on `descriptor`, or `None` when it is no terminal.
fn terminal_node(descriptor: libc::c_int) -> Option<(libc::dev_t, libc::ino_t, libc::dev_t)> {
    // SAFETY: isatty takes an integer.
    if unsafe { libc::isatty(descriptor) } != 1 {
        return None;
    }
    // SAFETY: an all-zero `stat` is valid, and fstat writes it for the descriptor or fails.
    let mut status: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above; fstat touches nothing else.
    if unsafe { libc::fstat(descriptor, &mut status) } != 0 {
        return None;
    }
    (status.st_mode & libc::S_IFMT == libc::S_IFCHR).then_some((
        status.st_dev,
        status.st_ino,
        status.st_rdev,
    ))
}

/// Runs `work` and puts `errno` back as it was, as code in a signal handler must: the code it cut
/// short may be about to read `errno`.
pub(crate) fn keeping_errno(work: impl FnOnce()) {
    let place = errno_place();
    // SAFETY: the C library's place of this thread's `errno`, valid for the thread's life.
    let before = place.map(|place| unsafe { *place });
    work();
    if let (Some(place), Some(before)) = (place, before) {
        // SAFETY: as above.
        unsafe { *place = before };
    }
}

/// Where the C library keeps this thread's `errno`.
#[cfg(target_os = "linux")]
fn errno_place() -> Option<*mut libc::c_int> {
    // SAFETY: takes nothing and returns the calling thread's place.
    Some(unsafe { libc::__errno_location() })
}

#[cfg(target_os = "android")]
fn errno_place() -> Option<*mut libc::c_int> {
    // SAFETY: takes nothing and returns the calling thread's place.
    Some(unsafe { libc::__errno() })
}

#[cfg(target_vendor = "apple")]
fn errno_place() -> Option<*mut libc::c_int> {
    // SAFETY: takes nothing and returns the calling thread's place.
    Some(unsafe { libc::__error() })
}

/// Other Unix systems: their place is not known here, and `errno` stays as the work left it.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
const fn errno_place() -> Option<*mut libc::c_int> {
    None
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]
mod tests {
    use super::*;

    use crate::os::unix::pseudo_terminal;

    /// Two pseudo-terminals are two nodes, and a second descriptor of one is the same node.
    #[test]
    fn one_terminal_is_told_from_another() {
        use std::os::fd::AsRawFd;
        let (_first_controller, first) = pseudo_terminal();
        let (_second_controller, second) = pseudo_terminal();
        let again = first.try_clone().unwrap();
        assert!(same_terminal(first.as_raw_fd(), again.as_raw_fd()));
        assert!(!same_terminal(first.as_raw_fd(), second.as_raw_fd()));
    }

    /// A terminal whose output is stopped takes nothing now, and takes output once it resumes.
    #[test]
    fn a_stopped_terminal_takes_no_output_now() {
        use std::os::fd::AsRawFd;
        let (_controller, terminal) = pseudo_terminal();
        assert!(takes_output_now(terminal.as_raw_fd()));
        // SAFETY: tcflow takes a descriptor and a constant.
        let stopped = unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOOFF) };
        assert_eq!(stopped, 0);
        assert!(!takes_output_now(terminal.as_raw_fd()));
        // SAFETY: as above.
        let resumed = unsafe { libc::tcflow(terminal.as_raw_fd(), libc::TCOON) };
        assert_eq!(resumed, 0);
        assert!(takes_output_now(terminal.as_raw_fd()));
    }

    /// The work's own failure leaves `errno` as the code before it set it.
    #[test]
    fn errno_comes_back_as_it_was() {
        // SAFETY: close of -1 touches nothing and fails with EBADF.
        unsafe { libc::close(-1) };
        keeping_errno(|| {
            // SAFETY: open reads the NUL-terminated literal and fails with ENOENT.
            unsafe { libc::open(c"/nonexistent/spc-errno".as_ptr(), libc::O_RDONLY) };
        });
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
    }
}
