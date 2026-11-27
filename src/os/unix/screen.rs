//! The private screen on Unix ([`crate::PrivateScreen`]): a descriptor of its own of the terminal
//! it was entered on, the one checked, kept for the session that opened it. A signal handler
//! writes nothing here.
#![allow(
    unsafe_code,
    reason = "isatty, fstat, fcntl, pselect, ttyname_r, open, close and write are foreign functions"
)]

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::terminal::{Busy, SignalsBlocked, multiplexer, within_reach};

/// A terminal's node: its file system, its inode and the device it names.
pub(super) type Node = (libc::dev_t, libc::ino_t, libc::dev_t);

/// The private screen's own descriptor of the terminal it was entered on: the one prepared before
/// isolation, or that terminal opened anew by its name, both without waiting (O_NONBLOCK), a
/// description no other holder shares, so that no write waits. -1 while there is none.
static OUTPUT: AtomicI32 = AtomicI32::new(-1);
/// The session [`OUTPUT`] was opened for, 0 for none: only that session's leave lets it go.
static OWNER: AtomicUsize = AtomicUsize::new(0);
/// Threads writing to [`OUTPUT`] now, waits included, whom a close waits for.
static WRITING: Busy = Busy::new();
/// The descriptor [`screen_prepare`] opened, and its node, kept for the process; and the turn of
/// opening and closing [`OUTPUT`], which only ordinary threads take.
static ENDPOINT: Mutex<Option<(OwnedFd, Node)>> = Mutex::new(None);

/// The longest wait for room before a writer looks at its session and its time again.
const SLICE: Duration = Duration::from_millis(100);

/// Names that stand for whichever terminal a process has, or make a new one, not for one: opened
/// again, they could lead elsewhere under the same node. A controller is no terminal here
/// ([`terminal_node`]); its names stay, should that check be refused.
const GENERIC: [&CStr; 5] = [
    c"/dev/tty",
    c"/dev/console",
    c"/dev/tty0",
    c"/dev/ptmx",
    c"/dev/pts/ptmx",
];

/// Opens standard error's terminal anew, without waiting, for the screens entered later, and
/// returns its number; the same one again where it was prepared already.
pub(crate) fn screen_prepare() -> io::Result<Option<i32>> {
    let mut endpoint = ENDPOINT.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((prepared, _)) = endpoint.as_ref() {
        return Ok(Some(prepared.as_raw_fd()));
    }
    let (copy, node) = standard_error_copy()?;
    let prepared = open_anew(&copy, node).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "standard error's terminal cannot be opened again by a name of its own",
        )
    })?;
    let number = prepared.as_raw_fd();
    *endpoint = Some((prepared, node));
    Ok(Some(number))
}

/// A copy of standard error, taken once, and the node of the terminal it is: what is checked is
/// what is kept. Refused where it is no terminal.
fn standard_error_copy() -> io::Result<(OwnedFd, Node)> {
    // SAFETY: F_DUPFD_CLOEXEC takes a descriptor and a number and makes a new descriptor.
    let copy = unsafe { libc::fcntl(libc::STDERR_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor just made, which nothing else holds.
    let copy = unsafe { OwnedFd::from_raw_fd(copy) };
    let node = terminal_node(copy.as_raw_fd())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "standard error is no terminal"))?;
    Ok((copy, node))
}

/// Opens the descriptor the session `id` writes to: the prepared one where it is standard error's
/// terminal, else that terminal opened anew. Refused where neither is there, as after isolation
/// without [`screen_prepare`]: a copy of standard error would share its waiting writes.
pub(crate) fn screen_open(id: usize) -> io::Result<()> {
    let (copy, node) = standard_error_copy()?;
    let mut endpoint = ENDPOINT.lock().unwrap_or_else(PoisonError::into_inner);
    let prepared = endpoint
        .as_ref()
        .filter(|(_, prepared)| *prepared == node)
        .map(|(descriptor, _)| descriptor.as_raw_fd());
    let descriptor = match prepared {
        Some(descriptor) => descriptor,
        None => open_anew(&copy, node)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "standard error's terminal cannot be opened again, as after isolation; \
                     PrivateScreen::prepare before it opens it",
                )
            })?
            .into_raw_fd(),
    };
    // The owner is named only once the descriptor is in place.
    OWNER.store(0, Ordering::SeqCst);
    let old = OUTPUT.swap(descriptor, Ordering::SeqCst);
    OWNER.store(id, Ordering::SeqCst);
    close_when_free(old, endpoint.as_mut());
    Ok(())
}

/// Standard error's terminal, opened anew by the name its copy `copy` has, for writing without
/// waiting, within `pselect`'s reach.
fn open_anew(copy: &OwnedFd, node: Node) -> Option<OwnedFd> {
    let flags = libc::O_WRONLY | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC;
    reopened(copy, node, flags).filter(|opened| within_reach(opened.as_raw_fd()).is_ok())
}

/// The terminal `copy` is, whose node is `node`, opened anew with `flags` by the name it has,
/// where the node opened is the very one; `None` where it cannot be, as where a sandbox refuses
/// the open, or where the name stands for several terminals.
pub(super) fn reopened(copy: &OwnedFd, node: Node, flags: libc::c_int) -> Option<OwnedFd> {
    let mut name = [0 as libc::c_char; 256];
    // SAFETY: ttyname_r writes a NUL-terminated name of at most the buffer's length into it.
    if unsafe { libc::ttyname_r(copy.as_raw_fd(), name.as_mut_ptr(), name.len()) } != 0 {
        return None;
    }
    // SAFETY: ttyname_r wrote a NUL-terminated name (above), which lives while `name` does.
    let named = unsafe { CStr::from_ptr(name.as_ptr()) };
    if GENERIC.contains(&named) {
        return None;
    }
    // SAFETY: the name is NUL-terminated (above), and open only reads it.
    let descriptor = unsafe { libc::open(named.as_ptr(), flags) };
    if descriptor < 0 {
        return None;
    }
    // SAFETY: the descriptor just opened, which nothing else holds.
    let opened = unsafe { OwnedFd::from_raw_fd(descriptor) };
    (terminal_node(descriptor) == Some(node)).then_some(opened)
}

/// Writes `bytes` whole to the session's terminal while `session` holds, by `deadline` where one is
/// given. The session is asked before each write and after each wait, with every signal but SIGTTOU
/// blocked from the look through the write: a handler of this thread runs only while the writer
/// waits for room, in waits of 100 ms, so that a session stopped by any thread's handler is seen.
pub(crate) fn screen_write(
    bytes: &[u8],
    session: impl Fn() -> bool,
    deadline: Option<Instant>,
) -> io::Result<()> {
    // Counted for the whole call, waits included, so that the descriptor stays open for it.
    if !WRITING.enter() {
        return Err(io::Error::other("too many writes to the private screen"));
    }
    let written = write_all(bytes, &session, deadline);
    WRITING.leave();
    written
}

/// Writes `text` whole to the session's terminal, as [`screen_write`].
pub(crate) fn screen_text(text: &str, session: impl Fn() -> bool) -> io::Result<()> {
    screen_write(text.as_bytes(), session, None)
}

fn write_all(
    bytes: &[u8],
    session: &impl Fn() -> bool,
    deadline: Option<Instant>,
) -> io::Result<()> {
    let descriptor = OUTPUT.load(Ordering::SeqCst);
    if descriptor < 0 {
        return Err(io::ErrorKind::NotConnected.into());
    }
    let mut rest = bytes;
    let mut room = true;
    while !rest.is_empty() {
        if deadline.is_some_and(|end| Instant::now() >= end) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let blocked = SignalsBlocked::for_output()?;
        if !session() {
            return Err(io::Error::other("the private screen was left"));
        }
        if !room {
            room = wait_writable(descriptor, &blocked, deadline)?;
            continue;
        }
        // SAFETY: write reads at most `rest.len()` bytes of `rest`, which lives for the call; the
        // descriptor does not wait.
        let written = unsafe { libc::write(descriptor, rest.as_ptr().cast(), rest.len()) };
        let error = io::Error::last_os_error();
        match usize::try_from(written) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => rest = rest.get(written..).unwrap_or_default(),
            Err(_) if error.kind() == io::ErrorKind::WouldBlock => room = false,
            Err(_) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(error),
        }
    }
    Ok(())
}

/// Waits up to 100 ms, and no later than `deadline`, until `descriptor` takes output, with the
/// signals that `blocked` found unblocked for the wait alone, and whether it does.
fn wait_writable(
    descriptor: libc::c_int,
    blocked: &SignalsBlocked,
    deadline: Option<Instant>,
) -> io::Result<bool> {
    within_reach(descriptor)?;
    let left = deadline.map_or(SLICE, |end| end.saturating_duration_since(Instant::now()));
    let slice = libc::timespec {
        tv_sec: 0,
        tv_nsec: libc::c_long::try_from(left.min(SLICE).as_nanos()).unwrap_or(100_000_000),
    };
    // SAFETY: an all-zero fd_set is valid and FD_ZERO clears it again; the descriptor is between 0
    // and FD_SETSIZE (above); pselect reads and writes the set and reads the timeout and the mask,
    // which live for it.
    let ready = unsafe {
        let mut writable: libc::fd_set = std::mem::zeroed();
        libc::FD_ZERO(&mut writable);
        libc::FD_SET(descriptor, &mut writable);
        libc::pselect(
            descriptor + 1,
            std::ptr::null_mut(),
            &mut writable,
            std::ptr::null_mut(),
            &raw const slice,
            &raw const blocked.before,
        )
    };
    if ready == -1 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
        return Err(io::Error::last_os_error());
    }
    Ok(ready > 0)
}

/// Nothing to put back on Unix.
pub(crate) const fn screen_mode_back(_id: usize, _deadline: Option<Instant>) -> bool {
    true
}

/// Lets go of the descriptor of the session `id`, where it is still that session's: closed, but
/// for the prepared one, which stays for later screens.
pub(crate) fn screen_close(id: usize) {
    let mut endpoint = ENDPOINT.lock().unwrap_or_else(PoisonError::into_inner);
    if OWNER
        .compare_exchange(id, 0, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        close_when_free(OUTPUT.swap(-1, Ordering::SeqCst), endpoint.as_mut());
    }
}

/// Closes `descriptor`, where it is one and not the prepared one, once no thread of this process
/// that may have loaded it writes to it.
fn close_when_free(descriptor: libc::c_int, prepared: Option<&mut (OwnedFd, Node)>) {
    if descriptor < 0 || prepared.is_some_and(|(kept, _)| kept.as_raw_fd() == descriptor) {
        return;
    }
    while WRITING.busy() {
        std::thread::yield_now();
    }
    // SAFETY: a descriptor this module opened or copied, which nothing else holds.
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

/// The node of the terminal on `descriptor`, or `None` when it is no terminal or a controller of
/// one, whose node every controller shares.
pub(super) fn terminal_node(descriptor: libc::c_int) -> Option<Node> {
    // SAFETY: isatty takes an integer.
    if unsafe { libc::isatty(descriptor) } != 1 || multiplexer(descriptor) {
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
        let (first_controller, first) = pseudo_terminal();
        let (second_controller, second) = pseudo_terminal();
        let again = first.try_clone().unwrap();
        assert!(same_terminal(first.as_raw_fd(), again.as_raw_fd()));
        assert!(!same_terminal(first.as_raw_fd(), second.as_raw_fd()));
        // Two controllers share one node, and are no terminal at all.
        let controllers = (first_controller.as_raw_fd(), second_controller.as_raw_fd());
        assert!(!same_terminal(controllers.0, controllers.1));
    }

    /// A wait for room on a terminal that takes nothing ends by its deadline, not after a whole
    /// slice.
    #[test]
    fn a_wait_for_room_ends_by_its_deadline() {
        use std::os::fd::AsRawFd;
        let (_controller, terminal) = pseudo_terminal();
        let descriptor = terminal.as_raw_fd();
        // SAFETY: fcntl takes integers; write reads the buffer, which lives for the calls.
        unsafe {
            let flags = libc::fcntl(descriptor, libc::F_GETFL);
            libc::fcntl(descriptor, libc::F_SETFL, flags | libc::O_NONBLOCK);
            let block = [b'x'; 4096];
            while libc::write(descriptor, block.as_ptr().cast(), block.len()) > 0 {}
        }
        let blocked = SignalsBlocked::for_output().unwrap();
        let start = Instant::now();
        let room = wait_writable(descriptor, &blocked, Some(start + Duration::from_millis(5)));
        assert!(!room.unwrap());
        assert!(
            start.elapsed() < Duration::from_millis(60),
            "{:?}",
            start.elapsed()
        );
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
