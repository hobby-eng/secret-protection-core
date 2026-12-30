//! The private screen left from the handler of SIGABRT, after which no code of the program runs:
//! its clearing goes out through a checked copy of the session's descriptor, by writes that never
//! wait, once the write the session's thread is at has ended and none can follow it.
#![allow(unsafe_code, reason = "fcntl, write and close are foreign functions")]

use std::io;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering, fence};

use super::super::signals::pause;
use super::super::terminal::{Busy, NodeCells, SignalsBlocked, stat_node};
use super::{Node, SHOWN};

/// The descriptor of the session opened last.
static OUTPUT: Output = Output {
    session: AtomicUsize::new(0),
    number: AtomicI32::new(-1),
    node: NodeCells::new(),
};

/// Set by the handler and never cleared: it alone writes to the screen from then on.
static ABORTING: AtomicBool = AtomicBool::new(false);

/// The writes between their look at [`ABORTING`] and their end.
static WRITES: Busy = Busy::new();

/// How many steps of 10 ms the handler waits ([`pause`]), about a second in all, as the panic hook
/// gives up after.
const STEPS: u32 = 100;

/// A session's descriptor for a handler: its number in the table of the session's thread, and the
/// terminal it is. The session's number is taken away first and written last, so that a handler
/// reads the three whole or not at all.
struct Output {
    session: AtomicUsize,
    number: AtomicI32,
    node: NodeCells,
}

impl Output {
    fn record(&self, id: usize, number: libc::c_int, node: Node) {
        // Taken over from isolation under the number it had: nothing changes for a handler.
        if self.session.load(Ordering::SeqCst) == id && self.number.load(Ordering::SeqCst) == number
        {
            return;
        }
        self.session.store(0, Ordering::SeqCst);
        fence(Ordering::Release);
        self.number.store(number, Ordering::SeqCst);
        self.node.store(node);
        self.session.store(id, Ordering::SeqCst);
    }

    /// The descriptor of the session `id` and its terminal's node.
    fn of(&self, id: usize) -> Option<(libc::c_int, [u32; 6])> {
        if self.session.load(Ordering::SeqCst) != id {
            return None;
        }
        let found = (self.number.load(Ordering::SeqCst), self.node.load());
        fence(Ordering::Acquire);
        (self.session.load(Ordering::SeqCst) == id).then_some(found)
    }
}

/// Records the descriptor `number` of the session `id`, whose terminal is `node`.
pub(super) fn record(id: usize, number: libc::c_int, node: Node) {
    OUTPUT.record(id, number, node);
}

/// One write's turn, from before its look at the session until it has ended and told so; `None`
/// once a handler is leaving the screen.
pub(super) struct Turn(());

impl Turn {
    pub(super) fn take() -> Option<Self> {
        if !WRITES.enter() {
            return None;
        }
        let turn = Self(());
        // Counted first: a handler that finds no write counted has shut this one out.
        (!ABORTING.load(Ordering::SeqCst)).then_some(turn)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        WRITES.leave();
    }
}

/// From the handler of SIGABRT: writes `clearing` to the terminal of the session `id`, unless it
/// had `left` by the end of the write at work or shown nothing. Whether the screen is left. It gives
/// up after [`STEPS`], as on a terminal whose output is stopped, and where the calling thread's
/// table names another file by the session's number. No lock and no allocation.
pub(crate) fn screen_abort(id: usize, clearing: &[u8], left: impl Fn() -> bool) -> bool {
    // The copy comes first: a leave refused from the next step on closes the descriptor.
    let Some(copy) = OUTPUT
        .of(id)
        .and_then(|(number, node)| checked_copy(number, node))
    else {
        return left();
    };
    ABORTING.store(true, Ordering::SeqCst);
    // What the program shows goes from behind another one too: a stop here would keep it up.
    let _unstopped = SignalsBlocked::output_stop();
    let mut steps = STEPS;
    // One look without a write is enough: a writer counted after it was shut out, and is counted
    // for a moment only, each time it tries again.
    let quiet = loop {
        if !WRITES.busy() {
            break true;
        }
        if steps == 0 {
            break false;
        }
        pause();
        steps -= 1;
    };
    // A write still at work could put its text on the main screen, once left. With none at work
    // nothing more is shown.
    let nothing_to_clear = || left() || !SHOWN.load(Ordering::SeqCst);
    let done = quiet && (nothing_to_clear() || write_out(copy, clearing, steps));
    // SAFETY: the copy made above, which nothing else holds.
    unsafe { libc::close(copy) };
    done
}

/// A copy of the descriptor `number`, where it is the terminal `node`, open for writing alone and
/// without waiting. The number is looked at before it is copied, and the copy after, as closing a
/// copy of another file would drop its locks.
fn checked_copy(number: libc::c_int, node: [u32; 6]) -> Option<libc::c_int> {
    let here = |descriptor| stat_node(descriptor).map(NodeCells::halves) == Some(node);
    if !here(number) {
        return None;
    }
    // SAFETY: F_DUPFD_CLOEXEC takes a descriptor and a number and makes a new descriptor.
    let copy = unsafe { libc::fcntl(number, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return None;
    }
    // SAFETY: fcntl with F_GETFL takes integers and only asks.
    let flags = unsafe { libc::fcntl(copy, libc::F_GETFL) };
    if here(copy)
        && flags != -1
        && flags & libc::O_NONBLOCK != 0
        && flags & libc::O_ACCMODE == libc::O_WRONLY
    {
        return Some(copy);
    }
    // SAFETY: the copy just made, which nothing else holds.
    unsafe { libc::close(copy) };
    None
}

/// Writes `bytes` whole to `output`, which does not wait, trying again after each of `steps`.
fn write_out(output: libc::c_int, bytes: &[u8], mut steps: u32) -> bool {
    let mut rest = bytes;
    loop {
        // SAFETY: write reads at most `rest.len()` bytes of `rest`, which lives for the call.
        let wrote = unsafe { libc::write(output, rest.as_ptr().cast(), rest.len()) };
        match usize::try_from(wrote) {
            Ok(wrote) => rest = rest.get(wrote..).unwrap_or_default(),
            Err(_) => match io::Error::last_os_error().kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => {}
                _ => return false,
            },
        }
        if rest.is_empty() {
            return true;
        }
        if steps == 0 {
            return false;
        }
        steps -= 1;
        pause();
    }
}
