// long: the private screen's session, its thread and the lending of its terminal, which read best together.
//! The private screen on Unix ([`crate::PrivateScreen`]): each session's writes are made by a
//! thread of its own, through a descriptor of the terminal it was entered on that the thread
//! alone holds, so that no other thread's descriptor table matters. While isolation is entered on
//! Linux the thread gives way, so that the process can have one thread then ([`screen_pause`]). Of
//! the signal handlers SIGABRT's alone writes here, to leave the screen ([`aborting`]).
#![allow(
    unsafe_code,
    reason = "isatty, fstat, fcntl, pselect, ttyname_r, open and write are foreign functions"
)]

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::AtomicU8;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};
use std::thread::{JoinHandle, ThreadId};
use std::time::{Duration, Instant};

use super::front;
use super::terminal::{SignalsBlocked, multiplexer, open_output_stop, within_reach};

mod aborting;

pub(crate) use aborting::screen_abort;

/// A terminal's node: its file system, its inode and the device it names.
pub(super) type Node = (libc::dev_t, libc::ino_t, libc::dev_t);

/// The descriptor [`screen_prepare`] opened, kept for the process.
static ENDPOINT: Mutex<Option<Prepared>> = Mutex::new(None);

/// A prepared descriptor and the thread that opened it, which alone lends a copy of it to a
/// session's thread: in another thread's table its number may name a description of the same
/// terminal that another holder owns and may set to wait. With them the node of the descriptor
/// and that of standard error's terminal, which it was checked to be when it was opened: they
/// differ where it was opened through `/dev/tty`, which is told apart before isolation alone.
struct Prepared {
    descriptor: OwnedFd,
    thread: ThreadId,
    own: Node,
    terminal: Node,
}

/// A copy of the prepared descriptor, for a session's thread, with the nodes it was opened with.
struct LentCopy {
    copy: OwnedFd,
    own: Node,
    terminal: Node,
}

/// The session up now, where one is: its thread, or its descriptor held while isolation is
/// entered.
static LINK: Mutex<Option<Session>> = Mutex::new(None);

/// How a session's writes go out.
enum Session {
    Thread(Link),
    /// While isolation is entered on Linux: each caller writes in turn, holding [`LINK`].
    #[cfg(target_os = "linux")]
    Held(Held),
}

impl Session {
    const fn owner(&self) -> usize {
        match self {
            Self::Thread(link) => link.owner,
            #[cfg(target_os = "linux")]
            Self::Held(held) => held.owner,
        }
    }

    /// The process the session belongs to: a child of `fork` has a copy and no thread.
    const fn pid(&self) -> u32 {
        match self {
            Self::Thread(link) => link.pid,
            #[cfg(target_os = "linux")]
            Self::Held(held) => held.pid,
        }
    }
}

/// A session's thread: it holds the session's descriptor, takes the writes in the order they
/// come, and closes the descriptor and ends once its queue closes.
struct Link {
    owner: usize,
    /// The process that started it: a child of `fork` has a copy of the queue and no thread.
    pid: u32,
    thread: ThreadId,
    /// The thread that started it, whose descriptor table it shares.
    #[cfg(target_os = "linux")]
    starter: ThreadId,
    /// The session's descriptor, by its number in the thread's table, and its node.
    output: libc::c_int,
    #[cfg(target_os = "linux")]
    own: Node,
    /// The thread's number as `/proc` names it, on Linux; 0 elsewhere or where it cannot be read.
    task: u64,
    requests: mpsc::Sender<Ask>,
    handle: JoinHandle<()>,
}

/// A session's descriptor, given back by its thread for isolation, and its node.
#[cfg(target_os = "linux")]
struct Held {
    owner: usize,
    pid: u32,
    output: OwnedFd,
    own: Node,
}

/// What a session's thread is asked.
enum Ask {
    Write(Request),
    /// To give its descriptor back and end ([`screen_pause`]).
    #[cfg(target_os = "linux")]
    Hand(Handing),
}

/// A request that the session's thread give its descriptor back, unless the one who asked gave up
/// by the time the thread comes to it: [`ASKED`], then [`TAKEN`] by the thread or [`GIVEN_UP`].
#[cfg(target_os = "linux")]
struct Handing {
    state: Arc<AtomicU8>,
    back: mpsc::Sender<OwnedFd>,
}

#[cfg(target_os = "linux")]
const ASKED: u8 = 0;
#[cfg(target_os = "linux")]
const TAKEN: u8 = 1;
#[cfg(target_os = "linux")]
const GIVEN_UP: u8 = 2;

/// How long isolation waits for the session's thread to give its descriptor back, behind the
/// writes asked of it before: one waiting on a stopped terminal may hold it longer, and then the
/// thread stays, and isolation finds it.
#[cfg(target_os = "linux")]
const HAND_WITHIN: Duration = Duration::from_secs(1);

/// Where a session's thread takes its descriptor from.
enum Start {
    /// Opened for a new session: the prepared descriptor's copy where it is the one to use.
    Open(Option<LentCopy>),
    /// A held session's own, after isolation.
    #[cfg(target_os = "linux")]
    Again(OwnedFd),
}

impl Start {
    /// The held descriptor, which a start that failed gives back.
    fn into_held(self) -> Option<OwnedFd> {
        match self {
            Self::Open(_) => None,
            #[cfg(target_os = "linux")]
            Self::Again(output) => Some(output),
        }
    }
}

/// What a session's thread tells once it holds its descriptor: its own number as `/proc` names
/// it, and the descriptor's number and node, or why it could not.
type Opened = (u64, Result<(libc::c_int, Node), Refused>);

/// A thread's start that failed, and the held descriptor it gives back.
struct Refused {
    error: io::Error,
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            dead_code,
            reason = "a descriptor is held for isolation on Linux alone"
        )
    )]
    output: Option<OwnedFd>,
}

/// Whether anything of the session is on its terminal, written by [`write_whole`]. Until then there
/// is nothing to clear, and a clearing would take what the main screen shows: neither the session's
/// thread nor the handler of SIGABRT writes one.
static SHOWN: AtomicBool = AtomicBool::new(false);

/// How often a handler had asked for the terminal ([`front::asked`]) when the session began.
static ASKED_BEFORE: AtomicUsize = AtomicUsize::new(0);

/// Tells whether a write may still go out for its session, or why not.
type Takes = dyn Fn() -> io::Result<()> + Send;

/// A write for the session's thread, and where its outcome goes.
struct Request {
    bytes: Bytes,
    session: Box<Takes>,
    cleared: Option<Box<dyn FnOnce() + Send>>,
    deadline: Option<Instant>,
    reply: mpsc::Sender<io::Result<()>>,
}

/// What a write sends: a control sequence, or the caller's own text, by its place. No copy is
/// made, so the text stays where the caller keeps it, locked and wiped as it is there.
enum Bytes {
    Fixed(&'static [u8]),
    Borrowed { start: *const u8, len: usize },
}

// SAFETY: a borrowed text is read only by the session's thread, through a request a [`Lent`]
// waits on, or by its caller itself while the session is held: the text outlives the request on
// every way out of its caller (below).
unsafe impl Send for Bytes {}

impl Bytes {
    fn as_slice(&self) -> &[u8] {
        match *self {
            Self::Fixed(bytes) => bytes,
            // SAFETY: a pointer and a length taken from one `&str`, alive while the request is
            // ([`Lent`]).
            Self::Borrowed { start, len } => unsafe { std::slice::from_raw_parts(start, len) },
        }
    }
}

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
/// returns its number; the same one again, on the thread that prepared it, where it was prepared
/// already. It starts no thread.
pub(crate) fn screen_prepare() -> io::Result<Option<i32>> {
    let mut endpoint = ENDPOINT.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(prepared) = endpoint.as_ref() {
        if prepared.thread != std::thread::current().id() {
            return Err(io::Error::other(
                "the prepared descriptor belongs to the thread that prepared it",
            ));
        }
        return Ok(Some(prepared.descriptor.as_raw_fd()));
    }
    let (copy, node) = standard_error_copy()?;
    let prepared = open_anew(&copy, node).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "standard error's terminal opens neither by a name of its own nor as the \
             controlling terminal",
        )
    })?;
    let number = prepared.as_raw_fd();
    let own =
        terminal_node(number).ok_or_else(|| io::Error::other("the terminal opened is none"))?;
    *endpoint = Some(Prepared {
        descriptor: prepared,
        thread: std::thread::current().id(),
        own,
        terminal: node,
    });
    Ok(Some(number))
}

/// A copy of `descriptor`, numbered 3 or above, which nothing else holds.
fn copy_of(descriptor: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: F_DUPFD_CLOEXEC takes a descriptor and a number and makes a new descriptor.
    let copy = unsafe { libc::fcntl(descriptor, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor just made, which nothing else holds.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

/// A copy of standard error, taken once, and the node of the terminal it is: what is checked is
/// what is kept. Refused where it is no terminal.
fn standard_error_copy() -> io::Result<(OwnedFd, Node)> {
    let copy = copy_of(libc::STDERR_FILENO)?;
    let node = terminal_node(copy.as_raw_fd())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "standard error is no terminal"))?;
    Ok((copy, node))
}

/// Before a session is up: what a handler asks from then on, and what is shown, is this one's.
pub(crate) fn screen_begins() {
    ASKED_BEFORE.store(front::asked(), Ordering::SeqCst);
    SHOWN.store(false, Ordering::SeqCst);
}

/// Starts the session `id`'s thread from the calling one, whose descriptor table it shares, and
/// returns once the thread holds its descriptor, or with the reason it could not. An earlier
/// session, let go without its close, ends first.
pub(crate) fn screen_open(id: usize) -> io::Result<()> {
    let mut slot = LINK.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(old) = slot.take()
        && old.pid() == std::process::id()
    {
        let_go(old);
    }
    // A copy of the prepared descriptor, taken here only by the thread that prepared it.
    let lent = {
        let endpoint = ENDPOINT.lock().unwrap_or_else(PoisonError::into_inner);
        endpoint
            .as_ref()
            .filter(|prepared| prepared.thread == std::thread::current().id())
            .and_then(|prepared| {
                let copy = copy_of(prepared.descriptor.as_raw_fd()).ok()?;
                Some(LentCopy {
                    copy,
                    own: prepared.own,
                    terminal: prepared.terminal,
                })
            })
    };
    let link = start_thread(id, Start::Open(lent)).map_err(|refused| refused.error)?;
    *slot = Some(Session::Thread(link));
    Ok(())
}

/// Starts a thread for the session `id` that takes its descriptor from `start`, once the thread
/// is there, so that a start that fails gives a held descriptor back.
fn start_thread(id: usize, start: Start) -> Result<Link, Refused> {
    let (opened, ready) = mpsc::channel();
    let (requests, queue) = mpsc::channel();
    let (given, taken) = mpsc::channel();
    // Every signal blocked for the thread, which keeps the mask and opens SIGTTOU itself: no
    // handler of the program runs there but one for SIGTTOU, and a background job that writes
    // where `stty tostop` is set still stops. Nothing is opened here meanwhile.
    let blocked = match SignalsBlocked::new() {
        Ok(blocked) => blocked,
        Err(error) => {
            return Err(Refused {
                error,
                output: start.into_held(),
            });
        }
    };
    let handle = std::thread::Builder::new()
        .name("private-screen".into())
        .spawn(move || serve(id, &taken, &opened, &queue));
    drop(blocked);
    let handle = match handle {
        Ok(handle) => handle,
        Err(error) => {
            return Err(Refused {
                error,
                output: start.into_held(),
            });
        }
    };
    if let Err(mpsc::SendError(start)) = given.send(start) {
        let _ = handle.join();
        return Err(Refused {
            error: ended(),
            output: start.into_held(),
        });
    }
    let (task, started) = ready.recv().unwrap_or_else(|_| {
        (
            0,
            Err(Refused {
                error: ended(),
                output: None,
            }),
        )
    });
    match started {
        #[cfg_attr(
            not(target_os = "linux"),
            expect(
                unused_variables,
                reason = "the node is looked at as isolation takes the descriptor, on Linux"
            )
        )]
        Ok((output, own)) => Ok(Link {
            owner: id,
            pid: std::process::id(),
            thread: handle.thread().id(),
            #[cfg(target_os = "linux")]
            starter: std::thread::current().id(),
            output,
            #[cfg(target_os = "linux")]
            own,
            task,
            requests,
            handle,
        }),
        Err(refused) => {
            let _ = handle.join();
            task_gone(task);
            Err(refused)
        }
    }
}

/// The thread of the session `id`: takes its descriptor from what `taken` brings, tells whether it
/// could, its own number and the descriptor's, then makes the writes asked of it, in turn, until
/// its queue closes; the descriptor closes with it, unless it is asked to give it back.
fn serve(
    id: usize,
    taken: &mpsc::Receiver<Start>,
    opened: &mpsc::Sender<Opened>,
    queue: &mpsc::Receiver<Ask>,
) {
    let Ok(start) = taken.recv() else {
        return;
    };
    let output = match session_from(start) {
        Ok((output, own)) => {
            aborting::record(id, output.as_raw_fd(), own);
            let _ = opened.send((own_task(), Ok((output.as_raw_fd(), own))));
            output
        }
        Err(refused) => {
            let _ = opened.send((own_task(), Err(refused)));
            return;
        }
    };
    for ask in queue {
        match ask {
            Ask::Write(request) => {
                let outcome = write_whole(
                    &output,
                    request.bytes.as_slice(),
                    &*request.session,
                    request.cleared,
                    request.deadline,
                );
                // A caller that gave up by its deadline has no ear for it.
                let _ = request.reply.send(outcome);
            }
            #[cfg(target_os = "linux")]
            Ask::Hand(handing) => {
                if handing
                    .state
                    .compare_exchange(ASKED, TAKEN, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    let _ = handing.back.send(output);
                    return;
                }
            }
        }
    }
}

/// The session's descriptor and its node, from `start`, with SIGTTOU opened on this thread first;
/// a refusal gives a held descriptor back.
fn session_from(start: Start) -> Result<(OwnedFd, Node), Refused> {
    if let Err(error) = open_output_stop() {
        return Err(Refused {
            error,
            output: start.into_held(),
        });
    }
    let output = match start {
        Start::Open(lent) => session_output(lent).map_err(|error| Refused {
            error,
            output: None,
        })?,
        #[cfg(target_os = "linux")]
        Start::Again(output) => output,
    };
    match terminal_node(output.as_raw_fd()) {
        Some(own) => Ok((output, own)),
        None => Err(Refused {
            error: io::Error::other("the private screen's descriptor is no terminal"),
            output: Some(output),
        }),
    }
}

/// The session's own descriptor, in this thread's table: the prepared one's copy `lent` where it
/// is still as it was opened, for writing alone without waiting, and standard error is still the
/// terminal it was opened for, else that terminal opened anew. Refused where neither is there, as after isolation without [`screen_prepare`], or on
/// another thread than the one that prepared: a copy of standard error would share its waiting
/// writes.
fn session_output(lent: Option<LentCopy>) -> io::Result<OwnedFd> {
    let (copy, node) = standard_error_copy()?;
    let output = match lent
        .filter(|lent| lent.terminal == node && as_opened(lent.copy.as_raw_fd(), lent.own))
    {
        Some(lent) => lent.copy,
        None => open_anew(&copy, node).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "standard error's terminal cannot be opened again, as after isolation; \
                 PrivateScreen::prepare before it opens it",
            )
        })?,
    };
    within_reach(output.as_raw_fd())?;
    Ok(output)
}

/// Standard error's terminal, opened anew by the name its copy `copy` has, for writing without
/// waiting, within `pselect`'s reach.
fn open_anew(copy: &OwnedFd, node: Node) -> Option<OwnedFd> {
    let flags = libc::O_WRONLY | libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC;
    reopened(copy, node, flags).filter(|opened| within_reach(opened.as_raw_fd()).is_ok())
}

/// The terminal `copy` is, whose node is `node`, opened anew with `flags`: by the name it has,
/// where the node opened is the very one, else through `/dev/tty` where it is the process's
/// controlling terminal, as after `su`, whose terminal keeps the first user's owner and mode.
/// `None` where it cannot be, as where a sandbox refuses the open.
pub(super) fn reopened(copy: &OwnedFd, node: Node, flags: libc::c_int) -> Option<OwnedFd> {
    by_name(copy, node, flags)
        .or_else(|| controlling(copy, flags))
        // An open takes the lowest free number: a standard stream the caller closed stays closed.
        .and_then(|opened| super::above_streams(opened).ok())
}

/// The terminal `copy` is opened anew by the name it has, where the node opened is `node`; `None`
/// where the name stands for several terminals.
fn by_name(copy: &OwnedFd, node: Node, flags: libc::c_int) -> Option<OwnedFd> {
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

/// The controlling terminal opened anew with `flags` through `/dev/tty`, where `copy` is that
/// terminal. `/dev/tty` checks no owner of the terminal itself; its node names no terminal, so
/// the two answer instead, before the open and after it, as the controlling terminal of the
/// process's session, which has one at most.
fn controlling(copy: &OwnedFd, flags: libc::c_int) -> Option<OwnedFd> {
    if !controls_session(copy.as_raw_fd()) {
        return None;
    }
    // SAFETY: a NUL-terminated name, which open only reads.
    let descriptor = unsafe { libc::open(c"/dev/tty".as_ptr(), flags) };
    if descriptor < 0 {
        return None;
    }
    // SAFETY: the descriptor just opened, which nothing else holds.
    let opened = unsafe { OwnedFd::from_raw_fd(descriptor) };
    (terminal_node(descriptor).is_some()
        && controls_session(descriptor)
        && controls_session(copy.as_raw_fd()))
    .then_some(opened)
}

/// Whether `descriptor` is the controlling terminal of the calling process's session, which
/// `tcgetsid` answers for that terminal alone.
fn controls_session(descriptor: libc::c_int) -> bool {
    // SAFETY: getsid and tcgetsid take integers and only ask.
    let (session, terminal) = unsafe { (libc::getsid(0), libc::tcgetsid(descriptor)) };
    session > 0 && terminal == session
}

/// Whether `output` is the node `node` open for writing alone and without waiting.
fn as_opened(output: libc::c_int, node: Node) -> bool {
    // SAFETY: fcntl with F_GETFL takes integers and only asks.
    let flags = unsafe { libc::fcntl(output, libc::F_GETFL) };
    terminal_node(output) == Some(node)
        && flags != -1
        && flags & libc::O_NONBLOCK != 0
        && flags & libc::O_ACCMODE == libc::O_WRONLY
}

/// Writes `bytes` whole to `output` while `session` holds, by `deadline` where one is given. A
/// clearing of what the session showed has `cleared`, which runs once the last byte is out; where
/// nothing was shown it runs at once, and nothing is written. The session is looked at before each
/// write, and the write follows at once, on this thread alone; waits for room, of 100 ms at most,
/// look again. Each look, its write and `cleared` are one turn, which the handler of SIGABRT waits
/// out before it leaves the screen, and after which it lets none begin.
fn write_whole(
    output: &OwnedFd,
    bytes: &[u8],
    session: &Takes,
    cleared: Option<Box<dyn FnOnce() + Send>>,
    deadline: Option<Instant>,
) -> io::Result<()> {
    let descriptor = output.as_raw_fd();
    // The thread's own mask, every signal but SIGTTOU blocked, also for the waits.
    let blocked = SignalsBlocked::for_output()?;
    let mut rest = bytes;
    let mut room = true;
    while !rest.is_empty() {
        if deadline.is_some_and(|end| Instant::now() >= end) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if cleared.is_some() && !SHOWN.load(Ordering::SeqCst) {
            session()?;
            break;
        }
        // Behind another program, where `stty tostop` is set, a write waits for the front. Once a
        // handler asked for the terminal it stops nowhere: what the session shows is cleared from
        // behind too, and one that shows nothing leaves the other program's screen alone.
        let mut unstopped = None;
        if front::stops_writes(descriptor) {
            let before = front::asked();
            if before == ASKED_BEFORE.load(Ordering::SeqCst) {
                if front::come_to_front(descriptor, before).is_err() {
                    // Of a process that is ending, the count may be a moment behind.
                    super::signals::pause();
                    continue;
                }
            } else if SHOWN.load(Ordering::SeqCst) || session().is_err() {
                unstopped = SignalsBlocked::output_stop().ok();
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "a signal handler asked for the terminal before anything was shown on it",
                ));
            }
        }
        let Some(turn) = aborting::Turn::take() else {
            return Err(io::Error::other("the process is aborting"));
        };
        session()?;
        if !room {
            drop(turn);
            room = wait_writable(descriptor, &blocked, deadline)?;
            continue;
        }
        #[cfg(test)]
        pause_for_test();
        // SAFETY: write reads at most `rest.len()` bytes of `rest`, which lives for the call; the
        // descriptor does not wait.
        let wrote = unsafe { libc::write(descriptor, rest.as_ptr().cast(), rest.len()) };
        let error = io::Error::last_os_error();
        drop(unstopped);
        match usize::try_from(wrote) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(wrote) => {
                SHOWN.store(true, Ordering::SeqCst);
                rest = rest.get(wrote..).unwrap_or_default();
            }
            Err(_) if error.kind() == io::ErrorKind::WouldBlock => room = false,
            Err(_) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(error),
        }
        if rest.is_empty() {
            // Within the turn.
            cleared.into_iter().for_each(|cleared| cleared());
            return Ok(());
        }
    }
    cleared.into_iter().for_each(|cleared| cleared());
    Ok(())
}

/// Asks the session's thread to write `bytes` whole while `session` holds, as [`write_whole`],
/// and waits for its answer, by `deadline` where one is given: the deadline covers the queue's
/// turn and the answer. `cleared` runs on that thread once the last byte is out, also after the
/// caller gave up.
pub(crate) fn screen_write(
    bytes: &'static [u8],
    session: impl Fn() -> io::Result<()> + Send + 'static,
    cleared: Option<Box<dyn FnOnce() + Send>>,
    deadline: Option<Instant>,
) -> io::Result<()> {
    let (reply, answer) = mpsc::channel();
    ask(
        Bytes::Fixed(bytes),
        Box::new(session),
        cleared,
        deadline,
        reply,
    )?;
    let Some(deadline) = deadline else {
        return answer.recv().unwrap_or_else(|_| Err(ended()));
    };
    match answer.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(outcome) => outcome,
        Err(RecvTimeoutError::Timeout) => Err(io::ErrorKind::TimedOut.into()),
        Err(RecvTimeoutError::Disconnected) => Err(ended()),
    }
}

/// Writes `text` whole to the session's terminal, as [`screen_write`], straight from where the
/// caller keeps it, without a deadline.
pub(crate) fn screen_text(
    text: &str,
    session: impl Fn() -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    let (bytes, reply, lent) = Lent::new(text);
    // A request refused before the queue took it is dropped unread, its answer with it.
    ask(bytes, Box::new(session), None, None, reply)?;
    lent.outcome()
}

/// A text lent to the session's thread for one write. It waits, in its drop too, until the
/// thread has answered or dropped the request, which it does only after its last read of the
/// text: no way out of the caller, a panic included, ends the borrow before that.
struct Lent<'a> {
    answer: mpsc::Receiver<io::Result<()>>,
    answered: bool,
    text: std::marker::PhantomData<&'a str>,
}

impl<'a> Lent<'a> {
    /// The text as a request's bytes, where its answer goes, and the guard of the borrow.
    fn new(text: &'a str) -> (Bytes, mpsc::Sender<io::Result<()>>, Self) {
        let (reply, answer) = mpsc::channel();
        let bytes = Bytes::Borrowed {
            start: text.as_ptr(),
            len: text.len(),
        };
        let lent = Self {
            answer,
            answered: false,
            text: std::marker::PhantomData,
        };
        (bytes, reply, lent)
    }

    fn outcome(mut self) -> io::Result<()> {
        let outcome = self.answer.recv().unwrap_or_else(|_| Err(ended()));
        self.answered = true;
        outcome
    }
}

impl Drop for Lent<'_> {
    fn drop(&mut self) {
        if !self.answered {
            // An answer, or the request dropped: either way its last read is done.
            let _ = self.answer.recv();
        }
    }
}

fn ended() -> io::Error {
    io::Error::other("the private screen's thread ended")
}

/// Puts a write in the session's queue, by `deadline` where one is given; its answer goes to
/// `reply`.
fn ask(
    bytes: Bytes,
    session: Box<Takes>,
    cleared: Option<Box<dyn FnOnce() + Send>>,
    deadline: Option<Instant>,
    reply: mpsc::Sender<io::Result<()>>,
) -> io::Result<()> {
    // A look first: a session left, and a child of `fork`, stop here, before the queue.
    session()?;
    let slot = lock_by(&LINK, deadline)?;
    let link = match slot.as_ref() {
        Some(session) if session.pid() != std::process::id() => {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Some(Session::Thread(link)) => link,
        #[cfg(target_os = "linux")]
        Some(Session::Held(held)) => {
            // While isolation is entered: the write goes out from this thread, in the turn the
            // lock gives, where its table names the descriptor as the session's thread held it.
            let outcome = if as_opened(held.output.as_raw_fd(), held.own) {
                write_whole(&held.output, bytes.as_slice(), &*session, cleared, deadline)
            } else {
                Err(io::Error::other(
                    "the private screen's descriptor is not this thread's",
                ))
            };
            let _ = reply.send(outcome);
            return Ok(());
        }
        None => return Err(io::ErrorKind::NotConnected.into()),
    };
    if link.thread == std::thread::current().id() {
        // A panic hook on that very thread: it would wait for itself.
        return Err(io::Error::other(
            "the private screen's thread cannot wait for itself",
        ));
    }
    let request = Request {
        bytes,
        session,
        cleared,
        deadline,
        reply,
    };
    // A refused send hands the request back, dropped here unread.
    link.requests.send(Ask::Write(request)).map_err(|_| ended())
}

/// `lock`, by `deadline` where one is given.
fn lock_by<T>(lock: &Mutex<T>, deadline: Option<Instant>) -> io::Result<MutexGuard<'_, T>> {
    let Some(deadline) = deadline else {
        return Ok(lock.lock().unwrap_or_else(PoisonError::into_inner));
    };
    while Instant::now() < deadline {
        let guard = match lock.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                std::thread::yield_now();
                continue;
            }
        };
        // Taken just as the deadline passed, it lets no late work begin.
        if Instant::now() < deadline {
            return Ok(guard);
        }
        break;
    }
    Err(io::ErrorKind::TimedOut.into())
}

/// Where a test asked for it, holds the session's thread just before its next write, until the
/// test lets it go: 1 asked, 2 held, anything else let go.
#[cfg(test)]
pub(crate) static PAUSE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(test)]
fn pause_for_test() {
    use std::sync::atomic::Ordering::SeqCst;
    if PAUSE.compare_exchange(1, 2, SeqCst, SeqCst).is_ok() {
        while PAUSE.load(SeqCst) == 2 {
            std::thread::yield_now();
        }
    }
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

/// The number of the descriptor the session `id` writes through, the same while isolation is
/// entered and after it, as the descriptor only changes hands; `None` where it is not up.
pub(crate) fn screen_channel(id: usize) -> Option<i32> {
    let slot = LINK.lock().unwrap_or_else(PoisonError::into_inner);
    let session = slot.as_ref().filter(|session| session.owner() == id)?;
    Some(match session {
        Session::Thread(link) => link.output,
        #[cfg(target_os = "linux")]
        Session::Held(held) => held.output.as_raw_fd(),
    })
}

/// Nothing to put back on Unix.
pub(crate) const fn screen_mode_back(_id: usize, _deadline: Option<Instant>) -> bool {
    true
}

/// Lets go of the session `id`, where it is still that session: its thread's queue closes, and
/// once the writes asked before are done it closes its descriptor and ends, which this waits for.
pub(crate) fn screen_close(id: usize) {
    let mut slot = LINK.lock().unwrap_or_else(PoisonError::into_inner);
    if slot
        .as_ref()
        .is_some_and(|session| session.owner() == id && session.pid() == std::process::id())
        && let Some(old) = slot.take()
    {
        let_go(old);
    }
}

/// Lets go of `session`, this process's: its thread ends ([`finish`]); a held descriptor closes
/// where this thread's table still names it as the session's, else it stays open, owned by
/// nothing, as the number there may be another holder's.
fn let_go(session: Session) {
    match session {
        Session::Thread(link) => finish(link),
        #[cfg(target_os = "linux")]
        Session::Held(held) => {
            if !as_opened(held.output.as_raw_fd(), held.own) {
                let _ = std::os::fd::IntoRawFd::into_raw_fd(held.output);
            }
        }
    }
}

/// While isolation is entered on Linux: the session's thread, where one is up in this process and
/// the calling thread started it, gives its descriptor back and ends, so that isolation can find
/// one thread and reach the whole process. Writes meanwhile go out from their callers' threads in
/// turn. The guard's drop starts a new thread, which takes the isolation of the calling thread;
/// where it cannot, the session stays held. `None` where the thread does not give way within
/// [`HAND_WITHIN`], as behind a write that waits on a stopped terminal: it stays then.
#[cfg(target_os = "linux")]
pub(crate) fn screen_pause() -> Option<Resume> {
    let mut slot = LINK.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(Session::Thread(link)) = slot.as_ref() else {
        return None;
    };
    // The number names the descriptor in this table as in the thread's, which it shares.
    if link.pid != std::process::id()
        || link.starter != std::thread::current().id()
        || !as_opened(link.output, link.own)
    {
        return None;
    }
    let state = Arc::new(AtomicU8::new(ASKED));
    let (back, given) = mpsc::channel();
    let handing = Handing {
        state: Arc::clone(&state),
        back,
    };
    link.requests.send(Ask::Hand(handing)).ok()?;
    let output = match given.recv_timeout(HAND_WITHIN) {
        Ok(output) => output,
        // Given up, unless the thread took the request meanwhile: its descriptor comes then.
        Err(_) => {
            if state
                .compare_exchange(ASKED, GIVEN_UP, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return None;
            }
            given.recv().ok()?
        }
    };
    let Some(Session::Thread(link)) = slot.take() else {
        return None;
    };
    let (owner, own, task) = (link.owner, link.own, link.task);
    drop(link.requests);
    let _ = link.handle.join();
    task_gone(task);
    *slot = Some(Session::Held(Held {
        owner,
        pid: std::process::id(),
        output,
        own,
    }));
    Some(Resume { owner })
}

/// The session [`screen_pause`] held, given a thread again on drop.
#[cfg(target_os = "linux")]
pub(crate) struct Resume {
    owner: usize,
}

#[cfg(target_os = "linux")]
impl Drop for Resume {
    fn drop(&mut self) {
        let mut slot = LINK.lock().unwrap_or_else(PoisonError::into_inner);
        let held = match slot.take() {
            Some(Session::Held(held))
                if held.owner == self.owner && held.pid == std::process::id() =>
            {
                held
            }
            // Left meanwhile, or another's.
            other => {
                *slot = other;
                return;
            }
        };
        // The new thread shares this table, which must name the descriptor as it was opened.
        if !as_opened(held.output.as_raw_fd(), held.own) {
            *slot = Some(Session::Held(held));
            return;
        }
        let Held {
            owner,
            pid,
            output,
            own,
        } = held;
        *slot = match start_thread(owner, Start::Again(output)) {
            Ok(link) => Some(Session::Thread(link)),
            Err(Refused {
                output: Some(output),
                ..
            }) => Some(Session::Held(Held {
                owner,
                pid,
                output,
                own,
            })),
            Err(_) => None,
        };
    }
}

/// Closes `link`'s queue and waits for its thread to end, unless this is that thread.
fn finish(link: Link) {
    let Link {
        thread,
        task,
        requests,
        handle,
        ..
    } = link;
    drop(requests);
    if thread != std::thread::current().id() {
        let _ = handle.join();
        task_gone(task);
    }
}

/// The calling thread's number as `/proc` names it, on Linux, through `/proc/thread-self`
/// (`<process>/task/<thread>`): the view that [`task_gone`] reads, which `gettid` does not give
/// where `/proc` belongs to another PID namespace. 0 elsewhere, or where it cannot be read.
fn own_task() -> u64 {
    #[cfg(target_os = "linux")]
    return std::fs::read_link("/proc/thread-self")
        .ok()
        .and_then(|link| link.to_str()?.rsplit('/').next()?.parse().ok())
        .unwrap_or(0);
    #[cfg(not(target_os = "linux"))]
    0
}

/// Waits, 100 ms at most, until the kernel no longer counts the joined thread `task`: Linux lets
/// a join return once the thread's number is cleared, before it takes the thread off the
/// process's count, so a program that left its screen and then isolated itself could be told it
/// has two threads. Where `/proc` cannot be read, as after isolation, or the thread could not
/// read its own number there, it waits for nothing.
fn task_gone(task: u64) {
    #[cfg(target_os = "linux")]
    {
        let entry = format!("/proc/self/task/{task}");
        let until = Instant::now() + Duration::from_millis(100);
        while task != 0 && std::path::Path::new(&entry).exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = task;
}

/// Whether standard output and standard error are one terminal: the same device node, by its file
/// system, its inode and the device it names, as two pseudo-terminals of separate `devpts` mounts
/// can have one device number.
pub(crate) fn output_on_screen() -> bool {
    same_terminal(libc::STDOUT_FILENO, libc::STDERR_FILENO)
}

/// Whether `stream` is a terminal, by its node: not the controller of one.
pub(crate) fn on_terminal(stream: std::os::fd::BorrowedFd<'_>) -> bool {
    terminal_node(stream.as_raw_fd()).is_some()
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

    #[cfg(target_os = "linux")]
    #[test]
    fn an_abort_leaves_the_screen_whoever_knocks() {
        super::super::alone(module_path!(), "an_abort_beside_a_writer_it_shut_out");
    }

    /// A writer that the handler of SIGABRT shut out is counted for a moment each time it tries
    /// again; the screen is left all the same. Apart from the check above, as nothing writes to a
    /// screen any more in a process whose handler has begun.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "run in a process of its own by the check above"]
    fn an_abort_beside_a_writer_it_shut_out() {
        const ABORTS: usize = 50;
        if !super::super::is_alone() {
            return;
        }
        let (_controller, terminal) = pseudo_terminal();
        let node = terminal_node(terminal.as_raw_fd()).unwrap();
        let output = open_anew(&terminal, node).unwrap();
        aborting::record(1, output.as_raw_fd(), node);
        let done = AtomicBool::new(false);
        let left = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    drop(aborting::Turn::take());
                }
            });
            let left = (0..ABORTS)
                .filter(|_| screen_abort(1, b"left", || false))
                .count();
            done.store(true, Ordering::SeqCst);
            left
        });
        assert_eq!(left, ABORTS);
        assert!(aborting::Turn::take().is_none(), "a write after the abort");
    }

    /// A wait for room on a terminal that takes nothing ends by its deadline, not after a whole
    /// slice.
    #[test]
    fn a_wait_for_room_ends_by_its_deadline() {
        // A pipe nobody reads, filled: unlike a terminal, which moves its output on by itself,
        // it never has room again.
        let (_reader, mut writer) = io::pipe().unwrap();
        let descriptor = writer.as_raw_fd();
        super::super::set_waiting(descriptor, false);
        let full = loop {
            match io::Write::write(&mut writer, &[b'x'; 4096]).map_err(|error| error.kind()) {
                Ok(_) | Err(io::ErrorKind::Interrupted) => {}
                Err(refused) => break refused,
            }
        };
        assert_eq!(full, io::ErrorKind::WouldBlock);
        let blocked = SignalsBlocked::for_output().unwrap();
        // The shortest of some: the system can hold up any one of them, and a whole slice is in all
        // where it is in one.
        let waits = (0..20).map(|_| {
            let start = Instant::now();
            let room = wait_writable(descriptor, &blocked, Some(start + Duration::from_millis(5)));
            assert!(!room.unwrap());
            start.elapsed()
        });
        let shortest = waits.min().unwrap();
        assert!(shortest < Duration::from_millis(60), "{shortest:?}");
    }

    /// A panic of the caller, its text lent: the unwinding waits in the guard's drop until the
    /// reader lets go, so that the text, dropped after the guard, is read whole first.
    #[test]
    #[allow(clippy::panic, reason = "the unwinding is what is tested")]
    fn a_lent_text_outlives_its_reader_through_a_panic() {
        static READ: AtomicBool = AtomicBool::new(false);
        let (readers, reader) = mpsc::channel();
        let said = crate::panics::panic_of(|| {
            let text = String::from("lent words");
            let (bytes, reply, lent) = Lent::new(&text);
            let reading = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                let read = bytes.as_slice().to_vec();
                READ.store(true, Ordering::SeqCst);
                drop(reply);
                read
            });
            readers.send(reading).unwrap();
            let _lent = lent;
            panic!("on purpose");
        });
        // Asked at once: a panic alone can take as long as the reader does.
        let waited = READ.load(Ordering::SeqCst);
        assert_eq!(said.as_deref(), Some("on purpose"));
        assert!(waited, "the unwinding went on before the text was read");
        assert_eq!(reader.recv().unwrap().join().unwrap(), b"lent words");
    }

    /// A request taken into a queue and dropped there unread, as when the session's thread ended:
    /// the guard's wait ends at once, with an error.
    #[test]
    fn a_lent_text_is_given_back_when_its_request_is_dropped() {
        let text = String::from("lent words");
        let (bytes, reply, lent) = Lent::new(&text);
        let (queue, taken) = mpsc::channel();
        queue.send((bytes, reply)).unwrap();
        drop(taken);
        let (outcome, took) = crate::patience::unpaused(|_| lent.outcome());
        assert!(outcome.is_err());
        assert!(took < Duration::from_secs(1), "{took:?}");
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
