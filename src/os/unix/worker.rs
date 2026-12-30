//! The parent's side of a Unix worker: the launch by `posix_spawn` with a private channel each
//! way, the terminal for a worker on it, reads and writes with a deadline, and the end.
#![allow(
    unsafe_code,
    reason = "posix_spawn with what it is given, dlsym, the signal masks, fcntl, close_range, poll \
              and send are foreign"
)]

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(coverage)]
use std::os::unix::ffi::OsStrExt;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::ptr;
use std::sync::mpsc;

use super::above_streams;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use super::child;
use super::child::Child;
#[cfg(target_os = "linux")]
use super::copy_above_streams;
use super::terminal::SignalsBlocked;
use crate::worker::{Until, late};

/// The parent's end of a worker: the worker's standard input and output, and the process.
pub(crate) struct WorkerProcess {
    pub(crate) to: Option<File>,
    pub(crate) from: Option<File>,
    child: Child,
    exited: std::sync::Mutex<mpsc::Receiver<bool>>,
}

impl WorkerProcess {
    /// Spawns this program with piped input and output on Linux and macOS. It receives the
    /// worker setting and, in an instrumented build, the profile output path. A dedicated
    /// launcher thread uses an ordinary stack for spawn implementations that fork.
    /// With a deadline, nothing is launched once it has passed, checked on entry and again just
    /// before the launch, in the launcher thread or Linux's private one, and the wait for the
    /// launcher thread ends there
    /// too: a launch that has not returned by then fails with `TimedOut`, and the launcher ends
    /// its worker (see [`deliver`]).
    pub(crate) fn start(
        setting: &str,
        terminal: bool,
        deadline: Option<std::time::Instant>,
    ) -> io::Result<Self> {
        if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
            return Err(late());
        }
        // Linux starts the very file this process runs, even after its path came to name another;
        // other systems have only the path.
        #[cfg(target_os = "linux")]
        let program = c"/proc/self/exe".to_owned();
        #[cfg(not(target_os = "linux"))]
        let program = CString::new(std::os::unix::ffi::OsStringExt::into_vec(
            std::env::current_exe()?.into_os_string(),
        ))?;
        let terminal = if terminal { own_terminal()? } else { None };
        #[cfg_attr(
            not(coverage),
            expect(unused_mut, reason = "one variable without coverage")
        )]
        let mut variables = vec![variable(crate::worker::WORKER, setting.as_bytes())?];
        // A measurement of coverage counts the worker as well: built for one, the worker gets the
        // name of the profile beside its setting, and no other variable of its parent's.
        #[cfg(coverage)]
        if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
            variables.push(variable("LLVM_PROFILE_FILE", profile.as_bytes())?);
        }
        let (input, to) = channel()?;
        #[cfg(target_vendor = "apple")]
        no_sigpipe(&to)?;
        let (from, output) = channel()?;
        let streams = [input, output];
        // Reserve the waiter before creating a child. It remains responsible for reaping
        // even when the parent cannot terminate the worker or drops a failed startup.
        #[cfg(target_os = "linux")]
        crate::os::linux::prepare_secret_pages();
        // No buffer: the child is handed over only to a start that still takes it.
        let (ready, started) = mpsc::sync_channel(0);
        let (done, exited) = mpsc::sync_channel(1);
        // The thread takes the mask of this one, every signal blocked from its start: it sleeps as
        // long as the worker lives, and macOS keeps a signal for the first thread that lets it
        // through, also where another one is awake. The worker starts with none blocked.
        let blocked = SignalsBlocked::new()?;
        let waiter = std::thread::Builder::new()
            .name("worker-wait".into())
            .spawn(move || {
                let tty = terminal.as_ref().map(AsRawFd::as_raw_fd);
                // The deadline is checked again just before the launch, as this thread, or the
                // private launcher of Linux, may start late; the launch itself takes its own time.
                let child = spawn(&program, &variables, &streams, tty, false, deadline);
                drop((streams, terminal));
                deliver(child, &ready, &done);
            });
        drop(blocked);
        waiter?;
        let stopped = || io::Error::other("worker launcher stopped");
        let child = match deadline {
            None => started.recv().map_err(|_| stopped())??,
            Some(deadline) => started
                .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                .map_err(|error| match error {
                    mpsc::RecvTimeoutError::Timeout => late(),
                    mpsc::RecvTimeoutError::Disconnected => stopped(),
                })??,
        };
        Ok(Self {
            to: Some(File::from(to)),
            from: Some(File::from(from)),
            child,
            exited: std::sync::Mutex::new(exited),
        })
    }

    /// The descriptors of the channels still open and those that stand for the process, where
    /// Linux gave any, sorted.
    pub(crate) fn channels(&self) -> Vec<i32> {
        let mut held: Vec<i32> = [&self.to, &self.from]
            .into_iter()
            .flatten()
            .map(AsRawFd::as_raw_fd)
            .chain(self.child.descriptors())
            .collect();
        held.sort_unstable();
        held
    }

    /// Closes both channels: a worker waiting to read ends, and so does one waiting to write.
    pub(crate) fn close(&mut self) {
        self.to = None;
        self.from = None;
    }

    /// Runs `work`, whose every read and write keeps the deadline and the cancel by itself. The
    /// clock decides at the end too: an answer read past the deadline, which poll's steps of a
    /// millisecond let through, is late all the same (see [`settled`]).
    pub(crate) fn exchanging<'a, T>(
        &mut self,
        until: Until<'a>,
        work: impl FnOnce(&mut Self, Until<'a>) -> io::Result<T>,
    ) -> io::Result<T> {
        let result = work(self, until);
        settled(result, until.deadline, std::time::Instant::now())
    }

    /// Reads all of `buffer` from the worker; once the deadline passes or a cancel comes, fails
    /// instead of waiting on, with `TimedOut` or the cancel's error.
    pub(crate) fn read_exact_until(
        &mut self,
        buffer: &mut [u8],
        until: Until<'_>,
    ) -> io::Result<()> {
        use std::io::Read;
        let from = self.from.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        if until.unbounded() {
            return from.read_exact(buffer);
        }
        let mut filled = 0;
        while filled < buffer.len() {
            ready(from.as_raw_fd(), libc::POLLIN, until)?;
            match from.read(&mut buffer[filled..]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(read) => filled += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Writes all of `data` to the worker, ended early as [`Self::read_exact_until`] is. A pipe
    /// that polls writable takes PIPE_BUF bytes without waiting, as does a socket with the
    /// system's usual buffer, so the data goes in such pieces.
    pub(crate) fn write_all_until(&mut self, data: &[u8], until: Until<'_>) -> io::Result<()> {
        let to = self.to.as_ref().ok_or(io::ErrorKind::BrokenPipe)?;
        if until.unbounded() {
            return write_all_quietly(to, data);
        }
        for piece in data.chunks(libc::PIPE_BUF) {
            ready(to.as_raw_fd(), libc::POLLOUT, until)?;
            write_all_quietly(to, piece)?;
        }
        Ok(())
    }

    /// Closes the channels and waits up to `grace` for exit. Where a stable kernel handle stands
    /// for the worker, the waiter is then asked to end it, and the wait goes on as long again, but
    /// not where the waiter may not either. The waiter still owns a child that survives.
    pub(crate) fn finish(&mut self, grace: std::time::Duration) -> bool {
        self.close();
        let exited = self
            .exited
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match exited.recv_timeout(grace) {
            Ok(ended) => ended,
            Err(mpsc::RecvTimeoutError::Timeout) if self.child.order_end() => {
                exited.recv_timeout(grace) == Ok(true)
            }
            Err(_) => false,
        }
    }
}

/// The wait as `poll` takes it, in whole milliseconds: a part of one counts as a whole one, so that
/// the wait never ends before its time and looks again at once, and a longer wait than `poll` can
/// hold is cut to its longest, after which [`ready`] looks again. -1, for no wait given, waits
/// without end, where nothing but the answer ends the wait.
fn poll_millis(wait: Option<std::time::Duration>) -> libc::c_int {
    const NANOS_IN_A_MILLI: u128 = std::time::Duration::from_millis(1).as_nanos();
    wait.map_or(-1, |wait| {
        libc::c_int::try_from(wait.as_nanos().div_ceil(NANOS_IN_A_MILLI))
            .unwrap_or(libc::c_int::MAX)
    })
}

/// Waits until `descriptor` is ready for `events`, or its other end is closed, failing with
/// `TimedOut` once the deadline passes and with the cancel's error once a cancel comes, which it
/// looks for between waits of [`crate::worker::CANCEL_LOOK`] at most, and after a signal that cut
/// a wait short.
fn ready(descriptor: libc::c_int, events: libc::c_short, until: Until<'_>) -> io::Result<()> {
    loop {
        // A deadline that has passed comes before a cancel, as everywhere the two meet.
        let now = std::time::Instant::now();
        if until.deadline.is_some_and(|deadline| now >= deadline) {
            return Err(late());
        }
        if until.cancelled() {
            return Err(crate::worker::cancelled());
        }
        let millis = poll_millis(until.next_look(now));
        let mut entry = libc::pollfd {
            fd: descriptor,
            events,
            revents: 0,
        };
        // SAFETY: polls one open descriptor through an entry that lives for the call.
        let polled = unsafe { libc::poll(&mut entry, 1, millis) };
        if polled > 0 {
            return Ok(());
        }
        if polled < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

/// Writes all of `data` to the worker's channel. A worker that has ended makes it fail with
/// `BrokenPipe` and raise no SIGPIPE here, whatever the program set for it: on Linux the channel
/// is a socket, sent to with `MSG_NOSIGNAL`; on Apple systems its pipe has `F_SETNOSIGPIPE`.
fn write_all_quietly(to: &File, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        #[cfg(target_os = "linux")]
        // SAFETY: send reads `data.len()` bytes of a slice that lives for the call, through a
        // descriptor of the channel that `to` owns.
        let sent = unsafe {
            libc::send(
                to.as_raw_fd(),
                data.as_ptr().cast(),
                data.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        #[cfg(target_os = "linux")]
        let sent = usize::try_from(sent).map_err(|_| io::Error::last_os_error());
        #[cfg(not(target_os = "linux"))]
        let sent = std::io::Write::write(&mut &*to, data);
        match sent {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(sent) => data = data.get(sent..).unwrap_or_default(),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Has a write to `to` that finds no reader fail with `EPIPE` alone, without SIGPIPE.
#[cfg(target_vendor = "apple")]
fn no_sigpipe(to: &OwnedFd) -> io::Result<()> {
    // SAFETY: fcntl with F_SETNOSIGPIPE takes a descriptor this process owns and an integer.
    if unsafe { libc::fcntl(to.as_raw_fd(), libc::F_SETNOSIGPIPE, 1) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A one-way channel between the parent and its worker: the end that reads and the end that
/// writes, both closed on exec. On Linux a pair of connected sockets: another process of the same
/// user may open a pipe of this process again through `/proc/PID/fd`, but not a socket.
/// Elsewhere a pipe, as no other process can open this one's descriptors. macOS marks it closed on
/// exec only after it is made: a program another thread starts in between inherits it, which
/// [`crate::Worker::start`] tells.
fn channel() -> io::Result<(OwnedFd, OwnedFd)> {
    #[cfg(target_os = "linux")]
    let (reads, writes) = std::os::unix::net::UnixStream::pair()?;
    #[cfg(not(target_os = "linux"))]
    let (reads, writes) = io::pipe()?;
    Ok((above_streams(reads.into())?, above_streams(writes.into())?))
}

/// What an exchange that ended at `finished` gives: `TimedOut` once the deadline had come, at it
/// or after, an answer and an error alike, else what the work gave. Windows decides the same way.
fn settled<T>(
    result: io::Result<T>,
    deadline: Option<std::time::Instant>,
    finished: std::time::Instant,
) -> io::Result<T> {
    if Until::new(deadline, None).late_at(finished) {
        return Err(late());
    }
    result
}

/// `name=value`, as the environment of a program holds it.
fn variable(name: &str, value: &[u8]) -> io::Result<CString> {
    Ok(CString::new([name.as_bytes(), b"=", value].concat())?)
}

/// Hands the launched child to the start waiting on `ready`, which takes it only while it still
/// waits; a start that gave up at its deadline no longer owns it, so it is ended here where a
/// stable handle allows, else when it finds its channels closed. Then waits for it, for `done`,
/// which hears `false` at once where the parent asked for its end and the system refused that.
fn deliver(
    child: io::Result<Child>,
    ready: &mpsc::SyncSender<io::Result<Child>>,
    done: &mpsc::SyncSender<bool>,
) {
    match child {
        Ok(child) => {
            // A pidfd can also take a vacant standard stream. Keep the original handle
            // until the duplicate is ready, so even a failed start can reap its child.
            #[cfg(target_os = "linux")]
            let mut child = child;
            #[cfg(target_os = "linux")]
            if let Child::Descriptor(handle) = &mut child
                && let Some(handle) = std::sync::Arc::get_mut(handle)
                && handle.process.as_raw_fd() <= 2
            {
                match copy_above_streams(&handle.process) {
                    Ok(copy) => handle.process = copy,
                    Err(error) => {
                        let _ = ready.send(Err(error));
                        child.terminate();
                        let _ = done.send(child.wait(|| ()));
                        return;
                    }
                }
            }
            if ready.send(Ok(child.clone())).is_err() {
                child.terminate();
            }
            let ended = child.wait(|| {
                let _ = done.try_send(false);
            });
            // Let go first, so that the parent's end closes the last descriptor of the process.
            #[cfg(target_os = "linux")]
            drop(child);
            // Nobody reads it once the parent has heard that the worker stays.
            let _ = done.try_send(ended);
        }
        Err(error) => {
            let _ = ready.send(Err(error));
        }
    }
}

/// This program's terminal, opened anew by its name for reading and writing, as the standard error
/// of a worker on the terminal; not as a controlling terminal (`O_NOCTTY`). The first of standard
/// input, standard error and standard output that is a terminal is copied and checked, and only
/// that terminal is opened, by its own name or, as the controlling terminal, through `/dev/tty`:
/// refused where neither opens it. None when no standard stream is a terminal.
fn own_terminal() -> io::Result<Option<OwnedFd>> {
    for stream in [libc::STDIN_FILENO, libc::STDERR_FILENO, libc::STDOUT_FILENO] {
        // SAFETY: F_DUPFD_CLOEXEC takes a descriptor and a number and makes a new descriptor.
        let copy = unsafe { libc::fcntl(stream, libc::F_DUPFD_CLOEXEC, 3) };
        if copy < 0 {
            continue;
        }
        // SAFETY: the descriptor just made, which nothing else holds.
        let copy = unsafe { OwnedFd::from_raw_fd(copy) };
        let Some(node) = super::screen::terminal_node(copy.as_raw_fd()) else {
            continue;
        };
        let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
        let opened = super::screen::reopened(&copy, node, flags).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "the terminal opens neither by a name of its own nor as the controlling terminal",
            )
        })?;
        // `reopened` numbers it above the standard streams already.
        return Ok(Some(opened));
    }
    Ok(None)
}

/// Starts `program` with `variables` as its whole environment and `streams` as its standard input
/// and output, by `posix_spawn`, which runs no code of this program in the child. Every other
/// descriptor above standard error is closed there before the program runs, so that the start-up
/// code of its libraries finds none of the parent's: on Apple systems the system closes all that
/// no action names; on Linux a final close-from action closes the whole range.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn spawn(
    program: &CStr,
    variables: &[CString],
    streams: &[OwnedFd; 2],
    terminal: Option<RawFd>,
    _private_table: bool,
    deadline: Option<std::time::Instant>,
) -> io::Result<Child> {
    let mut actions = MaybeUninit::uninit();
    // SAFETY: init sets up the actions in the space given, or fails and leaves it.
    check(unsafe { libc::posix_spawn_file_actions_init(actions.as_mut_ptr()) })?;
    let mut actions = Actions(&mut actions);
    actions.dup2(streams[0].as_raw_fd(), libc::STDIN_FILENO)?;
    actions.dup2(streams[1].as_raw_fd(), libc::STDOUT_FILENO)?;
    // Standard error is the terminal for a worker on it, else /dev/null: never what the parent's
    // standard error happens to be, such as a socket to a log.
    match terminal {
        Some(terminal) => actions.dup2(terminal, libc::STDERR_FILENO)?,
        None => actions.open_null(libc::STDERR_FILENO)?,
    }
    #[cfg(not(target_vendor = "apple"))]
    if !_private_table && let Err(error) = actions.close_from(3) {
        #[cfg(target_os = "linux")]
        if error.kind() == io::ErrorKind::Unsupported {
            return std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .spawn_scoped(scope, || {
                        private_close_on_exec()?;
                        spawn(program, variables, streams, terminal, true, deadline)
                    })?
                    .join()
                    .map_err(|_| io::Error::other("private worker launcher stopped"))?
            });
        }
        return Err(error);
    }
    let mut attributes = MaybeUninit::uninit();
    // SAFETY: init sets up the attributes in the space given, or fails and leaves it.
    check(unsafe { libc::posix_spawnattr_init(attributes.as_mut_ptr()) })?;
    let mut attributes = Attributes(&mut attributes);
    attributes.reset(true)?;
    let arguments = [program.as_ptr(), ptr::null()];
    let environment: Vec<*const libc::c_char> = variables
        .iter()
        .map(|variable| variable.as_ptr())
        .chain([ptr::null()])
        .collect();
    if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
        return Err(late());
    }
    let launch = |attributes: &Attributes<'_>| {
        child::launch(
            program,
            actions.0,
            attributes.0,
            &arguments,
            &environment,
            !_private_table,
            deadline,
        )
    };
    match launch(&attributes) {
        // A filter may refuse the child its session, by whatever error. The worker, started without
        // one, is refused it too, and says so itself (`WorkerError::Unclean`); a start that failed
        // for another reason fails again.
        // A system ETIMEDOUT can be a refusal too. Only our own deadline ends the attempt.
        Err(_) if deadline.is_none_or(|limit| std::time::Instant::now() < limit) => {
            attributes.reset(false)?;
            launch(&attributes)
        }
        launched => launched,
    }
}

/// Has the child lead a session of its own before its program runs. In the terminal's foreground
/// job, as which it would start, Ctrl+Z would stop it before it leaves the job by itself, and the
/// start with it, for good. The kernel stops no program whose parent lies in another session.
#[cfg(all(
    not(any(target_os = "android", target_os = "ios")),
    not(target_vendor = "apple")
))]
const SETSID: libc::c_int = libc::POSIX_SPAWN_SETSID as libc::c_int;
/// As above, by spawn.h of macOS 10.15 on; the kernel of an older one ignores it.
#[cfg(target_os = "macos")]
const SETSID: libc::c_int = 0x0400;

/// Mark the temporary launcher's unshared descriptor table close-on-exec in one operation.
/// Its parent keeps ownership of all original descriptors. The launcher exits after spawn.
#[cfg(target_os = "linux")]
fn private_close_on_exec() -> io::Result<()> {
    // SAFETY: sigfillset initializes the set. Block user handlers until this temporary
    // thread exits, so none can open a fresh descriptor after close_range. Spawn
    // attributes independently reset the signal mask in the child.
    unsafe {
        let mut signals = MaybeUninit::uninit();
        if libc::sigfillset(signals.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        check(libc::pthread_sigmask(
            libc::SIG_BLOCK,
            signals.as_ptr(),
            ptr::null_mut(),
        ))?;
    }
    let flags = libc::CLOSE_RANGE_UNSHARE | libc::CLOSE_RANGE_CLOEXEC;
    // SAFETY: close_range takes descriptor numbers and flags. This operation marks the
    // calling thread's new table and leaves existing threads' flags and ownership intact.
    let result = unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, flags) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Android and iOS start no worker.
#[cfg(any(target_os = "android", target_os = "ios"))]
fn spawn(
    _: &CStr,
    _: &[CString],
    _: &[OwnedFd; 2],
    _: Option<RawFd>,
    _: bool,
    _: Option<std::time::Instant>,
) -> io::Result<Child> {
    Err(io::ErrorKind::Unsupported.into())
}

/// What the child of `posix_spawn` does with its descriptors before the program runs; destroyed
/// when dropped.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
struct Actions<'a>(&'a mut MaybeUninit<libc::posix_spawn_file_actions_t>);

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl Actions<'_> {
    fn dup2(&mut self, from: i32, to: i32) -> io::Result<()> {
        // SAFETY: the actions are set up; the call adds one.
        check(unsafe { libc::posix_spawn_file_actions_adddup2(self.0.as_mut_ptr(), from, to) })
    }

    #[cfg(not(target_vendor = "apple"))]
    fn close_from(&mut self, first: libc::c_int) -> io::Result<()> {
        // Resolve at runtime: the GNU extension is available from glibc 2.34.
        // Older libraries can still load the crate and use non-worker operations.
        type CloseFrom =
            unsafe extern "C" fn(*mut libc::posix_spawn_file_actions_t, libc::c_int) -> libc::c_int;
        // SAFETY: dlsym takes a constant NUL-terminated name and the global symbol scope.
        let symbol = unsafe {
            libc::dlsym(
                libc::RTLD_DEFAULT,
                c"posix_spawn_file_actions_addclosefrom_np".as_ptr(),
            )
        };
        if symbol.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "worker requires a child-side close-from spawn action",
            ));
        }
        // SAFETY: the named function has the POSIX spawn-actions ABI above. The actions live
        // until spawn returns. The close-from runs after dup2 and before program initialization.
        let close_from: CloseFrom = unsafe { std::mem::transmute(symbol) };
        // SAFETY: self owns the initialized action list and first is a descriptor number.
        check(unsafe { close_from(self.0.as_mut_ptr(), first) })
    }

    /// Opens /dev/null for writing at `descriptor`.
    fn open_null(&mut self, descriptor: i32) -> io::Result<()> {
        let null = c"/dev/null".as_ptr();
        // SAFETY: the actions are set up, and the path is NUL-terminated; the call adds one.
        check(unsafe {
            libc::posix_spawn_file_actions_addopen(
                self.0.as_mut_ptr(),
                descriptor,
                null,
                libc::O_WRONLY,
                0,
            )
        })
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl Drop for Actions<'_> {
    fn drop(&mut self) {
        // SAFETY: the actions were set up, and are destroyed once, here.
        unsafe { libc::posix_spawn_file_actions_destroy(self.0.as_mut_ptr()) };
    }
}

/// The attributes of a start; destroyed when dropped.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
struct Attributes<'a>(&'a mut MaybeUninit<libc::posix_spawnattr_t>);

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl Attributes<'_> {
    /// No signal blocked in the worker and SIGPIPE back at its default; with `session`, one of its
    /// own ([`SETSID`]); on Apple systems also every descriptor that no action names closed.
    fn reset(&mut self, session: bool) -> io::Result<()> {
        let mut signals = MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: sigemptyset sets up the set in the space given, and sigaddset adds to it; the
        // attributes are set up, and each call copies the set.
        unsafe {
            libc::sigemptyset(signals.as_mut_ptr());
            check(libc::posix_spawnattr_setsigmask(
                self.0.as_mut_ptr(),
                signals.as_ptr(),
            ))?;
            libc::sigaddset(signals.as_mut_ptr(), libc::SIGPIPE);
            check(libc::posix_spawnattr_setsigdefault(
                self.0.as_mut_ptr(),
                signals.as_ptr(),
            ))?;
        }
        let flags = libc::POSIX_SPAWN_SETSIGMASK | libc::POSIX_SPAWN_SETSIGDEF;
        // An old glibc would make the child with `fork`, whose child runs the fork handlers and
        // reads the records of every thread; this flag makes it use `vfork`. A newer glibc
        // ignores it.
        #[cfg(target_os = "linux")]
        let flags = flags | libc::c_int::from(libc::POSIX_SPAWN_USEVFORK);
        #[cfg(target_vendor = "apple")]
        let flags = flags | libc::POSIX_SPAWN_CLOEXEC_DEFAULT;
        let mut set = |flags: libc::c_int| {
            // The flags are below 0x8000: they fit the short the call takes.
            let flags = flags as libc::c_short;
            // SAFETY: the attributes are set up; the call sets their flags.
            check(unsafe { libc::posix_spawnattr_setflags(self.0.as_mut_ptr(), flags) })
        };
        match set(if session { flags | SETSID } else { flags }) {
            // A glibc before 2.26 knows no such flag: the worker leaves the session by itself.
            Err(error) if session && error.raw_os_error() == Some(libc::EINVAL) => set(flags),
            done => done,
        }
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl Drop for Attributes<'_> {
    fn drop(&mut self) {
        // SAFETY: the attributes were set up, and are destroyed once, here.
        unsafe { libc::posix_spawnattr_destroy(self.0.as_mut_ptr()) };
    }
}

/// The answer of a `posix_spawn` call, which is 0 or the number of the error.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(super) fn check(answer: libc::c_int) -> io::Result<()> {
    if answer == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(answer))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod launch_tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn a_launch_past_its_deadline_starts_nothing() {
        let (input, _to) = channel().unwrap();
        let (_from, output) = channel().unwrap();
        let streams = [
            above_streams(input).unwrap(),
            above_streams(output).unwrap(),
        ];
        let past = Some(std::time::Instant::now());
        for private in [false, true] {
            let refused = spawn(c"/bin/true", &[], &streams, None, private, past).err();
            assert_eq!(
                refused.map(|error| error.kind()),
                Some(io::ErrorKind::TimedOut)
            );
        }
    }

    #[test]
    fn private_launcher_preserves_parent_descriptors_and_returns_no_private_fd() -> io::Result<()> {
        let file = File::open("/dev/null")?;
        // SAFETY: duplicate the test's file above the standard streams without close-on-exec.
        let number = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, 3) };
        if number < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the preceding call returned a new descriptor owned by this test.
        let original = unsafe { OwnedFd::from_raw_fd(number) };
        let streams = [
            above_streams(File::open("/dev/null")?.into())?,
            above_streams(File::open("/dev/null")?.into())?,
        ];
        let child = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    private_close_on_exec()?;
                    // SAFETY: inspect the test-owned descriptor in this thread's private table.
                    let flags = unsafe { libc::fcntl(original.as_raw_fd(), libc::F_GETFD) };
                    assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
                    spawn(c"/bin/true", &[], &streams, None, true, None)
                })
                .join()
                .map_err(|_| io::Error::other("private launcher failed"))
        })??;
        assert!(matches!(child, Child::Number(_)));
        assert!(!child.terminate());
        assert!(!child.order_end());
        assert!(child.wait(|| ()));
        // SAFETY: the original remains owned by the parent and was created without CLOEXEC.
        let flags = unsafe { libc::fcntl(original.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && flags & libc::FD_CLOEXEC == 0);
        Ok(())
    }

    /// The launch that the checks ask tells a C library without the call from a system that refuses
    /// it: neither gives a pidfd to expect. One that fails for a missing program is no refusal.
    #[test]
    fn no_pidfd_is_expected_of_a_call_that_is_missing_or_refused() {
        unsafe extern "C" fn answers<const ERROR: libc::c_int>(
            _: *mut libc::c_int,
            _: *const libc::c_char,
            _: *const libc::posix_spawn_file_actions_t,
            _: *const libc::posix_spawnattr_t,
            _: *const *mut libc::c_char,
            _: *const *mut libc::c_char,
        ) -> libc::c_int {
            ERROR
        }
        let missing = super::super::no_pidfd_by(None).unwrap();
        assert!(missing.contains("no pidfd_spawn"), "{missing}");
        let refused = super::super::no_pidfd_by(Some(answers::<{ libc::ENOSYS }>)).unwrap();
        let error = io::Error::from_raw_os_error(libc::ENOSYS).to_string();
        assert!(refused.contains(&error), "{refused}");
        let no_program = super::super::no_pidfd_by(Some(answers::<{ libc::ENOENT }>));
        assert_eq!(no_program, None);
    }

    /// Whether the abandoned child was collected within `limit`: only the word of its waiter that
    /// it was, neither a wait that failed nor none that ended.
    fn collected(exited: &mpsc::Receiver<bool>, limit: std::time::Duration) -> Result<(), String> {
        match exited.recv_timeout(limit) {
            Ok(true) => Ok(()),
            Ok(false) => Err("the wait for the abandoned child failed".to_owned()),
            Err(error) => Err(format!("the abandoned child was not ended: {error}")),
        }
    }

    #[test]
    fn only_a_child_that_was_waited_for_counts_as_collected() {
        let limit = std::time::Duration::from_millis(20);
        let (done, exited) = mpsc::sync_channel(1);
        done.send(true).unwrap();
        assert_eq!(collected(&exited, limit), Ok(()));
        done.send(false).unwrap();
        assert!(collected(&exited, limit).is_err_and(|said| said.contains("failed")));
        assert!(collected(&exited, limit).is_err_and(|said| said.contains("timed out")));
        drop(done);
        assert!(collected(&exited, limit).is_err_and(|said| said.contains("closed")));
    }

    /// A child whose start gave up before the launch returned is ended where a stable handle
    /// allows, and collected, by that handle and by its number alone; without a handle it ends when
    /// its input closes.
    #[test]
    fn an_abandoned_launch_is_ended_and_collected() -> io::Result<()> {
        for private in [false, true] {
            let (input, writer) = io::pipe()?;
            let (reader, output) = io::pipe()?;
            let streams = [above_streams(input.into())?, above_streams(output.into())?];
            // cat waits on its input, which `writer` keeps open.
            let child = std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        if private {
                            private_close_on_exec()?;
                        }
                        spawn(c"/bin/cat", &[], &streams, None, private, None)
                    })
                    .join()
                    .map_err(|_| io::Error::other("the launcher failed"))
            })?;
            drop(streams);
            let stable = matches!(child, Ok(Child::Descriptor(_)));
            // Another launch is asked, apart from this one; a private one gives a number
            // everywhere.
            let lacking = super::super::no_pidfd();
            assert_eq!(stable, lacking.is_none() && !private, "private {private}");
            if let (Some(why), false) = (lacking, private) {
                crate::os::not_checked(&format!("a child ended by its pidfd: {why}"));
            }
            let mut writer = Some(writer);
            if !stable {
                writer = None;
            }
            let (ready, started) = mpsc::sync_channel(0);
            drop(started);
            let (done, exited) = mpsc::sync_channel(1);
            let launcher = std::thread::spawn(move || deliver(child, &ready, &done));
            let ended = collected(&exited, crate::patience::COMING);
            assert_eq!(ended, Ok(()), "private {private}, by a handle {stable}");
            launcher.join().unwrap();
            drop((writer, reader));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// A program started as a worker leads a session of its own before it runs an instruction, so
    /// that no key of the terminal, as Ctrl+Z, stops it before it serves, and its start with it.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn a_worker_leads_its_session_from_its_start() -> io::Result<()> {
        let (input, writer) = io::pipe()?;
        let (reader, output) = io::pipe()?;
        let streams = [above_streams(input.into())?, above_streams(output.into())?];
        let child = std::thread::scope(|scope| {
            let launcher = scope.spawn(|| {
                #[cfg(target_os = "linux")]
                private_close_on_exec()?;
                // cat waits on its input, which `writer` keeps open.
                spawn(c"/bin/cat", &[], &streams, None, true, None)
            });
            launcher.join().unwrap()
        })?;
        drop(streams);
        #[cfg(target_os = "linux")]
        let Child::Number(id) = child else {
            panic!("a private launch gives a number")
        };
        #[cfg(not(target_os = "linux"))]
        let Child::Number(id) = child;
        // SAFETY: getsid takes a number, that of a child not waited for yet.
        let session = unsafe { libc::getsid(id) };
        drop((writer, reader));
        assert!(child.wait(|| ()));
        assert_eq!(session, id);
        Ok(())
    }

    /// An exchange that ends in time keeps what it gave, an error included; one that ends past
    /// its deadline is `TimedOut`, whether it answered or failed.
    #[test]
    fn the_clock_decides_an_exchange_that_ends_late() {
        let start = Instant::now();
        let deadline = Some(start + Duration::from_secs(1));
        let early = start + Duration::from_millis(500);
        let late = start + Duration::from_secs(2);
        let broken = || Err::<u8, _>(io::Error::from(io::ErrorKind::BrokenPipe));
        let kind = |result: io::Result<u8>| result.map_err(|error| error.kind());
        assert_eq!(kind(settled(Ok(7), deadline, early)), Ok(7));
        assert_eq!(
            kind(settled(broken(), deadline, early)),
            Err(io::ErrorKind::BrokenPipe)
        );
        assert_eq!(
            kind(settled(Ok(7), deadline, late)),
            Err(io::ErrorKind::TimedOut)
        );
        assert_eq!(
            kind(settled(broken(), deadline, late)),
            Err(io::ErrorKind::TimedOut)
        );
        assert_eq!(
            kind(settled(broken(), None, late)),
            Err(io::ErrorKind::BrokenPipe)
        );
    }

    /// `poll` waits as long as it was asked to and no longer: whole milliseconds stay as they are,
    /// the 20 ms between two looks at a cancel among them, and only a part of one is rounded up.
    #[test]
    fn a_wait_is_rounded_up_only_from_a_part_of_a_millisecond() {
        let part = Duration::from_nanos(1);
        for (wait, millis) in [
            (Duration::ZERO, 0),
            (part, 1),
            (Duration::from_millis(1), 1),
            (Duration::from_millis(1) + part, 2),
            (Duration::from_millis(20) - part, 20),
            (Duration::from_millis(20), 20),
            (Duration::from_millis(20) + part, 21),
            (Duration::from_millis(2_147_483_647), libc::c_int::MAX),
            (
                Duration::from_millis(2_147_483_647) + part,
                libc::c_int::MAX,
            ),
            (Duration::MAX, libc::c_int::MAX),
        ] {
            assert_eq!(poll_millis(Some(wait)), millis, "{wait:?}");
        }
        assert_eq!(poll_millis(None), -1);
        let flag = std::sync::atomic::AtomicBool::new(false);
        let look = Until::new(None, Some(&flag)).next_look(Instant::now());
        assert_eq!(poll_millis(look), 20);
    }

    /// A cancel that comes once the answer was read whole leaves the answer as it was: the reads
    /// look at the flag before each wait, and the end of an exchange ([`settled`]) at the clock
    /// alone, so the call answers and keeps its worker. A process over two pipes stands in for the
    /// worker, its number this process's own, which nothing here signals or waits for.
    #[test]
    fn a_cancel_after_the_whole_answer_leaves_it() -> io::Result<()> {
        use std::io::Write;
        use std::sync::atomic::{AtomicBool, Ordering};
        let (reader, mut writer) = io::pipe()?;
        let (to_reader, to_writer) = io::pipe()?;
        drop(to_reader);
        let (_, exited) = mpsc::sync_channel(1);
        let mut process = WorkerProcess {
            to: Some(File::from(OwnedFd::from(to_writer))),
            from: Some(File::from(OwnedFd::from(reader))),
            child: Child::Number(libc::pid_t::try_from(std::process::id()).unwrap()),
            exited: std::sync::Mutex::new(exited),
        };
        writer.write_all(b"answer")?;
        let flag = AtomicBool::new(false);
        let until = Until::new(Some(Instant::now() + crate::patience::COMING), Some(&flag));
        let answered = process.exchanging(until, |process, until| {
            let mut answer = [0; 6];
            process.read_exact_until(&mut answer, until)?;
            flag.store(true, Ordering::SeqCst);
            Ok(answer)
        });
        assert_eq!(&answered?, b"answer");
        Ok(())
    }

    /// The deadline's own instant is late: an exchange that ends at it is `TimedOut`, as one
    /// past it is.
    #[test]
    fn an_exchange_that_ends_at_the_deadline_is_late() {
        let at = Instant::now();
        let ended = settled(Ok(7), Some(at), at);
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    /// A wait on a channel that stays silent ends once its flag turns true, with the cancel's
    /// error, well within two seconds, and never before; a deadline ends it with `TimedOut`, also
    /// where a cancel came too; and a ready channel is ready while the flag is unset.
    #[test]
    fn a_wait_ends_at_a_cancel_and_not_before() -> io::Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (reader, mut writer) = io::pipe()?;
        let flag = AtomicBool::new(false);
        let started = Instant::now();
        let published = crate::patience::Event::new();
        let ((waited, set, took, unpaused), _) = crate::patience::unpaused(|counted| {
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    std::thread::sleep(Duration::from_millis(150));
                    flag.store(true, Ordering::SeqCst);
                    published.came(counted);
                });
                let waited = ready(
                    reader.as_raw_fd(),
                    libc::POLLIN,
                    Until::new(None, Some(&flag)),
                );
                // As the wait returns: the scope's end waits for the thread that sets the flag.
                let unpaused = published.since(counted);
                let set = flag.load(Ordering::SeqCst);
                (waited, set, started.elapsed(), unpaused)
            })
        });
        assert!(waited.is_err_and(|error| error.to_string() == "the call was cancelled"));
        assert!(set, "cancelled after {took:?}, before the flag was set");
        assert!(
            took >= Duration::from_millis(150) && unpaused < Duration::from_secs(2),
            "{took:?}, {unpaused:?}"
        );
        let unset = AtomicBool::new(false);
        let soon = Some(Instant::now() + Duration::from_millis(60));
        let timed = ready(
            reader.as_raw_fd(),
            libc::POLLIN,
            Until::new(soon, Some(&unset)),
        );
        assert_eq!(timed.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let past = Instant::now();
        let late = settled(
            Err::<(), _>(crate::worker::cancelled()),
            Some(past),
            Instant::now(),
        );
        assert_eq!(late.unwrap_err().kind(), io::ErrorKind::TimedOut);
        std::io::Write::write_all(&mut writer, b"x")?;
        ready(
            reader.as_raw_fd(),
            libc::POLLIN,
            Until::new(None, Some(&unset)),
        )
    }
}
