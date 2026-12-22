//! Unix pages for secrets: anonymous mappings with `mlock`, between guard pages, kept out of core
//! dumps and child processes where the system allows. Also the core-dump limit, the worker's side
//! of its start and the secret writer. The parent's side of a worker is in `worker`.
#![allow(
    unsafe_code,
    reason = "mmap, mprotect, mlock, getrlimit, setrlimit, madvise, minherit, munmap, sysconf and \
              write are foreign functions"
)]

use std::fs::File;
use std::io;
use std::mem::ManuallyDrop;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::ptr::{self, NonNull};

use super::{Access, Pages, Region};

mod child;
pub(super) mod forks;
mod inherited;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod relay;
mod screen;
mod signals;
mod terminal;
#[cfg(test)]
mod test_support;
mod worker;

pub(crate) use inherited::close_inherited;
#[cfg(test)]
pub(crate) use screen::PAUSE;
#[cfg(target_os = "linux")]
pub(crate) use screen::{Resume, screen_pause};
pub(crate) use screen::{
    error_on_terminal, keeping_errno, output_on_screen, screen_abort, screen_close,
    screen_mode_back, screen_open, screen_prepare, screen_text, screen_write,
};
pub(crate) use signals::{
    children_kept, command_starting, handle_stop_signals, on_stop_signal, pass_stop_signals_to,
    passing_refused, stop_job, wait_unreaped,
};
pub(crate) use terminal::{
    HiddenTerminal, QuietTerminal, SavedTerminal, handlers_done, restore_input_finally,
    restore_on_signal as restore_input_on_signal, terminal_size,
};
#[cfg(all(test, target_os = "linux"))]
pub(crate) use test_support::stop_output_for_test;
#[cfg(test)]
pub(crate) use test_support::{
    ErrorTo, WAIT_GATE, pseudo_terminal, relay_turn, set_nonblocking_for_test, waiting_command,
};
pub(crate) use worker::WorkerProcess;

impl Pages {
    /// `bytes` bytes, at least one, in pages of their own.
    pub(crate) fn new(bytes: usize) -> Self {
        Self::try_new(bytes).unwrap_or_else(|| super::out_of_memory(bytes))
    }

    /// Like [`Pages::new`], or `None` where the system gives no pages, where `new` ends the
    /// process.
    pub(crate) fn try_new(bytes: usize) -> Option<Self> {
        if !forks::watched() {
            return None;
        }
        if let Some(pages) = super::kept::take(bytes) {
            return Some(pages);
        }
        #[cfg(target_os = "linux")]
        if let Some(start) = super::linux::secret_pages(bytes).or_else(|| {
            // Kept pages count against the lock limit, as secret memory does.
            (super::linux::secret_memory_given() && super::kept::clear())
                .then(|| super::linux::secret_pages(bytes))
                .flatten()
        }) {
            // Secret memory stays out of swap and core dumps by construction, which is what
            // `locked` promises: on a newer kernel the mapping itself carries no lock.
            // `secret_pages` keeps the mapping out of a child process (MADV_DONTFORK) or gives it
            // back.
            return Some(Self {
                start,
                bytes,
                locked: true,
                out_of_dumps: true,
                out_of_children: true,
                generation: forks::generation(),
                keep: true,
                secret_memory: true,
            });
        }
        Self::anonymous(bytes, Purpose::Secret)
    }

    /// The work area of a computation: anonymous pages as for a secret, never secret memory, or
    /// `None` when the system refuses them. A lock, which also commits them, is asked for as
    /// [`lock_asked`] says; a refused lock leaves them as they are.
    pub(crate) fn work_area(bytes: usize) -> Option<Self> {
        forks::watched().then(|| Self::anonymous(bytes, Purpose::Work))?
    }

    /// A protected stack: a work area on small pages, which a thread's frames, holding the
    /// secret values of its work, need no huge pages for.
    pub(crate) fn stack(bytes: usize) -> Option<Self> {
        forks::watched().then(|| Self::anonymous(bytes, Purpose::Stack))?
    }

    fn anonymous(bytes: usize, purpose: Purpose) -> Option<Self> {
        let start = reserve(bytes)?;
        // SAFETY: opens for reading and writing the pages between the guards of the reservation
        // just made, which nothing else refers to; they are zero.
        if unsafe {
            libc::mprotect(
                start.as_ptr().cast(),
                bytes,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        } != 0
        {
            release(start, bytes);
            return None;
        }
        let lock = match purpose {
            // Before the lock, which fills the pages in.
            Purpose::Secret => {
                keep_small(start, bytes);
                raise_lock_limit();
                true
            }
            Purpose::Work => lock_asked(bytes),
            Purpose::Stack => {
                keep_small(start, bytes);
                lock_asked(bytes)
            }
        };
        // SAFETY: mlock only changes how the kernel keeps the pages of the mapping just made; a
        // refusal, such as beyond RLIMIT_MEMLOCK, leaves them as they are.
        let mlock = || unsafe { libc::mlock(start.as_ptr().cast(), bytes) } == 0;
        // A test may refuse a stack's lock here, to see the retry on this very code.
        #[cfg(test)]
        let mlock = || {
            if matches!(purpose, Purpose::Stack) {
                super::kept::stack_locks::lock(mlock)
            } else {
                mlock()
            }
        };
        // Kept pages hold part of the limit, given back for a lock it refused.
        let locked = lock && super::kept::retried(mlock, super::kept::clear);
        let (out_of_dumps, out_of_children) = advise(start, bytes);
        Some(Self {
            start,
            bytes,
            locked,
            out_of_dumps,
            out_of_children,
            generation: forks::generation(),
            keep: matches!(purpose, Purpose::Secret),
            #[cfg(target_os = "linux")]
            secret_memory: false,
        })
    }

    pub(crate) fn is_out_of_dumps(&self) -> bool {
        self.out_of_dumps && self.here()
    }

    pub(crate) fn is_out_of_children(&self) -> bool {
        self.out_of_children && self.here()
    }
}

/// What anonymous pages are for: secrets request small pages and a lock. Work areas request a lock
/// when the limit can cover them, and stacks small pages as well. Any lock request can fail.
#[derive(Clone, Copy)]
enum Purpose {
    Secret,
    Work,
    Stack,
}

impl Drop for Pages {
    fn drop(&mut self) {
        // Unmapping the pages also unlocks them. A child of `fork` leaves its parent's alone:
        // an excluded mapping's address can already belong to a new allocation.
        if self.here() && !super::kept::give(self) {
            release(self.start, self.bytes);
        }
    }
}

impl Region {
    /// Lets the pages be reached as `access` says, and returns whether the system agreed.
    pub(crate) fn allow(self, access: Access) -> bool {
        if self.generation != forks::generation() {
            return false;
        }
        #[cfg(any(test, feature = "fault-injection"))]
        if super::refused_for_a_test() {
            return false;
        }
        let protection = match access {
            Access::Nothing => libc::PROT_NONE,
            Access::Read => libc::PROT_READ,
            Access::ReadWrite => libc::PROT_READ | libc::PROT_WRITE,
        };
        // SAFETY: changes the protection of pages a `Pages` of this crate owns; the caller makes
        // no reference to them while they refuse it.
        unsafe { libc::mprotect(self.start.as_ptr().cast(), self.bytes, protection) == 0 }
    }
}

/// The size of a memory page.
pub(super) fn page_size() -> usize {
    // SAFETY: sysconf takes an integer and touches no memory of this process.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(page).unwrap_or(4096)
}

/// Reserves pages for `bytes` bytes between two guard pages, every page refusing every access, and
/// returns where the bytes go: past the first guard. A run past either end of the pages then
/// faults instead of reaching other memory; one within the last page, past `bytes`, does not.
/// No more than `isize::MAX` bytes in all, so that a slice of them is sound.
pub(super) fn reserve(bytes: usize) -> Option<NonNull<u8>> {
    let page = page_size();
    let total = super::reservation(bytes, page)?;
    // SAFETY: a new private anonymous mapping that refuses every access, at an address the kernel
    // chooses, takes no memory that anything else owns.
    let mapped = unsafe {
        libc::mmap(
            ptr::null_mut(),
            total,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if mapped == libc::MAP_FAILED {
        return None;
    }
    NonNull::new(mapped.cast::<u8>().wrapping_add(page))
}

/// Gives back the pages that [`reserve`] reserved for `bytes` bytes at `start`, guards included,
/// whatever was mapped between them.
pub(super) fn release(start: NonNull<u8>, bytes: usize) {
    #[cfg(target_os = "linux")]
    super::linux::forget_secret(start);
    let page = page_size();
    let total = bytes.next_multiple_of(page) + 2 * page;
    // SAFETY: the reservation belongs to the caller alone and nothing borrows it any more.
    unsafe { libc::munmap(start.as_ptr().wrapping_sub(page).cast(), total) };
}

/// Raises the soft RLIMIT_MEMLOCK to the hard one, where it is lower, once in the process before
/// its first lock, as any process may, so that a secret is locked wherever the process may lock
/// it. A program that lowers it afterwards keeps its choice.
pub(super) fn raise_lock_limit() {
    static RAISED: std::sync::Once = std::sync::Once::new();
    RAISED.call_once(|| {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes the limit into the struct it is given.
        if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } != 0
            || limit.rlim_cur >= limit.rlim_max
        {
            return;
        }
        limit.rlim_cur = limit.rlim_max;
        // SAFETY: setrlimit reads the struct, which lives for the call; a soft limit up to the
        // hard one needs no privilege.
        unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) };
    });
}

/// The soft RLIMIT_MEMLOCK in bytes, after [`raise_lock_limit`]; `None` without a limit or where it
/// cannot be read ([`crate::lockable_bytes`]).
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
pub(crate) fn lock_limit() -> Option<u64> {
    raise_lock_limit();
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the limit into the struct it is given.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } == 0;
    #[allow(
        clippy::useless_conversion,
        reason = "rlim_t is 32 bits on 32-bit Linux and Android"
    )]
    (read && limit.rlim_cur != libc::RLIM_INFINITY).then(|| u64::from(limit.rlim_cur))
}

/// Whether to ask for the lock of a work area or a stack of `bytes` bytes: on Linux and Android
/// always, as the kernel checks RLIMIT_MEMLOCK, or CAP_IPC_LOCK past it, before it fills a page
/// in; elsewhere where the limit holds them, as a refused lock there may have filled them in.
fn lock_asked(bytes: usize) -> bool {
    raise_lock_limit();
    cfg!(any(target_os = "linux", target_os = "android")) || lock_limit_holds(bytes)
}

/// Whether RLIMIT_MEMLOCK lets this process lock `bytes` bytes, counted alone.
fn lock_limit_holds(bytes: usize) -> bool {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the limit into the struct it is given.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) } == 0;
    // RLIM_INFINITY is the largest value, so no size exceeds it.
    read && libc::rlim_t::try_from(bytes).is_ok_and(|bytes| bytes <= limit.rlim_cur)
}

/// Keeps the pages out of core dumps and gives a child process zeros instead of them (Linux 4.14
/// and later; an older kernel refuses, and the refusal is reported). Returns whether the dump
/// exclusion holds and whether a child process gets zeros.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn advise(start: NonNull<u8>, bytes: usize) -> (bool, bool) {
    // Never merged with a page of the same content elsewhere, should a parent have asked the
    // kernel to merge every page of the process (PR_SET_MEMORY_MERGE, which a child inherits):
    // the time a write takes would tell a merged page. A kernel without KSM refuses, which leaves
    // nothing to merge.
    // SAFETY: madvise marks the pages of a mapping this process owns and changes no content.
    unsafe { libc::madvise(start.as_ptr().cast(), bytes, libc::MADV_UNMERGEABLE) };
    // SAFETY: as above.
    let wiped = unsafe { libc::madvise(start.as_ptr().cast(), bytes, libc::MADV_WIPEONFORK) } == 0;
    // SAFETY: as above.
    let out_of_dumps =
        unsafe { libc::madvise(start.as_ptr().cast(), bytes, libc::MADV_DONTDUMP) } == 0;
    (out_of_dumps, wiped)
}

/// Asks the kernel to keep a secret or a protected stack on small pages. Joining pages into a
/// huge one copies them, and the kernel frees the old ones without wiping them. A work area keeps
/// the huge pages the system gives it: a large computation is much slower without them. A kernel
/// without huge pages refuses, which leaves nothing to join, so the answer is not read.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn keep_small(start: NonNull<u8>, bytes: usize) {
    // SAFETY: madvise marks the pages of a mapping this process owns and changes no content.
    unsafe { libc::madvise(start.as_ptr().cast(), bytes, libc::MADV_NOHUGEPAGE) };
}

/// Other systems join no pages of a program behind its back.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn keep_small(_start: NonNull<u8>, _bytes: usize) {}

/// Leaves the pages out of a child process, and reports whether the system agreed. No call keeps
/// single pages out of a core dump here; the process as a whole writes none once it is isolated.
#[cfg(target_vendor = "apple")]
fn advise(start: NonNull<u8>, bytes: usize) -> (bool, bool) {
    // SAFETY: minherit changes only what a child process inherits of a mapping this process owns.
    let left_out =
        unsafe { libc::minherit(start.as_ptr().cast(), bytes, libc::VM_INHERIT_NONE) } == 0;
    (false, left_out)
}

/// Other Unix systems lock the pages only.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn advise(_start: NonNull<u8>, _bytes: usize) -> (bool, bool) {
    (false, false)
}

/// Whether `descriptor` is closed, as fcntl tells by EBADF alone: another error tells nothing.
fn is_closed(descriptor: i32) -> bool {
    // SAFETY: fcntl with F_GETFD takes integers and only reads.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
    flags == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EBADF)
}

/// Where the system lists the open descriptors of the process.
const DESCRIPTORS: &std::ffi::CStr = if cfg!(target_vendor = "apple") {
    c"/dev/fd"
} else {
    c"/proc/thread-self/fd"
};

/// [`DESCRIPTORS`] as the path the standard library takes.
fn descriptors() -> &'static std::ffi::OsStr {
    std::ffi::OsStr::from_bytes(DESCRIPTORS.to_bytes())
}

/// The numbers of the open descriptors, the listing's own among them; `None` when the listing
/// fails or holds a name that is no number.
fn listed_descriptors() -> Option<Vec<i32>> {
    let mut numbers = Vec::new();
    for entry in std::fs::read_dir(descriptors()).ok()? {
        numbers.push(entry.ok()?.file_name().to_str()?.parse().ok()?);
    }
    Some(numbers)
}

/// Registers the fork generation handler during native startup on supported systems.
/// Initializers of other linked libraries can run before this one. No file descriptor is closed.
extern "C" fn before_main() {
    forks::watched();
}

/// Puts [`before_main`] among the functions the system runs before `main`. On Apple systems the
/// section names its kind, pointers to such functions, so that every linker keeps it one.
#[used]
#[cfg_attr(
    any(target_os = "linux", target_os = "android"),
    unsafe(link_section = ".init_array")
)]
#[cfg_attr(
    target_vendor = "apple",
    unsafe(link_section = "__DATA,__mod_init_func,mod_init_funcs")
)]
static BEFORE_MAIN: extern "C" fn() = before_main;

/// Checks the descriptor numbers visible at entry to serve. It neither inventories earlier
/// use by initializers nor verifies the identity of standard streams. On Linux this uses the
/// calling thread's descriptor table. A thread with an unshared table may hold different
/// descriptors. A failed listing rejects the startup check.
pub(crate) fn starts_clean() -> bool {
    // The listing's own descriptor takes the lowest free number, 3, and is gone with it.
    let alone = listed_descriptors().is_some_and(|open| open.iter().all(|&d| d <= 3));
    alone && is_closed(3)
}

/// Leaves the terminal the program was started on: a session of its own has no controlling
/// terminal. The worker calls it itself, first thing, so its start needs no code after `fork`.
pub(crate) fn leave_terminal() -> bool {
    // SAFETY: setsid takes nothing and touches no memory.
    unsafe { libc::setsid() >= 0 }
}

/// What looking at one descriptor gave.
enum Examined {
    Open(crate::Channel),
    /// Closed since it was listed, as the listing's own descriptor is.
    Gone,
    Failed,
}

fn examine(descriptor: i32) -> Examined {
    use crate::ChannelKind;
    // SAFETY: an all-zero `stat` is valid, and fstat writes it for the descriptor or fails.
    let mut status: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above; fstat touches nothing else.
    if unsafe { libc::fstat(descriptor, &mut status) } != 0 {
        return if io::Error::last_os_error().raw_os_error() == Some(libc::EBADF) {
            Examined::Gone
        } else {
            Examined::Failed
        };
    }
    // SAFETY: fcntl with F_GETFL takes an integer and returns the flags.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
    if flags < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EBADF) {
        return Examined::Gone;
    }
    let writable = (flags >= 0).then_some(matches!(
        flags & libc::O_ACCMODE,
        libc::O_WRONLY | libc::O_RDWR
    ));
    let kind = match status.st_mode & libc::S_IFMT {
        libc::S_IFSOCK => ChannelKind::Socket,
        libc::S_IFIFO => ChannelKind::Pipe,
        libc::S_IFREG => ChannelKind::File,
        libc::S_IFDIR => ChannelKind::Directory,
        // SAFETY: isatty takes an integer.
        libc::S_IFCHR if unsafe { libc::isatty(descriptor) } == 1 => ChannelKind::Terminal,
        libc::S_IFCHR | libc::S_IFBLK => ChannelKind::Device,
        _ => ChannelKind::Other,
    };
    Examined::Open(crate::Channel {
        descriptor,
        kind,
        writable,
    })
}

/// The open descriptors at this moment, each judged by `fstat` and its open flags. The listing is
/// not complete when a name could not be read or a descriptor could not be examined.
pub(crate) fn open_channels() -> io::Result<crate::OpenChannels> {
    let mut complete = true;
    let mut numbers = Vec::new();
    for entry in std::fs::read_dir(descriptors())? {
        let number = entry
            .ok()
            .and_then(|entry| entry.file_name().to_str()?.parse::<i32>().ok());
        match number {
            Some(number) => numbers.push(number),
            None => complete = false,
        }
    }
    numbers.sort_unstable();
    let mut channels = Vec::new();
    for descriptor in numbers {
        match examine(descriptor) {
            Examined::Open(channel) => {
                complete &= channel.writable.is_some();
                channels.push(channel);
            }
            Examined::Gone => {}
            Examined::Failed => {
                complete = false;
                channels.push(crate::Channel {
                    descriptor,
                    kind: crate::ChannelKind::Unknown,
                    writable: None,
                });
            }
        }
    }
    let shared_mappings = super::shared_mappings().unwrap_or_else(|| {
        complete = false;
        Vec::new()
    });
    Ok(crate::OpenChannels {
        channels,
        shared_mappings,
        complete,
    })
}

#[cfg(not(target_vendor = "apple"))]
use libc::pthread_attr_setstack;

// libc declares it for every Unix but Apple's, whose C library has it too.
#[cfg(target_vendor = "apple")]
unsafe extern "C" {
    fn pthread_attr_setstack(
        attributes: *mut libc::pthread_attr_t,
        stack: *mut libc::c_void,
        size: libc::size_t,
    ) -> libc::c_int;
}

/// A guarded stack of at least `bytes` and what protects it, refused where that lacks a property
/// in `required`.
fn protected_stack(
    bytes: usize,
    required: crate::StackProperties,
) -> Result<(Pages, usize, crate::StackProperties), crate::StackError> {
    use crate::StackError;
    // The system's least size first, then whole pages, which it may not be.
    let size = bytes
        .max(libc::PTHREAD_STACK_MIN)
        .checked_next_multiple_of(page_size())
        .ok_or(StackError::Size)?;
    let stack =
        Pages::stack(size).ok_or_else(|| StackError::System(io::ErrorKind::OutOfMemory.into()))?;
    let has = crate::StackProperties {
        locked: stack.is_locked(),
        out_of_dumps: stack.is_out_of_dumps(),
        out_of_children: stack.is_out_of_children(),
    };
    if has.covers(required) {
        Ok((stack, size, has))
    } else {
        Err(StackError::NotProtected(has))
    }
}

/// What a thread on a protected stack runs, and what came of it.
struct StackJob<F, R> {
    work: Option<F>,
    result: Option<std::thread::Result<R>>,
    /// What protects the stack; one that is not locked is counted once the work starts on it.
    has: crate::StackProperties,
}

impl<F: FnOnce(crate::StackProperties) -> R, R> StackJob<F, R> {
    const fn new(work: F, has: crate::StackProperties) -> Self {
        Self {
            work: Some(work),
            result: None,
            has,
        }
    }

    /// Runs the job on the first `size` bytes of `stack`, on a new thread.
    ///
    /// # Safety
    ///
    /// `job` and `stack` must stay as they are, untouched by any other thread, until
    /// [`join_stack`] returns for the thread given back.
    unsafe fn start(job: *mut Self, stack: &Pages, size: usize) -> io::Result<libc::pthread_t> {
        extern "C" fn run<F: FnOnce(crate::StackProperties) -> R, R>(
            job: *mut libc::c_void,
        ) -> *mut libc::c_void {
            // SAFETY: the caller of `start` keeps the job alive until the join returns, and only
            // this thread touches it meanwhile.
            let job = unsafe { &mut *job.cast::<StackJob<F, R>>() };
            if let Some(work) = job.work.take() {
                if !job.has.locked {
                    crate::memory::count_unlocked(crate::memory::Unlocked::Stack);
                }
                let has = job.has;
                job.result = Some(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                    || work(has),
                )));
            }
            ptr::null_mut()
        }
        // SAFETY: the attribute is initialized before use and destroyed once; the pages of the
        // stack and the job outlive the thread, as the caller promises.
        let (made, thread) = unsafe {
            let mut attributes: libc::pthread_attr_t = std::mem::zeroed();
            let mut thread: libc::pthread_t = std::mem::zeroed();
            let mut made = libc::pthread_attr_init(&mut attributes);
            if made == 0 {
                made = pthread_attr_setstack(&mut attributes, stack.start.as_ptr().cast(), size);
                if made == 0 {
                    made = libc::pthread_create(&mut thread, &attributes, run::<F, R>, job.cast());
                }
                libc::pthread_attr_destroy(&mut attributes);
            }
            (made, thread)
        };
        if made == 0 {
            Ok(thread)
        } else {
            Err(io::Error::from_raw_os_error(made))
        }
    }
}

/// Waits for a thread on a protected stack to end, then wipes the stack.
///
/// # Safety
///
/// `thread` runs on `stack`, started by [`StackJob::start`] and not joined yet.
unsafe fn join_stack(thread: libc::pthread_t, stack: &mut Pages) {
    // SAFETY: a thread not joined yet, as the caller promises.
    if unsafe { libc::pthread_join(thread, ptr::null_mut()) } != 0 {
        // The thread may still run on the stack and write to its job: neither may be given back.
        std::process::abort();
    }
    // The thread has ended: nothing else reaches the stack, whose frames may hold bytes that
    // were never written.
    stack.wipe_any();
}

/// Runs `work` on a new Unix thread with a guarded stack of at least `bytes` and wipes it
/// after joining. Lock, dump and fork protections depend on the allocation. The callback
/// runs only if the stack has every property in `required`, and is told those it has.
pub(crate) fn run_on_stack<R: Send, F: FnOnce(crate::StackProperties) -> R + Send>(
    bytes: usize,
    required: crate::StackProperties,
    work: F,
) -> Result<(R, crate::StackProperties), crate::StackError> {
    use crate::StackError;
    let (mut stack, size, has) = protected_stack(bytes, required)?;
    let mut job = StackJob::new(work, has);
    // SAFETY: the job and the stack live in this frame, which waits for the thread below. No
    // thread runs on the stack where none was made: its pages hold nothing, and touching them
    // could fail.
    let thread =
        unsafe { StackJob::start(&raw mut job, &stack, size) }.map_err(StackError::System)?;
    // SAFETY: the thread just made.
    unsafe { join_stack(thread, &mut stack) };
    match job.result {
        Some(Ok(value)) => Ok((value, has)),
        Some(Err(panic)) => std::panic::resume_unwind(panic),
        None => Err(StackError::System(io::Error::other(
            "the thread did not run the work",
        ))),
    }
}

/// Work on its way to a thread of its own, its type left behind.
type SpawnedWork<R> = Box<dyn FnOnce(crate::StackProperties) -> R + Send>;
type SpawnedJob<R> = StackJob<SpawnedWork<R>, R>;

/// A thread on a protected stack that its starter does not wait for: joined once, by
/// [`StackThread::join`] or when dropped, and its stack wiped then.
pub(crate) struct StackThread<R> {
    /// The thread, its job and its stack, until the join.
    running: Option<(libc::pthread_t, ptr::NonNull<SpawnedJob<R>>, Pages)>,
    finished: std::sync::Arc<std::sync::atomic::AtomicBool>,
    has: crate::StackProperties,
}

// SAFETY: the job behind the pointer is the thread's own until the join, which any thread may make
// once; its result, sent from the thread, is `Send`.
unsafe impl<R: Send> Send for StackThread<R> {}
// SAFETY: a shared reference reads the properties and the atomic flag alone.
unsafe impl<R: Send> Sync for StackThread<R> {}

/// Starts `work` on a new thread as [`run_on_stack`] runs it, without waiting for it.
pub(crate) fn spawn_on_stack<R: Send + 'static>(
    bytes: usize,
    required: crate::StackProperties,
    work: impl FnOnce(crate::StackProperties) -> R + Send + 'static,
) -> Result<StackThread<R>, crate::StackError> {
    use std::sync::atomic::{AtomicBool, Ordering};
    /// Marks the work ended, also where it panics.
    struct Ends(std::sync::Arc<AtomicBool>);
    impl Drop for Ends {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }
    let (stack, size, has) = protected_stack(bytes, required)?;
    let finished = std::sync::Arc::new(AtomicBool::new(false));
    let ends = Ends(std::sync::Arc::clone(&finished));
    let work: SpawnedWork<R> = Box::new(move |has| {
        let _ends = ends;
        work(has)
    });
    let job = ptr::NonNull::from(Box::leak(Box::new(StackJob::new(work, has))));
    // SAFETY: the job, leaked, and the stack stay until the join, and nothing touches them before.
    match unsafe { StackJob::start(job.as_ptr(), &stack, size) } {
        Ok(thread) => Ok(StackThread {
            running: Some((thread, job, stack)),
            finished,
            has,
        }),
        Err(error) => {
            // SAFETY: no thread got the job, leaked above and given back once.
            drop(unsafe { Box::from_raw(job.as_ptr()) });
            Err(crate::StackError::System(error))
        }
    }
}

impl<R> StackThread<R> {
    pub(crate) fn properties(&self) -> crate::StackProperties {
        self.has
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.finished.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn join(mut self) -> std::thread::Result<R> {
        self.end()
            .unwrap_or_else(|| Err(Box::new("the thread did not run the work")))
    }

    /// Waits for the thread, wipes its stack and gives the work's result; `None` once that was
    /// done, and in a child of `fork`, where there is no such thread and no such stack.
    fn end(&mut self) -> Option<std::thread::Result<R>> {
        let (thread, job, mut stack) = self.running.take()?;
        if !stack.here() {
            std::mem::forget(stack);
            return None;
        }
        // SAFETY: the thread of this handle, taken out of it for this one join.
        unsafe { join_stack(thread, &mut stack) };
        // SAFETY: the thread has ended; the job was leaked for it and is given back once.
        unsafe { Box::from_raw(job.as_ptr()) }.result
    }
}

impl<R> Drop for StackThread<R> {
    fn drop(&mut self) {
        // What the work returned or its panic goes unread.
        drop(self.end());
    }
}

/// The worker's standard input and output, unbuffered, so that no copy of a secret stays in a
/// buffer of the standard library. When dropped, both numbers are pointed at /dev/null, or at
/// an ended pipe where it could not be opened: the parent sees the end of the pipes at once,
/// however long the worker lives on.
pub(crate) struct WorkerStreams {
    input: ManuallyDrop<File>,
    output: ManuallyDrop<File>,
    /// /dev/null or an ended pipe, made before the isolation refuses opening for writing.
    nowhere: OwnedFd,
}

impl io::Read for WorkerStreams {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.input.read(buffer)
    }
}

impl io::Write for WorkerStreams {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.output.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

impl Drop for WorkerStreams {
    fn drop(&mut self) {
        for stream in [libc::STDIN_FILENO, libc::STDOUT_FILENO] {
            // SAFETY: dup2 and close take integers: the number now names what leads nowhere,
            // which closes the pipe it named and keeps the number taken, or the pipe is closed
            // outright. The files above never close them.
            unsafe {
                if libc::dup2(self.nowhere.as_raw_fd(), stream) == -1 {
                    libc::close(stream);
                }
            }
        }
    }
}

/// The read end of a pipe whose write end is closed: reading it gives the end, and nothing is
/// written to it. It stands in for /dev/null where that cannot be opened, so that the numbers of
/// the worker's streams stay taken and no later descriptor of the program gets them.
fn ended_pipe() -> Option<OwnedFd> {
    let (read, write) = signals::closed_on_exec_pipe().ok()?;
    drop(write);
    Some(read)
}

/// The streams of a worker, which on Unix has no channel of another name.
pub(crate) fn worker_streams(channel: &str) -> io::Result<WorkerStreams> {
    if !channel.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // Without either the streams could not be ended while the process lives: no start.
    let nowhere = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .ok()
        .map(OwnedFd::from)
        .or_else(ended_pipe)
        .ok_or_else(|| io::Error::other("nothing to put in place of the streams"))?;
    // SAFETY: descriptors 0 and 1 are the channels the parent made, open for the whole process;
    // `ManuallyDrop` never closes them.
    Ok(unsafe {
        WorkerStreams {
            input: ManuallyDrop::new(File::from_raw_fd(libc::STDIN_FILENO)),
            output: ManuallyDrop::new(File::from_raw_fd(libc::STDOUT_FILENO)),
            nowhere,
        }
    })
}

/// Whether a crash writes no core dump: both limits of RLIMIT_CORE read 0, and on Linux and
/// Android the process is not dumpable ([`crate::core_dumps_off`]).
pub(crate) fn core_dumps_off() -> bool {
    let mut limit = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: getrlimit writes the struct, which lives for the call.
    let none = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) } == 0
        && (limit.rlim_cur, limit.rlim_max) == (0, 0);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: PR_GET_DUMPABLE takes no pointer and returns the flag.
    let none = none
        && unsafe {
            libc::prctl(
                libc::PR_GET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        } == 0;
    none
}

/// What becomes of `NotAdministrator`: whether no user ID of the process is root's, 0, the real,
/// the effective and the saved one, through which a process could become root again (Linux,
/// Android and macOS; elsewhere the first two). `Unknown` where they cannot be read. On Linux the
/// IDs are those of the first user namespace: in a namespace of its own, as Flatpak, bubblewrap
/// and rootless containers make, each maps through `/proc/self/uid_map` to its ID in the
/// namespace above, taken for the system's; where one does not map, as in the namespace of a Linux
/// isolation, which has no map, the reading made in the first namespace stands, if there was one,
/// else `Unknown`.
pub(super) fn not_root() -> crate::Outcome {
    let outcome = root_outcome;
    #[cfg(target_os = "linux")]
    {
        use crate::Outcome;
        use std::sync::atomic::{AtomicU8, Ordering};
        /// The last reading made in the first user namespace, as `Outcome::to_bits`, or 255 for
        /// none yet.
        static FIRST: AtomicU8 = AtomicU8::new(u8::MAX);
        if super::linux::in_first_user_namespace() {
            let read = outcome(user_ids());
            FIRST.store(read.to_bits(), Ordering::Relaxed);
            return read;
        }
        match user_ids().and_then(ids_in_parent) {
            Some(ids) => outcome(Some(ids)),
            None => Outcome::from_bits(FIRST.load(Ordering::Relaxed)).unwrap_or(Outcome::Unknown),
        }
    }
    #[cfg(not(target_os = "linux"))]
    outcome(user_ids())
}

/// What `NotAdministrator`'s outcome says of the user IDs it read, the same on every Unix: iOS
/// lets a program read no saved ID, and the effective one stands for it there.
pub(super) fn root_evidence(outcome: crate::Outcome) -> Option<&'static str> {
    #[cfg(target_os = "ios")]
    const READ: [&str; 2] = [
        "neither the real nor the effective user ID is 0",
        "the real or the effective user ID is 0, root's",
    ];
    #[cfg(not(target_os = "ios"))]
    const READ: [&str; 2] = [
        "none of the real, effective and saved user IDs is 0",
        "a real, effective or saved user ID is 0, root's",
    ];
    match outcome {
        crate::Outcome::Confirmed => Some(READ[0]),
        crate::Outcome::Refused => Some(READ[1]),
        _ => None,
    }
}

/// What the real, effective and saved user IDs say of root: refused where one is 0, confirmed where
/// none is, unknown where they could not be read.
fn root_outcome(ids: Option<[libc::uid_t; 3]>) -> crate::Outcome {
    match ids {
        Some(ids) if ids.contains(&0) => crate::Outcome::Refused,
        Some(_) => crate::Outcome::Confirmed,
        None => crate::Outcome::Unknown,
    }
}

/// `ids`, read in this process's user namespace, as the IDs they map to in the namespace above it,
/// through its `uid_map`: `None` where the map cannot be read or an ID does not map. The kernel
/// shows no process the namespace above its own, so where that is not the first, as under a
/// namespace nested in another, its IDs are taken for the system's.
#[cfg(target_os = "linux")]
fn ids_in_parent(ids: [libc::uid_t; 3]) -> Option<[libc::uid_t; 3]> {
    let map = std::fs::read_to_string("/proc/self/uid_map").ok()?;
    let mut mapped = [0; 3];
    for (id, outside) in ids.iter().zip(&mut mapped) {
        *outside = map_id(&map, *id)?;
    }
    Some(mapped)
}

/// The ID that `id` maps to through `map`, the text of a `uid_map`: lines of three numbers, the
/// first ID inside, the first outside and how many follow.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn map_id(map: &str, id: libc::uid_t) -> Option<libc::uid_t> {
    map.lines().find_map(|line| {
        let mut numbers = line.split_whitespace().map(|word| word.parse::<u64>().ok());
        let (inside, outside, count) = (numbers.next()??, numbers.next()??, numbers.next()??);
        let offset = u64::from(id)
            .checked_sub(inside)
            .filter(|&offset| offset < count)?;
        libc::uid_t::try_from(outside.checked_add(offset)?).ok()
    })
}

/// The real, effective and saved user IDs of the process; the saved one is the effective one where
/// the system keeps no saved ID a program can read.
fn user_ids() -> Option<[libc::uid_t; 3]> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let (mut real, mut effective, mut saved) = (0, 0, 0);
        // SAFETY: getresuid writes the three IDs, which live for the call.
        let read = unsafe { libc::getresuid(&mut real, &mut effective, &mut saved) } == 0;
        read.then_some([real, effective, saved])
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: proc_bsdinfo holds integers and arrays of them, for which zero bytes are a value.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = libc::c_int::try_from(size_of::<libc::proc_bsdinfo>()).ok()?;
        // SAFETY: the call writes at most `size` bytes, the size of the struct given.
        let got = unsafe {
            libc::proc_pidinfo(
                libc::getpid(),
                libc::PROC_PIDTBSDINFO,
                0,
                (&raw mut info).cast(),
                size,
            )
        };
        (got == size).then_some([info.pbi_ruid, info.pbi_uid, info.pbi_svuid])
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    // SAFETY: getuid and geteuid take nothing and cannot fail.
    unsafe {
        let effective = libc::geteuid();
        Some([libc::getuid(), effective, effective])
    }
}

/// Sets both limits of RLIMIT_CORE to 0, so that a crash writes no core file and the limit cannot
/// be raised again, and returns whether they read back so.
pub(super) fn forbid_core_dumps() -> bool {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit reads the struct, which lives for the call.
    unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) };
    let mut limit = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: getrlimit writes the struct, which lives for the call.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) } == 0;
    read && (limit.rlim_cur, limit.rlim_max) == (0, 0)
}

/// The soft limits of RLIMIT_DATA and RLIMIT_AS, in bytes; `None` for one without a limit or
/// that cannot be read ([`crate::available_memory`]).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn data_and_address_limits() -> [Option<u64>; 2] {
    let soft = |resource| {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes the struct, which lives for the call.
        let read = unsafe { libc::getrlimit(resource, &mut limit) } == 0;
        #[allow(
            clippy::useless_conversion,
            reason = "rlim_t is 32 bits on 32-bit Linux and Android"
        )]
        (read && limit.rlim_cur != libc::RLIM_INFINITY).then(|| u64::from(limit.rlim_cur))
    };
    [soft(libc::RLIMIT_DATA), soft(libc::RLIMIT_AS)]
}

/// Lowers both limits of RLIMIT_DATA to `bytes`, which on Linux counts private mappings too,
/// keeping either where it is lower already, and returns whether both read back at most that
/// ([`crate::Options::limit_memory`]).
#[cfg(target_os = "linux")]
pub(super) fn limit_data(bytes: u64) -> bool {
    // Past what a 32-bit limit holds, no limit is set.
    let Some(bytes) = libc::rlim_t::try_from(bytes).ok() else {
        return false;
    };
    let read = || {
        let mut read = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes the struct, which lives for the call.
        (unsafe { libc::getrlimit(libc::RLIMIT_DATA, &mut read) } == 0).then_some(read)
    };
    let Some(now) = read() else {
        return false;
    };
    let limit = libc::rlimit {
        rlim_cur: now.rlim_cur.min(bytes),
        rlim_max: now.rlim_max.min(bytes),
    };
    if (limit.rlim_cur, limit.rlim_max) != (now.rlim_cur, now.rlim_max) {
        // SAFETY: setrlimit reads the struct, which lives for the call.
        if unsafe { libc::setrlimit(libc::RLIMIT_DATA, &limit) } != 0 {
            return false;
        }
    }
    read().is_some_and(|after| after.rlim_cur <= bytes && after.rlim_max <= bytes)
}

/// Whether the process leads its session; `None` where the IDs cannot be read.
pub(crate) fn leads_session() -> Option<bool> {
    // SAFETY: getsid and getpid take nothing but the process number 0, which names this process.
    let (session, pid) = unsafe { (libc::getsid(0), libc::getpid()) };
    (session > 0 && pid > 0).then_some(session == pid)
}

/// Has the program `command` starts lead a session of its own before it runs, which has no
/// controlling terminal.
pub(crate) fn detach_from_terminal(
    command: &mut std::process::Command,
) -> &mut std::process::Command {
    use std::os::unix::process::CommandExt;
    let lead = || {
        // SAFETY: setsid takes nothing and touches no memory.
        if unsafe { libc::setsid() } < 0 {
            let error = io::Error::last_os_error();
            // A second call on one command: the first has made the child its session's leader.
            // SAFETY: getsid and getpid take nothing but 0, which names this process.
            if unsafe { libc::getsid(0) != libc::getpid() } {
                return Err(error);
            }
        }
        Ok(())
    };
    // SAFETY: between fork and exec the closure calls setsid, getsid and getpid alone, which a
    // child of a process of several threads may, and reads errno.
    unsafe { command.pre_exec(lead) }
}

/// Gives up the controlling terminal (TIOCNOTTY) and reads back that `/dev/tty` no longer opens
/// ([`crate::give_up_terminal`]). A session leader keeps it untouched, as on Linux the call would
/// hang the terminal up for the whole session.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) fn give_up_terminal() -> Result<(), crate::TerminalKept> {
    use crate::TerminalKept;
    let terminal = match open_terminal() {
        Ok(Some(terminal)) => terminal,
        Ok(None) => return Ok(()),
        Err(()) => return Err(TerminalKept::Unknown),
    };
    if leads_session().ok_or(TerminalKept::Unknown)? {
        return Err(TerminalKept::SessionLeader);
    }
    // SAFETY: TIOCNOTTY takes no argument and acts on the process, not on memory.
    let left = unsafe { libc::ioctl(terminal.as_raw_fd(), libc::TIOCNOTTY) } == 0;
    drop(terminal);
    match (left, open_terminal()) {
        (true, Ok(None)) => Ok(()),
        (_, Err(())) => Err(TerminalKept::Unknown),
        _ => Err(TerminalKept::Refused),
    }
}

/// [`give_up_terminal`] for the isolation's report ([`crate::Options::leave_terminal`]), which
/// calls a session leader's terminal `Refused`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn terminal_given_up() -> crate::Outcome {
    match give_up_terminal() {
        Ok(()) => crate::Outcome::Confirmed,
        Err(crate::TerminalKept::Unknown) => crate::Outcome::Unknown,
        Err(_) => crate::Outcome::Refused,
    }
}

/// The controlling terminal opened anew, or `None` where the process has none.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn open_terminal() -> Result<Option<OwnedFd>, ()> {
    // SAFETY: the path is a NUL-terminated literal; open takes flags only besides it.
    let descriptor = unsafe {
        libc::open(
            c"/dev/tty".as_ptr(),
            libc::O_RDONLY | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if descriptor >= 0 {
        // SAFETY: a descriptor just opened, owned by nothing else.
        return Ok(Some(unsafe { OwnedFd::from_raw_fd(descriptor) }));
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(libc::ENXIO | libc::ENODEV) => Ok(None),
        _ => Err(()),
    }
}

/// Writes `text` to `descriptor`, standard output or error, with `write(2)`, again after an
/// interruption and for what a partial write left.
pub(crate) fn write_secret(descriptor: libc::c_int, text: &str) -> io::Result<()> {
    let mut rest = text.as_bytes();
    while !rest.is_empty() {
        // SAFETY: write reads at most `rest.len()` bytes of `rest`, which lives for the call.
        let written = unsafe { libc::write(descriptor, rest.as_ptr().cast(), rest.len()) };
        match usize::try_from(written) {
            // As `Write::write_all` does: a write that takes nothing would be asked again forever.
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => rest = &rest[written..],
            Err(_) => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
    Ok(())
}

/// Standard input a byte at a time ([`read_input_byte`]) through a copy of its descriptor, taken
/// once: the copy is what is checked to be no terminal and what is read, so that another thread
/// that points standard input elsewhere meanwhile changes neither. Where the check cannot tell, it
/// refuses.
pub(crate) fn input_bytes() -> io::Result<impl FnMut(&mut u8) -> io::Result<bool>> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: F_DUPFD_CLOEXEC takes a descriptor and a number and makes a new descriptor.
    let copy = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor just made, which nothing else holds.
    let copy = unsafe { OwnedFd::from_raw_fd(copy) };
    refuse_a_terminal(copy.as_raw_fd())?;
    Ok(move |byte: &mut u8| read_input_byte(copy.as_raw_fd(), byte))
}

/// An error where `descriptor` is a terminal or may be one. Only a character device can be: a
/// file, a pipe or a socket is told by `fstat` alone, as macOS answers `isatty` on a socket with
/// `EOPNOTSUPP`, and its sandbox may refuse the question. A device that is no terminal answers
/// `ENOTTY` or `EINVAL`, and on macOS `ENODEV`, as `/dev/null` does.
fn refuse_a_terminal(descriptor: libc::c_int) -> io::Result<()> {
    // SAFETY: an all-zero `stat` is valid, and fstat writes it for the descriptor or fails.
    let mut status: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above; fstat touches nothing else.
    if unsafe { libc::fstat(descriptor, &mut status) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if status.st_mode & libc::S_IFMT != libc::S_IFCHR {
        return Ok(());
    }
    // SAFETY: isatty takes an integer.
    if unsafe { libc::isatty(descriptor) } == 1 {
        return Err(crate::os::input_is_a_terminal());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ENOTTY | libc::EINVAL | libc::ENODEV) => Ok(()),
        _ => Err(error),
    }
}

/// Reads one byte of `input` into `byte`; `false` at the end of the input. Again when a signal cut
/// the read short.
fn read_input_byte(input: libc::c_int, byte: &mut u8) -> io::Result<bool> {
    loop {
        // SAFETY: read writes at most one byte, into `byte`, which lives for the call.
        match unsafe { libc::read(input, ptr::from_mut(byte).cast(), 1) } {
            1 => return Ok(true),
            0 => return Ok(false),
            _ => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

/// `end` at a number above standard error, so that a standard stream the caller closed stays
/// closed and moving one pipe to 0 or 1 in a child cannot overwrite another first: a descriptor
/// takes the lowest free number, which may be 0, 1 or 2.
pub(crate) fn above_streams(end: OwnedFd) -> io::Result<OwnedFd> {
    if end.as_raw_fd() > 2 {
        return Ok(end);
    }
    copy_above_streams(&end)
}

/// A copy of `end` at the lowest free number from 3, closed on exec.
pub(super) fn copy_above_streams(end: &OwnedFd) -> io::Result<OwnedFd> {
    // SAFETY: fcntl copies a descriptor borrowed for the call to the lowest free number from 3,
    // with close-on-exec; the copy is new, and owned once, below.
    let copy = unsafe { libc::fcntl(end.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `copy` is a descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

#[cfg(test)]
mod tests {
    use super::{map_id, root_outcome};
    use crate::Outcome;

    /// Root's ID in any of the three refuses, whichever it is; none confirms; IDs that could not be
    /// read leave it unknown.
    #[test]
    fn any_id_of_root_refuses() {
        for ids in [[0, 1000, 1000], [1000, 0, 1000], [1000, 1000, 0], [0, 0, 0]] {
            assert_eq!(root_outcome(Some(ids)), Outcome::Refused, "{ids:?}");
        }
        assert_eq!(root_outcome(Some([1000, 1001, 1002])), Outcome::Confirmed);
        assert_eq!(root_outcome(None), Outcome::Unknown);
    }

    /// An ID maps through the line whose range holds it, at its offset there; one that no line
    /// holds, as the overflow ID of a namespace without a map, maps to nothing, and so does a line
    /// of another form.
    #[test]
    fn an_id_maps_through_the_line_that_holds_it() {
        let map = "         0       1000          1\n      1000     100000      65536\n";
        assert_eq!(map_id(map, 0), Some(1000));
        assert_eq!(map_id(map, 1000), Some(100_000));
        assert_eq!(map_id(map, 66_535), Some(165_535));
        assert_eq!(map_id(map, 66_536), None);
        assert_eq!(map_id(map, 1), None);
        assert_eq!(map_id("", 65_534), None);
        assert_eq!(map_id("0 1000", 0), None);
        assert_eq!(map_id("0 4294967295 2", 1), None);
    }
}
