//! System calls behind [`crate::protect`], one module per system. [`Pages`] is the memory of one
//! secret or work area; each module maps, locks and frees it, and applies the isolation.

mod allocator;
#[cfg(target_vendor = "apple")]
mod apple;
#[cfg(any(unix, windows))]
mod claim;
mod files;
#[cfg(any(unix, windows))]
mod kept;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
mod registers;
#[cfg(any(unix, windows))]
mod typed;
#[cfg(unix)]
mod unix;
#[cfg(target_arch = "wasm32")]
mod wasm;
#[cfg(windows)]
mod windows;
mod word;

#[cfg(all(fuzzing, target_os = "linux"))]
pub(crate) use linux::{check_stack_map, mapping_header, mappings_in};

/// The count of threads in a status file, for its fuzz target.
#[cfg(all(fuzzing, any(target_os = "linux", target_os = "android")))]
pub(crate) use linux::threads_in;

/// The reading of a `uid_map`, for its fuzz target.
#[cfg(all(fuzzing, target_os = "linux"))]
pub(crate) use unix::root::map_id;

/// Where a clearing of the calling thread's stack in steps of `step` bytes stops, where the system
/// names that stack. Each takes `here`, an address in the caller's frame.
#[cfg(target_vendor = "apple")]
pub(crate) use apple::stack_end;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use linux::stack_end;
#[cfg(target_arch = "wasm32")]
pub(crate) use wasm::stack_end;
#[cfg(windows)]
pub(crate) use windows::stack_end;
#[cfg(windows)]
pub(crate) use windows::{hibernation_possible, memory_figures, plain, swap_state};
#[cfg(all(test, windows))]
pub(crate) use windows::{
    let_trials_stay, on_held_stack, refuse_what_is_made, tell_by_name, trial_stays,
};

#[cfg(all(test, target_os = "linux"))]
pub(crate) use files::REMOVED;
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(crate) use files::is_empty;
pub(crate) use files::{
    Allowed, Drive, Given, Left, LeftAtName, Leftover, MadeAs, Noted, Opened, Parent, Place,
    Staged, Within, private_file, private_folder, remove_reserved, rename_new, still_at,
};
#[cfg(all(test, target_os = "linux"))]
pub(crate) use files::{BEFORE_FLUSH, LOOKS, as_a_drive, no_drives};
#[cfg(all(unix, test))]
pub(crate) use files::{
    Empties, FAILS_LOOK, FAILS_THEN, MOUNT, Mount, Put, REFUSES_AFTER, REMOVALS, Unanswered,
    another_drive, flushed_from, let_trials_stay, no_numbers, refuse_what_is_made,
    renumber_where_asked, stays_as, the_volumes_stayed, trial_stays,
};
#[cfg(all(test, any(unix, windows)))]
pub(crate) use files::{before_a_look, in_each_way, no_hard_links, while_looking};
#[cfg(unix)]
pub(crate) use files::{gone_with_its_folder, remove_folder};
#[cfg(any(unix, windows))]
pub(crate) use kept::clear as give_back_kept;
#[cfg(all(test, any(unix, windows)))]
pub(crate) use kept::stack_locks::NEVER_LOCKED;
pub(crate) use registers::clear_registers;
#[cfg(unix)]
use unix::page_size;
#[cfg(unix)]
pub(crate) use unix::wide;
#[cfg(windows)]
use windows::page_size;

/// Elsewhere the system names no end, and a clearing takes what it is asked.
#[cfg(not(any(
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android",
    target_arch = "wasm32",
    windows
)))]
pub(crate) const fn stack_end(_here: usize, _step: usize) -> Option<StackEnd> {
    None
}

/// Where a clearing of the stack stops, as [`stack_end`] gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StackEnd {
    /// The stack's lowest address: the clearing's margin and a step lie above it.
    pub(crate) end: usize,
    /// The lowest address a step may start at, whatever the margin; 0 where `end` alone bounds the
    /// clearing. On the first thread of Linux and Android: below the lowest page the stack has
    /// reached by a page or by the step, the larger, as nothing lies under that page.
    pub(crate) reached: usize,
}

impl StackEnd {
    /// An end with nothing else bounding the clearing.
    #[cfg(any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        target_arch = "wasm32",
        windows
    ))]
    pub(crate) const fn at(end: usize) -> Self {
        Self { end, reached: 0 }
    }
}

/// The end that a lookup the system failed gives: `here`, so that the clearing writes nothing,
/// rather than guess at a depth the stack may not have.
#[cfg(any(
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android",
    windows
))]
const fn unread_end(here: usize) -> Option<StackEnd> {
    Some(StackEnd::at(here))
}

pub use allocator::ZeroingAllocator;
#[cfg(any(unix, windows))]
use allocator::boxed;
#[cfg(target_os = "macos")]
pub(crate) use apple::Awake;
#[cfg(target_vendor = "apple")]
pub(crate) use apple::free_memory;
#[cfg(target_vendor = "apple")]
pub(crate) use apple::{enter_for_window, enter_granting, evidence, shared_mappings};
#[cfg(target_os = "macos")]
pub(crate) use apple::{
    exclude_from_capture, hardened_signature, hibernation_possible, swap_state, wired_bytes,
};
#[cfg(target_os = "macos")]
pub(crate) use apple::{listed_access, owners_ignored};
#[cfg(not(any(unix, windows)))]
pub(crate) use heap::Pages;
#[cfg(target_os = "linux")]
pub(crate) use linux::Awake;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use linux::new_pages_are_locked;
#[cfg(target_os = "linux")]
pub(crate) use linux::{attaching_restricted, in_first_user_namespace, one_thread};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use linux::{enter_for_window, enter_granting, evidence, shared_mappings};
#[cfg(any(unix, windows))]
pub(crate) use typed::Typed;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(crate) use unix::LetThrough;
#[cfg(unix)]
pub(crate) use unix::above_streams;
#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
pub(crate) use unix::give_up_terminal;
#[cfg(target_os = "linux")]
pub(crate) use unix::keeping_sigpipe;
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
pub(crate) use unix::lock_limit;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use unix::soft_limits;
#[cfg(all(test, unix))]
pub(crate) use unix::{
    ErrorTo, PAUSE, WAIT_GATE, Waiter, alone, code_of_child, is_alone, listed_descriptors,
    modes_refuse, pipe_at, pseudo_terminal, relay_turn, renames_to_new_names, shown,
    stop_writes_from_behind, under_umask, waiting_command, waiting_thread, with_descriptors_left,
    with_no_descriptor_left, with_one_descriptor_left,
};
#[cfg(unix)]
pub(crate) use unix::{
    HiddenTerminal, InputSource, QuietTerminal, SavedTerminal, StackThread, WorkerProcess,
    close_inherited, core_dumps_off, detach_from_terminal, handlers_done, input_bytes,
    keeping_errno, leads_session, leave_terminal, on_terminal, open_channels, output_on_screen,
    restore_input_finally, restore_input_on_signal, run_on_stack, screen_abort, screen_begins,
    screen_channel, screen_close, screen_mode_back, screen_open, screen_prepare, screen_text,
    screen_write, spawn_on_stack, starts_clean, terminal_size, worker_streams, write_secret,
};
#[cfg(all(test, target_os = "linux"))]
pub(crate) use unix::{
    SecondDrive, landlock_abi, screen_pause, stop_output_for_test, threads_named,
};
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(crate) use unix::{StreamTo, before_the_restore, for_reading, gives_keys, sized_terminal};
#[cfg(unix)]
pub(crate) use unix::{
    children_kept, command_starting, handle_stop_signals, on_stop_signal, pass_stop_signals_to,
    passing_refused, stop_job, wait_unreaped,
};
#[cfg(not(any(unix, windows)))]
pub(crate) use unsupported::{
    StackThread, WorkerProcess, leave_terminal, open_channels, run_on_stack, spawn_on_stack,
    starts_clean, worker_streams,
};
#[cfg(windows)]
pub(crate) use windows::{Awake, exclude_from_capture};
#[cfg(windows)]
pub(crate) use windows::{
    ConsoleModes, HiddenTerminal, InputSource, QuietTerminal, SavedTerminal, StackThread,
    WorkerProcess, console_acts_on_sequences, detach_from_terminal, enter, evidence, handlers_done,
    input_bytes, keeping_errno, leave_terminal, on_a_disk, open_channels, output_on_screen,
    restore_input_finally, restore_input_on_signal, run_on_stack, screen_channel, screen_close,
    screen_mode_back, screen_open, screen_prepare, screen_text, screen_write, sequences_back,
    spawn_on_stack, starts_clean, terminal_size, worker_streams, write_secret,
};
#[cfg(windows)]
pub(crate) use windows::{
    Folder, close_inherited, enter_for_window, enter_granting, handle_stop_signals, on_stop_signal,
    pass_stop_signals_to, path_place,
};
pub(crate) use word::{ThreadWord, thread_word};

/// The number under which [`crate::open_channels`] lists what `held` holds open.
#[cfg(unix)]
pub(crate) fn number_of(held: &impl std::os::fd::AsRawFd) -> Option<i32> {
    Some(held.as_raw_fd())
}

/// The number under which [`crate::open_channels`] lists what `held` holds open, no standard
/// handle.
#[cfg(windows)]
pub(crate) fn number_of(held: &impl std::os::windows::io::AsRawHandle) -> Option<i32> {
    Some(i32::try_from(held.as_raw_handle().addr()).unwrap_or(i32::MAX))
}

#[cfg(not(any(unix, windows)))]
pub(crate) const fn number_of<T>(_held: &T) -> Option<i32> {
    None
}

/// Lets the panics `caught` while values were wiped or dropped go: the first goes on unwinding;
/// what a later one's drop throws is dropped too, and only a third such panic is forgotten.
pub(crate) fn resume_first_panic(caught: Vec<Box<dyn std::any::Any + Send>>) {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let mut caught = caught.into_iter();
    let first = caught.next();
    for later in caught {
        if let Err(nested) = catch_unwind(AssertUnwindSafe(|| drop(later)))
            && let Err(deeper) = catch_unwind(AssertUnwindSafe(|| drop(nested)))
        {
            std::mem::forget(deeper);
        }
    }
    if let Some(panic) = first {
        std::panic::resume_unwind(panic);
    }
}

/// The refusal of a standard input that is a terminal, which would show the line.
#[cfg(any(unix, windows))]
pub(crate) fn input_is_a_terminal() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "standard input is a terminal, which would show the line",
    )
}

/// The isolation without folders to write in.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(crate) fn enter(options: crate::protect::Options) -> crate::protect::Isolation {
    enter_granting(options, &[])
}

/// Other Unix systems have no way here to list shared memory: the channel check stays incomplete.
#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_vendor = "apple"))
))]
pub(crate) fn shared_mappings() -> Option<Vec<crate::SharedMapping>> {
    None
}

/// Other Unix systems apply no isolation, so they grant no folder either.
#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_vendor = "apple"))
))]
pub(crate) fn enter_granting(
    options: crate::protect::Options,
    _folders: &[&crate::WritableFolder],
) -> crate::protect::Isolation {
    enter(options)
}

/// How long a worker gets to end by itself once its pipes are closed, and again once it was
/// killed, unless the program set another for it.
pub(crate) const GRACE: std::time::Duration = std::time::Duration::from_secs(1);
/// How long a wait for a worker or for its pipe pauses before it looks again.
#[cfg(windows)]
const STEP: std::time::Duration = std::time::Duration::from_millis(2);

/// Where this crate knows no protection of the process, as in WebAssembly, it applies none.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
)))]
pub(crate) fn enter(_options: crate::protect::Options) -> crate::protect::Isolation {
    crate::protect::Isolation::default()
}

/// Nor any for a program with a window.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
)))]
pub(crate) fn enter_for_window() -> crate::protect::Isolation {
    crate::protect::Isolation::default()
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
)))]
pub(crate) fn evidence(
    _protection: crate::Protection,
    _outcome: crate::Outcome,
) -> Option<&'static str> {
    None
}

#[cfg(all(any(test, feature = "fault-injection"), any(unix, windows)))]
thread_local! {
    /// How many changes of access are still to be refused on this thread, for the crate's tests
    /// and for a program's own with the feature `fault-injection`.
    #[cfg_attr(
        target_os = "android",
        allow(
            clippy::missing_const_for_thread_local,
            reason = "Clippy reports the Android TLS expansion of this const initializer in \
                      some builds and not in others"
        )
    )]
    static REFUSALS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Fault: the next `count` changes of access on this thread are refused, as the system refuses
/// `mprotect` or `VirtualProtect` under a policy or without memory. No input causes that, so the
/// tests ask for it.
#[cfg(all(any(test, feature = "fault-injection"), any(unix, windows)))]
pub(crate) fn refuse_changes(count: u32) {
    REFUSALS.set(count);
}

/// Gives this thread a descriptor table of its own, a copy, for the tests of code that must use
/// the calling thread's descriptors; whether it did, as a sandbox may refuse.
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[allow(unsafe_code, reason = "unshare is a foreign function")]
pub(crate) fn own_descriptor_table() -> bool {
    // SAFETY: unshare takes a flag and copies the table for this thread alone.
    unsafe { libc::unshare(libc::CLONE_FILES) == 0 }
}

/// Whether a test asked for this change of access to be refused.
#[cfg(all(any(test, feature = "fault-injection"), any(unix, windows)))]
fn refused_for_a_test() -> bool {
    let left = REFUSALS.get();
    REFUSALS.set(left.saturating_sub(1));
    left > 0
}

/// What a program may do with pages: nothing, read them, or read and write them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    Nothing,
    Read,
    ReadWrite,
}

/// Where some [`Pages`] lie, to open or close them apart from their owner, whatever borrows
/// their bytes meanwhile.
#[derive(Clone, Copy)]
pub(crate) struct Region {
    #[cfg(unix)]
    generation: usize,
    #[cfg(any(unix, windows))]
    start: std::ptr::NonNull<u8>,
    #[cfg(any(unix, windows))]
    bytes: usize,
}

/// Wipes `bytes` bytes from `start` without reading them: a stack leaves bytes that were never
/// written, and typed values the padding between them, which no `u8` may stand for.
///
/// # Safety
/// The bytes must be writable and nothing else may refer to them during the call.
#[cfg(any(unix, windows, test))]
#[allow(unsafe_code, reason = "the bytes are reached through a raw pointer")]
unsafe fn wipe_unwritten(start: *mut u8, bytes: usize) {
    use zeroize::Zeroize;
    // SAFETY: the caller's promise; `MaybeUninit<u8>` is valid for every byte, written or not.
    let region =
        unsafe { std::slice::from_raw_parts_mut(start.cast::<std::mem::MaybeUninit<u8>>(), bytes) };
    region.zeroize();
}

/// Where a work with what it captures, or its result, waits in the frame that clears the stack below
/// it. The work is taken from here and writes its result from below that frame, and the drop wipes
/// the place once the result went to the caller: no second copy of either stays in a frame the
/// clearing does not reach.
pub(crate) struct Slot<T>(std::mem::MaybeUninit<T>);

impl<T> Slot<T> {
    pub(crate) const fn new() -> Self {
        Self(std::mem::MaybeUninit::uninit())
    }

    #[inline(always)]
    pub(crate) fn fill(&mut self, value: T) {
        self.0.write(value);
    }

    /// Moves the value out; one never taken is not dropped.
    ///
    /// # Safety
    /// [`Slot::fill`] ran, and nothing took the result yet.
    #[inline(always)]
    #[allow(unsafe_code, reason = "the slot does not know whether it was filled")]
    pub(crate) unsafe fn take(&mut self) -> T {
        // SAFETY: filled and not yet taken, as the caller promises.
        unsafe { self.0.assume_init_read() }
    }
}

impl<T> Drop for Slot<T> {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// The size of a reservation for `bytes` bytes in whole pages of `page` bytes between two guard
/// pages, or `None` past `isize::MAX` bytes, the most a Rust slice may span: a 32-bit system can
/// map more.
#[cfg(any(unix, windows))]
fn reservation(bytes: usize, page: usize) -> Option<usize> {
    let total = bytes
        .checked_next_multiple_of(page)?
        .checked_add(page.checked_mul(2)?)?;
    isize::try_from(total).is_ok().then_some(total)
}

/// Pages that a system's module mapped: `bytes` bytes from `start`, which belong to this value
/// alone.
#[cfg(any(unix, windows))]
pub(crate) struct Pages {
    start: std::ptr::NonNull<u8>,
    bytes: usize,
    locked: bool,
    /// Whether the pages are left out of core dumps.
    #[cfg(unix)]
    out_of_dumps: bool,
    /// Whether a child process gets none of the bytes: no mapping, or zeros.
    #[cfg(unix)]
    out_of_children: bool,
    /// The forks counted when the pages were made: in a child of a later `fork` the count is
    /// higher, and the pages are not there to use.
    #[cfg(unix)]
    generation: usize,
    /// The blocks registered with Windows Error Reporting, which holds 512 per process.
    #[cfg(windows)]
    excluded: usize,
    /// What the working set grew by for these pages alone, given back on drop.
    #[cfg(windows)]
    raised: usize,
    /// Whether the drop offers the pages to be kept for the next secret (`kept`): a secret's, whose
    /// protection never changed.
    keep: bool,
    /// Whether the pages are the kernel's secret memory.
    #[cfg(target_os = "linux")]
    secret_memory: bool,
}

#[cfg(any(unix, windows))]
#[allow(
    unsafe_code,
    reason = "the mapped pages are reached through a raw pointer"
)]
impl Pages {
    pub(crate) fn as_slice(&self) -> &[u8] {
        self.check();
        // SAFETY: the pages hold `bytes` initialized bytes (the system fills them with zeros),
        // belong to this value alone and live as long as it; `check` ended a child of `fork`.
        unsafe { std::slice::from_raw_parts(self.start.as_ptr(), self.bytes) }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        self.check();
        // SAFETY: as for `as_slice`; the exclusive borrow of `self` rules out any other access.
        unsafe { std::slice::from_raw_parts_mut(self.start.as_ptr(), self.bytes) }
    }

    pub(crate) fn is_locked(&self) -> bool {
        self.locked && self.here()
    }

    /// The bytes asked for, without touching the pages, which a child of `fork` may not.
    pub(crate) fn len(&self) -> usize {
        self.bytes
    }

    /// Whether this process allocated the pages. Ordinary Unix `fork` advances the child's
    /// generation even when the OS could not exclude the contents.
    pub(crate) fn here(&self) -> bool {
        #[cfg(unix)]
        let here = self.generation == unix::forks::generation();
        #[cfg(windows)]
        let here = true;
        here
    }

    /// Ends a child of `fork` that reaches its parent's pages, before any reference to them.
    fn check(&self) {
        #[cfg(unix)]
        if !self.here() {
            unix::forks::foreign();
        }
    }

    /// Wipes the pages whatever they hold, as a thread's stack or typed values leave them.
    pub(crate) fn wipe_any(&mut self) {
        if self.here() {
            // SAFETY: the pages belong to this value alone and are mapped for `bytes` bytes.
            unsafe { wipe_unwritten(self.start.as_ptr(), self.bytes) };
        }
    }

    /// The start of the pages, for values of a type placed in them: aligned to a page, which any
    /// value a page holds needs no more than. No slice is made, as the padding of such values is
    /// no `u8`.
    pub(crate) fn start(&self) -> std::ptr::NonNull<u8> {
        self.check();
        self.start
    }

    /// The pages, to change what they allow; such pages are never kept, as `kept` wipes them.
    pub(crate) fn region(&mut self) -> Region {
        self.check();
        self.keep = false;
        Region {
            #[cfg(unix)]
            generation: self.generation,
            start: self.start,
            bytes: self.bytes,
        }
    }
}

#[cfg(any(unix, windows))]
#[allow(
    unsafe_code,
    reason = "a raw pointer is neither Send nor Sync by itself"
)]
// SAFETY: the pages belong to one value; moving it to another thread moves the only handle.
unsafe impl Send for Pages {}
#[cfg(any(unix, windows))]
#[allow(
    unsafe_code,
    reason = "a raw pointer is neither Send nor Sync by itself"
)]
// SAFETY: what a shared reference reaches only reads the pages, except the wipe of a stack, which
// runs after its thread was joined; `region`, which changes what the pages allow, takes a `&mut`.
unsafe impl Sync for Pages {}

/// Ends the process as a full heap does, for pages the system cannot give.
#[cfg(any(unix, windows))]
fn out_of_memory(bytes: usize) -> ! {
    let layout = std::alloc::Layout::array::<u8>(bytes).unwrap_or(std::alloc::Layout::new::<u8>());
    std::alloc::handle_alloc_error(layout)
}

/// Where no process can be started, as in WebAssembly: no worker, no list of channels, no stack.
#[cfg(not(any(unix, windows)))]
mod unsupported {
    use std::io;

    use crate::worker::Until;

    pub(crate) struct WorkerProcess {
        pub(crate) to: Option<io::Sink>,
        pub(crate) from: Option<io::Empty>,
    }

    impl WorkerProcess {
        pub(crate) fn start(
            _setting: &str,
            _terminal: bool,
            _deadline: Option<std::time::Instant>,
        ) -> io::Result<Self> {
            Err(io::ErrorKind::Unsupported.into())
        }

        pub(crate) fn close(&mut self) {
            self.to = None;
            self.from = None;
        }

        pub(crate) fn exchanging<'a, T>(
            &mut self,
            until: Until<'a>,
            work: impl FnOnce(&mut Self, Until<'a>) -> io::Result<T>,
        ) -> io::Result<T> {
            work(self, until)
        }

        pub(crate) fn read_exact_until(
            &mut self,
            buffer: &mut [u8],
            _until: Until<'_>,
        ) -> io::Result<()> {
            use std::io::Read;
            let from = self.from.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
            from.read_exact(buffer)
        }

        pub(crate) fn write_all_until(&mut self, data: &[u8], _until: Until<'_>) -> io::Result<()> {
            use std::io::Write;
            let to = self.to.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
            to.write_all(data)
        }

        pub(crate) fn finish(&mut self, _grace: std::time::Duration) -> bool {
            self.close();
            true
        }

        pub(crate) fn channels(&self) -> Vec<i32> {
            Vec::new()
        }
    }

    pub(crate) fn starts_clean() -> bool {
        true
    }

    pub(crate) fn leave_terminal() -> bool {
        true
    }

    pub(crate) fn open_channels() -> io::Result<crate::OpenChannels> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn run_on_stack<R>(
        _bytes: usize,
        _required: crate::StackProperties,
        _work: impl FnOnce(crate::StackProperties) -> R,
    ) -> Result<(R, crate::StackProperties), crate::StackError> {
        Err(crate::StackError::Unsupported)
    }

    /// A thread that nothing makes.
    pub(crate) struct StackThread<R>(std::convert::Infallible, std::marker::PhantomData<R>);

    impl<R> StackThread<R> {
        pub(crate) fn properties(&self) -> crate::StackProperties {
            match self.0 {}
        }

        pub(crate) fn is_finished(&self) -> bool {
            match self.0 {}
        }

        pub(crate) fn join(self) -> std::thread::Result<R> {
            match self.0 {}
        }
    }

    pub(crate) fn spawn_on_stack<R>(
        _bytes: usize,
        _required: crate::StackProperties,
        _work: impl FnOnce(crate::StackProperties) -> R,
    ) -> Result<StackThread<R>, crate::StackError> {
        Err(crate::StackError::Unsupported)
    }

    /// No worker starts here: its streams give nothing and take nothing.
    pub(crate) struct WorkerStreams;

    impl io::Read for WorkerStreams {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl io::Write for WorkerStreams {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub(crate) fn worker_streams(_channel: &str) -> io::Result<WorkerStreams> {
        Ok(WorkerStreams)
    }
}

/// Where there are no pages to ask for, such as in WebAssembly: an ordinary heap buffer, wiped
/// like the others but never locked or kept out of anything. Built for the tests too.
#[cfg(any(test, not(any(unix, windows))))]
#[cfg_attr(
    all(test, any(unix, windows)),
    expect(dead_code, reason = "used on WebAssembly; here only its tests use it")
)]
#[allow(
    unsafe_code,
    reason = "an aligned heap buffer is reached through a raw pointer"
)]
mod heap {
    use std::alloc::{Layout, alloc_zeroed, dealloc, handle_alloc_error};
    use std::ptr::NonNull;

    /// Where a work area starts: at a multiple of a page of 4096 bytes, as on the systems with
    /// pages, so that a computation can view it as values of any type a page holds.
    pub(crate) const WORK_AREA_ALIGN: usize = 4096;

    /// Zeroed heap bytes, `layout` of them, which belong to this value alone.
    pub(crate) struct Pages {
        start: NonNull<u8>,
        layout: Layout,
    }

    impl Pages {
        pub(crate) fn new(bytes: usize) -> Self {
            let layout = Layout::array::<u8>(bytes.max(1)).unwrap_or(Layout::new::<u8>());
            Self::try_new(bytes).unwrap_or_else(|| handle_alloc_error(layout))
        }

        /// `None` when the allocator has no such buffer, where `new` would end the program.
        pub(crate) fn try_new(bytes: usize) -> Option<Self> {
            Self::zeroed(Layout::array::<u8>(bytes.max(1)).ok()?)
        }

        /// As [`Pages::try_new`], starting at a multiple of [`WORK_AREA_ALIGN`].
        pub(crate) fn work_area(bytes: usize) -> Option<Self> {
            Self::zeroed(Layout::from_size_align(bytes.max(1), WORK_AREA_ALIGN).ok()?)
        }

        fn zeroed(layout: Layout) -> Option<Self> {
            // SAFETY: the layout holds at least one byte.
            let start = unsafe { alloc_zeroed(layout) };
            NonNull::new(start).map(|start| Self { start, layout })
        }

        pub(crate) fn as_slice(&self) -> &[u8] {
            // SAFETY: the allocation holds `layout.size()` zeroed or written bytes, belongs to this
            // value alone and lives as long as it.
            unsafe { std::slice::from_raw_parts(self.start.as_ptr(), self.layout.size()) }
        }

        pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
            // SAFETY: as for `as_slice`; the exclusive borrow of `self` rules out any other access.
            unsafe { std::slice::from_raw_parts_mut(self.start.as_ptr(), self.layout.size()) }
        }

        /// No process starts here, so no buffer is another's.
        pub(crate) fn here(&self) -> bool {
            true
        }

        pub(crate) fn len(&self) -> usize {
            self.layout.size()
        }

        pub(crate) fn is_locked(&self) -> bool {
            false
        }

        pub(crate) fn is_out_of_dumps(&self) -> bool {
            false
        }

        pub(crate) fn is_out_of_children(&self) -> bool {
            false
        }

        #[cfg(not(any(unix, windows)))]
        pub(crate) fn region(&mut self) -> super::Region {
            super::Region {}
        }
    }

    impl Drop for Pages {
        fn drop(&mut self) {
            // SAFETY: `zeroed` allocated these bytes with this layout, and nothing else holds them.
            unsafe { dealloc(self.start.as_ptr(), self.layout) };
        }
    }

    // SAFETY: the bytes belong to one value; moving it to another thread moves the only handle.
    unsafe impl Send for Pages {}
    // SAFETY: a shared reference only reads the bytes.
    unsafe impl Sync for Pages {}

    #[cfg(not(any(unix, windows)))]
    impl super::Region {
        /// A heap buffer cannot be closed.
        pub(crate) fn allow(self, _access: super::Access) -> bool {
            false
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// A work area starts at a multiple of a page, and every buffer comes zeroed, at its size.
        #[test]
        fn a_work_area_starts_at_a_page_and_every_buffer_is_zeroed() {
            for bytes in [1, 7, 4096, 70_000] {
                let mut area = Pages::work_area(bytes).unwrap();
                assert_eq!(area.as_slice().as_ptr().addr() % WORK_AREA_ALIGN, 0);
                assert_eq!(area.len(), bytes);
                assert!(area.as_slice().iter().all(|&byte| byte == 0));
                area.as_mut_slice().fill(1);
                let buffer = Pages::try_new(bytes).unwrap();
                assert_eq!(buffer.as_slice().len(), bytes);
                assert!(buffer.as_slice().iter().all(|&byte| byte == 0));
            }
            assert!(Pages::try_new(usize::MAX).is_none());
        }
    }
}

/// How a line begins that tells of a check left out on this system.
#[cfg(test)]
pub(crate) const NOT_CHECKED: &str = "not checked here:";

/// Says on standard error that this system cannot check `what`, past `eprintln!`: libtest keeps
/// the words of that to itself for a test that passed.
#[cfg(test)]
pub(crate) fn not_checked(what: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{NOT_CHECKED} {what}");
}

/// [`not_checked`] for want of a user namespace, or of something that one gives: fails where the
/// variable says that this system gives them, as in a step of CI, which counts on it that nothing
/// of the kind was left out.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn not_checked_without_namespaces(what: &str) {
    let given = std::env::var_os("SECRET_PROTECTION_CORE_NAMESPACES_GIVEN");
    assert!(given.is_none(), "namespaces are given here: {what}");
    not_checked(what);
}

/// Says again what a test in a process of its own `said` that it left out.
#[cfg(all(test, unix))]
pub(crate) fn pass_on_what_was_left_out(said: &str) {
    for (_, what) in said.lines().filter_map(|line| line.split_once(NOT_CHECKED)) {
        not_checked(what.trim_start());
    }
}

/// Whether this process may lock so little memory, under 1 MiB as the 64 KiB of some Linux
/// systems, that tests running beside one another can use it up: a test then takes a lock that was
/// refused as one the system may refuse.
#[cfg(test)]
pub(crate) fn tight_lock_limit() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    return lock_limit().is_some_and(|limit| limit < 1 << 20);
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    false
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn a_foreign_region_cannot_change_page_permissions() {
        let mut pages = super::Pages::new(1);
        let mut stale = pages.region();
        stale.generation = stale.generation.wrapping_add(1);
        assert!(!stale.allow(super::Access::Nothing));
        pages.as_mut_slice()[0] = 42;
        assert_eq!(pages.as_slice(), [42]);
    }

    /// Memory that was never written is wiped whole. Miri runs this check too and would stop at
    /// a read of an unwritten byte.
    #[test]
    #[allow(unsafe_code, reason = "the wipe takes a raw pointer")]
    fn unwritten_bytes_are_wiped_without_being_read() {
        let mut block = Box::<[u8]>::new_uninit_slice(4096);
        // SAFETY: the block is allocated for its length and nothing else refers to it.
        unsafe { super::wipe_unwritten(block.as_mut_ptr().cast(), block.len()) };
        // SAFETY: the wipe wrote every byte.
        let block = unsafe { block.assume_init() };
        assert!(block.iter().all(|&byte| byte == 0));
    }

    /// A reservation never spans more than a Rust slice may, whatever the system would map; the
    /// bound is the same arithmetic with 32-bit pointers, whose systems can map more.
    #[cfg(any(unix, windows))]
    #[test]
    fn a_reservation_stays_within_what_a_slice_may_span() {
        let page = 4096;
        let most = usize::try_from(isize::MAX).unwrap();
        assert_eq!(super::reservation(1, page), Some(3 * page));
        assert_eq!(
            super::reservation(most + 1 - 3 * page, page),
            Some(most + 1 - page)
        );
        assert_eq!(super::reservation(most + 2 - 3 * page, page), None);
        assert_eq!(super::reservation(usize::MAX, page), None);
        assert!(crate::WorkArea::new(most + 2 - 3 * page).is_none());
    }
}
