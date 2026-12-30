//! Protection of secrets: [`Secret`], the buffer a secret lives in, such as a key, a typed line or
//! a row of output; [`WorkArea`], the pages of a computation that holds secrets; [`Isolation`],
//! what the process does against a secret leaving it; and [`write_secret`], the output of a secret.

use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{self, Write};

use zeroize::Zeroize;

use crate::os::Pages;

mod closed;
#[cfg(unix)]
mod folder;
mod options;
mod patience;
mod read;
mod strict;
mod text;
mod vec;
#[cfg(windows)]
mod windows_folder;

pub use closed::ClosedSecret;
#[cfg(unix)]
pub use folder::WritableFolder;
pub use options::{Missing, Options, Outcome, Protection};
#[cfg(target_os = "linux")]
pub(crate) use patience::fork_patience;
pub use patience::{LEAST_FORK_PATIENCE, raise_fork_patience};
#[cfg(all(test, any(unix, windows)))]
pub(crate) use strict::refusing;
pub use strict::{StrictError, strict, strict_active, strict_refused, strict_required};
pub use text::SecretText;
pub use vec::SecretVec;
#[cfg(windows)]
pub use windows_folder::WritableFolder;

/// What a buffer's pages may be required to have before a secret goes in: `require` on
/// [`Secret`], [`SecretVec`], [`WorkArea`] and [`ClosedSecret`] checks them in one call.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guarantee {
    /// Kept in memory, never in swap.
    Locked,
    /// Left out of the dumps the system writes of the process.
    OutOfDumps,
    /// Out of the processes `fork` makes: no mapping there, or zeros in its place.
    OutOfChildren,
}

/// `value` where `has` says it holds every guarantee in `required`, else the first it lacks.
pub(crate) fn guaranteed<T>(
    value: T,
    required: &[Guarantee],
    has: impl Fn(&T, Guarantee) -> bool,
) -> Result<T, SecretError> {
    match required
        .iter()
        .copied()
        .find(|&guarantee| !has(&value, guarantee))
    {
        Some(missing) => Err(SecretError::NotGuaranteed(missing)),
        None => Ok(value),
    }
}

/// Why bytes were not put in a [`Secret`], or a buffer was not made.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretError {
    /// The bytes do not fit: the buffer holds `capacity` bytes, or values for a [`SecretVec`], and
    /// never grows. Nothing was written.
    Full {
        /// The most bytes the buffer holds, or values for a [`SecretVec`].
        capacity: usize,
    },
    /// The system did not lock the pages in memory, so that they could reach swap; they were given
    /// back before any byte was put in them. A lock limit, such as `RLIMIT_MEMLOCK`, is the usual
    /// reason.
    NotLocked,
    /// The system gave no pages for a work area, or for a buffer made with
    /// [`Secret::try_with_capacity`], [`Secret::try_zeroed`], [`SecretVec::try_with_capacity`],
    /// [`ClosedSecret::try_with_capacity`], [`ClosedSecret::try_preferring_lock`],
    /// [`SecretText::try_with_capacity`] or `Nfkd::write`.
    NoMemory,
    /// The pages lack this guarantee, which `require` or strict work asked for.
    NotGuaranteed(Guarantee),
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full { capacity } => write!(
                f,
                "a secret buffer of {capacity} bytes, or values for a SecretVec, has no room"
            ),
            Self::NotLocked => f.write_str("the system did not lock the memory for the secret"),
            Self::NoMemory => f.write_str("the system gave no memory for the secret's pages"),
            Self::NotGuaranteed(Guarantee::Locked) => {
                f.write_str("the secret's pages are not locked in memory, as was required")
            }
            Self::NotGuaranteed(Guarantee::OutOfDumps) => {
                f.write_str("the secret's pages are not left out of dumps, as was required")
            }
            Self::NotGuaranteed(Guarantee::OutOfChildren) => f.write_str(
                "the secret's pages are not kept out of child processes, as was required",
            ),
        }
    }
}

impl std::error::Error for SecretError {}

/// `error` as an I/O error: memory missing as `OutOfMemory` alone, which allocates nothing, and
/// any other, such as a refusal of strict work, with itself inside, for the caller to find.
pub(crate) fn io_error_of(error: SecretError) -> std::io::Error {
    match error {
        SecretError::NoMemory => std::io::ErrorKind::OutOfMemory.into(),
        other => std::io::Error::other(other),
    }
}

/// Whether strict work on this thread may put a secret in `pages` ([`strict()`]).
fn admit(pages: &Pages) -> Result<(), SecretError> {
    strict::admit(
        pages.is_locked(),
        pages.is_out_of_dumps(),
        pages.is_out_of_children(),
    )
}

/// [`admit`] for a constructor that answers no error: a refusal ends the strict work.
fn admit_or_end(pages: &Pages) {
    strict::admit_or_end(
        pages.is_locked(),
        pages.is_out_of_dumps(),
        pages.is_out_of_children(),
    );
}

/// A buffer for a secret in pages of its own: locked, out of core dumps and child processes where
/// the system allows, between guard pages (a heap buffer in WebAssembly), wiped on drop once
/// written to or lent for writing, never grown. A locked page or less may then be kept, wiped
/// whole, for the next one (docs/API.md, "Choose a buffer"). A failed lock doesn't fail the call:
/// check [`Secret::is_locked`] or use [`Secret::locked`]. A child of `fork` must leave its
/// parent's buffers alone. What each system does, and what an abort or a `fork` leaves:
/// docs/TECHNICAL.md.
pub struct Secret {
    pages: Pages,
    capacity: usize,
    len: usize,
    /// Whether a byte could have been written. Pages never written still hold the zeros they came
    /// with, and are left untouched, so that a large buffer let go on a failure commits no memory.
    written: bool,
    /// Whether the buffer is counted among those that held a secret unlocked.
    counted: bool,
    /// Whether a reader of [`Secret::read_from`] holds the room now: a drop meanwhile is its
    /// unwind, which counts the buffer, as the reader may have written part of what it read.
    reading: bool,
}

impl Secret {
    /// An empty buffer that holds up to `bytes` bytes. Like a `Vec`, it ends the process when the
    /// system has no memory for it.
    pub fn with_capacity(bytes: usize) -> Self {
        // mmap and VirtualAlloc refuse a length of zero.
        let pages = Pages::new(bytes.max(1));
        admit_or_end(&pages);
        Self::in_pages(pages, bytes)
    }

    /// An empty buffer of `bytes` in `pages`, which strict work admitted.
    fn in_pages(pages: Pages, bytes: usize) -> Self {
        Self {
            pages,
            capacity: bytes,
            len: 0,
            written: false,
            counted: false,
            reading: false,
        }
    }

    /// Like [`Secret::with_capacity`], but refuses with [`SecretError::NotLocked`] when the system
    /// does not lock the pages, before any byte is put in them: for a program that takes no secret
    /// into memory that could reach swap. On Linux secret memory counts as locked. In strict work
    /// a guarantee lacking is `NotGuaranteed`, which comes first.
    pub fn locked(bytes: usize) -> Result<Self, SecretError> {
        let pages = Pages::new(bytes.max(1));
        admit(&pages)?;
        let secret = Self::in_pages(pages, bytes);
        if secret.is_locked() {
            Ok(secret)
        } else {
            Err(SecretError::NotLocked)
        }
    }

    /// Appends `bytes`, or refuses with [`SecretError::Full`] and writes nothing when they do not
    /// fit.
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), SecretError> {
        let full = SecretError::Full {
            capacity: self.capacity,
        };
        let end = self
            .len
            .checked_add(bytes.len())
            .filter(|&end| end <= self.capacity)
            .ok_or(full)?;
        if bytes.is_empty() {
            return Ok(());
        }
        self.written = true;
        self.count_if_unlocked(self.is_locked());
        self.pages.as_mut_slice()[self.len..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    /// Shortens the contents to `len` bytes and wipes what it cuts; a longer `len` changes
    /// nothing.
    pub fn truncate(&mut self, len: usize) {
        if len < self.len {
            if self.written {
                self.pages.as_mut_slice()[len..self.len].zeroize();
            }
            self.len = len;
        }
    }

    /// The current contents, up to the buffer's length.
    pub fn as_bytes(&self) -> &[u8] {
        &self.pages.as_slice()[..self.len]
    }

    /// The bytes as text, or `None` when they are not UTF-8.
    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(self.as_bytes()).ok()
    }

    /// The most bytes it holds.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Whether the system keeps the pages in memory, never in swap.
    pub fn is_locked(&self) -> bool {
        self.pages.is_locked()
    }

    /// Whether the system leaves these pages out of the dumps it writes of the process.
    pub fn is_out_of_dumps(&self) -> bool {
        self.pages.is_out_of_dumps()
    }

    /// Whether a child process gets none of the bytes: no mapping of the pages, or zeros in their
    /// place, as the system confirmed when they were made.
    pub fn is_out_of_children(&self) -> bool {
        self.pages.is_out_of_children()
    }

    /// This buffer where its pages have every guarantee in `required`, else `NotGuaranteed` with
    /// the first one they lack, and the buffer dropped, nothing yet written; ask it of a new buffer,
    /// before any secret goes in.
    pub fn require(self, required: &[Guarantee]) -> Result<Self, SecretError> {
        guaranteed(self, required, |secret, guarantee| match guarantee {
            Guarantee::Locked => secret.is_locked(),
            Guarantee::OutOfDumps => secret.is_out_of_dumps(),
            Guarantee::OutOfChildren => secret.is_out_of_children(),
        })
    }

    /// A buffer of `bytes` zero bytes, to be written in place through [`Secret::as_mut_bytes`].
    pub fn zeroed(bytes: usize) -> Self {
        let mut secret = Self::with_capacity(bytes);
        secret.len = bytes;
        secret
    }

    /// Like [`Secret::with_capacity`], but refuses with [`SecretError::NoMemory`] where the system
    /// gives no pages, rather than ending the process. Pages that could not be locked are taken:
    /// check [`Secret::is_locked`].
    pub fn try_with_capacity(bytes: usize) -> Result<Self, SecretError> {
        let pages = Pages::try_new(bytes.max(1)).ok_or(SecretError::NoMemory)?;
        admit(&pages)?;
        Ok(Self::in_pages(pages, bytes))
    }

    /// Like [`Secret::zeroed`], but refuses with [`SecretError::NoMemory`] where the system gives
    /// no pages, rather than ending the process: for a library whose secret's size its caller sets.
    /// Pages that could not be locked are taken, as by `zeroed`: check [`Secret::is_locked`].
    pub fn try_zeroed(bytes: usize) -> Result<Self, SecretError> {
        let pages = Pages::try_new(bytes.max(1)).ok_or(SecretError::NoMemory)?;
        admit(&pages)?;
        let mut secret = Self::in_pages(pages, bytes);
        secret.len = bytes;
        Ok(secret)
    }

    /// The current contents as a mutable slice. Changing the bytes leaves the length unchanged.
    pub fn as_mut_bytes(&mut self) -> &mut [u8] {
        if self.len == 0 {
            return &mut [];
        }
        self.written = true;
        self.count_if_unlocked(self.is_locked());
        &mut self.pages.as_mut_slice()[..self.len]
    }

    /// Counts the buffer once among those that held a secret in pages not locked
    /// ([`crate::unlocked_counts`]): written to, where `locked` is false; not in a child of
    /// `fork`, where the pages are its parent's.
    fn count_if_unlocked(&mut self, locked: bool) {
        if self.written && !locked && !self.counted && self.pages.here() {
            self.counted = true;
            crate::memory::count_unlocked(crate::memory::Unlocked::Buffer);
        }
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // A reader of `read_from` that unwinds may have written part of a secret into its room;
        // an unwind that comes later, for another reason, counts nothing.
        if self.reading {
            let locked = self.is_locked();
            self.count_if_unlocked(locked);
        }
        // zeroize's writes, which the compiler keeps although nothing reads the bytes again. A
        // child of `fork` leaves its parent's pages alone: they are gone there, or zeros.
        if self.written && self.pages.here() {
            self.pages.as_mut_slice().zeroize();
        }
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(hidden)")
    }
}

/// Fixed-size scratch storage for a computation that handles secrets. It starts zeroed and
/// wipes the whole area on drop if a writable slice was borrowed. Unix and Windows allocate
/// dedicated pages with guards and attempt to lock them where supported. WebAssembly uses a heap
/// allocation. Every area starts at a multiple of 4096 bytes, a page's start, so that a
/// computation can view it as values of any type a page holds, such as blocks of `u64`. Linux uses anonymous pages here, even when [`Secret`] can use kernel secret
/// memory. See [`WorkArea::is_locked`] and [`WorkArea::is_out_of_children`] for the properties
/// of a particular allocation.
pub struct WorkArea {
    pages: Pages,
    /// A mutable slice can have written anywhere in the area, even if it was only borrowed.
    writable_borrowed: bool,
}

impl WorkArea {
    /// A work area of `bytes` bytes, at least one, or `None` when the system refuses the pages, and
    /// in strict work also where they lack a guarantee it asks.
    pub fn new(bytes: usize) -> Option<Self> {
        let pages = Pages::work_area(bytes.max(1))?;
        admit(&pages).ok()?;
        Some(Self {
            pages,
            writable_borrowed: false,
        })
    }

    /// Like [`WorkArea::new`], but refuses with [`SecretError::NotLocked`] when the system does not
    /// lock all the pages, and with [`SecretError::NoMemory`] when it gives none; in strict work
    /// with [`SecretError::NotGuaranteed`] first, before it looks at the lock. A large area,
    /// such as the memory of a password hash, often exceeds the lock limit; a program that requires
    /// it locked then stops before it reads the secret, rather than computing with less memory.
    pub fn locked(bytes: usize) -> Result<Self, SecretError> {
        let pages = Pages::work_area(bytes.max(1)).ok_or(SecretError::NoMemory)?;
        admit(&pages)?;
        let area = Self {
            pages,
            writable_borrowed: false,
        };
        if area.is_locked() {
            Ok(area)
        } else {
            Err(SecretError::NotLocked)
        }
    }

    /// The bytes of the area.
    pub fn as_slice(&self) -> &[u8] {
        self.pages.as_slice()
    }

    /// The bytes of the area, to change in place.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        if !self.writable_borrowed && !self.is_locked() && self.pages.here() {
            crate::memory::count_unlocked(crate::memory::Unlocked::WorkArea);
        }
        self.writable_borrowed = true;
        self.pages.as_mut_slice()
    }

    /// Wipes the whole area in place, with writes the compiler keeps, as its drop does: between
    /// the rounds of a computation that keeps one area, such as a password hash's memory. An area
    /// never borrowed for writing still holds the zeros it was made with, and is left untouched.
    pub fn wipe(&mut self) {
        if self.writable_borrowed && self.pages.here() {
            self.pages.as_mut_slice().zeroize();
        }
    }

    /// Whether the system keeps the pages in memory, never in swap.
    pub fn is_locked(&self) -> bool {
        self.pages.is_locked()
    }

    /// Whether the system leaves these pages out of the dumps it writes of the process.
    pub fn is_out_of_dumps(&self) -> bool {
        self.pages.is_out_of_dumps()
    }

    /// Whether a child process gets none of the bytes, as for a [`Secret`].
    pub fn is_out_of_children(&self) -> bool {
        self.pages.is_out_of_children()
    }

    /// This buffer where its pages have every guarantee in `required`, else `NotGuaranteed` with
    /// the first one they lack, and the buffer dropped, nothing yet written; ask it of a new buffer,
    /// before any secret goes in.
    pub fn require(self, required: &[Guarantee]) -> Result<Self, SecretError> {
        guaranteed(self, required, |area, guarantee| match guarantee {
            Guarantee::Locked => area.is_locked(),
            Guarantee::OutOfDumps => area.is_out_of_dumps(),
            Guarantee::OutOfChildren => area.is_out_of_children(),
        })
    }
}

impl Drop for WorkArea {
    fn drop(&mut self) {
        // An untouched reservation is already zero. Writing it here could commit a large
        // lazy mapping while recovering from a resource failure.
        if self.writable_borrowed && self.pages.here() {
            self.pages.as_mut_slice().zeroize();
        }
    }
}

impl fmt::Debug for WorkArea {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Without the bytes, which a child of `fork` may not reach.
        write!(f, "WorkArea({} bytes, hidden)", self.pages.len())
    }
}

/// What holds against a secret leaving the process, as [`Isolation::enter`] read it back. A field
/// is true only when the call confirmed the protection. [`Isolation::outcome`] tells the rest
/// apart: refused, not asked for, not offered on this system, or not checkable.
///
/// The fields are a copy made at entry, for reading. [`Isolation::has`], [`Isolation::require`],
/// [`Isolation::require_process_wide`] and worker admission read the recorded outcomes instead, so
/// changing a field changes none of their answers.
///
/// `Isolation::default()` is the report of no call: it holds nothing, and tells of every
/// protection what a system that offers none would.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Isolation {
    /// On Unix a crash writes no core dump: RLIMIT_CORE is 0, and on Linux and Android the process
    /// is not dumpable, which a pipe in `core_pattern` respects too. Not offered on Windows, whose
    /// error reports still hold the threads' stacks and registers; there
    /// [`Isolation::no_heap_in_reports`] says what is left out.
    pub no_core_dumps: bool,
    /// The platform confirmed its restrictions on new access to the process's memory. On
    /// Windows the check covers current process and thread access controls and debugger status.
    /// Access already granted to an existing handle can remain usable. On Linux the answer is
    /// unknown when an outside tracer could be hidden, or when the program started in a user
    /// namespace, where any process of its user may attach.
    pub no_memory_reading: bool,
    /// No new socket can be opened, nor on Linux and Android an io_uring, which could open one; on
    /// macOS a socket can still be made, but the sandbox refuses to bind or connect it. On Windows
    /// it is the policy of the worker's AppContainer token, which has no network capability: what
    /// is confirmed is that token, not a socket refused or a connection tried.
    pub no_new_sockets: bool,
    /// Linux recorded namespace setup, saw no listed interface other than loopback, and found
    /// no IPv4 routes. The check does not read interface flags or the IPv6 routing table.
    pub empty_network: bool,
    /// Files cannot be opened for writing, created, renamed or removed, apart from the exceptions
    /// docs/TECHNICAL.md names for each system and beneath folders `enter_with_folders` granted.
    /// Not offered on Windows, whose low integrity level still writes where a low label allows
    /// it; refused on Linux without the seccomp filter, whose Landlock layer alone leaves modes,
    /// owners, extended attributes and times.
    pub no_file_changes: bool,
    /// Linux and Android require both mitigation states to be permanently disabled or unnecessary.
    /// A reversible or enabled state gives `Refused`. Otherwise an unreadable state gives `Unknown`.
    /// Windows checks its side-channel mitigation policy.
    pub speculation_limited: bool,
    /// Whether the requested isolation has process scope. Full isolation on Linux
    /// needs one thread at this entry or an earlier one, or a filter and any layer covering all
    /// threads. Android
    /// cannot establish process scope for full isolation.
    /// Window isolation reports only the scope of its subset. Check each measure's reach.
    pub whole_process: bool,
    /// File locks are refused (Linux and Android, with [`Options::refuse_file_locks`]).
    pub file_locks_refused: bool,
    /// `sendmsg` is refused (Linux and Android, with [`Options::refuse_sendmsg`]).
    pub sendmsg_refused: bool,
    /// No new executable code can run, with no way for a thread or another process to opt out
    /// (Windows, with [`Options::refuse_dynamic_code`]).
    pub dynamic_code_refused: bool,
    /// Only DLLs signed by Microsoft load (Windows, with [`Options::microsoft_signed_only`]).
    pub microsoft_signed_only: bool,
    /// Signals go only to this process itself ([`Options::signals_to_self_only`], Linux and
    /// Android).
    pub signals_to_self_only: bool,
    /// Signals go only to processes inside this one's Landlock layer: itself and the children it
    /// starts afterwards (Linux 6.12 and later).
    pub signals_within_layer: bool,
    /// Every page of the process stays out of swap ([`Options::lock_all_memory`], Linux and
    /// Android), unless the program itself unlocks them.
    pub memory_locked: bool,
    /// No other program can be started, which would carry a secret out in its command line or
    /// input: on Linux and Android the filter refuses `execve`, on Windows the child-process
    /// policy holds; on macOS the sandbox answers that it refuses a new program and a fork.
    pub no_new_programs: bool,
    /// Windows confirmed its extension-point and image-load policies, and the crate set the
    /// default DLL search to the application directory and System32. The application directory
    /// must be trusted. An explicit path or custom search flags can select another location.
    pub no_planted_libraries: bool,
    /// A job keeps the process from writing the clipboard, from global atoms, from other
    /// programs' windows and from changing the desktop, and allows it one process (Windows).
    /// Reading the clipboard stays, so that a secret can be pasted in.
    pub desktop_restricted: bool,
    /// Windows read low integrity or below on the primary token and on the effective tokens
    /// of every thread of the process, as it listed them. A later impersonation can change a
    /// thread's rights.
    pub low_integrity: bool,
    /// This call granted the folders `enter_with_folders` was given: new files and folders can
    /// be made, written, renamed and removed beneath them, on Linux also linked, and no file
    /// changes anywhere else (Linux with Landlock and this crate's filter, and macOS); on Windows
    /// the process is low and each folder is still the private, empty one made, while other
    /// low-labelled places stay writable.
    pub folder_writes: bool,
    /// The process may use no more memory for its data than [`Options::limit_memory`] set, as it
    /// read back (Linux and Windows).
    pub memory_limited: bool,
    /// The process has no controlling terminal: `/dev/tty` does not open for it
    /// ([`Options::leave_terminal`], Linux and macOS).
    pub no_controlling_terminal: bool,
    /// Windows read low integrity or below on the primary token, which the threads that do not
    /// impersonate follow, and on the calling thread's effective token: known where the threads
    /// cannot be listed too. It reaches the calling thread and those it starts, not every thread
    /// ([`Reach::Thread`]): no answer for another thread that impersonates, which
    /// [`Isolation::low_integrity`] checks.
    pub primary_low_integrity: bool,
    /// Windows Error Reporting leaves the heap out of the reports of a crash of the process, as
    /// its flags read back (Windows). A report still holds the stacks and the registers of the
    /// threads, and the pages a secret's buffer left out of reports stay out of it either way. A
    /// full dump that an administrator asks of `LocalDumps`, or a postmortem debugger, still takes
    /// the whole memory.
    pub no_heap_in_reports: bool,
    /// The process does not run as root or as an administrator, a refusal that a program makes by
    /// requiring it: on Unix no user ID of its is root's, the real, the effective, and on Linux,
    /// Android and macOS the saved one. Root's is 0, but on Linux in a user namespace of its own, as
    /// Flatpak's, whatever number the system's root has there, if any, as the owner of the kernel's
    /// files in `/proc/sys` tells, and the kernel, asked whether such a file is the process's own.
    /// Where that tells nothing, as in a namespace without a map, an earlier reading stands, as a
    /// first isolation makes, and it is unknown where there was none. On Windows the token is not
    /// elevated, and the group of administrators is not enabled in the token the calling thread
    /// acts with, whose reach is that thread. Capabilities of a Linux process are no user ID.
    pub not_administrator: bool,
    /// The processor guards return addresses, so that a write past a buffer cannot turn a return
    /// into a jump of the attacker's choosing. On Windows on x86-64 the process's shadow stacks
    /// (CET), as its mitigation policy reads, on and enforced, not in audit mode: a program linked
    /// with `/CETCOMPAT` (`-C link-arg=/CETCOMPAT` with MSVC's linker) can have them from its start,
    /// where the processor has them and the system turns them on, and a worker asks for them at its
    /// creation, the only time a process can get them; a broken return then ends the process in a
    /// module so marked, as Windows' own DLLs are. On Windows on ARM64
    /// pointer authentication of return addresses, which Windows 11 turns on for every process on
    /// some machines and for none on others, and which guards only code that signs them, as
    /// Windows' own does and this crate's Rust does not yet (docs/ROADMAP.md); a worker asks for it
    /// too. On Linux and Android on x86-64 a shadow stack the kernel keeps for the calling thread,
    /// which glibc turns on only for a program built for it, as stable Rust cannot build one yet.
    /// Elsewhere it is not offered: on ARM64 Linux and Apple's systems the compiler would have to
    /// build it in.
    pub protected_returns: bool,
    /// What became of each protection, by its place in [`Protection::ALL`].
    outcomes: [Outcome; Protection::COUNT],
    /// Which protections reach every thread of the process.
    process_wide: [bool; Protection::COUNT],
}

impl Isolation {
    /// Applies the default isolation measures and reports the outcomes observed at entry.
    /// Call this before reading a secret. Existing descriptors may remain usable. To require
    /// particular outcomes, use [`Isolation::enter_requiring`] and handle its result.
    pub fn enter() -> Self {
        crate::os::enter(Options::new())
    }

    /// As [`Isolation::enter`], with the protections that `options` turns on as well.
    pub fn enter_with(options: Options) -> Self {
        crate::os::enter(options)
    }

    /// As [`Isolation::enter_with`], and lets the program make files and folders beneath
    /// `folders`, on Linux and macOS there alone ([`Protection::FolderWrites`]). Each folder must
    /// still be the new, empty one [`WritableFolder::create`] made, on Windows with its access list
    /// and low label as made, read again here. On Linux this must be the calling thread's first
    /// isolation and on macOS the process's, as a later layer only narrows what an earlier one
    /// allows; docs/API.md lists the calls Linux lets through. On Windows the low integrity level
    /// writes where the folders' low label allows it, and in other low-labelled places too.
    #[cfg(any(unix, windows))]
    pub fn enter_with_folders(options: Options, folders: &[&WritableFolder]) -> Self {
        crate::os::enter_granting(options, folders)
    }

    /// The protections a program with a window keeps, for a program that cannot enter the full
    /// isolation, which would shut its window's file dialogs, drops and clipboard: each read
    /// back. On Windows error reports without the heap ([`Protection::NoHeapInReports`]), and the
    /// access lists of the process and of the threads it has at the call, with a debugger check;
    /// [`Protection::NoMemoryReading`] reads refused all the same, as a program of the user on the
    /// same desktop loads a DLL into a process with a window through a window hook, which no
    /// access list stops. What the process makes after the call, its threads, pipes and the
    /// programs it starts, has the ordinary access lists. On macOS no core
    /// dumps ([`Protection::NoCoreDumps`]) and `PT_DENY_ATTACH`, confirmed under the hardened
    /// runtime with library validation, which keeps other programs' plug-ins out. On iOS the
    /// core-dump limit at 0.
    /// On Android the core-dump limit at 0 and the dumpable flag cleared. On Linux the core-dump
    /// limit at 0, and the dumpable flag left as it is for xdg-desktop-portal: where the process
    /// stays dumpable, `NoCoreDumps` and `NoMemoryReading` read refused. On each of these systems
    /// also whether the process runs as root or administrator ([`Protection::NotAdministrator`]),
    /// which a program refuses by requiring it, what it was started with of
    /// [`Protection::ProtectedReturns`], and [`Protection::WholeProcess`] for how far these
    /// measures reach. Every other protection reads [`Outcome::NotRequested`], whether the system
    /// offers it or not: this call applies none of them. Elsewhere, as in WebAssembly, every
    /// protection reads [`Outcome::Unsupported`]. The report is what read back at the call: code
    /// in the process, with no filter to refuse it, can undo each measure later. A full isolation
    /// may follow.
    #[must_use = "the report says which protections hold"]
    pub fn enter_for_window() -> Self {
        crate::os::enter_for_window()
    }

    /// The strict mode: as [`Isolation::enter_with`], but refuses with [`Missing`] when a
    /// protection in `required` is not confirmed, so that a program stops before it reads a
    /// secret. What was applied stays applied either way.
    pub fn enter_requiring(options: Options, required: &[Protection]) -> Result<Self, Missing> {
        Self::enter_with(options).require(required)
    }

    /// As [`Isolation::enter_requiring`], but each protection in `required`, and
    /// [`Protection::WholeProcess`], must also reach every thread of the process
    /// ([`Reach::Process`]): the rule a worker is admitted by.
    pub fn enter_requiring_process_wide(
        options: Options,
        required: &[Protection],
    ) -> Result<Self, Missing> {
        Self::enter_with(options).require_process_wide(required)
    }

    /// `Ok` with this answer when every protection in `required` is confirmed, else [`Missing`].
    pub fn require(self, required: &[Protection]) -> Result<Self, Missing> {
        self.require_in_scope(required, false)
    }

    /// As [`Isolation::require`] with the rule of [`Isolation::enter_requiring_process_wide`].
    pub fn require_process_wide(self, required: &[Protection]) -> Result<Self, Missing> {
        let mut all = required.to_vec();
        all.push(Protection::WholeProcess);
        self.require_in_scope(&all, true)
    }

    pub(crate) fn require_in_scope(
        self,
        required: &[Protection],
        process: bool,
    ) -> Result<Self, Missing> {
        let missing: Vec<Protection> = Protection::ALL
            .into_iter()
            .filter(|protection| {
                required.contains(protection)
                    && (!self.has(*protection) || process && !self.process_wide[protection.index()])
            })
            .collect();
        if missing.is_empty() {
            Ok(self)
        } else {
            Err(Missing {
                missing,
                isolation: self,
            })
        }
    }

    /// Whether this report recorded `protection` as [`Outcome::Confirmed`]. The answer describes
    /// the check performed at isolation time. See [`Isolation::measures`] for its scope and evidence.
    pub fn has(&self, protection: Protection) -> bool {
        self.outcome(protection) == Outcome::Confirmed
    }

    /// What became of `protection` in the call.
    pub fn outcome(&self, protection: Protection) -> Outcome {
        self.outcomes[protection.index()]
    }

    /// Every protection with its outcome, how far it reaches and what the call observed, for a
    /// program that shows the details.
    pub fn measures(&self) -> Vec<Measure> {
        Protection::ALL
            .into_iter()
            .map(|protection| {
                let outcome = self.outcome(protection);
                Measure {
                    protection,
                    outcome,
                    reach: if self.process_wide[protection.index()] {
                        Reach::Process
                    } else {
                        Reach::Thread
                    },
                    evidence: crate::os::evidence(protection, outcome).unwrap_or(match outcome {
                        Outcome::Confirmed => "confirmed",
                        Outcome::Refused => "the system refused it, or it did not read back",
                        Outcome::NotRequested => "the call did not ask for it",
                        Outcome::Unsupported => "not offered on this system",
                        Outcome::Unknown => "it could not be checked",
                    }),
                }
            })
            .collect()
    }

    /// One byte for each protection, in the order of [`Protection::ALL`]: its outcome, and 8 added
    /// when it reaches the whole process. How a worker tells its parent.
    pub(crate) fn to_bytes(self) -> [u8; Protection::COUNT] {
        std::array::from_fn(|index| {
            self.outcomes[index].to_bits() | u8::from(self.process_wide[index]) << 3
        })
    }

    /// The answer that [`Isolation::to_bytes`] made, or `None` for other bytes.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; Protection::COUNT] = bytes.try_into().ok()?;
        let mut findings = Findings::new();
        for (protection, &byte) in Protection::ALL.into_iter().zip(bytes) {
            findings.set(protection, Outcome::from_bits(byte & 7)?, byte & 8 != 0);
        }
        (bytes.iter().all(|&byte| byte < 16)).then(|| findings.finish())
    }
}

/// What a system's module found for each protection, before it becomes an [`Isolation`].
pub(crate) struct Findings {
    outcomes: [Outcome; Protection::COUNT],
    process_wide: [bool; Protection::COUNT],
}

impl Findings {
    /// Nothing found yet: every protection counts as not offered.
    pub(crate) fn new() -> Self {
        Self {
            outcomes: [Outcome::Unsupported; Protection::COUNT],
            process_wide: [false; Protection::COUNT],
        }
    }

    /// Nothing found yet, for a call that applies a few protections: every one counts as not
    /// requested.
    #[cfg(any(unix, windows))]
    pub(crate) fn none_requested() -> Self {
        Self {
            outcomes: [Outcome::NotRequested; Protection::COUNT],
            process_wide: [false; Protection::COUNT],
        }
    }

    /// Records what became of `protection`, and whether it reaches the whole process.
    pub(crate) fn set(&mut self, protection: Protection, outcome: Outcome, process_wide: bool) {
        self.outcomes[protection.index()] = outcome;
        self.process_wide[protection.index()] = process_wide;
    }

    /// Records `protection` as confirmed when `holds`, else as refused.
    #[cfg(any(unix, windows, test))]
    pub(crate) fn check(&mut self, protection: Protection, holds: bool, process_wide: bool) {
        let outcome = if holds {
            Outcome::Confirmed
        } else {
            Outcome::Refused
        };
        self.set(protection, outcome, process_wide);
    }

    /// Records an option: confirmed when it reads back, whoever asked for it; else refused when
    /// this call asked, and not requested when it did not.
    #[cfg(any(target_os = "linux", target_os = "android", windows, test))]
    pub(crate) fn option(
        &mut self,
        protection: Protection,
        asked: bool,
        holds: bool,
        process_wide: bool,
    ) {
        let outcome = match (holds, asked) {
            (true, _) => Outcome::Confirmed,
            (false, true) => Outcome::Refused,
            (false, false) => Outcome::NotRequested,
        };
        self.set(protection, outcome, process_wide);
    }

    /// Keeps in `alone` what a call made while the process had one thread found for every thread
    /// (`one_thread`), as [`Outcome::to_bits`] gives it. A later call that finds a protection as
    /// little in effect as that one did finds it so for the whole process: the threads started
    /// since are as that thread was, and one whose own policy changes the answer finds another.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn compare(
        &mut self,
        alone: &[std::sync::atomic::AtomicU8; Protection::COUNT],
        one_thread: bool,
    ) {
        use std::sync::atomic::Ordering;
        for (index, before) in alone.iter().enumerate() {
            let found = self.outcomes[index];
            if one_thread {
                let wide = self.process_wide[index];
                before.store(
                    if wide { found.to_bits() } else { u8::MAX },
                    Ordering::Relaxed,
                );
            } else if found != Outcome::Confirmed {
                self.process_wide[index] |= before.load(Ordering::Relaxed) == found.to_bits();
            }
        }
    }

    /// The answer, whose fields are true exactly for the confirmed protections.
    pub(crate) fn finish(self) -> Isolation {
        let has = |protection: Protection| self.outcomes[protection.index()] == Outcome::Confirmed;
        Isolation {
            no_core_dumps: has(Protection::NoCoreDumps),
            no_memory_reading: has(Protection::NoMemoryReading),
            no_new_sockets: has(Protection::NoNewSockets),
            empty_network: has(Protection::EmptyNetwork),
            no_file_changes: has(Protection::NoFileChanges),
            speculation_limited: has(Protection::SpeculationLimited),
            whole_process: has(Protection::WholeProcess),
            file_locks_refused: has(Protection::FileLocksRefused),
            sendmsg_refused: has(Protection::SendmsgRefused),
            dynamic_code_refused: has(Protection::DynamicCodeRefused),
            microsoft_signed_only: has(Protection::MicrosoftSignedOnly),
            signals_to_self_only: has(Protection::SignalsToSelfOnly),
            signals_within_layer: has(Protection::SignalsWithinLayer),
            memory_locked: has(Protection::MemoryLocked),
            no_new_programs: has(Protection::NoNewPrograms),
            no_planted_libraries: has(Protection::NoPlantedLibraries),
            desktop_restricted: has(Protection::DesktopRestricted),
            low_integrity: has(Protection::LowIntegrity),
            folder_writes: has(Protection::FolderWrites),
            memory_limited: has(Protection::MemoryLimited),
            no_controlling_terminal: has(Protection::NoControllingTerminal),
            primary_low_integrity: has(Protection::PrimaryLowIntegrity),
            no_heap_in_reports: has(Protection::NoHeapInReports),
            not_administrator: has(Protection::NotAdministrator),
            protected_returns: has(Protection::ProtectedReturns),
            outcomes: self.outcomes,
            process_wide: self.process_wide,
        }
    }
}

/// How far a protection reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The calling thread and the threads it starts afterwards.
    Thread,
    /// Every thread of the process.
    Process,
}

/// One protection in detail, as [`Isolation::measures`] gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Measure {
    /// Which protection.
    pub protection: Protection,
    /// What became of it in the call.
    pub outcome: Outcome,
    /// How far it reaches, when it is in effect.
    pub reach: Reach,
    /// What the call observed for this outcome, in words.
    pub evidence: &'static str,
}

/// Whether a crash of the process now writes no core dump: on Unix both limits of RLIMIT_CORE are
/// 0, so that neither can be raised again, and on Linux and Android the process is not dumpable,
/// which a pipe in `core_pattern` respects too. False on Windows, whose error reports hold the
/// threads' stacks and registers, and on WebAssembly, whose host decides. It reads the process as
/// it is, whoever isolated it, and changes nothing: for a library that must refuse its work where
/// a crash could write its secrets to a disk.
#[must_use]
pub fn core_dumps_off() -> bool {
    #[cfg(unix)]
    {
        crate::os::core_dumps_off()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Whether the program's code signature keeps the user's other programs out of its memory on macOS:
/// the hardened runtime, without `get-task-allow`. What the isolation reports as part of
/// [`Protection::NoMemoryReading`], for a program that must know before its first question. `None`
/// where the status cannot be read, and on every other system.
pub fn hardened_signature() -> Option<bool> {
    #[cfg(target_os = "macos")]
    return crate::os::hardened_signature();
    #[cfg(not(target_os = "macos"))]
    None
}

/// Writes `text` to standard output without leaving a copy in the standard library's buffer: it
/// flushes that buffer first, then writes the bytes directly.
#[cfg(not(target_arch = "wasm32"))]
pub fn write_secret(text: &str) -> io::Result<()> {
    io::stdout().flush()?;
    #[cfg(unix)]
    let written = crate::os::write_secret(libc::STDOUT_FILENO, text);
    #[cfg(windows)]
    let written = crate::os::write_secret(false, text);
    written
}

/// As [`write_secret`], to standard error, where a program writes what is not its output, such as
/// a secret shown to the person while the output goes to a file.
#[cfg(not(target_arch = "wasm32"))]
pub fn write_secret_to_stderr(text: &str) -> io::Result<()> {
    io::stderr().flush()?;
    #[cfg(unix)]
    let written = crate::os::write_secret(libc::STDERR_FILENO, text);
    #[cfg(windows)]
    let written = crate::os::write_secret(true, text);
    written
}

#[cfg(test)]
mod tests {

    /// The first guarantee a buffer lacks, of those asked, by what it reports of itself.
    fn first_lacking(locked: bool, dumps: bool, children: bool) -> Option<SecretError> {
        [
            (Guarantee::Locked, locked),
            (Guarantee::OutOfDumps, dumps),
            (Guarantee::OutOfChildren, children),
        ]
        .into_iter()
        .find(|(_, has)| !has)
        .map(|(guarantee, _)| SecretError::NotGuaranteed(guarantee))
    }

    /// Each buffer type answers `require` by what it reports of its pages, the first lack named;
    /// nothing asked passes.
    #[test]
    fn require_asks_each_buffer_what_it_reports() {
        let all = [
            Guarantee::Locked,
            Guarantee::OutOfDumps,
            Guarantee::OutOfChildren,
        ];
        let secret = Secret::with_capacity(16);
        let lack = first_lacking(
            secret.is_locked(),
            secret.is_out_of_dumps(),
            secret.is_out_of_children(),
        );
        assert_eq!(secret.require(&all).err(), lack);
        let values = SecretVec::<u64>::with_capacity(4);
        let lack = first_lacking(
            values.is_locked(),
            values.is_out_of_dumps(),
            values.is_out_of_children(),
        );
        assert_eq!(values.require(&all).err(), lack);
        let area = WorkArea::new(4096).unwrap();
        let lack = first_lacking(
            area.is_locked(),
            area.is_out_of_dumps(),
            area.is_out_of_children(),
        );
        assert_eq!(area.require(&all).err(), lack);
        let closed = ClosedSecret::with_capacity(16);
        let lack = first_lacking(
            closed.is_locked(),
            closed.is_out_of_dumps(),
            closed.is_out_of_children(),
        );
        assert_eq!(closed.require(&all).err(), lack);
        assert!(Secret::with_capacity(16).require(&[]).is_ok());
    }

    /// A missing guarantee is named in words.
    #[test]
    fn a_missing_guarantee_is_named() {
        assert_eq!(
            SecretError::NotGuaranteed(Guarantee::OutOfDumps).to_string(),
            "the secret's pages are not left out of dumps, as was required"
        );
    }

    use super::*;

    #[test]
    fn a_thread_scoped_protection_fails_the_process_wide_rule() {
        let mut findings = Findings::new();
        findings.set(Protection::WholeProcess, Outcome::Confirmed, true);
        findings.set(Protection::NoNewSockets, Outcome::Confirmed, false);
        let isolation = findings.finish();
        assert!(isolation.require(&[Protection::NoNewSockets]).is_ok());
        let refused = isolation
            .require_process_wide(&[Protection::NoNewSockets])
            .unwrap_err();
        assert_eq!(refused.missing, [Protection::NoNewSockets]);
        let mut findings = Findings::new();
        findings.set(Protection::NoNewSockets, Outcome::Confirmed, true);
        let refused = findings
            .finish()
            .require_process_wide(&[Protection::NoNewSockets, Protection::NoFileChanges])
            .unwrap_err();
        assert!(refused.missing.contains(&Protection::WholeProcess));
        assert!(refused.missing.contains(&Protection::NoFileChanges));
        assert!(!refused.missing.contains(&Protection::NoNewSockets));
    }

    #[test]
    fn pushed_bytes_stay_within_the_capacity() {
        let mut secret = Secret::with_capacity(8);
        secret.push(b"public").unwrap();
        assert_eq!(
            secret.push(b"bytes"),
            Err(SecretError::Full { capacity: 8 })
        );
        assert_eq!(
            secret.as_bytes(),
            b"public",
            "a refused push writes nothing"
        );
        secret.push(b"!!").unwrap();
        assert_eq!(secret.as_str(), Some("public!!"));
        assert_eq!(secret.capacity(), 8);
        let mut empty = Secret::with_capacity(0);
        assert_eq!(empty.push(b""), Ok(()));
        assert_eq!(empty.push(b"x"), Err(SecretError::Full { capacity: 0 }));
    }

    #[test]
    fn truncation_wipes_what_it_cuts() {
        let mut secret = Secret::with_capacity(16);
        secret.push(b"public test").unwrap();
        secret.truncate(6);
        assert_eq!(secret.as_bytes(), b"public");
        assert_eq!(
            &secret.pages.as_slice()[..16],
            b"public\0\0\0\0\0\0\0\0\0\0"
        );
        secret.truncate(10);
        assert_eq!(secret.as_bytes(), b"public");
        secret.push(&[0xff]).unwrap();
        assert_eq!(secret.as_str(), None);
    }

    /// One page fits any usual RLIMIT_MEMLOCK (64 KiB or more) and any working set, but tests
    /// beside this one may use up a limit as low as 64 KiB.
    #[test]
    fn a_secret_is_locked_and_out_of_dumps_where_the_system_allows() {
        let secret = Secret::with_capacity(1024);
        if !crate::os::tight_lock_limit() {
            assert_eq!(secret.is_locked(), cfg!(any(unix, windows)));
        }
        assert_eq!(
            secret.is_out_of_dumps(),
            cfg!(any(target_os = "linux", target_os = "android", windows))
        );
        assert_eq!(
            secret.is_out_of_children(),
            cfg!(any(
                target_os = "linux",
                target_os = "android",
                target_vendor = "apple",
                windows
            ))
        );
        let area = WorkArea::new(4096).unwrap();
        assert_eq!(area.is_out_of_children(), secret.is_out_of_children());
        assert_eq!(area.is_out_of_dumps(), secret.is_out_of_dumps());
    }

    #[test]
    fn a_work_area_stays_zero_until_borrowed_for_writing() {
        let mut area = WorkArea::new(8).unwrap();
        assert_eq!(area.as_slice(), &[0; 8]);
        assert!(!area.writable_borrowed);
        assert_eq!(area.as_mut_slice(), &[0; 8]);
        assert!(area.writable_borrowed);
    }

    #[test]
    fn a_work_area_is_wiped_in_place_between_rounds() {
        let mut area = WorkArea::new(16).unwrap();
        // Untouched, it stays as it is: nothing is written into its pages.
        area.wipe();
        assert!(!area.writable_borrowed);
        area.as_mut_slice().copy_from_slice(b"public round one");
        area.wipe();
        assert_eq!(area.as_slice(), &[0; 16]);
        area.as_mut_slice()[..9].copy_from_slice(b"round two");
        assert_eq!(&area.as_slice()[..9], b"round two");
    }

    #[test]
    fn a_fallible_zeroed_secret_holds_its_zero_bytes() {
        let mut secret = Secret::try_zeroed(32).unwrap();
        assert_eq!(secret.as_bytes(), &[0; 32]);
        assert_eq!(secret.capacity(), 32);
        secret.as_mut_bytes()[..6].copy_from_slice(b"public");
        assert_eq!(&secret.as_bytes()[..6], b"public");
        assert_eq!(Secret::try_zeroed(0).unwrap().as_bytes(), b"");
        // Past what any address space maps: refused, not the end of the process.
        assert_eq!(
            Secret::try_zeroed(usize::MAX).unwrap_err(),
            SecretError::NoMemory
        );
    }

    /// The range and the permissions of the mapping that holds `address`, as /proc/self/maps lists
    /// them: as bytes, as a mapped file's path need not be UTF-8.
    #[cfg(target_os = "linux")]
    fn mapping(address: usize) -> (std::ops::Range<usize>, String) {
        let maps = String::from_utf8_lossy(&std::fs::read("/proc/self/maps").unwrap()).into_owned();
        maps.lines()
            .find_map(|line| {
                let (range, rest) = line.split_once(' ')?;
                let (start, end) = range.split_once('-')?;
                let bound = |hex| usize::from_str_radix(hex, 16).unwrap();
                let range = bound(start)..bound(end);
                range
                    .contains(&address)
                    .then(|| (range, rest[..4].to_owned()))
            })
            .unwrap()
    }

    #[cfg(target_os = "linux")]
    fn permissions(address: usize) -> String {
        mapping(address).1
    }

    /// A page that refuses every access lies on each side of a secret's pages and of a work area.
    #[cfg(target_os = "linux")]
    #[test]
    fn guard_pages_lie_on_both_sides() {
        let secret = Secret::with_capacity(5000);
        let area = WorkArea::new(10_000).unwrap();
        for start in [
            secret.as_bytes().as_ptr() as usize,
            area.as_slice().as_ptr() as usize,
        ] {
            let (range, open) = mapping(start);
            assert_eq!((range.start, &open[..2]), (start, "rw"));
            assert!(permissions(range.start - 1).starts_with("---"));
            assert!(permissions(range.end).starts_with("---"));
        }
    }

    /// A closed secret's pages refuse every access but during a use, and close again after a use
    /// that panicked.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_closed_secret_opens_only_for_a_use() {
        let mut secret = ClosedSecret::with_capacity(32);
        secret.push(b"public test").unwrap();
        assert!(secret.is_closed());
        let (address, open) = secret.read(|bytes| {
            let address = bytes.as_ptr() as usize;
            (address, permissions(address))
        });
        assert!(open.starts_with("r-"), "{open}");
        assert!(permissions(address).starts_with("---"));
        assert_eq!(secret.read(<[u8]>::to_vec), b"public test");
        secret.write(|bytes| bytes[0] = b'P');
        secret.truncate(6);
        assert_eq!(secret.read(<[u8]>::to_vec), b"Public");
        let said = crate::panics::panic_of(|| secret.read(|_| panic!("a use that fails")));
        assert_eq!(said.as_deref(), Some("a use that fails"));
        assert!(secret.is_closed() && permissions(address).starts_with("---"));
        assert_eq!(
            secret.push(&[0; 27]),
            Err(SecretError::Full { capacity: 32 })
        );
        assert_eq!((secret.len(), secret.capacity()), (6, 32));
        assert_eq!(format!("{secret:?}"), "ClosedSecret(hidden)");
        // It says of its pages what a secret made the same way says.
        let open = Secret::with_capacity(32);
        assert!(!secret.is_empty());
        if !crate::os::tight_lock_limit() {
            assert_eq!(secret.is_locked(), open.is_locked());
        }
        assert_eq!(secret.is_out_of_dumps(), open.is_out_of_dumps());
        assert_eq!(secret.is_out_of_children(), open.is_out_of_children());
    }

    /// A strict work area is given only locked. A page lies within every lock limit a system sets
    /// by default; a sanitizer's own `mlock` locks nothing, and then it is refused.
    #[test]
    fn a_strict_work_area_is_given_only_locked() {
        let strict = WorkArea::locked(4096);
        let refused = strict.as_ref().err() == Some(&SecretError::NotLocked);
        assert!(strict.as_ref().is_ok_and(WorkArea::is_locked) || refused);
    }

    /// Two pages of the largest size in use, 64 KiB: Linux touches every page before handing it
    /// out, and that must leave no trace.
    #[test]
    fn a_zeroed_secret_holds_only_zeros_on_every_page() {
        let secret = Secret::zeroed(128 << 10);
        assert!(secret.as_bytes().iter().all(|&byte| byte == 0));
    }

    /// More than any system gives: the work area is refused, and the program goes on.
    #[test]
    fn a_work_area_beyond_the_system_is_refused() {
        for bytes in [usize::MAX, usize::MAX / 2 + 4096] {
            assert!(WorkArea::new(bytes).is_none(), "{bytes}");
            assert_eq!(WorkArea::locked(bytes).err(), Some(SecretError::NoMemory));
        }
    }

    /// Every protection has a measure whose words fit its outcome, and the answer survives the
    /// bytes a worker sends.
    #[test]
    fn measures_say_what_was_observed_and_survive_the_handshake() {
        let mut findings = Findings::new();
        findings.check(Protection::NoCoreDumps, true, true);
        findings.check(Protection::NoNewSockets, false, false);
        findings.option(Protection::MemoryLocked, false, false, true);
        findings.set(Protection::SpeculationLimited, Outcome::Unknown, false);
        let isolation = findings.finish();
        assert!(isolation.no_core_dumps && !isolation.no_new_sockets && !isolation.memory_locked);
        let measures = isolation.measures();
        assert_eq!(measures.len(), Protection::ALL.len());
        for measure in &measures {
            assert_eq!(measure.outcome, isolation.outcome(measure.protection));
            assert!(!measure.evidence.is_empty());
        }
        let of = |protection: Protection| {
            measures
                .iter()
                .find(|measure| measure.protection == protection)
                .unwrap()
        };
        // An option that was not asked for never claims that a call was accepted.
        assert_eq!(of(Protection::MemoryLocked).outcome, Outcome::NotRequested);
        assert_eq!(
            of(Protection::MemoryLocked).evidence,
            "the call did not ask for it"
        );
        assert_eq!(of(Protection::NoCoreDumps).reach, Reach::Process);
        assert_eq!(of(Protection::NoNewSockets).reach, Reach::Thread);
        assert_eq!(of(Protection::EmptyNetwork).outcome, Outcome::Unsupported);
        assert_eq!(
            Isolation::from_bytes(&isolation.to_bytes()),
            Some(isolation)
        );
        assert_eq!(Isolation::from_bytes(&[0; 3]), None);
        // A byte is taken only when it names an outcome and a reach, and comes back as it was.
        for value in 0..=u8::MAX {
            let mut bytes = isolation.to_bytes();
            bytes[3] = value;
            let read = Isolation::from_bytes(&bytes);
            assert_eq!(read.is_some(), value & 7 <= 4 && value < 16, "{value}");
            assert!(read.is_none_or(|read| read.to_bytes() == bytes), "{value}");
        }
        // Only a confirmed protection passes the strict mode.
        let missing = isolation
            .require(&[Protection::NoCoreDumps, Protection::SpeculationLimited])
            .unwrap_err();
        assert_eq!(missing.missing, [Protection::SpeculationLimited]);
    }

    /// A report that no call made tells of no folder it saw: the words for a folder on a volume
    /// without access lists, which Windows alone has, hold where none was given too.
    #[test]
    fn a_report_of_no_call_tells_of_no_folder_seen() {
        let folders = (Isolation::default().measures().into_iter())
            .find(|measure| measure.protection == Protection::FolderWrites)
            .unwrap();
        assert_eq!(folders.outcome, Outcome::Unsupported);
        let said = if cfg!(windows) {
            "no folder was given, or one lies on a volume that keeps no access lists, such as FAT32 \
             or exFAT"
        } else {
            "not offered on this system"
        };
        assert_eq!(folders.evidence, said);
    }

    #[test]
    fn debug_output_hides_the_bytes() {
        let mut secret = Secret::with_capacity(8);
        secret.push(b"public").unwrap();
        assert_eq!(format!("{secret:?}"), "Secret(hidden)");
        let mut area = WorkArea::new(8).unwrap();
        area.as_mut_slice().copy_from_slice(b"public!!");
        assert_eq!(format!("{area:?}"), "WorkArea(8 bytes, hidden)");
    }

    /// Each refusal of a buffer says which it was, the room of a full one included.
    #[test]
    fn a_refused_buffer_says_why() {
        let full = SecretError::Full { capacity: 16 }.to_string();
        assert!(full.contains("16"), "{full}");
        let texts = [
            full,
            SecretError::NotLocked.to_string(),
            SecretError::NoMemory.to_string(),
        ];
        let unique: std::collections::BTreeSet<&String> = texts.iter().collect();
        assert_eq!(unique.len(), texts.len(), "{texts:?}");
    }
}
