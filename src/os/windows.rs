// long: pages, access lists, mitigations, integrity, the administrators' check and error reports
// of one Windows process, and the window's keeping of them, read whole.
//! Windows allocations use `VirtualAlloc`. Each region records whether `VirtualLock` and
//! registration with Windows Error Reporting succeeded. This module also implements process
//! isolation and console output.
#![allow(
    unsafe_code,
    reason = "the memory, error-reporting, security, thread and console calls of Windows are \
              foreign functions"
)]

mod awake;
mod capture;
mod census;
mod console;
mod folder;
mod input;
mod memory;
mod parent;
mod place;
mod registry;
mod session;
mod signals;
mod swap;
mod threads;
mod user32;
mod worker;

use std::collections::BTreeMap;
use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{self, NonNull};
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_SUCCESS, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree, S_OK, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SDDL_REVISION_1, SE_KERNEL_OBJECT, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, GetLengthSid, GetSecurityDescriptorDacl,
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsValidSid,
    PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES,
    SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_DEFAULT_DACL, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TokenCapabilities, TokenDefaultDacl, TokenIntegrityLevel, TokenIsAppContainer,
};
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, WriteConsoleW,
};
use windows_sys::Win32::System::Diagnostics::Debug::CheckRemoteDebuggerPresent;
use windows_sys::Win32::System::ErrorReporting::{
    WER_FAULT_REPORTING_FLAG_NOHEAP, WerGetFlags, WerRegisterExcludedMemoryBlock, WerSetFlags,
    WerUnregisterExcludedMemoryBlock,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_LIMIT_INFORMATION, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicLimitInformation,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject,
};
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows_sys::Win32::System::Memory::{
    GetProcessWorkingSetSizeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS,
    PAGE_PROTECTION_FLAGS, PAGE_READONLY, PAGE_READWRITE, SetProcessWorkingSetSizeEx, VirtualAlloc,
    VirtualFree, VirtualLock, VirtualProtect, VirtualUnlock,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
#[cfg(target_arch = "aarch64")]
use windows_sys::Win32::System::Threading::ProcessUserPointerAuthPolicy as RETURNS_POLICY;
#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::Threading::ProcessUserShadowStackPolicy as RETURNS_POLICY;
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateThread, GetCurrentProcess, GetCurrentProcessId, GetCurrentThread,
    GetCurrentThreadStackLimits, GetProcessIdOfThread, GetProcessMitigationPolicy, INFINITE,
    OpenProcessToken, OpenThread, PROCESS_MITIGATION_POLICY, ProcessChildProcessPolicy,
    ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
    ProcessSideChannelIsolationPolicy, ProcessSignaturePolicy, STACK_SIZE_PARAM_IS_A_RESERVATION,
    SetEvent, SetProcessMitigationPolicy, SetThreadStackGuarantee, WaitForMultipleObjects,
    WaitForSingleObject,
};
use windows_sys::core::{PCWSTR, w};

pub(crate) use awake::Awake;
pub(crate) use capture::exclude_from_capture;
pub(crate) use census::{close_inherited, open_channels};
pub(crate) use console::{
    ConsoleModes, HiddenTerminal, QuietTerminal, SavedTerminal, console_acts_on_sequences,
    handlers_done, input_bytes, keeping_errno, output_on_screen, restore_input_finally,
    restore_on_signal as restore_input_on_signal, screen_channel, screen_close, screen_mode_back,
    screen_open, screen_prepare, screen_text, screen_write, sequences_back, terminal_size,
};
pub(crate) use folder::{Folder, path_place, private_file, private_folder, wide_path};
#[cfg(test)]
pub(crate) use folder::{let_trials_stay, refuse_what_is_made, tell_by_name, trial_stays};
pub(crate) use input::{InputSource, on_a_disk};
pub(crate) use memory::memory_figures;
pub(crate) use parent::{Opened, Parent};
pub(crate) use place::{
    Left, MadeAs, Noted, Place, Staged, Within, plain, plain_path, remove_reserved, still_at,
};
pub(crate) use signals::{handle_stop_signals, on_stop_signal, pass_stop_signals_to};
pub(crate) use swap::{hibernation_possible, swap_state};
pub(crate) use worker::{
    WorkerProcess, detach_from_terminal, leave_terminal, starts_clean, worker_streams,
};

use super::{Access, Pages, Region};
use crate::protect::{Findings, Isolation, Options, Secret};
use crate::{Outcome, Protection};

/// The largest block one registration leaves out of error reports: its size is a 32-bit value.
const REPORT_BLOCK: usize = u32::MAX as usize;

impl Pages {
    /// `bytes` bytes, at least one, in pages of their own.
    pub(crate) fn new(bytes: usize) -> Self {
        Self::try_new(bytes).unwrap_or_else(|| super::out_of_memory(bytes))
    }

    /// Like [`Pages::new`], or `None` where Windows commits no pages, where `new` ends the
    /// process.
    pub(crate) fn try_new(bytes: usize) -> Option<Self> {
        if let Some(pages) = super::kept::take(bytes) {
            return Some(pages);
        }
        let mut pages = Self::work_area(bytes)?;
        pages.keep = true;
        Some(pages)
    }

    /// Commits pages and asks Windows to raise the working set by their rounded size.
    /// Even if that fails, `VirtualLock` may succeed. A cached allocation keeps any increase
    /// until the pages are freed. Windows Error Reporting registrations are independent.
    pub(crate) fn work_area(bytes: usize) -> Option<Self> {
        let start = commit(bytes)?;
        let whole = bytes.next_multiple_of(page_size());
        let raised = if isize::try_from(whole).is_ok_and(move_working_set) {
            whole
        } else {
            0
        };
        // The working set as it is may hold the pages even when it could not grow.
        // SAFETY: VirtualLock only changes how Windows keeps the pages of the region just made.
        let lock = || unsafe { VirtualLock(start.as_ptr().cast(), bytes) } != 0;
        // Kept pages hold part of the working set and of the registrations, given back for a
        // refusal.
        let locked = super::kept::retried(lock, super::kept::clear);
        let mut excluded = exclude_from_reports(start, whole, 0);
        if excluded < blocks(whole) && super::kept::clear() {
            excluded = exclude_from_reports(start, whole, excluded);
        }
        Some(Self {
            start,
            bytes,
            locked,
            excluded,
            raised,
            keep: false,
        })
    }

    /// The whole pages are registered, so that kept pages serve a larger secret of a page.
    pub(crate) fn is_out_of_dumps(&self) -> bool {
        self.excluded == blocks(self.bytes.next_multiple_of(page_size()))
    }

    /// A process that Windows starts maps none of this process's memory.
    pub(crate) fn is_out_of_children(&self) -> bool {
        true
    }

    /// Records that the pages lost their lock, as Windows takes it from a page it makes
    /// inaccessible, so that the drop does not unlock them again.
    pub(crate) fn lock_lost(&mut self) {
        self.locked = false;
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        if super::kept::give(self) {
            return;
        }
        let start = self.start.as_ptr();
        for block in 0..self.excluded {
            // SAFETY: gives back a registration `exclude_from_reports` made for this region.
            unsafe {
                WerUnregisterExcludedMemoryBlock(start.wrapping_add(block * REPORT_BLOCK).cast())
            };
        }
        if self.locked {
            // SAFETY: unlocks the pages the constructor locked.
            unsafe { VirtualUnlock(start.cast(), self.bytes) };
        }
        // SAFETY: the reservation, guard pages included, belongs to this value alone and nothing
        // borrows it any more.
        unsafe { VirtualFree(start.wrapping_sub(page_size()).cast(), 0, MEM_RELEASE) };
        if let Ok(raised) = isize::try_from(self.raised)
            && raised > 0
        {
            move_working_set(-raised);
        }
    }
}

/// A new committed region of `bytes` bytes between two guard pages, which stay reserved and never
/// committed, so that a run past either end faults instead of reaching other memory; `None` when
/// Windows refuses it.
fn commit(bytes: usize) -> Option<NonNull<u8>> {
    let page = page_size();
    // No more than `isize::MAX` bytes in all, so that a slice of them is sound.
    let total = super::reservation(bytes, page)?;
    // SAFETY: a new reservation, at an address Windows chooses, takes no memory that anything else
    // owns.
    let reserved = unsafe { VirtualAlloc(ptr::null(), total, MEM_RESERVE, PAGE_NOACCESS) };
    let base = NonNull::new(reserved.cast::<u8>())?;
    let start = base.as_ptr().wrapping_add(page);
    // SAFETY: commits the pages between the guards of the reservation just made.
    let committed = unsafe { VirtualAlloc(start.cast(), bytes, MEM_COMMIT, PAGE_READWRITE) };
    if committed.is_null() {
        // SAFETY: gives back the reservation just made, which nothing refers to.
        unsafe { VirtualFree(base.as_ptr().cast(), 0, MEM_RELEASE) };
        return None;
    }
    NonNull::new(start)
}

impl Region {
    /// Lets the pages be reached as `access` says, and returns whether Windows agreed.
    pub(crate) fn allow(self, access: Access) -> bool {
        #[cfg(any(test, feature = "fault-injection"))]
        if super::refused_for_a_test() {
            return false;
        }
        let protection = match access {
            Access::Nothing => PAGE_NOACCESS,
            Access::Read => PAGE_READONLY,
            Access::ReadWrite => PAGE_READWRITE,
        };
        let mut previous: PAGE_PROTECTION_FLAGS = 0;
        // SAFETY: changes the protection of pages a `Pages` of this crate owns and writes the old
        // one; the caller makes no reference to them while they refuse it.
        unsafe {
            VirtualProtect(
                self.start.as_ptr().cast(),
                self.bytes,
                protection,
                &mut previous,
            ) != 0
        }
    }
}

/// The size of a memory page.
pub(super) fn page_size() -> usize {
    // SAFETY: GetSystemInfo fills the struct it is given.
    let info: SYSTEM_INFO = unsafe {
        let mut info = std::mem::zeroed();
        GetSystemInfo(&mut info);
        info
    };
    info.dwPageSize as usize
}

/// How many blocks of [`REPORT_BLOCK`] bytes or fewer register `bytes` bytes.
fn blocks(bytes: usize) -> usize {
    bytes.div_ceil(REPORT_BLOCK)
}

/// Registers the region with Windows Error Reporting in blocks of [`REPORT_BLOCK`] bytes or fewer,
/// after the `made` blocks registered before, until a registration is refused, and returns how
/// many there are.
fn exclude_from_reports(start: NonNull<u8>, bytes: usize, made: usize) -> usize {
    let mut excluded = made;
    for offset in (made * REPORT_BLOCK..bytes).step_by(REPORT_BLOCK) {
        let size = (bytes - offset).min(REPORT_BLOCK) as u32;
        // SAFETY: the block lies inside the region, which stays until `drop` unregisters it.
        let registered = unsafe {
            WerRegisterExcludedMemoryBlock(start.as_ptr().wrapping_add(offset).cast(), size)
        } == S_OK;
        if !registered {
            break;
        }
        excluded += 1;
    }
    excluded
}

/// Moves the minimum and maximum working set by `change` bytes, and returns whether Windows
/// agreed. A refusal leaves them, and `VirtualLock` then locks what still fits.
fn move_working_set(change: isize) -> bool {
    // Reading the limits and setting them again is one step for every page of this crate: two
    // threads in between would lose one change, and every later drop would take back more than
    // was given.
    static MOVING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _moving = MOVING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut minimum, mut maximum, mut flags) = (0, 0, 0);
    // SAFETY: GetCurrentProcess returns a pseudo handle that needs no closing; the call writes
    // the three values it is given.
    let read = unsafe {
        GetProcessWorkingSetSizeEx(GetCurrentProcess(), &mut minimum, &mut maximum, &mut flags)
    } != 0;
    // SAFETY: changes only the working-set limits of this process.
    read && unsafe {
        SetProcessWorkingSetSizeEx(
            GetCurrentProcess(),
            minimum.saturating_add_signed(change),
            maximum.saturating_add_signed(change),
            flags,
        )
    } != 0
}

/// The access list the process gets: one entry, for its owner (OWNER RIGHTS, `OW`), which replaces
/// the owner's implicit rights to read and change the list, and grants only SYNCHRONIZE and
/// PROCESS_TERMINATE (0x0010_0001); `P` keeps out the entries a parent would pass on. Not
/// PROCESS_QUERY_LIMITED_INFORMATION, with which another process of the user would open the
/// process's token and change the default list of the threads it starts later.
const PROCESS_ACCESS: PCWSTR = w!("D:P(A;;0x100001;;;OW)");
/// The access list of every thread, and after the full isolation, outside a worker, the default
/// list of the token, which the threads started later get: one entry for the owner, as above,
/// granting only READ_CONTROL, SYNCHRONIZE and THREAD_QUERY_LIMITED_INFORMATION (0x0012_0800).
/// READ_CONTROL lets a later call read the lists back, which it can no longer change.
const THREAD_ACCESS: PCWSTR = w!("D:P(A;;0x120800;;;OW)");

/// The default list a worker's token has from its start (`worker::Container`) and keeps:
/// [`THREAD_ACCESS`], and the same rights for the worker's `package` SID, without which the
/// worker, an AppContainer process, could not open the threads Windows starts in it, before its
/// census or during it, and read their lists back. No process gets more than THREAD_ACCESS gives
/// the user.
fn start_up_access(package: &str) -> Vec<u16> {
    format!("D:P(A;;0x120800;;;OW)(A;;0x120800;;;{package})")
        .encode_utf16()
        .chain([0])
        .collect()
}

/// MAXIMUM_ALLOWED of winnt.h: a handle with every right that the object's list grants.
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
/// The low mandatory level (S-1-16-4096), and its last sub-authority, SECURITY_MANDATORY_LOW_RID.
const LOW_INTEGRITY: PCWSTR = w!("S-1-16-4096");
const LOW_INTEGRITY_RID: u32 = 0x1000;
/// SE_GROUP_INTEGRITY of winnt.h: the SID of a label is a mandatory level.
const GROUP_INTEGRITY: u32 = 0x20;

pub(crate) fn enter(options: Options) -> Isolation {
    enter_granting(options, &[])
}

/// As [`enter`], granting `folders`: low integrity writes where their low label allows it, so
/// the grant holds where the process is low and each folder is still the new, empty, labelled one
/// made, its access list and label read again; a volume that keeps no access lists has none to
/// hold. Other low-labelled places stay writable too.
pub(crate) fn enter_granting(options: Options, folders: &[&crate::WritableFolder]) -> Isolation {
    let granted = match folders {
        [] => Outcome::NotRequested,
        _ if !folders.iter().all(|folder| folder.still_new()) => Outcome::Refused,
        _ if !folders.iter().all(|folder| folder.is_private()) => Outcome::Unsupported,
        _ => Outcome::Confirmed,
    };
    let Ok(report) = enter_with_census(options, granted, |phase| {
        Ok::<_, std::convert::Infallible>(own_census(phase))
    });
    report
}

/// The threads of a process of its own, from the kernel's inventory; for the second census, once
/// its token is low, Windows may refuse that, and it walks its threads through handles it opens to
/// them, which the second pass holds to the threads the first one pinned.
fn own_census(phase: threads::Phase) -> Option<Vec<u32>> {
    match phase {
        threads::Phase::Access => threads::current_ids().ok(),
        threads::Phase::Integrity => {
            (threads::current_ids().or_else(|_| threads::own_ids_by_handles())).ok()
        }
    }
}

/// What [`guard_memory`] leaves: the token of the process, open to read it and, where Windows
/// allowed, to change its defaults; what became of `NoMemoryReading`; and the threads it opened,
/// for a second walk, with whether they are every thread of the process it listed.
struct Guard {
    token: Option<OwnedHandle>,
    reading: Outcome,
    pinned: BTreeMap<u32, OwnedHandle>,
    every_one_pinned: bool,
}

/// Which objects [`guard_memory`] closes to the user's other processes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Closed {
    /// The process, its threads and, through the token's default list, what it makes later without
    /// a list of its own that takes none from elsewhere, as a file does from its folder: threads,
    /// mutexes, events, and pipes without a name, whose other end then opens to nobody.
    AndLater,
    /// The process and the threads there now. What it makes later gets the ordinary list, as the
    /// other end of its pipes, those of a program it starts among them, must open.
    Now,
}

/// Keeps the other processes of the user from the memory: the process's access list, with
/// [`Closed::AndLater`] the token's default list, which the threads started later get, and every
/// thread's list, from the census of [`threads::Phase::Access`], each read back; then a debugger
/// looked for. The access lists are set while the token still has its own integrity level, and the
/// default one before the threads are listed, so that a thread started meanwhile gets it. Without
/// the default list the memory reads refused, as a thread started later is open.
fn guard_memory<E>(
    closed: Closed,
    census: &mut impl FnMut(threads::Phase) -> Result<Option<Vec<u32>>, E>,
) -> Result<Guard, E> {
    let mut token = ptr::null_mut();
    // Once the token is low, Windows may refuse a later call the right to change it: reading it is
    // enough for the read-backs that follow.
    // SAFETY: opens the token of this process for reading and changing its defaults, or else for
    // reading only; owned below.
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_DEFAULT | TOKEN_QUERY,
            &mut token,
        ) != 0
            || OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) != 0
    };
    // SAFETY: the pseudo handle of this process needs no closing and has every right to it,
    // WRITE_DAC included.
    let process = restrict_access(unsafe { GetCurrentProcess() }, PROCESS_ACCESS);
    // A worker keeps its start-up list as the default: a thread that Windows starts in it between
    // this change and the walk below would otherwise get a list that its package cannot open.
    let start_up_text = opened
        .then(|| package_of(token))
        .flatten()
        .map(|package| start_up_access(&package));
    let default_access = start_up_text
        .as_ref()
        .map_or(THREAD_ACCESS, |text| text.as_ptr());
    let default_list =
        opened && closed == Closed::AndLater && restrict_default(token, default_access);
    // SAFETY: only a successful token open transfers ownership. Keep the token owned
    // across protocol errors so an interrupted startup cannot leak it.
    let token = opened.then(|| unsafe { OwnedHandle::from_raw_handle(token.cast()) });
    let start_up = start_up_text.and_then(|text| Descriptor::of(text.as_ptr()).ok());
    let mut pinned = BTreeMap::new();
    let (threads, pinning) = inspect_threads(
        census(threads::Phase::Access)?,
        true,
        start_up.as_ref().and_then(Descriptor::access_list),
        &mut pinned,
    );
    let mut debugger = 0;
    // SAFETY: the pseudo handle of this process needs no closing; the call writes one BOOL.
    let debugged = unsafe { CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut debugger) } == 0
        || debugger != 0;
    let reading = if process && default_list && !debugged {
        threads
    } else {
        Outcome::Refused
    };
    Ok(Guard {
        token,
        reading,
        pinned,
        every_one_pinned: pinning == Outcome::Confirmed,
    })
}

/// The protections a program with a window keeps ([`Isolation::enter_for_window`]): the heap left
/// out of error reports, the access lists and the debugger check of `NoMemoryReading`, and
/// `NotAdministrator`; nothing that would close the window's dialogs, drops or clipboard, such as
/// a job, low integrity or an AppContainer.
///
/// `NoMemoryReading` reads refused whatever the lists read back: a program of the user on the same
/// desktop, at the same integrity level, can still load a DLL of its own into a process with a
/// window through a window hook (`SetWindowsHookEx`) or a WinEvent hook in its context, which no
/// access list stops. The policy that turns those off, as `enter` sets it, would also turn off the
/// legacy input methods and the hooks of accessibility tools, so the window keeps them. As the
/// lists cannot confirm it either way, the token's default list stays the ordinary one: with the
/// restricted one the program could open no pipe, and so read the output of no program it starts.
pub(crate) fn enter_for_window() -> Isolation {
    let reports = reports_without_heap();
    let Ok(guard) = guard_memory(Closed::Now, &mut |phase| {
        Ok::<_, std::convert::Infallible>(own_census(phase))
    });
    let unprivileged = (guard.token.as_ref()).map_or(Outcome::Unknown, |token| {
        not_administrator(token.as_raw_handle().cast())
    });
    let mut found = Findings::none_requested();
    found.set(Protection::NoMemoryReading, Outcome::Refused, true);
    found.check(Protection::NoHeapInReports, reports, true);
    found.set(Protection::NotAdministrator, unprivileged, false);
    found.set(Protection::ProtectedReturns, protected_returns(), true);
    found.check(Protection::WholeProcess, true, true);
    found.finish()
}

/// Each census is requested at the point it is needed. Only the worker protocol can
/// substitute the launcher's view for the one available to a standalone process.
fn enter_with_census<E>(
    options: Options,
    granted: Outcome,
    mut census: impl FnMut(threads::Phase) -> Result<Option<Vec<u32>>, E>,
) -> Result<Isolation, E> {
    let reports = reports_without_heap();
    if options.dynamic_code {
        mitigate(
            ProcessDynamicCodePolicy,
            NO_DYNAMIC_CODE,
            DYNAMIC_CODE_WAYS_OUT,
        );
    }
    if options.microsoft_signed {
        mitigate(ProcessSignaturePolicy, MICROSOFT_SIGNED_ONLY, 0);
    }
    // Each of the three is tried whatever became of the others.
    let known_places = load_libraries_from_known_places();
    let no_extensions = mitigate(ProcessExtensionPointDisablePolicy, NO_EXTENSION_POINTS, 0);
    let known_images = mitigate(ProcessImageLoadPolicy, KNOWN_IMAGES, 0);
    let no_programs = mitigate(
        ProcessChildProcessPolicy,
        NO_CHILD_PROCESSES,
        SECURE_PROCESSES_ALLOWED,
    );
    let speculation_limited = mitigate(ProcessSideChannelIsolationPolicy, SIDE_CHANNELS, 0);
    let (desktop_restricted, memory_limited) = enter_jobs(options.memory_limit());
    let mut guard = guard_memory(Closed::AndLater, &mut census)?;
    let token = guard
        .token
        .as_ref()
        .map(|token| token.as_raw_handle().cast());
    // Low integrity keeps the process from writing up, but not where a low label allows it, such
    // as AppData\LocalLow: it is applied, and file changes stay unreported. An AppContainer
    // token is lower still and refuses the change.
    let (mut low, mut contained, mut unprivileged) = (Outcome::Unknown, false, Outcome::Unknown);
    if let Some(token) = token {
        unprivileged = not_administrator(token);
        low = lower_integrity(token);
        contained = without_network(token);
    }
    let mut pinned = std::mem::take(&mut guard.pinned);
    let mut found = Findings::new();
    found.set(Protection::NoMemoryReading, guard.reading, true);
    found.check(Protection::NoNewSockets, contained, true);
    found.check(Protection::NoHeapInReports, reports, true);
    // The group is read from the calling thread's token: another thread that impersonates an
    // administrator is not seen.
    found.set(Protection::NotAdministrator, unprivileged, false);
    found.set(Protection::ProtectedReturns, protected_returns(), true);
    found.check(Protection::SpeculationLimited, speculation_limited, true);
    found.check(Protection::WholeProcess, true, true);
    found.check(Protection::NoNewPrograms, no_programs, true);
    found.check(
        Protection::NoPlantedLibraries,
        known_places && no_extensions && known_images,
        true,
    );
    found.check(Protection::DesktopRestricted, desktop_restricted, true);
    found.option(
        Protection::MemoryLimited,
        options.memory_limit().is_some(),
        memory_limited,
        true,
    );
    // The primary token and the calling thread's own, which the threads it starts afterwards
    // follow; then every thread's effective token, which the strict outcome needs, held to the
    // threads the first pass pinned, all of them.
    let caller = match low {
        // SAFETY: the pseudo handle of the calling thread needs no closing.
        Outcome::Confirmed => thread_integrity(unsafe { GetCurrentThread() }),
        outcome => outcome,
    };
    found.set(Protection::PrimaryLowIntegrity, caller, false);
    let effective_threads = census(threads::Phase::Integrity)?;
    let integrity = match low {
        Outcome::Confirmed if guard.every_one_pinned => {
            inspect_threads(effective_threads, false, None, &mut pinned).1
        }
        Outcome::Confirmed => Outcome::Unknown,
        outcome => outcome,
    };
    found.set(Protection::LowIntegrity, integrity, true);
    let folder_writes = folder_writes(granted, integrity);
    found.set(Protection::FolderWrites, folder_writes, true);
    found.option(
        Protection::DynamicCodeRefused,
        options.dynamic_code,
        holds(
            ProcessDynamicCodePolicy,
            NO_DYNAMIC_CODE,
            DYNAMIC_CODE_WAYS_OUT,
        ),
        true,
    );
    found.option(
        Protection::MicrosoftSignedOnly,
        options.microsoft_signed,
        holds(ProcessSignaturePolicy, MICROSOFT_SIGNED_ONLY, 0),
        true,
    );
    Ok(found.finish())
}

/// What became of the folders: refused where one is not the folder made or the process is not
/// low, else what is known of both.
const fn folder_writes(folders: Outcome, integrity: Outcome) -> Outcome {
    match (folders, integrity) {
        (Outcome::Confirmed, known) => known,
        (Outcome::Unsupported, Outcome::Refused) => Outcome::Refused,
        (folders, _) => folders,
    }
}

/// Asks Windows Error Reporting to leave the heap out of the reports of this process, and returns
/// whether its flags read back so.
fn reports_without_heap() -> bool {
    // SAFETY: changes only what Windows Error Reporting collects when this process fails.
    unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) };
    let mut flags = 0;
    // SAFETY: the pseudo handle of this process needs no closing; the call writes one DWORD.
    let read = unsafe { WerGetFlags(GetCurrentProcess(), &mut flags) } == S_OK;
    read && flags & WER_FAULT_REPORTING_FLAG_NOHEAP != 0
}

/// BUILTIN\Administrators, the group of the computer's administrators.
const ADMINISTRATORS: PCWSTR = w!("S-1-5-32-544");

/// Whether the process runs as no administrator: `token`, its own, is not elevated, and the
/// administrators' group is not enabled in the token its calling thread acts with, as for a
/// program the system runs; see [`administrator_outcome`].
fn not_administrator(token: HANDLE) -> Outcome {
    use windows_sys::Win32::Security::{CheckTokenMembershipEx, TOKEN_ELEVATION, TokenElevation};
    /// `CTMF_INCLUDE_APPCONTAINER` and `CTMF_INCLUDE_LPAC`: an AppContainer's token is read for the
    /// group too, a less privileged one's included, as the crate's worker is, where without them
    /// the call answers no member for it.
    const APP_CONTAINERS: u32 = 1 | 2;
    /// `CTMF_INCLUDE_APPCONTAINER` alone, for a Windows before 10 version 1703, which refuses the
    /// LPAC flag as an invalid parameter.
    const APP_CONTAINER: u32 = 1;
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut length = 0;
    // SAFETY: the call writes at most the structure given, and the length it needed.
    let elevation_read = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut length,
        )
    } != 0;
    let mut administrators = ptr::null_mut();
    // SAFETY: the string is NUL-terminated; the call allocates the SID, freed below.
    let converted = unsafe { ConvertStringSidToSidW(ADMINISTRATORS, &mut administrators) } != 0;
    let member = converted.then(|| {
        [APP_CONTAINERS, APP_CONTAINER]
            .into_iter()
            .find_map(|flags| {
                let mut member = 0;
                // SAFETY: a null token stands for the one the calling thread acts with; the SID lives
                // until it is freed below; the call writes one BOOL.
                let read = unsafe {
                    CheckTokenMembershipEx(ptr::null_mut(), administrators, flags, &mut member)
                } != 0;
                read.then_some(member != 0)
            })
    });
    if !administrators.is_null() {
        // SAFETY: frees the SID the conversion allocated, once, after its last use.
        unsafe { LocalFree(administrators) };
    }
    administrator_outcome(
        elevation_read.then_some(elevation.TokenIsElevated != 0),
        member.flatten(),
    )
}

/// What the token's elevation and the group's membership, each `None` where it could not be read,
/// say of an administrator: `Refused` where either shows one, `Confirmed` where both were read and
/// neither does, else `Unknown`.
fn administrator_outcome(elevated: Option<bool>, member: Option<bool>) -> Outcome {
    match (elevated, member) {
        (Some(true), _) | (_, Some(true)) => Outcome::Refused,
        (Some(false), Some(false)) => Outcome::Confirmed,
        _ => Outcome::Unknown,
    }
}

/// `ProhibitDynamicCode` of PROCESS_MITIGATION_DYNAMIC_CODE_POLICY.
const NO_DYNAMIC_CODE: u32 = 1;
/// `AllowThreadOptOut` and `AllowRemoteDowngrade` of that policy: with either, a thread or another
/// process can lift the prohibition, so it does not count as holding.
const DYNAMIC_CODE_WAYS_OUT: u32 = 0b110;
/// `MicrosoftSignedOnly` of PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY.
const MICROSOFT_SIGNED_ONLY: u32 = 1;

/// Checks for an AppContainer token with an empty capability list. The check neither
/// attempts a connection nor inspects loopback exemptions or filesystem ACLs.
fn without_network(token: HANDLE) -> bool {
    let read_word = |class| {
        let mut value = 0_u32;
        let mut length = 0;
        // SAFETY: the call writes at most one DWORD into `value`, and the length it needed.
        let read = unsafe {
            GetTokenInformation(
                token,
                class,
                (&raw mut value).cast(),
                size_of::<u32>() as u32,
                &mut length,
            )
        } != 0;
        read.then_some(value)
    };
    // TOKEN_GROUPS starts with its count, a DWORD, in words aligned for the pointers that
    // follow it. A list too long for the buffer is not read, and is not empty either.
    let mut groups = [0_u64; 16];
    let mut length = 0;
    // SAFETY: the call writes at most the buffer's length into it, and the length it needed.
    let read = unsafe {
        GetTokenInformation(
            token,
            TokenCapabilities,
            groups.as_mut_ptr().cast(),
            size_of::<[u64; 16]>() as u32,
            &mut length,
        )
    } != 0;
    let none = read && groups.first().is_some_and(|word| word & 0xFFFF_FFFF == 0);
    read_word(TokenIsAppContainer) == Some(1) && none
}

/// `DisableExtensionPoints` of PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY: no AppInit DLLs,
/// Winsock layered providers, global window hooks or legacy input methods, the ways another
/// program puts its code into this process.
const NO_EXTENSION_POINTS: u32 = 1;
/// PROCESS_MITIGATION_IMAGE_LOAD_POLICY: no image from a remote share (`NoRemoteImages`), none
/// that a low-integrity process could have written (`NoLowMandatoryLabelImages`), and the system's
/// own copy of a DLL first (`PreferSystem32Images`).
const KNOWN_IMAGES: u32 = 0b111;
/// `NoChildProcessCreation` of PROCESS_MITIGATION_CHILD_PROCESS_POLICY (Windows 10 1709): a
/// program started with the secret in its command line or input would carry it out.
const NO_CHILD_PROCESSES: u32 = 1;
/// `AllowSecureProcessCreation` of that policy: with it some processes still start, so the
/// policy does not count as holding.
const SECURE_PROCESSES_ALLOWED: u32 = 0b100;
/// PROCESS_MITIGATION_SIDE_CHANNEL_ISOLATION_POLICY (Windows 10 1809): branch targets not shared
/// with the other thread of a core (`SmtBranchTargetIsolation`), a security domain of its own,
/// apart from other processes of the user (`IsolateSecurityDomain`), no page combined with an
/// identical one elsewhere (`DisablePageCombine`), and speculative store bypass disabled
/// (`SpeculativeStoreBypassDisable`), against Spectre variants 2 and 4 and page-combining timing.
const SIDE_CHANNELS: u32 = 0b1111;

/// Sets a mitigation policy whose structure is one DWORD of flags, for good, and returns whether
/// it reads back with every flag and none of `ways_out`. An older Windows that lacks the policy
/// refuses it.
fn mitigate(policy: PROCESS_MITIGATION_POLICY, flags: u32, ways_out: u32) -> bool {
    // SAFETY: the policy reads one DWORD, which lives for the call.
    unsafe { SetProcessMitigationPolicy(policy, (&raw const flags).cast(), size_of::<u32>()) };
    holds(policy, flags, ways_out)
}

/// Whether the process's policy guards its return addresses: shadow stacks (CET) on x86-64,
/// enforced and not only audited, pointer authentication on ARM64. A process gets
/// either only at its creation; `Unknown` where Windows does not answer, as a Windows older than
/// the policy.
fn protected_returns() -> Outcome {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut read = 0_u32;
        // SAFETY: the policy writes one DWORD; the pseudo handle of this process needs no closing.
        let got = unsafe {
            GetProcessMitigationPolicy(
                GetCurrentProcess(),
                RETURNS_POLICY,
                (&raw mut read).cast(),
                size_of::<u32>(),
            )
        } != 0;
        let flags = got.then_some(read);
        #[cfg(target_arch = "x86_64")]
        {
            shadow_stacks(flags)
        }
        #[cfg(target_arch = "aarch64")]
        {
            pointer_authentication(flags)
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    Outcome::Unsupported
}

/// The shadow-stack policy as an outcome: `EnableUserShadowStack` (bit 0) without
/// `AuditUserShadowStack` (bit 1), with which a broken return is only logged and the process goes
/// on, strict mode or not.
#[cfg(any(target_arch = "x86_64", test))]
fn shadow_stacks(flags: Option<u32>) -> Outcome {
    match flags {
        None => Outcome::Unknown,
        Some(flags) if flags & 0b11 == 0b01 => Outcome::Confirmed,
        Some(_) => Outcome::Refused,
    }
}

/// The pointer-authentication policy as an outcome: `EnablePointerAuthUserIp`, bit 0, its only
/// flag.
#[cfg(any(target_arch = "aarch64", test))]
fn pointer_authentication(flags: Option<u32>) -> Outcome {
    match flags {
        None => Outcome::Unknown,
        Some(flags) if flags & 1 != 0 => Outcome::Confirmed,
        Some(_) => Outcome::Refused,
    }
}

/// Whether a mitigation policy whose structure is one DWORD has every flag of `flags` and none
/// of `ways_out`, whoever set it.
fn holds(policy: PROCESS_MITIGATION_POLICY, flags: u32, ways_out: u32) -> bool {
    let mut read = 0_u32;
    // SAFETY: the policy writes one DWORD; the pseudo handle of this process needs no closing.
    let got = unsafe {
        GetProcessMitigationPolicy(
            GetCurrentProcess(),
            policy,
            (&raw mut read).cast(),
            size_of::<u32>(),
        )
    } != 0;
    got && read & flags == flags && read & ways_out == 0
}

/// Sets the default DLL search to the application directory and System32. Explicit paths
/// and caller-supplied search flags can select other locations. Windows reports whether
/// it accepted the change.
fn load_libraries_from_known_places() -> bool {
    // SAFETY: changes only where this process looks for the DLLs it loads afterwards.
    unsafe {
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)
            != 0
    }
}

/// What the job keeps the process from: writing the clipboard, global atoms, other processes'
/// windows, and changes of the desktop, its settings and the session.
const DESKTOP_LIMITS: u32 = JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    | JOB_OBJECT_UILIMIT_GLOBALATOMS
    | JOB_OBJECT_UILIMIT_HANDLES
    | JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_EXITWINDOWS;

/// Whether the job the process is in has every limit of [`DESKTOP_LIMITS`] and allows one
/// process only, whoever put it there.
fn job_limits_hold() -> bool {
    let mut desktop = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: 0,
    };
    let mut basic = JOBOBJECT_BASIC_LIMIT_INFORMATION::default();
    // SAFETY: a null job stands for the one this process is in; each call writes the struct it
    // is given, whose size it is told.
    let got = unsafe {
        QueryInformationJobObject(
            ptr::null_mut(),
            JobObjectBasicUIRestrictions,
            (&raw mut desktop).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            ptr::null_mut(),
        ) != 0
            && QueryInformationJobObject(
                ptr::null_mut(),
                JobObjectBasicLimitInformation,
                (&raw mut basic).cast(),
                size_of::<JOBOBJECT_BASIC_LIMIT_INFORMATION>() as u32,
                ptr::null_mut(),
            ) != 0
    };
    got && desktop.UIRestrictionsClass & DESKTOP_LIMITS == DESKTOP_LIMITS
        && basic.LimitFlags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS != 0
        && basic.ActiveProcessLimit == 1
}

/// The desktop limits ([`DESKTOP_LIMITS`], one process) and, where `limit` gives bytes, the
/// process-memory limit, and whether each reads back. They go in one job, nested in the job the
/// process is in, if any, so that the process's own job names them all: Windows nests a job with
/// desktop limits in a job with or without them, as a test run by Cargo, whose processes it keeps
/// in a job of its own, shows, and a query reads only the process's own job, while the limits of
/// the jobs above it hold too.
fn enter_jobs(limit: Option<u64>) -> (bool, bool) {
    let held = job_limits_hold();
    // A size past the address space names no limit.
    let bytes = limit.map(|bytes| usize::try_from(bytes).ok());
    match bytes {
        // A limit the job it is in has already, at the size asked or below, holds as it is.
        None if held => return (true, false),
        Some(Some(bytes)) if held && memory_limit_holds(bytes) => return (true, true),
        Some(None) => return (held || enter_restricted_job(None).0, false),
        _ => {}
    }
    let bytes = bytes.flatten();
    let (desktop, memory) = enter_restricted_job(bytes);
    // Where its memory limit did not read back, a job with that limit alone may still nest; the
    // desktop limits of a job above it hold all the same.
    let memory = memory || bytes.is_some_and(enter_memory_job);
    (desktop || held, memory)
}

/// Whether the job the process is in limits its memory to `limit` bytes or less already.
fn memory_limit_holds(limit: usize) -> bool {
    let mut read = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    // SAFETY: a null job names the one this process is in; the call writes the struct it is
    // given, whose size it is told.
    let got = unsafe {
        QueryInformationJobObject(
            ptr::null_mut(),
            JobObjectExtendedLimitInformation,
            (&raw mut read).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ptr::null_mut(),
        )
    } != 0;
    got && read.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_PROCESS_MEMORY != 0
        && read.ProcessMemoryLimit <= limit
}

/// Puts the process into a job of its own with [`DESKTOP_LIMITS`] that allows only one process,
/// and limits its memory to `memory` bytes where given; whether the desktop limits and that
/// memory limit read back. Reading the clipboard stays, so people can paste a secret in.
fn enter_restricted_job(memory: Option<usize>) -> (bool, bool) {
    // SAFETY: makes a new unnamed job; its handle is closed below.
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return (false, false);
    }
    let interface = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: DESKTOP_LIMITS,
    };
    let size = size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    if let Some(bytes) = memory {
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        limits.ProcessMemoryLimit = bytes;
    }
    let mut read = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    let mut inside = 0;
    // SAFETY: each call reads or writes the struct or flag it is given, which lives for the call
    // and whose size it is told; the job and this process's pseudo handle stay valid for them.
    let entered = unsafe {
        SetInformationJobObject(
            job,
            JobObjectBasicUIRestrictions,
            (&raw const interface).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        );
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size,
        );
        AssignProcessToJobObject(job, GetCurrentProcess());
        IsProcessInJob(GetCurrentProcess(), job, &raw mut inside) != 0
            && inside != 0
            && QueryInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw mut read).cast(),
                size,
                ptr::null_mut(),
            ) != 0
    };
    // SAFETY: the job's handle came from CreateJobObjectW and is closed once; the job lasts as
    // long as the process in it.
    unsafe { CloseHandle(job) };
    let memory_holds = memory.is_some_and(|bytes| {
        entered
            && read.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_PROCESS_MEMORY != 0
            && read.ProcessMemoryLimit == bytes
    });
    (job_limits_hold(), memory_holds)
}

/// Puts the process into a job of its own whose process-memory limit is `limit` bytes, nested
/// inside the job it is in, and returns whether the limit reads back through that job's handle.
fn enter_memory_job(limit: usize) -> bool {
    let size = size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;
    let mut wanted = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    wanted.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    wanted.ProcessMemoryLimit = limit;
    // SAFETY: makes a new unnamed job; its handle is closed below.
    let job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if job.is_null() {
        return false;
    }
    let mut read = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    let mut inside = 0;
    // SAFETY: each call reads or writes the struct or flag it is given, which lives for the call
    // and whose size it is told; the job and this process's pseudo handle stay valid for them.
    let holds = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const wanted).cast(),
            size,
        ) != 0
            && AssignProcessToJobObject(job, GetCurrentProcess()) != 0
            && IsProcessInJob(GetCurrentProcess(), job, &raw mut inside) != 0
            && QueryInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw mut read).cast(),
                size,
                ptr::null_mut(),
            ) != 0
    };
    // SAFETY: the job's handle came from CreateJobObjectW and is closed once; the job lasts as
    // long as the process in it.
    unsafe { CloseHandle(job) };
    holds
        && inside != 0
        && read.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_PROCESS_MEMORY != 0
        && read.ProcessMemoryLimit == limit
}

/// Hands the access list of the descriptor `access` to `apply`, and returns its answer; false
/// when the string makes no list.
fn with_access_list(access: PCWSTR, apply: impl FnOnce(*mut ACL) -> bool) -> bool {
    Descriptor::of(access).is_ok_and(|descriptor| descriptor.access_list().is_some_and(apply))
}

/// A security descriptor made from SDDL text, freed when dropped: for an access list to set and
/// read back, and for the attributes a new object is created with.
pub(super) struct Descriptor(pub(super) *mut core::ffi::c_void);

impl Descriptor {
    pub(super) fn of(sddl: PCWSTR) -> io::Result<Self> {
        let mut descriptor = ptr::null_mut();
        // SAFETY: the string is NUL-terminated; the call allocates the descriptor, freed on drop.
        let made = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        } != 0;
        if made {
            Ok(Self(descriptor))
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Attributes naming this descriptor, inherited by no child; they borrow it.
    pub(super) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }

    /// Its access list, which lives as long as the descriptor.
    fn access_list(&self) -> Option<*mut ACL> {
        let (mut present, mut defaulted, mut list) = (0, 0, ptr::null_mut());
        // SAFETY: points `list` into this descriptor, which outlives every use of the list here.
        let found =
            unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut list, &mut defaulted) }
                != 0
                && present != 0;
        found.then_some(list)
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: frees the descriptor the conversion allocated, once.
        unsafe { LocalFree(self.0) };
    }
}

/// Gives `object` the access list of `access`, and returns whether its list reads back as that
/// one entry. Only the reading decides: a list that an earlier call or the token's default gave
/// the object refuses the change, and holds.
fn restrict_access(object: HANDLE, access: PCWSTR) -> bool {
    with_access_list(access, |wanted| restrict_to(object, wanted))
}

/// [`restrict_access`] with a list made already, as for every thread of a walk.
fn restrict_to(object: HANDLE, wanted: *mut ACL) -> bool {
    // SAFETY: the handle is open, and the list lives for the call.
    unsafe {
        SetSecurityInfo(
            object,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            wanted,
            ptr::null(),
        )
    };
    access_reads_back(object, wanted)
}

/// Whether the access list of `object` holds exactly the entries of `wanted`.
fn access_reads_back(object: HANDLE, wanted: *const ACL) -> bool {
    let (mut current, mut descriptor) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: the call points `current` into a descriptor it allocates, freed below.
    let read = unsafe {
        GetSecurityInfo(
            object,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut current,
            ptr::null_mut(),
            &mut descriptor,
        )
    } == ERROR_SUCCESS;
    if !read {
        return false;
    }
    // SAFETY: both lists are valid while their descriptors live, which they do here.
    let same = unsafe { same_entries(current, wanted) };
    // SAFETY: frees the descriptor GetSecurityInfo allocated, once, after its last use.
    unsafe { LocalFree(descriptor) };
    same
}

/// Makes the access list of `access` the default list of `token`, for what the process makes
/// afterwards ([`Closed::AndLater`]), and returns whether it reads back so.
fn restrict_default(token: HANDLE, access: PCWSTR) -> bool {
    with_access_list(access, |wanted| {
        let default = TOKEN_DEFAULT_DACL {
            DefaultDacl: wanted,
        };
        // SAFETY: the structure and its list live for the call, which copies them into the token.
        unsafe {
            SetTokenInformation(
                token,
                TokenDefaultDacl,
                (&raw const default).cast(),
                size_of::<TOKEN_DEFAULT_DACL>() as u32,
            )
        };
        // TOKEN_DEFAULT_DACL and the list after it, of two entries at most, one with a package SID
        // of eight sub-authorities: under 100 bytes, well within 256, in words aligned for the
        // pointer.
        let mut buffer = [0u64; 32];
        let mut length = 0;
        // SAFETY: the call writes at most the buffer's length into it, and the length it needed.
        let read = unsafe {
            GetTokenInformation(
                token,
                TokenDefaultDacl,
                buffer.as_mut_ptr().cast(),
                size_of::<[u64; 32]>() as u32,
                &mut length,
            )
        } != 0;
        // SAFETY: the call filled the buffer with a pointer to a list inside it, or a null one;
        // `wanted` lives for the closure.
        read && unsafe {
            let current = (*buffer.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl;
            same_entries(current, wanted)
        }
    })
}

/// The package SID of a process in an AppContainer, as text, from its `token`; `None` outside one.
fn package_of(token: HANDLE) -> Option<String> {
    use windows_sys::Win32::Security::{TOKEN_APPCONTAINER_INFORMATION, TokenAppContainerSid};
    // TOKEN_APPCONTAINER_INFORMATION and the SID after it, of eight sub-authorities at most: well
    // within 128 bytes, in words aligned for the pointer.
    let mut buffer = [0u64; 16];
    let mut length = 0;
    // SAFETY: the call writes at most the buffer's length into it, and the length it needed.
    let read = unsafe {
        GetTokenInformation(
            token,
            TokenAppContainerSid,
            buffer.as_mut_ptr().cast(),
            size_of::<[u64; 16]>() as u32,
            &mut length,
        )
    } != 0;
    if !read {
        return None;
    }
    // SAFETY: the call filled the buffer with a pointer to a SID inside it, or a null one.
    let package =
        unsafe { (*buffer.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>()).TokenAppContainer };
    if package.is_null() {
        return None;
    }
    worker::sid_text(package).ok()
}

/// First pass hardens thread ACLs and pins handles; in a worker it also accepts a thread that keeps
/// the `start_up` list. It answers whether the lists hold, and whether it pinned every listed
/// thread of this process. The second pass checks current effective tokens after the primary token
/// has been lowered, and answers whether the lists still hold, and the level.
fn inspect_threads(
    ids: Option<Vec<u32>>,
    set_acl: bool,
    start_up: Option<*mut ACL>,
    pinned: &mut BTreeMap<u32, OwnedHandle>,
) -> (Outcome, Outcome) {
    // SAFETY: these IDs identify the live thread performing this check and its process.
    let (process, caller) = unsafe {
        (
            GetCurrentProcessId(),
            windows_sys::Win32::System::Threading::GetCurrentThreadId(),
        )
    };
    let Some(ids) = ids.filter(|ids| ids.binary_search(&caller).is_ok()) else {
        return (Outcome::Unknown, Outcome::Unknown);
    };
    let mut all = true;
    let mut integrity = Outcome::Confirmed;
    // Whether the first pass pinned every listed thread of this process but the caller: one it
    // could not open or place would be missed by a second walk that passes it over.
    let mut every_one_pinned = true;
    // The threads' list, made once for the whole walk.
    let thread_list = Descriptor::of(THREAD_ACCESS).ok();
    let wanted = thread_list.as_ref().and_then(Descriptor::access_list);
    for id in ids {
        let (restricted, level) =
            inspect_thread(id, process, caller, set_acl, wanted, start_up, pinned);
        all &= restricted;
        every_one_pinned &= level.is_none() || id == caller || pinned.contains_key(&id);
        if let Some(level) = level
            && (level == Outcome::Refused || integrity == Outcome::Confirmed)
        {
            integrity = level;
        }
    }
    if set_acl {
        integrity = if every_one_pinned {
            Outcome::Confirmed
        } else {
            Outcome::Unknown
        };
    }
    if !set_acl && integrity == Outcome::Confirmed {
        // A pinned thread missing from the second walk must have exited. A failed wait
        // cannot establish that the snapshot covered every previously known live thread.
        let exited = pinned.values().all(|thread| {
            // SAFETY: the retained handle is live, and a zero timeout never blocks.
            unsafe { WaitForSingleObject(thread.as_raw_handle().cast(), 0) == WAIT_OBJECT_0 }
        });
        if !exited {
            integrity = Outcome::Unknown;
        }
    }
    (
        if all {
            Outcome::Confirmed
        } else {
            Outcome::Refused
        },
        integrity,
    )
}

/// Gives the thread numbered `id` [`THREAD_ACCESS`] as its access list, and returns whether it
/// reads back so, or as the `start_up` list. A thread that has ended since the snapshot is left
/// out, and so is the thread of another process that has taken its number since.
fn inspect_thread(
    id: u32,
    process: u32,
    caller: u32,
    set_acl: bool,
    wanted: Option<*mut ACL>,
    start_up: Option<*mut ACL>,
    pinned: &mut BTreeMap<u32, OwnedHandle>,
) -> (bool, Option<Outcome>) {
    if !set_acl && let Some(level) = threads::pinned_integrity(id, pinned) {
        return (true, Some(level));
    }
    // The calling thread goes through its pseudo handle, which has every right whatever its list:
    // an AppContainer worker's first thread starts with THREAD_ACCESS, which grants the worker's
    // package SID nothing, so OpenThread would refuse it.
    if id == caller {
        // SAFETY: the pseudo handle of the calling thread needs no closing.
        let current = unsafe { GetCurrentThread() };
        return (
            wanted.is_some_and(|list| restrict_to(current, list)),
            Some(Outcome::Unknown),
        );
    }
    // SAFETY: opens the thread with what its list grants: every right while it has the list it
    // started with; READ_CONTROL and THREAD_QUERY_LIMITED_INFORMATION once it has THREAD_ACCESS,
    // or in a worker the start-up list. Closed below.
    let thread = unsafe { OpenThread(MAXIMUM_ALLOWED, 0, id) };
    if thread.is_null() {
        // SAFETY: reads this thread's last error, which OpenThread set.
        return if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
            (true, None)
        } else {
            (false, Some(Outcome::Unknown))
        };
    }
    // SAFETY: OpenThread transferred one owned handle. Retain its original query rights
    // across ACL hardening and the subsequent lowering of the primary token.
    let opened = unsafe { OwnedHandle::from_raw_handle(thread.cast()) };
    // SAFETY: the handle is open, with THREAD_QUERY_LIMITED_INFORMATION under either list.
    let owner = unsafe { GetProcessIdOfThread(thread) };
    let integrity = if owner == process {
        // A live thread pinned earlier was answered above, by its own handle; here the thread
        // was not pinned, or the one pinned ended and another may have its number.
        Some(if set_acl {
            Outcome::Unknown
        } else {
            thread_integrity(thread)
        })
    } else if owner == 0 {
        Some(Outcome::Unknown)
    } else {
        None
    };
    // A thread Windows starts in a worker keeps the start-up list, which the worker can read but
    // not change.
    let holds = owner != 0
        && (owner != process
            || !set_acl
            || wanted.is_some_and(|list| restrict_to(thread, list))
            || start_up.is_some_and(|list| access_reads_back(thread, list)));
    if set_acl && owner == process {
        pinned.insert(id, opened);
    }
    (holds, integrity)
}

/// A thread without an impersonation token follows the primary token checked by enter.
fn thread_integrity(thread: HANDLE) -> Outcome {
    use windows_sys::Win32::Foundation::ERROR_NO_TOKEN;
    use windows_sys::Win32::System::Threading::OpenThreadToken;
    let mut token = ptr::null_mut();
    // SAFETY: thread is pinned by its open handle. OpenAsSelf requests access under the
    // caller's process identity. On failure no token handle was acquired.
    if unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &mut token) } == 0 {
        // SAFETY: read the immediately preceding error on this thread.
        return if unsafe { GetLastError() } == ERROR_NO_TOKEN {
            Outcome::Confirmed
        } else {
            Outcome::Unknown
        };
    }
    let level = integrity_of(token);
    // SAFETY: this function owns the token handle returned above.
    unsafe { CloseHandle(token) };
    match level {
        Some(rid) if rid <= LOW_INTEGRITY_RID => Outcome::Confirmed,
        Some(_) => Outcome::Refused,
        None => Outcome::Unknown,
    }
}

/// Whether the access lists `current` and `wanted` hold the same entries, at least one, in the
/// same order.
///
/// # Safety
///
/// Each list is null or points to a valid access list.
unsafe fn same_entries(current: *const ACL, wanted: *const ACL) -> bool {
    // SAFETY: by the contract above.
    let (Some(have), Some(want)) = (unsafe { current.as_ref() }, unsafe { wanted.as_ref() }) else {
        return false;
    };
    // The bytes of entry `at` of a list that holds it.
    let entry = |list: *const ACL, at: u32| {
        let mut entry = ptr::null_mut();
        // SAFETY: the list holds entry `at`; GetAce points `entry` at it, inside the list.
        if unsafe { GetAce(list, at, &mut entry) } == 0 {
            return None;
        }
        // SAFETY: an entry starts with its header, whose AceSize counts the whole entry, which
        // lies inside the list.
        Some(unsafe {
            let size = (*entry.cast::<ACE_HEADER>()).AceSize;
            slice::from_raw_parts(entry.cast::<u8>(), size.into())
        })
    };
    have.AceCount == want.AceCount
        && want.AceCount > 0
        && (0..u32::from(want.AceCount)).all(|at| {
            let wanted_entry = entry(wanted, at);
            wanted_entry.is_some() && entry(current, at) == wanted_entry
        })
}

/// Lowers `token`, the token of the process, to low integrity, and returns whether it reads back
/// so.
fn lower_integrity(token: HANDLE) -> Outcome {
    let mut low = ptr::null_mut();
    // SAFETY: the string is NUL-terminated; the call allocates the SID, freed below.
    if unsafe { ConvertStringSidToSidW(LOW_INTEGRITY, &mut low) } != 0 {
        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: low,
                Attributes: GROUP_INTEGRITY,
            },
        };
        // SAFETY: the label and its SID live for the call, whose length counts both; lowering
        // the level needs no privilege. Then frees the SID the conversion allocated, once.
        unsafe {
            let length = size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(low);
            SetTokenInformation(
                token,
                TokenIntegrityLevel,
                (&raw const label).cast(),
                length,
            );
            LocalFree(low);
        }
    }
    match integrity_of(token) {
        Some(rid) if rid <= LOW_INTEGRITY_RID => Outcome::Confirmed,
        Some(_) => Outcome::Refused,
        None => Outcome::Unknown,
    }
}

/// The mandatory level of `token`: the last sub-authority of its label's SID.
fn integrity_of(token: HANDLE) -> Option<u32> {
    // TOKEN_MANDATORY_LABEL and the SID it points to, which has one sub-authority: well within 64
    // bytes, in words aligned for the pointer.
    let mut buffer = [0u64; 8];
    let mut length = 0;
    // SAFETY: the call writes at most the buffer's length into it, and the length it needed.
    let read = unsafe {
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            buffer.as_mut_ptr().cast(),
            size_of::<[u64; 8]>() as u32,
            &mut length,
        )
    } != 0;
    if !read {
        return None;
    }
    // SAFETY: the call filled the buffer with a label whose SID lies inside it, checked to be a
    // well-formed SID; its count of sub-authorities names the last one.
    unsafe {
        let sid = (*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
        if sid.is_null() || IsValidSid(sid) == 0 {
            return None;
        }
        let last = u32::from(*GetSidSubAuthorityCount(sid)).checked_sub(1)?;
        Some(*GetSidSubAuthority(sid, last))
    }
}

/// Writes `text` to standard output, or to standard error where `error`: on a console as UTF-16
/// with `WriteConsoleW`, from a [`Secret`], else as UTF-8 through std on a copy of the handle
/// ([`console::owned_copy`]).
pub(crate) fn write_secret(error: bool, text: &str) -> io::Result<()> {
    let which = if error {
        STD_ERROR_HANDLE
    } else {
        STD_OUTPUT_HANDLE
    };
    // SAFETY: returns the handle of the standard stream, which this process does not own and
    // keeps open; a missing one makes the writes below fail.
    let output = unsafe { GetStdHandle(which) };
    // A console takes UTF-16. GetConsoleMode tells one, but needs the read right: a console open
    // only for writing answers ACCESS_DENIED, where NUL, a file or a pipe answer otherwise.
    let mut mode = 0;
    // SAFETY: writes the console mode into `mode`, and fails when the handle is no console.
    let console = unsafe { GetConsoleMode(output, &mut mode) } != 0
        // SAFETY: reads this thread's last error, which GetConsoleMode set.
        || (unsafe { GetLastError() } == ERROR_ACCESS_DENIED && console::character_device(output));
    if !console {
        if output.is_null() || output == INVALID_HANDLE_VALUE {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let output = console::owned_copy(output)?;
        return io::Write::write_all(&mut &output, text.as_bytes());
    }
    let wide = utf16(text)?;
    write_all(wide.as_bytes(), 2, |bytes, length, written| {
        // SAFETY: the pages of a secret begin on a page, so its bytes are aligned UTF-16 units;
        // WriteConsoleW reads `length` of them, which live for the call.
        unsafe { WriteConsoleW(output, bytes.as_ptr().cast(), length, written, ptr::null()) }
    })
}

/// `text` in UTF-16 for a console, which takes nothing else. An error where the memory, or strict
/// work, gives it no buffer, as a caller that gets errors expects.
fn utf16(text: &str) -> io::Result<Secret> {
    let bytes = 2 * text.encode_utf16().count();
    let mut wide = Secret::try_zeroed(bytes).map_err(crate::protect::io_error_of)?;
    let (units, _) = wide.as_mut_bytes().as_chunks_mut::<2>();
    for (bytes, unit) in units.iter_mut().zip(text.encode_utf16()) {
        *bytes = unit.to_ne_bytes();
    }
    Ok(wide)
}

/// Hands `bytes`, in units of `unit` bytes, to `write` until it has taken them all; `write` takes
/// the rest, the number of units to write and where it counts those it wrote, and returns
/// nonzero on success.
fn write_all(
    mut bytes: &[u8],
    unit: usize,
    write: impl Fn(&[u8], u32, &mut u32) -> i32,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let length = u32::try_from(bytes.len() / unit).unwrap_or(u32::MAX);
        let mut written = 0;
        if write(bytes, length, &mut written) == 0 {
            return Err(io::Error::last_os_error());
        }
        if written == 0 {
            // As `Write::write_all` does: a write that takes nothing would be asked again forever.
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written as usize * unit..];
    }
    Ok(())
}

/// The bytes of a thread's stack that Windows keeps for the handling of an overflow, as Rust's own
/// threads ask it to.
const OVERFLOW_ROOM: u32 = 20 << 10;

/// The stack a protected thread takes beyond the work's bytes: [`OVERFLOW_ROOM`], the guard page and
/// the reservation's last page under it, the margin and the step a clearing leaves free above them,
/// and the frames above the work.
const STACK_ROOM: usize = 64 << 10;

/// The whole pages a thread's stack takes for work of `bytes`.
fn stack_size(bytes: usize) -> Result<usize, crate::StackError> {
    bytes
        .checked_add(STACK_ROOM)
        .and_then(|size| size.checked_next_multiple_of(page_size()))
        .ok_or(crate::StackError::Size)
}

/// What a thread on a held stack gives back.
type Held<R> = Result<(R, crate::StackProperties), crate::StackError>;

/// What a thread on a held stack runs, and what came of it.
struct StackJob<F, R> {
    bytes: usize,
    required: crate::StackProperties,
    work: Option<F>,
    result: Option<std::thread::Result<Held<R>>>,
    /// Set once the stack is held as required, just before the work, for a starter that does not
    /// wait for the work; what the stack has lies in `has` then.
    told: Option<OwnedHandle>,
    has: crate::StackProperties,
    /// Whether the thread has left its result, for such a starter.
    ended: AtomicBool,
}

impl<F: FnOnce(crate::StackProperties) -> R, R> StackJob<F, R> {
    fn new(
        bytes: usize,
        required: crate::StackProperties,
        work: F,
        told: Option<OwnedHandle>,
    ) -> Self {
        Self {
            bytes,
            required,
            work: Some(work),
            result: None,
            told,
            has: crate::StackProperties::default(),
            ended: AtomicBool::new(false),
        }
    }

    /// Runs the job on a new thread with a stack of `size` bytes. `CreateThread` itself, as the
    /// standard library's threads take memory from the heap first and end the process where it has
    /// no room: this way the caller gets an error.
    ///
    /// # Safety
    ///
    /// `job` must stay as it is, untouched by any other thread, until [`join_thread`] returns for
    /// the thread given back; `told` and `ended` alone may be read before, and `has` once `told`
    /// is set.
    unsafe fn start(job: *mut Self, size: usize) -> io::Result<OwnedHandle> {
        unsafe extern "system" fn run<F: FnOnce(crate::StackProperties) -> R, R>(
            job: *mut std::ffi::c_void,
        ) -> u32 {
            let mut room = OVERFLOW_ROOM;
            // SAFETY: asks for that room on the calling thread's stack. Refused, an overflow ends
            // the process without a word, as it does all the same.
            unsafe { SetThreadStackGuarantee(&raw mut room) };
            let job = job.cast::<StackJob<F, R>>();
            // SAFETY: the caller of `start` keeps the job alive until the join returns, and only
            // this thread touches these fields of it meanwhile; what another may read is borrowed
            // by itself.
            let (work, result, told, ended) = unsafe {
                (
                    &mut (*job).work,
                    &mut (*job).result,
                    &(*job).told,
                    &(*job).ended,
                )
            };
            // SAFETY: as above; these two are never written.
            let (bytes, required) = unsafe { ((*job).bytes, (*job).required) };
            let held = |has| {
                if let Some(told) = told {
                    // SAFETY: as above, and no other thread reads this field before the event.
                    unsafe { (*job).has = has };
                    // SAFETY: an event that the job holds open.
                    unsafe { SetEvent(told.as_raw_handle()) };
                }
            };
            *result = Some(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || on_held_stack(bytes, required, held, work),
            )));
            ended.store(true, Ordering::Release);
            0
        }
        // SAFETY: a function of the kind a thread starts with, and the job it takes, which outlives
        // the thread, as the caller promises.
        let thread = unsafe {
            CreateThread(
                ptr::null(),
                size,
                Some(run::<F, R>),
                job.cast(),
                STACK_SIZE_PARAM_IS_A_RESERVATION,
                ptr::null_mut(),
            )
        };
        if thread.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a new handle that nothing else owns.
        Ok(unsafe { OwnedHandle::from_raw_handle(thread) })
    }
}

/// Waits for a thread that [`StackJob::start`] made to end.
fn join_thread(thread: &OwnedHandle) {
    // SAFETY: a handle held open for the call.
    if unsafe { WaitForSingleObject(thread.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
        // The thread may still run and write to its job, which may not be given back then.
        std::process::abort();
    }
}

/// The error of a thread that left no result, which none does.
fn unrun() -> crate::StackError {
    crate::StackError::System(io::ErrorKind::Other.into())
}

/// Runs `work` on a new thread whose own stack, `bytes` and [`STACK_ROOM`], the thread commits,
/// locks and keeps out of error reports before the work starts, and overwrites after it, before it
/// ends: `CreateThread` takes no stack from its caller. The work runs only if the stack has every
/// property in `required`, and is told those it has.
pub(crate) fn run_on_stack<R: Send, F: FnOnce(crate::StackProperties) -> R + Send>(
    bytes: usize,
    required: crate::StackProperties,
    work: F,
) -> Result<(R, crate::StackProperties), crate::StackError> {
    let size = stack_size(bytes)?;
    let mut job = StackJob::new(bytes, required, work, None);
    // SAFETY: the job lives in this frame, which waits for the thread below and leaves it alone
    // until then.
    let thread =
        unsafe { StackJob::start(&raw mut job, size) }.map_err(crate::StackError::System)?;
    join_thread(&thread);
    match job.result {
        Some(Ok(held)) => held,
        Some(Err(panic)) => std::panic::resume_unwind(panic),
        None => Err(unrun()),
    }
}

/// Work on its way to a thread of its own, its type left behind.
type SpawnedWork<R> = Box<dyn FnOnce(crate::StackProperties) -> R + Send>;
type SpawnedJob<R> = StackJob<SpawnedWork<R>, R>;

/// A thread on a held stack that its starter does not wait for: joined once, by
/// [`StackThread::join`] or when dropped. The thread overwrites its stack itself, before it ends.
pub(crate) struct StackThread<R> {
    /// The thread and its job, until the join.
    running: Option<(OwnedHandle, NonNull<SpawnedJob<R>>)>,
    has: crate::StackProperties,
}

// SAFETY: the job behind the pointer is the thread's own until the join, which any thread may make
// once; its result, sent from the thread, is `Send`.
unsafe impl<R: Send> Send for StackThread<R> {}
// SAFETY: a shared reference reads the properties and the job's atomic flag alone.
unsafe impl<R: Send> Sync for StackThread<R> {}

/// Starts `work` on a new thread as [`run_on_stack`] runs it, without waiting for it: only until
/// the thread has told whether its stack is protected as `required`. The work and what is shared
/// with the thread go on the heap, and an error comes back where it has no room.
pub(crate) fn spawn_on_stack<R: Send + 'static>(
    bytes: usize,
    required: crate::StackProperties,
    work: impl FnOnce(crate::StackProperties) -> R + Send + 'static,
) -> Result<StackThread<R>, crate::StackError> {
    use crate::StackError;
    let full = || StackError::System(io::ErrorKind::OutOfMemory.into());
    let size = stack_size(bytes)?;
    // SAFETY: a new event of this process, set by hand, without a name.
    let told = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if told.is_null() {
        return Err(StackError::System(io::Error::last_os_error()));
    }
    // SAFETY: a new handle that nothing else owns.
    let told = unsafe { OwnedHandle::from_raw_handle(told) };
    let event = told.as_raw_handle();
    let work: SpawnedWork<R> = crate::os::boxed(work).ok_or_else(full)?;
    let job = StackJob::new(bytes, required, work, Some(told));
    let job = NonNull::from(Box::leak(crate::os::boxed(job).ok_or_else(full)?));
    // SAFETY: the job, leaked, stays until the join, and nothing touches it before.
    let thread = match unsafe { StackJob::start(job.as_ptr(), size) } {
        Ok(thread) => thread,
        Err(error) => {
            // SAFETY: no thread got the job, leaked above and given back once.
            drop(unsafe { Box::from_raw(job.as_ptr()) });
            return Err(StackError::System(error));
        }
    };
    let either = [event, thread.as_raw_handle()];
    // The thread ends without the event where the stack is refused: the work is dropped unrun, by
    // this one.
    // SAFETY: two handles held open for the call, the event's by the job.
    let first = unsafe { WaitForMultipleObjects(2, either.as_ptr(), 0, INFINITE) };
    let mut started = StackThread {
        running: Some((thread, job)),
        has: crate::StackProperties::default(),
    };
    if first == WAIT_OBJECT_0 {
        // SAFETY: the job stays until the join, and the thread wrote this before the event.
        started.has = unsafe { (*job.as_ptr()).has };
        return Ok(started);
    }
    match started.end() {
        Some(Ok(Err(refused))) => Err(refused),
        _ => Err(unrun()),
    }
}

impl<R> StackThread<R> {
    pub(crate) fn properties(&self) -> crate::StackProperties {
        self.has
    }

    pub(crate) fn is_finished(&self) -> bool {
        self.running.as_ref().is_none_or(|(_, job)| {
            // SAFETY: the job stays until the join, which takes it out of `running`; its thread
            // borrows this field only as shared.
            unsafe { &(*job.as_ptr()).ended }.load(Ordering::Acquire)
        })
    }

    pub(crate) fn join(mut self) -> std::thread::Result<R> {
        match self.end() {
            Some(Ok(Ok((value, _)))) => Ok(value),
            Some(Err(panic)) => Err(panic),
            Some(Ok(Err(_))) | None => Err(Box::new("the thread did not run the work")),
        }
    }

    /// Waits for the thread and gives what it left; `None` once that was done.
    fn end(&mut self) -> Option<std::thread::Result<Held<R>>> {
        let (thread, job) = self.running.take()?;
        join_thread(&thread);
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

/// On a new thread: holds its stack, tells `told` once it has every property in `required`, takes
/// the `work` and runs it, below a cushion as `with_cleared_stack` does, and overwrites what the
/// work left below this frame before it lets the stack go: a closure that would run in this frame
/// runs below it. Where the stack is refused the work stays for its owner to drop: here it would
/// go outside the strict work that it may have come from.
pub(crate) fn on_held_stack<R, F: FnOnce(crate::StackProperties) -> R>(
    bytes: usize,
    required: crate::StackProperties,
    told: impl FnOnce(crate::StackProperties),
    work: &mut Option<F>,
) -> Result<(R, crate::StackProperties), crate::StackError> {
    // What the work leaves on the stack could not be overwritten: it does not run.
    if !crate::stack::floor_can_be_kept() {
        return Err(crate::StackError::System(io::ErrorKind::OutOfMemory.into()));
    }
    let held = HeldStack::new(bytes);
    let has = held.properties();
    if !has.covers(required) {
        return Err(crate::StackError::NotProtected(has));
    }
    let work = work.take().ok_or_else(unrun)?;
    if !has.locked {
        crate::memory::count_unlocked(crate::memory::Unlocked::Stack);
    }
    told(has);
    let mut kept = crate::os::Slot::new();
    kept.fill(work);
    let mut slot = crate::os::Slot::new();
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::stack::below_cushion::<{ crate::CLEARING_CUSHION_BYTES }, ()>(|| {
            // SAFETY: filled above, and taken once, as this runs once.
            slot.fill(unsafe { kept.take() }(has));
        });
    }));
    crate::clear_stack_bytes(usize::MAX);
    drop(held);
    match done {
        // SAFETY: the work returned, so the slot was filled, and it is taken once.
        Ok(()) => Ok((unsafe { slot.take() }, has)),
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// The calling thread's stack from its top down to where a clearing stops, committed, locked and
/// kept out of error reports while this value lives.
struct HeldStack {
    /// The lowest address held, at a page.
    start: usize,
    /// The bytes held, up to the top of the stack; 0 where none are.
    bytes: usize,
    locked: bool,
    /// How many registrations keep the bytes out of error reports.
    excluded: usize,
    /// How far this value moved the working set.
    raised: usize,
}

impl HeldStack {
    /// Holds at least `least` bytes below the caller, or none where the stack has no room for them
    /// or its limits cannot be read.
    #[inline(never)]
    fn new(least: usize) -> Self {
        let mut held = Self {
            start: 0,
            bytes: 0,
            locked: false,
            excluded: 0,
            raised: 0,
        };
        let here = [0_u64; 4];
        let here = std::hint::black_box(&raw const here) as usize;
        // Windows commits a stack page by page as its frames first reach it: the frames of a
        // clearing commit every page down to its floor, the frame that stops there included, and
        // leave zeros there.
        let cleared = crate::clear_stack_bytes(usize::MAX);
        let step = <crate::Step4K as crate::Step>::BYTES;
        let start = crate::stack::floor_below(here, step, 0).next_multiple_of(page_size());
        let (mut low, mut high) = (0, 0);
        // SAFETY: writes the calling thread's stack limits into the two locals.
        unsafe { GetCurrentThreadStackLimits(&raw mut low, &raw mut high) };
        let room = here
            .checked_sub(start)
            .is_some_and(|room| room > 0 && room >= least);
        if cleared == 0 || !room || start <= low || here >= high {
            return held;
        }
        held.start = start;
        held.bytes = high - start;
        let address = ptr::without_provenance_mut::<u8>(start);
        held.raised = if isize::try_from(held.bytes).is_ok_and(move_working_set) {
            held.bytes
        } else {
            0
        };
        // SAFETY: VirtualLock only changes how Windows keeps the committed pages of this stack.
        let lock = || unsafe { VirtualLock(address.cast(), held.bytes) } != 0;
        // A test may refuse the lock here, to see the retry on this very code.
        #[cfg(test)]
        let lock = || super::kept::stack_locks::lock(least, lock);
        // Kept pages hold part of the working set, given back for a lock it refused.
        held.locked = super::kept::retried(lock, super::kept::clear);
        if let Some(address) = NonNull::new(address) {
            // They hold registrations too, given back where not all could be made.
            held.excluded = exclude_from_reports(address, held.bytes, 0);
            if held.excluded < blocks(held.bytes) && super::kept::clear() {
                held.excluded = exclude_from_reports(address, held.bytes, held.excluded);
            }
        }
        held
    }

    /// What protects the stack: a process that Windows starts maps none of this one's memory.
    fn properties(&self) -> crate::StackProperties {
        crate::StackProperties {
            locked: self.locked,
            out_of_dumps: self.bytes > 0 && self.excluded == blocks(self.bytes),
            out_of_children: true,
        }
    }
}

impl Drop for HeldStack {
    fn drop(&mut self) {
        let start = ptr::without_provenance::<u8>(self.start);
        for block in 0..self.excluded {
            // SAFETY: gives back a registration `new` made for this stack.
            unsafe {
                WerUnregisterExcludedMemoryBlock(start.wrapping_add(block * REPORT_BLOCK).cast())
            };
        }
        if self.locked {
            // SAFETY: unlocks the pages `new` locked, which the thread still has.
            unsafe { VirtualUnlock(start.cast(), self.bytes) };
        }
        if let Ok(raised) = isize::try_from(self.raised)
            && raised > 0
        {
            move_working_set(-raised);
        }
    }
}

/// What a call observed for `protection` when it reports `outcome`, in words. Error reports
/// without the heap go in without a line of their own here.
pub(crate) fn evidence(protection: Protection, outcome: Outcome) -> Option<&'static str> {
    use {Outcome as O, Protection as P};
    Some(match (protection, outcome) {
        (P::NoCoreDumps, O::Unsupported) => "error reports keep the threads' stacks and registers",
        (P::NoHeapInReports, O::Confirmed) => {
            "Windows Error Reporting's flags read back with the heap left out"
        }
        (P::ProtectedReturns, O::Confirmed) => {
            "the process's policy reads back shadow stacks on x86-64, or pointer authentication \
             on ARM64; they guard modules marked compatible and code that signs return addresses"
        }
        (P::ProtectedReturns, O::Refused) => {
            "the process's policy reads back shadow stacks off, or on in audit mode, which only \
             logs a broken return, on x86-64, or pointer authentication off on ARM64; the reading \
             does not tell why"
        }
        (P::ProtectedReturns, O::Unknown) => {
            "Windows did not answer the policy, as a Windows older than the policy does"
        }
        (P::NoHeapInReports, O::Refused) => {
            "Windows Error Reporting's flags did not read back with the heap left out"
        }
        (P::NotAdministrator, O::Confirmed) => {
            "the token is not elevated, and the administrators' group is not enabled"
        }
        (P::NotAdministrator, O::Refused) => {
            "the token is elevated, or the administrators' group is enabled"
        }
        (P::NotAdministrator, O::Unknown) => "the token's elevation or groups could not be read",
        (P::NoFileChanges, O::Unsupported) => {
            "low integrity still writes where a low label allows it"
        }
        (P::NoMemoryReading, O::Confirmed) => {
            "the access lists read back, and no debugger is present"
        }
        (P::NoMemoryReading, O::Unknown) => "the live thread inventory was unavailable",
        (P::NoMemoryReading, O::Refused) => {
            "an access list did not hold or no untraced process was confirmed, or the process \
             entered what a program with a window keeps, where the user's programs can load a DLL \
             into it through window hooks"
        }
        (P::NoNewSockets, O::Confirmed) => {
            "the token is an AppContainer's without capabilities (its policy, not a connection tried)"
        }
        (P::NoNewSockets, O::Refused) => {
            "the token check did not confirm an AppContainer with an empty capability list"
        }
        (P::SpeculationLimited, O::Confirmed) => "the side-channel policy reads back",
        (P::SpeculationLimited, O::Refused) => "the side-channel policy did not read back",
        (P::WholeProcess, O::Confirmed) => "this platform applies isolation at process scope",
        (P::NoNewPrograms, O::Confirmed) => {
            "the child-process policy reads back, with no exception for secure processes"
        }
        (P::NoNewPrograms, O::Refused) => {
            "the child-process policy did not read back, or allows secure processes"
        }
        (P::NoPlantedLibraries, O::Confirmed) => {
            "the extension-point and image-load policies read back, and the search for a name was limited"
        }
        (P::NoPlantedLibraries, O::Refused) => {
            "a library policy did not read back, or the limit of the search was refused"
        }
        (P::DesktopRestricted, O::Confirmed) => {
            "the job of the process reads back with the limits and one process"
        }
        (P::DesktopRestricted, O::Refused) => {
            "the process is in no job with the limits and one process"
        }
        (P::LowIntegrity, O::Confirmed) => {
            "the primary token and the effective tokens of the enumerated threads are low or below"
        }
        (P::LowIntegrity, O::Refused) => {
            "the primary token or an observed thread token is above low"
        }
        (P::LowIntegrity, O::Unknown) => {
            "the primary level or at least one live thread’s effective level could not be determined, or the first walk could not pin every thread"
        }
        (P::PrimaryLowIntegrity, O::Confirmed) => {
            "the primary token, and the calling thread's effective one, read low or below"
        }
        (P::PrimaryLowIntegrity, O::Refused) => {
            "the primary token, or the calling thread's effective one, reads above low"
        }
        (P::PrimaryLowIntegrity, O::Unknown) => {
            "the primary token or the calling thread's could not be opened or read"
        }
        (P::DynamicCodeRefused, O::Confirmed) => {
            "the dynamic-code policy reads back, with no way out for a thread or another process"
        }
        (P::DynamicCodeRefused, O::Refused) => {
            "the dynamic-code policy did not read back, or leaves a way out"
        }
        (P::MicrosoftSignedOnly, O::Confirmed) => "the signature policy reads back",
        (P::MicrosoftSignedOnly, O::Refused) => "the signature policy did not read back",
        (P::MemoryLimited, O::Confirmed) => {
            "a job limits process memory to the requested size or less"
        }
        (P::FolderWrites, O::Confirmed) => {
            "the process is low, and each folder is still the new one made, labelled low"
        }
        (P::FolderWrites, O::Refused) => {
            "the process is not low, or a folder was replaced, written to or left unlabelled"
        }
        (P::FolderWrites, O::Unsupported) => {
            "no folder was given, or one lies on a volume that keeps no access lists, such as FAT32 \
             or exFAT"
        }
        (P::FolderWrites, O::Unknown) => "the integrity of a thread's token could not be read",
        (P::MemoryLimited, O::Refused) => {
            "the job, its limit or the process's place in it did not read back"
        }
        _ => return None,
    })
}

/// The lowest address of the calling thread's stack, its reservation's, guard pages included.
pub(crate) fn stack_end(here: usize, _step: usize) -> Option<super::StackEnd> {
    use windows_sys::Win32::System::Threading::SetThreadStackGuarantee;
    let (mut low, mut high, mut guarantee) = (0, 0, 0_u32);
    // SAFETY: writes the calling thread's stack limits into the two locals; with 0 in it,
    // SetThreadStackGuarantee changes nothing and writes the thread's guarantee.
    let read = unsafe {
        GetCurrentThreadStackLimits(&raw mut low, &raw mut high);
        SetThreadStackGuarantee(&raw mut guarantee) != 0
    };
    if low == 0 || high <= low || !read {
        return super::unread_end(here);
    }
    // A caller on a stack that the thread's limits do not name, as a coroutine's, gets nothing
    // cleared.
    if !(low..high).contains(&here) {
        return Some(super::StackEnd::at(here));
    }
    // A touch below the guarantee that Rust's threads keep for a stack overflow (20 KiB), the
    // guard page above it and the reservation's last page, never committed, is an overflow.
    let reserved = usize::try_from(guarantee)
        .ok()?
        .checked_add(2 * page_size())?;
    low.checked_add(reserved).map(super::StackEnd::at)
}

#[cfg(test)]
mod tests {
    use super::{administrator_outcome, folder_writes};
    use crate::Outcome;

    /// The buffer of a text for the console is refused by an error, as every other error of the
    /// writing is told, and does not end strict work.
    #[test]
    fn a_text_for_the_console_without_its_buffer_is_an_error() {
        use crate::{Guarantee, SecretError};
        let told = crate::protect::refusing(Guarantee::Locked, || super::utf16("public"));
        let error = told.err().unwrap();
        let inside = error.get_ref().and_then(|inner| inner.downcast_ref());
        assert_eq!(
            inside,
            Some(&SecretError::NotGuaranteed(Guarantee::Locked)),
            "{error:?}"
        );
        let wide = super::utf16("p\u{fc}\u{1f600}").unwrap();
        let units: Vec<u8> = [0x70_u16, 0xfc, 0xd83d, 0xde00]
            .into_iter()
            .flat_map(u16::to_ne_bytes)
            .collect();
        assert_eq!(wide.as_bytes(), units);
    }

    /// The folders are confirmed only where each is the one made and the process is low; one that
    /// is another folder or a process not low refuses, a volume without access lists is told
    /// apart from both, and an integrity that could not be read leaves them unknown.
    #[test]
    fn folder_writes_tells_the_folder_from_the_volume_and_the_integrity() {
        use Outcome::{Confirmed, NotRequested, Refused, Unknown, Unsupported};
        for (folders, integrity, outcome) in [
            (Confirmed, Confirmed, Confirmed),
            (Confirmed, Refused, Refused),
            (Confirmed, Unknown, Unknown),
            (Unsupported, Confirmed, Unsupported),
            (Unsupported, Unknown, Unsupported),
            (Unsupported, Refused, Refused),
            (Refused, Confirmed, Refused),
            (Refused, Unknown, Refused),
            (NotRequested, Refused, NotRequested),
            (NotRequested, Confirmed, NotRequested),
        ] {
            let told = folder_writes(folders, integrity);
            assert_eq!(told, outcome, "{folders:?} {integrity:?}");
        }
    }

    /// Either reading that shows an administrator refuses, whatever the other; both read and
    /// neither showing one confirms; a reading missing, with nothing shown, leaves it unknown.
    #[test]
    fn either_reading_of_an_administrator_refuses() {
        for refused in [
            (Some(true), Some(false)),
            (Some(false), Some(true)),
            (Some(true), None),
            (None, Some(true)),
        ] {
            assert_eq!(
                administrator_outcome(refused.0, refused.1),
                Outcome::Refused
            );
        }
        assert_eq!(
            administrator_outcome(Some(false), Some(false)),
            Outcome::Confirmed
        );
        for unknown in [(Some(false), None), (None, Some(false)), (None, None)] {
            assert_eq!(
                administrator_outcome(unknown.0, unknown.1),
                Outcome::Unknown
            );
        }
    }

    /// Shadow stacks count only enforced: audit mode, alone or with strict mode, logs a broken
    /// return and lets the process go on. Among the flags CI read: 0x100 for both the parent and
    /// its worker in the MSVC job, 0x100 and 0x105 in the GNU job.
    #[test]
    fn shadow_stacks_count_only_enforced() {
        use super::shadow_stacks;
        for (flags, outcome) in [
            (0x0, Outcome::Refused),
            (0x1, Outcome::Confirmed),
            (0x2, Outcome::Refused),
            (0x3, Outcome::Refused),
            (0x11, Outcome::Confirmed),
            (0x13, Outcome::Refused),
            (0x100, Outcome::Refused),
            (0x105, Outcome::Confirmed),
            (0x107, Outcome::Refused),
            (0xffff_fffd, Outcome::Confirmed),
            (u32::MAX, Outcome::Refused),
        ] {
            assert_eq!(shadow_stacks(Some(flags)), outcome, "{flags:#x}");
        }
        assert_eq!(shadow_stacks(None), Outcome::Unknown);
    }

    /// Pointer authentication has one flag, which has no audit mode.
    #[test]
    fn pointer_authentication_reads_its_one_flag() {
        use super::pointer_authentication;
        assert_eq!(pointer_authentication(Some(0)), Outcome::Refused);
        assert_eq!(pointer_authentication(Some(1)), Outcome::Confirmed);
        assert_eq!(pointer_authentication(Some(0b11)), Outcome::Confirmed);
        assert_eq!(pointer_authentication(Some(0b10)), Outcome::Refused);
        assert_eq!(pointer_authentication(None), Outcome::Unknown);
    }
}
