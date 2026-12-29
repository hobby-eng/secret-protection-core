//! Read one process's thread records from the kernel's process inventory.
//! Opening a diagnostic handle to a thread is a separate access check and cannot establish
//! whether that thread exists.

use std::ffi::c_void;
use std::io;
use std::mem::{offset_of, size_of};
use std::slice;

use windows_sys::Win32::Foundation::{HANDLE, STATUS_INFO_LENGTH_MISMATCH, STATUS_SUCCESS};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::{GetCurrentProcessId, GetCurrentThreadId};
use windows_sys::Win32::System::WindowsProgramming::{
    CLIENT_ID, SYSTEM_PROCESS_INFORMATION, SYSTEM_THREAD_INFORMATION,
};
use windows_sys::core::w;

// SystemProcessInformation in winternl.h. Only process and thread IDs are read.
const PROCESS_INFORMATION: i32 = 5;
// The inventory includes all system records; refuse an oversized reply before allocating it.
const MAX_BYTES: usize = 64 * 1024 * 1024;
/// As many as a roster carries, which the worker reads with the same limit.
pub(super) const MAX_THREADS: usize = crate::worker::ROSTER_LIMIT;
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Access,
    Integrity,
}

impl Phase {
    pub(super) fn tag(self) -> [u8; 4] {
        match self {
            Self::Access => *b"ACL1",
            Self::Integrity => *b"LOW1",
        }
    }
}

type Query = unsafe extern "system" fn(i32, *mut c_void, u32, *mut u32) -> i32;

/// A missing API, a filtered inventory, or an incomplete record cannot confirm isolation.
pub(super) fn current_ids() -> io::Result<Vec<u32>> {
    // SAFETY: these are the IDs of the current process and thread.
    let (process, caller) = unsafe { (GetCurrentProcessId(), GetCurrentThreadId()) };
    inventory(process, Some(caller))
}

/// Query the target in the observer's security context. A worker checks its own caller ID.
pub(super) fn inventory(process: u32, caller: Option<u32>) -> io::Result<Vec<u32>> {
    // SAFETY: ntdll is already loaded for the lifetime of the process. A lookup neither
    // searches for a DLL nor takes ownership of the module.
    let module = unsafe { GetModuleHandleW(w!("ntdll.dll")) };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: winternl.h declares this export with the Query signature. Resolve it at run
    // time so a system without the API can report an unknown outcome.
    let query: Query = unsafe {
        let entry = GetProcAddress(module, c"NtQuerySystemInformation".as_ptr().cast())
            .ok_or_else(io::Error::last_os_error)?;
        std::mem::transmute(entry)
    };
    let mut words = Vec::<u64>::new();
    let mut needed = 64 * 1024;
    while needed <= MAX_BYTES {
        let count = needed.div_ceil(size_of::<u64>());
        words
            .try_reserve_exact(count - words.len())
            .map_err(io::Error::other)?;
        words.resize(count, 0);
        let capacity = count * size_of::<u64>();
        let mut used = 0;
        // SAFETY: words is aligned, writable and initialized for exactly capacity bytes.
        let status = unsafe {
            query(
                PROCESS_INFORMATION,
                words.as_mut_ptr().cast(),
                capacity as u32,
                &mut used,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            // More processes may have started since the kernel measured the reply.
            needed = (used as usize).max(capacity * 2);
            continue;
        }
        if status != STATUS_SUCCESS {
            return Err(io::Error::other(format!(
                "NtQuerySystemInformation status {status:#x}"
            )));
        }
        if used as usize > capacity {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: used fits the initialized allocation. Treat it as bytes without following
        // any pointer advertised in a system record.
        let bytes = unsafe { slice::from_raw_parts(words.as_ptr().cast::<u8>(), used as usize) };
        return own_threads(bytes, process, caller).ok_or(io::ErrorKind::InvalidData.into());
    }
    Err(io::ErrorKind::FileTooLarge.into())
}

/// NtGetNextThread of ntdll (Windows Vista on): the thread of a process after the one given, or its
/// first after none, opened with the access asked.
type NextThread = unsafe extern "system" fn(HANDLE, HANDLE, u32, u32, u32, *mut HANDLE) -> i32;

/// The IDs of this process's threads, ascending, with the caller's among them, walked through the
/// handles that NtGetNextThread opens to them one after another, each with only
/// THREAD_QUERY_LIMITED_INFORMATION, which the threads' access lists grant their owner: the second
/// census of an ordinary process once its token is low, which the kernel's inventory may then
/// refuse. A thread whose access list refuses that right is passed over, and the walk tells nothing
/// of it, so `inspect_threads` holds the walk to the threads the first pass pinned, and the level
/// counts only where that pass pinned every thread it listed. A thread started between the two
/// censuses with an access list of its own that refuses the right is missed.
pub(super) fn own_ids_by_handles() -> io::Result<Vec<u32>> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::STATUS_NO_MORE_ENTRIES;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetThreadId, THREAD_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: ntdll is loaded for the lifetime of the process; the lookup takes no ownership.
    let module = unsafe { GetModuleHandleW(w!("ntdll.dll")) };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: ntdll exports NtGetNextThread with the NextThread signature from Windows Vista on;
    // resolved at run time, so that a system without it answers an error.
    let next: NextThread = unsafe {
        let entry = GetProcAddress(module, c"NtGetNextThread".as_ptr().cast())
            .ok_or_else(io::Error::last_os_error)?;
        std::mem::transmute(entry)
    };
    // SAFETY: the ID of the calling thread.
    let caller = unsafe { GetCurrentThreadId() };
    let mut ids = Vec::new();
    let mut current: Option<OwnedHandle> = None;
    loop {
        let after = current
            .as_ref()
            .map_or(std::ptr::null_mut(), |thread| thread.as_raw_handle().cast());
        let mut found = std::ptr::null_mut();
        // SAFETY: the pseudo handle of this process, a thread handle this walk owns or none, and
        // a place for the new handle, which only a success fills.
        let status = unsafe {
            next(
                GetCurrentProcess(),
                after,
                THREAD_QUERY_LIMITED_INFORMATION,
                0,
                0,
                &mut found,
            )
        };
        if status == STATUS_NO_MORE_ENTRIES {
            break;
        }
        if status != STATUS_SUCCESS {
            return Err(io::Error::other(format!(
                "NtGetNextThread status {status:#x}"
            )));
        }
        // SAFETY: the call succeeded and handed this walk the one handle it opened.
        let thread = unsafe { OwnedHandle::from_raw_handle(found.cast()) };
        // SAFETY: the handle is open with THREAD_QUERY_LIMITED_INFORMATION, which the call needs.
        let id = unsafe { GetThreadId(thread.as_raw_handle().cast()) };
        if id == 0 {
            return Err(io::Error::last_os_error());
        }
        if ids.len() == MAX_THREADS {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        ids.push(id);
        current = Some(thread);
    }
    ids.sort_unstable();
    let whole =
        ids.binary_search(&caller).is_ok() && !ids.windows(2).any(|pair| pair[0] == pair[1]);
    if whole {
        Ok(ids)
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

/// Read the serving thread through its pseudo handle and a live sibling through the
/// handle acquired before hardening. A live thread still owns its ID. If the old
/// handle has become signalled, the caller checks the current object afresh.
pub(super) fn pinned_integrity(
    id: u32,
    pinned: &mut super::BTreeMap<u32, super::OwnedHandle>,
) -> Option<crate::Outcome> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::WAIT_TIMEOUT;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, WaitForSingleObject};
    // SAFETY: the pseudo handle identifies the current thread regardless of its ACL.
    let (caller, current) = unsafe { (GetCurrentThreadId(), GetCurrentThread()) };
    if id == caller {
        pinned.remove(&id);
        return Some(super::thread_integrity(current));
    }
    let pinned_thread = pinned.remove(&id)?;
    let handle = pinned_thread.as_raw_handle().cast();
    // SAFETY: the handle is owned here, and a zero timeout never blocks.
    if unsafe { WaitForSingleObject(handle, 0) } != WAIT_TIMEOUT {
        return None;
    }
    Some(super::thread_integrity(handle))
}

fn field<const N: usize>(record: &[u8], offset: usize) -> Option<[u8; N]> {
    record.get(offset..)?.first_chunk::<N>().copied()
}

fn own_threads(mut remaining: &[u8], process: u32, caller: Option<u32>) -> Option<Vec<u32>> {
    type Process = SYSTEM_PROCESS_INFORMATION;
    type Thread = SYSTEM_THREAD_INFORMATION;
    const CLIENT: usize = offset_of!(Thread, ClientId);
    loop {
        let header = remaining.get(..size_of::<Process>())?;
        let next =
            u32::from_ne_bytes(field(header, offset_of!(Process, NextEntryOffset))?) as usize;
        let pid = usize::from_ne_bytes(field(header, offset_of!(Process, UniqueProcessId))?);
        let length = if next == 0 { remaining.len() } else { next };
        let record = remaining.get(..length)?;
        let payload = record.get(size_of::<Process>()..)?;
        if pid == process as usize {
            let count =
                u32::from_ne_bytes(field(header, offset_of!(Process, NumberOfThreads))?) as usize;
            if count == 0 || count > MAX_THREADS {
                return None;
            }
            let entries = payload.get(..count.checked_mul(size_of::<Thread>())?)?;
            let mut ids = Vec::new();
            ids.try_reserve_exact(count).ok()?;
            for entry in entries.as_chunks::<{ size_of::<Thread>() }>().0 {
                let owner = usize::from_ne_bytes(field(
                    entry,
                    CLIENT + offset_of!(CLIENT_ID, UniqueProcess),
                )?);
                let id = usize::from_ne_bytes(field(
                    entry,
                    CLIENT + offset_of!(CLIENT_ID, UniqueThread),
                )?);
                if owner != pid || id == 0 {
                    return None;
                }
                ids.push(u32::try_from(id).ok()?);
            }
            ids.sort_unstable();
            return (caller.is_none_or(|id| ids.binary_search(&id).is_ok())
                && !ids.windows(2).any(|pair| pair[0] == pair[1]))
            .then_some(ids);
        }
        if next == 0 {
            return None;
        }
        remaining = remaining.get(next..)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An ordinary process, isolated with a sibling thread, confirms its threads low: once its
    /// token is low and the kernel's inventory may refuse it, the walk through its threads' handles
    /// lists them, the sibling and the caller among them. The primary token reads low apart.
    #[test]
    fn an_ordinary_process_confirms_its_threads_low() {
        // Isolate a fresh test process: the primary token change affects every thread.
        const ROLE: &str = "SPC_TEST_THREAD_INVENTORY";
        const TEST: &str =
            "os::windows::threads::tests::an_ordinary_process_confirms_its_threads_low";
        if std::env::var_os(ROLE).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env(ROLE, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let (ready, ids) = std::sync::mpsc::sync_channel(0);
        let (finish, wait) = std::sync::mpsc::channel::<()>();
        let sibling = std::thread::spawn(move || {
            // SAFETY: obtains this thread's ID, valid until the parent releases it.
            ready.send(unsafe { GetCurrentThreadId() }).unwrap();
            wait.recv().unwrap();
        });
        let id = ids.recv().unwrap();
        assert!(current_ids().unwrap().contains(&id));
        assert!(own_ids_by_handles().unwrap().contains(&id));
        let report = crate::Isolation::enter();
        let walked = own_ids_by_handles().unwrap();
        assert!(walked.contains(&id), "{walked:?}");
        assert!(report.primary_low_integrity, "{report:?}");
        assert!(report.low_integrity, "{report:?}");
        assert!(report.require(&[crate::Protection::LowIntegrity]).is_ok());
        // The primary token's outcome reaches the calling thread and those it starts, not every
        // thread: no worker is admitted by it.
        let primary = [crate::Protection::PrimaryLowIntegrity];
        assert!(report.require(&primary).is_ok());
        assert!(report.require_process_wide(&primary).is_err());
        finish.send(()).unwrap();
        sibling.join().unwrap();
    }

    /// A second census that misses a live thread the first pass pinned, or that cannot be had,
    /// leaves `LowIntegrity` unknown, and the walk through the threads' handles confirms it; so
    /// does a first pass that cannot pin a thread it lists, whose list grants its owner nothing
    /// but to wait on it. The primary token's outcome is confirmed in each. Each case isolates a
    /// process of its own.
    #[test]
    fn a_census_that_misses_a_thread_leaves_the_level_unknown() {
        use crate::{Options, Outcome, Protection};
        const CASE: &str = "SPC_TEST_CENSUS_CASE";
        const TEST: &str =
            "os::windows::threads::tests::a_census_that_misses_a_thread_leaves_the_level_unknown";
        let Some(case) = std::env::var_os(CASE) else {
            for case in ["missing", "none", "walked", "unpinned"] {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST, "--nocapture"])
                    .env(CASE, case)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success()
                        && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                    "{case}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            return;
        };
        let (ready, ids) = std::sync::mpsc::sync_channel(0);
        let (finish, wait) = std::sync::mpsc::channel::<()>();
        let sibling = std::thread::spawn(move || {
            // SAFETY: obtains this thread's ID, valid until the parent releases it.
            ready.send(unsafe { GetCurrentThreadId() }).unwrap();
            wait.recv().unwrap();
        });
        let id = ids.recv().unwrap();
        let case = case.to_string_lossy().into_owned();
        if case == "unpinned" {
            use std::os::windows::io::AsRawHandle;
            // A test process of a CI runner may hold the debug privilege, which opens the thread
            // whatever its list.
            super::super::worker::tests::drop_debug_privilege();
            // SYNCHRONIZE alone for the owner, whose implicit rights the OWNER RIGHTS entry
            // replaces: the first pass may open the thread but not query whose it is, nor pin it.
            let waited_on_only = windows_sys::core::w!("D:P(A;;0x100000;;;OW)");
            let handle = sibling.as_raw_handle().cast();
            assert!(super::super::restrict_access(handle, waited_on_only));
        }
        // Only "none" goes without a list: one that failed in another case would try that again.
        let census = |phase: Phase| -> Result<Option<Vec<u32>>, std::convert::Infallible> {
            Ok(match (phase, case.as_str()) {
                (Phase::Access, _) => {
                    let ids = current_ids().unwrap();
                    assert!(ids.contains(&id), "{ids:?}");
                    Some(ids)
                }
                (Phase::Integrity, "missing") => Some(without(own_ids_by_handles(), id)),
                (Phase::Integrity, "none") => None,
                (Phase::Integrity, _) => Some(own_ids_by_handles().unwrap()),
            })
        };
        let Ok(report) =
            super::super::enter_with_census(Options::new(), Outcome::NotRequested, census);
        let expected = if case == "walked" {
            Outcome::Confirmed
        } else {
            Outcome::Unknown
        };
        assert_eq!(report.outcome(Protection::LowIntegrity), expected, "{case}");
        assert_eq!(
            report.outcome(Protection::PrimaryLowIntegrity),
            Outcome::Confirmed,
            "{case}"
        );
        finish.send(()).unwrap();
        sibling.join().unwrap();
    }

    /// The thread IDs `listed`, ascending, without `id`, which must be among them.
    fn without(listed: io::Result<Vec<u32>>, id: u32) -> Vec<u32> {
        let mut ids = listed.unwrap();
        let at = ids
            .binary_search(&id)
            .expect("the thread is not in the list");
        ids.remove(at);
        ids
    }

    /// A census that misses a thread is made only of one that was had and listed it.
    #[test]
    fn a_thread_is_left_out_only_of_a_list_that_has_it() {
        assert_eq!(without(Ok(vec![4, 8, 12]), 8), [4, 12]);
        let refused = io::Error::other("no list");
        for (listed, why) in [
            (Err(refused), "no list"),
            (Ok(vec![4, 12]), "the thread is not in the list"),
        ] {
            let said = crate::panics::panic_of(|| without(listed, 8));
            assert!(
                said.as_deref().is_some_and(|said| said.contains(why)),
                "{said:?}"
            );
        }
    }

    /// Keep a genuine above-low impersonation token active across both snapshots.
    /// The unconfined parent reads each roster using the same kernel query as Worker.
    #[test]
    fn parent_observation_detects_an_impersonating_sibling() {
        use crate::{Options, Outcome, Protection};
        use std::io::{BufRead, Write};
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use std::process::{Command, Stdio};
        use windows_sys::Win32::Security::TOKEN_QUERY;
        use windows_sys::Win32::Security::{ImpersonateSelf, RevertToSelf, SecurityImpersonation};
        use windows_sys::Win32::System::Threading::{
            GetCurrentProcess, GetCurrentThread, OpenProcessToken,
        };
        const ROLE: &str = "SPC_TEST_PARENT_CENSUS";
        const TEST: &str =
            "os::windows::threads::tests::parent_observation_detects_an_impersonating_sibling";
        if std::env::var_os(ROLE).is_none() {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env(ROLE, "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut input = child.stdin.take().unwrap();
            let mut passes = 0;
            for line in io::BufReader::new(child.stdout.take().unwrap()).lines() {
                if line.unwrap().contains("SPC_REQUEST_THREAD_LIST") {
                    let ids = inventory(child.id(), None).unwrap();
                    assert!(ids.len() >= 2);
                    for id in ids {
                        write!(input, "{id} ").unwrap();
                    }
                    writeln!(input).unwrap();
                    input.flush().unwrap();
                    passes += 1;
                }
            }
            assert!(child.wait().unwrap().success());
            assert_eq!(passes, 2);
            return;
        }
        let mut token = std::ptr::null_mut();
        // SAFETY: open this process's primary token for metadata before lowering it.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        assert_ne!(opened, 0);
        // SAFETY: OpenProcessToken returned a new owned handle.
        let primary = unsafe { OwnedHandle::from_raw_handle(token.cast()) };
        let (ready, running) = std::sync::mpsc::sync_channel(0);
        let (finish, wait) = std::sync::mpsc::channel();
        let sibling = std::thread::spawn(move || {
            // SAFETY: this thread borrows its own identity and reads its effective level.
            unsafe {
                assert_ne!(ImpersonateSelf(SecurityImpersonation), 0);
                assert_eq!(
                    super::super::thread_integrity(GetCurrentThread()),
                    Outcome::Refused
                );
            }
            ready.send(()).unwrap();
            wait.recv().unwrap();
            // SAFETY: the calling thread still holds the impersonation token checked above.
            let level = unsafe { super::super::thread_integrity(GetCurrentThread()) };
            assert_eq!(level, Outcome::Refused);
            // SAFETY: restore the identity on the same thread which set it.
            assert_ne!(unsafe { RevertToSelf() }, 0);
        });
        running.recv().unwrap();
        let report = super::super::enter_with_census(Options::new(), Outcome::NotRequested, |_| {
            writeln!(io::stdout(), "SPC_REQUEST_THREAD_LIST")?;
            io::stdout().flush()?;
            let mut reply = String::new();
            io::stdin().read_line(&mut reply)?;
            let ids = reply
                .split_whitespace()
                .map(str::parse)
                .collect::<Result<Vec<u32>, _>>()
                .unwrap();
            Ok::<_, io::Error>(Some(ids))
        })
        .unwrap();
        assert!(
            super::super::integrity_of(primary.as_raw_handle().cast())
                .is_some_and(|rid| rid <= super::super::LOW_INTEGRITY_RID)
        );
        finish.send(()).unwrap();
        sibling.join().unwrap();
        assert_eq!(report.outcome(Protection::LowIntegrity), Outcome::Refused);
        assert!(report.require(&[Protection::LowIntegrity]).is_err());
        // The primary token is low all the same: the impersonating thread does not follow it.
        assert_eq!(
            report.outcome(Protection::PrimaryLowIntegrity),
            Outcome::Confirmed
        );
    }

    #[test]
    fn only_a_complete_thread_list_containing_the_caller_is_accepted() {
        type P = SYSTEM_PROCESS_INFORMATION;
        type T = SYSTEM_THREAD_INFORMATION;
        let mut data = vec![0u8; size_of::<P>() + size_of::<T>() * 2];
        let pid = 45usize;
        data[offset_of!(P, UniqueProcessId)..][..size_of::<usize>()]
            .copy_from_slice(&pid.to_ne_bytes());
        data[offset_of!(P, NumberOfThreads)..][..4].copy_from_slice(&2u32.to_ne_bytes());
        for (index, tid) in [81usize, 82].into_iter().enumerate() {
            let client = size_of::<P>() + index * size_of::<T>() + offset_of!(T, ClientId);
            data[client + offset_of!(CLIENT_ID, UniqueProcess)..][..size_of::<usize>()]
                .copy_from_slice(&pid.to_ne_bytes());
            data[client + offset_of!(CLIENT_ID, UniqueThread)..][..size_of::<usize>()]
                .copy_from_slice(&tid.to_ne_bytes());
        }
        assert_eq!(own_threads(&data, 45, Some(82)), Some(vec![81, 82]));
        assert_eq!(own_threads(&data[..data.len() - 1], 45, Some(82)), None);
        assert_eq!(own_threads(&data, 45, Some(83)), None);
        let second = size_of::<P>()
            + size_of::<T>()
            + offset_of!(T, ClientId)
            + offset_of!(CLIENT_ID, UniqueThread);
        data[second..][..size_of::<usize>()].copy_from_slice(&81usize.to_ne_bytes());
        assert_eq!(own_threads(&data, 45, Some(81)), None);
        data[offset_of!(P, NextEntryOffset)..][..4].copy_from_slice(&1u32.to_ne_bytes());
        assert_eq!(own_threads(&data, 99, Some(81)), None);
    }
}
