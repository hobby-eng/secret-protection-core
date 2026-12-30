//! What Windows shows of an isolated process from outside.

use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;

use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_ALL_ASSIGNED,
    ERROR_SUCCESS, GetHandleInformation, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LUID,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_DEBUG_NAME,
    SE_PRIVILEGE_REMOVED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
};
use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, OpenThread,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, THREAD_GET_CONTEXT,
    THREAD_QUERY_LIMITED_INFORMATION, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
};

use crate::snapshot::threads_of;

mod census;
mod folders;
mod policies;

pub(super) use census::{census_role, late_handles_role};
pub(super) use folders::{
    ROLES as FOLDER_ROLES, folder_role, folders_are_granted_only_as_they_were_made,
};
pub(super) use policies::{
    ROLES as POLICY_ROLES, only_signed_code_runs_where_asked, policies_role,
};

/// A program of the same user can open the isolated process neither to read its memory nor
/// to change its access list, and none of its threads to read or change its context, suspend
/// it or change its access list; it can still read a thread's basic information.
pub(super) fn cannot_be_opened(pid: u32) {
    drop_debug_privilege();
    // SAFETY: each call opens the process object of the child, inheriting no handle.
    expect_refused(
        "the process",
        &[
            PROCESS_VM_READ,
            WRITE_DAC,
            PROCESS_QUERY_LIMITED_INFORMATION,
        ],
        |access| unsafe { OpenProcess(access, 0, pid) },
    );
    // Every thread the system lists of it, the list read to its end.
    let threads = threads_of(pid)
        .into_iter()
        .filter(|&thread| thread_cannot_be_opened(thread))
        .count();
    // The main thread and the two it started; Windows may have started more.
    assert!(threads >= 3, "{threads} threads");
}

/// The process's own access list, as the window's entry sets it, refuses to open it for reading
/// its memory, as it refuses another program of the user, once the debug privilege is gone.
pub(super) fn own_memory_closed() {
    drop_debug_privilege();
    // SAFETY: GetCurrentProcessId takes nothing.
    let pid = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() };
    // SAFETY: each call opens this process's object, inheriting no handle.
    expect_refused("the process", &[PROCESS_VM_READ], |access| unsafe {
        OpenProcess(access, 0, pid)
    });
}

/// Removes the debug privilege from this test's own token. A program that holds it opens every
/// process and thread whatever its access list, which the isolation does not cover, and the
/// test runner of a CI machine may hold it.
fn drop_debug_privilege() {
    let mut token = ptr::null_mut();
    // SAFETY: opens the token of this process to change its privileges; closed below.
    let opened =
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) };
    assert_ne!(opened, 0);
    let mut privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: LUID::default(),
            Attributes: SE_PRIVILEGE_REMOVED,
        }],
    };
    // SAFETY: the name is NUL-terminated; the call writes the privilege's number.
    let found = unsafe {
        LookupPrivilegeValueW(
            ptr::null(),
            SE_DEBUG_NAME,
            &mut privileges.Privileges[0].Luid,
        )
    };
    assert_ne!(found, 0);
    // SAFETY: the list lives for the call, which is asked for no earlier state.
    let adjusted = unsafe {
        AdjustTokenPrivileges(token, 0, &privileges, 0, ptr::null_mut(), ptr::null_mut())
    };
    // SAFETY: reads this thread's last error, which AdjustTokenPrivileges set.
    let error = unsafe { GetLastError() };
    // SAFETY: closes the token opened above, once.
    unsafe { CloseHandle(token) };
    // ERROR_NOT_ALL_ASSIGNED: the token does not hold the privilege.
    assert!(
        adjusted != 0 && matches!(error, ERROR_SUCCESS | ERROR_NOT_ALL_ASSIGNED),
        "error {error}"
    );
}

/// Checks the thread numbered `id`, and returns false for one that has ended since the
/// snapshot.
fn thread_cannot_be_opened(id: u32) -> bool {
    // SAFETY: opens the thread object, inheriting no handle; it stays open until the checks
    // end, so that its number names the same thread.
    let thread = unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, id) };
    // SAFETY: reads this thread's last error, which OpenThread set.
    let error = unsafe { GetLastError() };
    if thread.is_null() && error == ERROR_INVALID_PARAMETER {
        return false;
    }
    assert!(!thread.is_null(), "thread {id}: error {error}");
    let refused_rights = [
        THREAD_GET_CONTEXT,
        THREAD_SET_CONTEXT,
        THREAD_SUSPEND_RESUME,
        WRITE_DAC,
    ];
    // SAFETY: each call opens the thread object, inheriting no handle.
    expect_refused(&format!("thread {id}"), &refused_rights, |access| unsafe {
        OpenThread(access, 0, id)
    });
    // SAFETY: closes the handle opened above, once.
    unsafe { CloseHandle(thread) };
    true
}

/// `open` refuses each of `rights` to `object` with ERROR_ACCESS_DENIED.
fn expect_refused(object: &str, rights: &[u32], open: impl Fn(u32) -> HANDLE) {
    for &access in rights {
        let handle = open(access);
        // SAFETY: reads this thread's last error, which `open` set.
        let error = unsafe { GetLastError() };
        if !handle.is_null() {
            // SAFETY: closes the handle just opened, once.
            unsafe { CloseHandle(handle) };
        }
        assert!(
            handle.is_null() && error == ERROR_ACCESS_DENIED,
            "{object}, access {access:#x}: error {error}"
        );
    }
}

/// Run in its own test child. One sibling impersonates itself while the calling thread lowers
/// the primary token. Only token metadata is read.
pub(super) fn an_impersonating_sibling_keeps_its_own_integrity() {
    use secret_protection_core::{Isolation, Protection};
    use std::os::windows::io::AsRawHandle;
    use std::sync::mpsc;
    use windows_sys::Win32::Security::{ImpersonateSelf, RevertToSelf, SecurityImpersonation};

    const LOW_RID: u32 = 4096;
    let primary = query_own_token(false);
    if token_label_rid(primary.as_raw_handle().cast()) <= LOW_RID {
        super::support::skip_role("the test needs a primary token above low integrity");
    }
    let (ready, has_token) = mpsc::sync_channel(0);
    let (finish, may_revert) = mpsc::channel();
    let sibling = std::thread::spawn(move || {
        // SAFETY: duplicates this test process's own token on this thread, for this scope.
        assert_ne!(unsafe { ImpersonateSelf(SecurityImpersonation) }, 0);
        let token = query_own_token(true);
        ready
            .send(token_label_rid(token.as_raw_handle().cast()))
            .unwrap();
        may_revert.recv().unwrap();
        // Query the effective token again instead of assuming it is still the same object.
        let effective = query_own_token(true);
        let observed = token_label_rid(effective.as_raw_handle().cast());
        // SAFETY: this thread established impersonation above.
        assert_ne!(unsafe { RevertToSelf() }, 0);
        observed
    });
    assert!(has_token.recv().unwrap() > LOW_RID);
    let report = Isolation::enter();
    finish.send(()).unwrap();
    let sibling_rid = sibling.join().unwrap();
    assert!(token_label_rid(primary.as_raw_handle().cast()) <= LOW_RID);
    assert!(sibling_rid > LOW_RID);
    assert_eq!(
        report.outcome(Protection::LowIntegrity),
        secret_protection_core::Outcome::Refused,
        "{report:?}"
    );
    assert!(report.require(&[Protection::LowIntegrity]).is_err());
    // The primary token, and the calling thread's, read low on their own outcome, which the
    // sibling's impersonation does not change; it reaches no thread but those.
    assert!(report.primary_low_integrity, "{report:?}");
    assert!(
        (report.require_process_wide(&[Protection::PrimaryLowIntegrity]))
            .is_err_and(|missing| missing.missing == [Protection::PrimaryLowIntegrity])
    );
}

/// Whether this process's token is elevated, as Windows reports it.
pub(super) fn elevated() -> bool {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = ptr::null_mut();
    // SAFETY: opens this process's token for reading; owned and closed below.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    assert_ne!(opened, 0);
    // SAFETY: the call above handed over the one handle it opened.
    let token = unsafe { OwnedHandle::from_raw_handle(token.cast()) };
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut length = 0;
    // SAFETY: the call writes at most the structure given, and the length it needed.
    let read = unsafe {
        GetTokenInformation(
            token.as_raw_handle().cast(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut length,
        )
    };
    assert_ne!(read, 0);
    elevation.TokenIsElevated != 0
}

/// Whether the administrators' group is enabled in the token this thread acts with, AppContainer
/// tokens included, asked apart from the crate.
pub(super) fn administrators_enabled() -> bool {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::CheckTokenMembershipEx;
    use windows_sys::core::w;
    let mut administrators = ptr::null_mut();
    let mut member = 0;
    // SAFETY: the string is NUL-terminated; the call allocates the SID, freed below. A null token
    // stands for the thread's; flags 1 and 2, CTMF_INCLUDE_APPCONTAINER and CTMF_INCLUDE_LPAC; the
    // call writes one BOOL.
    let read = unsafe {
        ConvertStringSidToSidW(w!("S-1-5-32-544"), &mut administrators) != 0
            && CheckTokenMembershipEx(ptr::null_mut(), administrators, 1 | 2, &mut member) != 0
    };
    // SAFETY: frees the SID the conversion allocated, once.
    unsafe { LocalFree(administrators) };
    assert!(read);
    member != 0
}

pub(super) fn primary_is_low() -> bool {
    use std::os::windows::io::AsRawHandle;
    token_label_rid(query_own_token(false).as_raw_handle().cast()) <= 4096
}

fn query_own_token(impersonating: bool) -> std::os::windows::io::OwnedHandle {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    let mut handle = ptr::null_mut();
    // SAFETY: opens the running thread or its process for a metadata-only query and writes
    // one owned handle on success. The impersonating sibling uses its own effective identity.
    let opened = unsafe {
        if impersonating {
            OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 0, &mut handle)
        } else {
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle)
        }
    };
    assert_ne!(opened, 0, "{}", std::io::Error::last_os_error());
    // SAFETY: token acquisition succeeded and the handle has no other owner.
    unsafe { OwnedHandle::from_raw_handle(handle.cast()) }
}

fn token_label_rid(token: HANDLE) -> u32 {
    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL,
        TokenIntegrityLevel,
    };

    let mut storage = [0usize; 32];
    let mut count = 0;
    // SAFETY: the OS receives a pointer-aligned writable buffer and its exact byte count.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            storage.as_mut_ptr().cast(),
            std::mem::size_of_val(&storage) as u32,
            &mut count,
        )
    };
    assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    assert!(count as usize >= size_of::<TOKEN_MANDATORY_LABEL>());
    // SAFETY: the kernel returned a TOKEN_MANDATORY_LABEL referring to its SID in storage.
    unsafe {
        let sid = (*storage.as_ptr().cast::<TOKEN_MANDATORY_LABEL>())
            .Label
            .Sid;
        let last = u32::from(*GetSidSubAuthorityCount(sid))
            .checked_sub(1)
            .unwrap();
        *GetSidSubAuthority(sid, last)
    }
}

/// The job this process is in, for a failure's message: whether there is one, its desktop limits
/// and its basic limits, each with whether it read.
fn job_state() -> String {
    use windows_sys::Win32::System::JobObjects::{
        IsProcessInJob, JOBOBJECT_BASIC_LIMIT_INFORMATION, JOBOBJECT_BASIC_UI_RESTRICTIONS,
        JobObjectBasicLimitInformation, JobObjectBasicUIRestrictions, QueryInformationJobObject,
    };
    let mut inside = 0;
    let mut desktop = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: 0,
    };
    let mut basic = JOBOBJECT_BASIC_LIMIT_INFORMATION::default();
    // SAFETY: a null job names the one this process is in; each call writes the flag or struct it
    // is given, whose size it is told.
    let (in_a_job, desktop_read, basic_read) = unsafe {
        (
            IsProcessInJob(GetCurrentProcess(), ptr::null_mut(), &raw mut inside) != 0
                && inside != 0,
            QueryInformationJobObject(
                ptr::null_mut(),
                JobObjectBasicUIRestrictions,
                (&raw mut desktop).cast(),
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
                ptr::null_mut(),
            ) != 0,
            QueryInformationJobObject(
                ptr::null_mut(),
                JobObjectBasicLimitInformation,
                (&raw mut basic).cast(),
                size_of::<JOBOBJECT_BASIC_LIMIT_INFORMATION>() as u32,
                ptr::null_mut(),
            ) != 0,
        )
    };
    format!(
        "in a job {in_a_job}; desktop limits {:#x} (read {desktop_read}); limit flags {:#x}, \
         processes {} (read {basic_read})",
        desktop.UIRestrictionsClass, basic.LimitFlags, basic.ActiveProcessLimit
    )
}

/// The `limited-windows` role: the memory limit as an option, with the desktop limits beside it
/// in one job. Both read back, and the memory limit holds: memory within it is given, a
/// reservation past it refused.
pub(super) fn limited_role() {
    use crate::support::{given, not_checked, not_checked_off_ci, refused_past_the_limit};
    use secret_protection_core::{Isolation, Options, Outcome, Protection};
    const LIMIT: u64 = 256 << 20;
    const WITHIN: usize = 64 << 20;
    let given_before = given(WITHIN).is_some();
    let refused_past_the_limit = refused_past_the_limit();
    let before = job_state();
    let isolation = Isolation::enter_with(Options::new().limit_memory(256));
    assert!(
        isolation.memory_limited && isolation.desktop_restricted,
        "{isolation:?}\nbefore: {before}\nafter: {}",
        job_state()
    );
    let within = given(WITHIN);
    if given_before {
        assert!(
            within.is_some(),
            "64 MiB are refused within the memory limit"
        );
    } else {
        not_checked_off_ci("64 MiB within the memory limit: they are refused before the limit too");
    }
    refused_past_the_limit();
    // The memory free counts the job's limit, less what the process has committed: some of it,
    // unless Windows does not tell that or has no more memory for any program.
    let held = within.as_ref().map_or(0, Vec::capacity);
    let most = LIMIT - u64::try_from(held).unwrap();
    let ask = || {
        let before = system_left();
        let told = secret_protection_core::available_memory().unwrap();
        let (used, others) = (committed(), before.into_iter().chain(system_left()).min());
        let between = crate::estimate::LITTLE;
        let room = crate::estimate::room_told(told, [most, LIMIT], used, others, between);
        (room, told, used, others)
    };
    let mut asked = ask();
    // Windows may not answer one of the looks at the use: what speaks against the figure then is
    // wrong only where it stays.
    for _ in 0..4 {
        let (room, told, used, _) = asked;
        if room.is_some() || !crate::estimate::a_look_failed(told, [most, LIMIT], used) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        asked = ask();
    }
    drop(within);
    let (room, told, used, others) = asked;
    if !room.unwrap_or_else(|| panic!("{told}, {used:?} taken, {others:?} beside")) {
        not_checked("the room the memory limit leaves: none that can be told here");
    }
    // The default access list, which a pipe without a name made now gets, lets nobody open the
    // other end: docs/TECHNICAL.md says so, and why the entry for a window leaves the list alone.
    let refused = std::io::pipe().map(|_| ()).unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
    // Not asked again, it is not reported as asked.
    let again = Isolation::enter();
    assert_eq!(
        again.outcome(Protection::MemoryLimited),
        Outcome::NotRequested
    );
}

/// The least that Windows has left for this process apart from its job: of physical memory, of what
/// it still promises and of addresses; `None` where it does not tell.
fn system_left() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..MEMORYSTATUSEX::default()
    };
    // SAFETY: the call writes the struct, whose size dwLength tells.
    let read = unsafe { GlobalMemoryStatusEx(&raw mut status) } != 0;
    let left = [
        status.ullAvailPhys,
        status.ullAvailPageFile,
        status.ullAvailVirtual,
    ];
    left.into_iter().min().filter(|_| read)
}

/// The memory committed to this process; `None` where Windows does not tell.
fn committed() -> Option<u64> {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX,
    };
    let size = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    let mut counters = PROCESS_MEMORY_COUNTERS_EX {
        cb: size,
        ..PROCESS_MEMORY_COUNTERS_EX::default()
    };
    // SAFETY: the call writes the struct, which starts as the plain one and whose size it is told.
    let read =
        unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), (&raw mut counters).cast(), size) }
            != 0;
    read.then(|| u64::try_from(counters.PrivateUsage).unwrap())
}

/// The `wide-limited-windows` role: limits past the 64 GiB that 16 bits of MiB held go into the
/// job whole and read back, beside the desktop limits: the largest, `u32::MAX` MiB, then 1 TiB in
/// a job nested in that one.
pub(super) fn wide_limited_role() {
    use secret_protection_core::{Isolation, Options};
    use windows_sys::Win32::System::JobObjects::{
        JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, QueryInformationJobObject,
    };
    for mebibytes in [u32::MAX, 1 << 20] {
        let isolation = Isolation::enter_with(Options::new().limit_memory(mebibytes));
        assert!(
            isolation.memory_limited && isolation.desktop_restricted,
            "{mebibytes} MiB: {isolation:?}\n{}",
            job_state()
        );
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
        assert!(got, "{}", job_state());
        assert_ne!(
            read.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_PROCESS_MEMORY,
            0
        );
        assert_eq!(read.ProcessMemoryLimit as u64, u64::from(mebibytes) << 20);
    }
}

/// The `limited-later-windows` role: the memory limit asked after a first isolation, whose job
/// has the desktop limits already, as the parent of the job it then takes. Both read back, and
/// the memory limit holds.
pub(super) fn limited_later_role() {
    use secret_protection_core::{Isolation, Options};
    let first = Isolation::enter();
    assert!(first.desktop_restricted, "{first:?}\n{}", job_state());
    let refused_past_the_limit = crate::support::refused_past_the_limit();
    let later = Isolation::enter_with(Options::new().limit_memory(256));
    assert!(
        later.memory_limited && later.desktop_restricted,
        "{later:?}\nafter: {}",
        job_state()
    );
    refused_past_the_limit();
}

/// The variable that names the two inherited pipe ends to the `inherited-windows` role.
const INHERITED: &str = "SECRET_PROTECTION_CORE_TEST_INHERITED";

/// A pipe made inheritable before a role starts reaches it, and `close_inherited` closes it: with
/// `Keep::ReadOnly` the end it may only read stays and the end it may write goes, and with
/// `Keep::Nothing` both go. The standard handles stay.
pub(super) fn inherited_handles_are_closed() {
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::Pipes::CreatePipe;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap(),
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1,
    };
    let (mut read, mut write) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: writes two new handles, inheritable, into the locals; closed below.
    let made = unsafe { CreatePipe(&mut read, &mut write, &attributes, 0) };
    assert_ne!(made, 0);
    // A file the role may read and change the attributes of, not the data.
    let path = std::env::temp_dir().join(format!("spc-inherited-{}", std::process::id()));
    std::io::Write::write_all(&mut std::fs::File::create_new(&path).unwrap(), b"public").unwrap();
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: opens the file just made by its NUL-terminated name, inheritable; closed below.
    let attributes_only = unsafe {
        windows_sys::Win32::Storage::FileSystem::CreateFileW(
            name.as_ptr(),
            windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA
                | windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES,
            windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ,
            &attributes,
            windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    assert_ne!(attributes_only, INVALID_HANDLE_VALUE);
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env(crate::ROLE, "inherited-windows")
        .env(
            INHERITED,
            format!(
                "{} {} {}",
                read.addr(),
                write.addr(),
                attributes_only.addr()
            ),
        )
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    // SAFETY: closes the three handles made above, once each.
    unsafe {
        CloseHandle(read);
        CloseHandle(write);
        CloseHandle(attributes_only);
    }
    std::fs::remove_file(&path).unwrap();
    crate::support::role_ended("inherited-windows", output.status, &output.stderr);
}

/// The `inherited-windows` role.
pub(super) fn inherited_windows_role() {
    use secret_protection_core::{Keep, close_inherited, open_channels};
    let ends: Vec<i32> = std::env::var(INHERITED)
        .unwrap()
        .split(' ')
        .map(|value| value.parse().unwrap())
        .collect();
    assert_eq!(ends.len(), 3, "{ends:?}");
    let (read, write, attributes_only) = (ends[0], ends[1], ends[2]);
    let listed = |census: &secret_protection_core::OpenChannels, handle: i32| {
        census
            .channels
            .iter()
            .any(|channel| channel.descriptor == handle)
    };
    // Whether `handle` is open now, asked of Windows before any later call can reuse its number.
    let open = |handle: i32| {
        let mut flags = 0;
        // SAFETY: only reads the flags of a handle by its number into the local.
        let read = unsafe {
            GetHandleInformation(
                ptr::without_provenance_mut(usize::try_from(handle).unwrap()),
                &mut flags,
            )
        };
        read != 0
    };
    let before = open_channels().unwrap();
    assert!(
        listed(&before, read) && listed(&before, write),
        "{before:?}"
    );
    // The file reached the role, and the census counts its attributes' right as writing.
    let file = before
        .channels
        .iter()
        .find(|channel| channel.descriptor == attributes_only);
    assert_eq!(
        file.map(|channel| channel.writable),
        Some(Some(true)),
        "{before:?}"
    );
    // SAFETY: nothing in this role owns an inherited handle but the standard ones.
    let kept = unsafe { close_inherited(Keep::ReadOnly) }.unwrap();
    assert!(
        open(read) && !open(write) && !open(attributes_only),
        "{kept:?}"
    );
    assert!(kept.contains(&read) && !kept.contains(&write), "{kept:?}");
    assert!(!kept.contains(&attributes_only), "{kept:?}");
    let after = open_channels().unwrap();
    assert!(listed(&after, read) && !listed(&after, write), "{after:?}");
    assert!(!listed(&after, attributes_only), "{after:?}");
    // SAFETY: as above.
    assert_eq!(unsafe { close_inherited(Keep::Nothing) }, Ok(Vec::new()));
    let last = open_channels().unwrap();
    assert!(!listed(&last, read), "{last:?}");
    assert!(
        [0, 1, 2].iter().all(|&number| listed(&last, number)),
        "{last:?}"
    );
}

/// In a child process, whose stop signals stay its own.
pub(super) fn the_end_of_the_session_is_a_stop_signal() {
    let output = super::child("session-end").wait_with_output().unwrap();
    crate::support::role_ended("session-end", output.status, &output.stderr);
}

/// The `session-end` role: with the handlers installed, the hidden window that takes the end of
/// the session lets it end, ends nothing for a session that goes on after all, outlives a quit
/// posted to its thread and a request to close it, which records `Terminate` and runs the
/// program's work, and at the session's end runs that work again before the message returns, the
/// wait for the cleanup cut short by `cleanup_done`.
pub(super) fn session_end_role() {
    use secret_protection_core::{
        StopHandling, StopSignal, cleanup_done, on_stop_signal, stop_signal,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        ENDSESSION_LOGOFF, FindWindowExW, GetWindowThreadProcessId, IsWindow, PostThreadMessageW,
        SendMessageW, WM_CLOSE, WM_ENDSESSION, WM_QUERYENDSESSION, WM_QUIT,
    };
    static RAN: AtomicUsize = AtomicUsize::new(0);
    on_stop_signal(|signal| {
        if signal == StopSignal::Terminate {
            RAN.fetch_add(1, Ordering::SeqCst);
            cleanup_done();
        }
    })
    .unwrap();
    StopHandling::new().install().unwrap();
    // Deliberate copy of the class's name in src/os/windows/session.rs: the test finds the window
    // by it, as another program would, and fails where the two differ.
    let class: Vec<u16> = concat!(
        "secret-protection-core ",
        env!("CARGO_PKG_VERSION"),
        " session end"
    )
    .encode_utf16()
    .chain([0])
    .collect();
    let mut window = ptr::null_mut();
    let thread = loop {
        // SAFETY: names the class, and the window after which to look, or none.
        window = unsafe { FindWindowExW(ptr::null_mut(), window, class.as_ptr(), ptr::null()) };
        assert!(!window.is_null(), "no window of this process takes the end");
        let mut process = 0;
        // SAFETY: the call writes one DWORD for a window that exists.
        let thread = unsafe { GetWindowThreadProcessId(window, &mut process) };
        if process == std::process::id() {
            break thread;
        }
    };
    let logoff = ENDSESSION_LOGOFF as isize;
    // SAFETY: each message goes to the window's own thread, which answers it before the call
    // returns; none carries a pointer.
    let asked = unsafe { SendMessageW(window, WM_QUERYENDSESSION, 0, logoff) };
    assert_eq!(asked, 1, "the window keeps the session from ending");
    // SAFETY: as above.
    unsafe { SendMessageW(window, WM_ENDSESSION, 0, logoff) };
    assert_eq!(
        stop_signal(),
        None,
        "a session that goes on ended something"
    );
    // A quit posted to the thread, then a request to close: the window takes the second, which
    // asks the process to end, and stays.
    // SAFETY: posts a message without a pointer to a thread of this process.
    assert_ne!(unsafe { PostThreadMessageW(thread, WM_QUIT, 0, 0) }, 0);
    // SAFETY: as for the messages above.
    unsafe { SendMessageW(window, WM_CLOSE, 0, 0) };
    assert_eq!(stop_signal(), Some(StopSignal::Terminate));
    assert_eq!(
        RAN.load(Ordering::SeqCst),
        1,
        "the program's work did not run"
    );
    // SAFETY: IsWindow takes a handle only.
    assert_ne!(unsafe { IsWindow(window) }, 0, "the window was destroyed");
    let ((), took) = crate::patience::unpaused(|_| {
        // SAFETY: as above.
        unsafe { SendMessageW(window, WM_ENDSESSION, 1, logoff) };
    });
    assert_eq!(
        RAN.load(Ordering::SeqCst),
        2,
        "the end of the session ran nothing"
    );
    assert!(took < Duration::from_secs(3), "{took:?}");
}
