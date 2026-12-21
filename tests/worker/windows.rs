//! Metadata read from a fresh AppContainer when strict admission fails in native CI, and the DLLs
//! the program that starts workers imports.
use std::mem::size_of;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TokenIntegrityLevel,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

/// Starts a thread and opens it by its number, as the walk of an isolation opens the threads that
/// Windows starts in a worker: "opened", or the error Windows gave. A thread gets the token's
/// default list, which must name the worker's package for the worker to open it.
pub(super) fn a_new_thread_opens() -> String {
    use windows_sys::Win32::System::Threading::{
        GetCurrentThreadId, OpenThread, THREAD_QUERY_LIMITED_INFORMATION,
    };
    let (number, numbered) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        // SAFETY: reads the number of this thread.
        number.send(unsafe { GetCurrentThreadId() }).unwrap();
        std::thread::park();
    });
    let id = numbered.recv().unwrap();
    // SAFETY: opens the thread by its number; a handle it gets is closed below.
    let handle = unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, id) };
    let opened = if handle.is_null() {
        format!("refused: {}", std::io::Error::last_os_error())
    } else {
        // SAFETY: closes the handle opened above, once.
        unsafe { CloseHandle(handle) };
        "opened".to_owned()
    };
    thread.thread().unpark();
    thread.join().unwrap();
    opened
}

pub(super) fn token_metadata() -> String {
    let mut primary: HANDLE = ptr::null_mut();
    let mut effective: HANDLE = ptr::null_mut();
    // SAFETY: the pseudo handles are borrowed. Each successful open returns a token
    // owned by this call, and both output slots are writable.
    let (primary_error, effective_error) = unsafe {
        let p = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut primary);
        let first = if p == 0 { Some(GetLastError()) } else { None };
        let t = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut effective);
        (first, if t == 0 { Some(GetLastError()) } else { None })
    };
    let mut label = [0usize; 32];
    let mut used = 0;
    // SAFETY: the aligned token buffer contains the label and SID on success. All
    // accesses happen while its storage is live. Only the integrity RID is reported.
    let rid = unsafe {
        if !primary.is_null()
            && GetTokenInformation(
                primary,
                TokenIntegrityLevel,
                label.as_mut_ptr().cast(),
                size_of_val(&label) as u32,
                &mut used,
            ) != 0
            && used as usize >= size_of::<TOKEN_MANDATORY_LABEL>()
        {
            let sid = (*label.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
            u32::from(*GetSidSubAuthorityCount(sid))
                .checked_sub(1)
                .map(|index| *GetSidSubAuthority(sid, index))
        } else {
            None
        }
    };
    for h in [primary, effective] {
        if !h.is_null() {
            // SAFETY: each nonnull handle was acquired above and is closed exactly once.
            unsafe { CloseHandle(h) };
        }
    }
    format!(
        "primary open error={primary_error:?}, primary RID={rid:?}, caller token error={effective_error:?}"
    )
}

/// DLLs that Windows takes from System32 whoever asks: KnownDLLs of Windows Server 2022 and 2025
/// alike, and ntdll.dll, which the kernel maps before any search.
const FROM_THE_SYSTEM: [&str; 12] = [
    "advapi32.dll",
    "bcryptprimitives.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "msvcrt.dll",
    "ntdll.dll",
    "psapi.dll",
    "rpcrt4.dll",
    "sechost.dll",
    "ucrtbase.dll",
    "user32.dll",
    "ws2_32.dll",
];

/// The toolchain's own imports, with the calls taken from each, which a test program links and this
/// crate does not: MSVC's C runtime as DLLs, which a program that ships links statically; and on
/// GNU the standard library's home folder call, kept by a link without whole-program optimization
/// (`lto = true` drops it).
#[cfg(target_env = "msvc")]
const TOOLCHAIN: &[(&str, &[&str])] = &[("vcruntime140.dll", &[]), ("vcruntime140_1.dll", &[])];
#[cfg(not(target_env = "msvc"))]
const TOOLCHAIN: &[(&str, &[&str])] = &[("userenv.dll", &["GetUserProfileDirectoryW"])];

/// The program that starts workers imports, directly or delay-loaded, only DLLs that Windows takes
/// from System32, and API sets, but for the toolchain's own: a DLL of any other name beside the
/// program would load in its place, before any protection. It starts workers, so it has their
/// calls; from a toolchain DLL that names calls, only those calls may be imported.
pub(super) fn imports_come_from_the_system() {
    let program = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let elsewhere: Vec<(String, Vec<String>)> = imported_dlls(&program)
        .into_iter()
        .map(|(name, calls)| (name.to_ascii_lowercase(), calls))
        .filter(|(name, calls)| {
            let toolchain = TOOLCHAIN.iter().any(|&(dll, only)| {
                dll == name && (only.is_empty() || calls.iter().all(|call| only.contains(&&**call)))
            });
            !(name.starts_with("api-ms-") || name.starts_with("ext-ms-"))
                && !FROM_THE_SYSTEM.contains(&name.as_str())
                && !toolchain
        })
        .collect();
    assert!(
        elsewhere.is_empty(),
        "imports that Windows may look for beside the program: {elsewhere:?}"
    );
}

/// The little-endian number of `width` bytes at `at`.
fn number(bytes: &[u8], at: usize, width: usize) -> usize {
    bytes[at..at + width]
        .iter()
        .rev()
        .fold(0, |sum, &byte| (sum << 8) | usize::from(byte))
}

/// The DLLs a PE file imports, each with the names of its calls (`#` and a number for one taken by
/// ordinal): its import and delay-load directories, in file order.
fn imported_dlls(bytes: &[u8]) -> Vec<(String, Vec<String>)> {
    assert_eq!(&bytes[..2], b"MZ", "not a PE file");
    let pe = number(bytes, 0x3c, 4);
    assert_eq!(&bytes[pe..pe + 4], b"PE\0\0", "no PE header");
    let optional = pe + 24;
    let wide = number(bytes, optional, 2) == 0x20b;
    // PE32+ keeps its data directories 16 bytes later than PE32, and its thunks are 8 bytes wide.
    let directories = optional + if wide { 112 } else { 96 };
    let thunk = if wide { 8 } else { 4 };
    let first = optional + number(bytes, pe + 20, 2);
    // Each section: its virtual address, its size there and where its bytes start in the file.
    let sections: Vec<(usize, usize, usize)> = (0..number(bytes, pe + 6, 2))
        .map(|index| first + index * 40)
        .map(|at| {
            let size = number(bytes, at + 8, 4).max(number(bytes, at + 16, 4));
            (number(bytes, at + 12, 4), size, number(bytes, at + 20, 4))
        })
        .collect();
    let offset = |rva: usize| {
        let (address, _, raw) = sections
            .iter()
            .find(|&&(address, size, _)| (address..address + size).contains(&rva))
            .unwrap();
        rva - address + raw
    };
    // The text that ends with a NUL at `rva`.
    let text = |rva: usize| {
        let start = offset(rva);
        let end = start + bytes[start..].iter().position(|&byte| byte == 0).unwrap();
        String::from_utf8_lossy(&bytes[start..end]).into_owned()
    };
    let mut names = Vec::new();
    // The import directory (1), of 20-byte entries with the name at 12 and the table of calls at 0
    // (or at 16 where 0 holds nothing), and the delay-load directory (13), of 32-byte entries with
    // the name at 4 and the table at 16; each list ends with a zero name.
    for (index, size, name_at, table_at) in [(1, 20, 12, [0, 16]), (13, 32, 4, [16, 16])] {
        let rva = number(bytes, directories + index * 8, 4);
        if rva == 0 {
            continue;
        }
        let mut at = offset(rva);
        loop {
            let name = number(bytes, at + name_at, 4);
            if name == 0 {
                break;
            }
            let table = table_at
                .iter()
                .map(|&field| number(bytes, at + field, 4))
                .find(|&table| table != 0)
                .unwrap_or(0);
            let mut calls = Vec::new();
            let mut entry = if table == 0 {
                None
            } else {
                Some(offset(table))
            };
            while let Some(place) = entry {
                let value = number(bytes, place, thunk);
                if value == 0 {
                    break;
                }
                // The top bit marks an ordinal; else the value addresses a hint and the name.
                if value >> (thunk * 8 - 1) == 1 {
                    calls.push(format!("#{}", value & 0xffff));
                } else {
                    calls.push(text(value + 2));
                }
                entry = Some(place + thunk);
            }
            names.push((text(name), calls));
            at += size;
        }
    }
    names
}

/// Makes the AppContainer profile of this program and deletes it again: proof that no profile of
/// its name was there before this run, so that the one its starts make next is this run's to
/// delete. Where one was there, an error, and that profile is left as it is.
pub(super) fn no_profile_before() -> std::io::Result<()> {
    use windows_sys::Win32::Security::{FreeSid, PSID};
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows_sys::core::{HRESULT, PCWSTR, w};
    type Create = unsafe extern "system" fn(
        PCWSTR,
        PCWSTR,
        PCWSTR,
        *const core::ffi::c_void,
        u32,
        *mut PSID,
    ) -> HRESULT;
    /// HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS), the answer for a profile already there.
    const PROFILE_EXISTS: HRESULT = 0x8007_00B7_u32.cast_signed();
    let name: Vec<u16> = own_container_name()?.encode_utf16().chain([0]).collect();
    // SAFETY: the name ends with a NUL; userenv.dll comes from System32 only and stays loaded.
    let module = unsafe {
        LoadLibraryExW(
            w!("userenv.dll"),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the name ends with a NUL; the address is the call of that name.
    let create = unsafe { GetProcAddress(module, c"CreateAppContainerProfile".as_ptr().cast()) }
        .ok_or_else(std::io::Error::last_os_error)?;
    let mut sid: PSID = ptr::null_mut();
    // SAFETY: CreateAppContainerProfile takes three NUL-terminated names, no capabilities, and
    // writes the profile's SID, freed below, as userenv.h declares it.
    let made = unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, Create>(create)(
            name.as_ptr(),
            name.as_ptr(),
            name.as_ptr(),
            ptr::null(),
            0,
            &mut sid,
        )
    };
    if !sid.is_null() {
        // SAFETY: the SID the call above allocated, freed once.
        unsafe { FreeSid(sid) };
    }
    match made {
        0.. => delete_own_profile(),
        PROFILE_EXISTS => Err(std::io::Error::other(
            "a profile of this program's name was there before this run; it is left as it is",
        )),
        error => Err(std::io::Error::other(format!(
            "no profile was made: {error:#010x}"
        ))),
    }
}

/// Deletes the AppContainer profile of this program, which its first worker made: a check that
/// starts workers from a copy of the test program leaves no profile of the copy behind. The name
/// is the one the crate gives it, from the program's path.
pub(super) fn delete_own_profile() -> std::io::Result<()> {
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows_sys::core::{HRESULT, PCWSTR, w};
    type Delete = unsafe extern "system" fn(PCWSTR) -> HRESULT;
    let name: Vec<u16> = own_container_name()?.encode_utf16().chain([0]).collect();
    // SAFETY: the name ends with a NUL; userenv.dll comes from System32 only and stays loaded.
    let module = unsafe {
        LoadLibraryExW(
            w!("userenv.dll"),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the name ends with a NUL; the address is the call of that name.
    let delete = unsafe { GetProcAddress(module, c"DeleteAppContainerProfile".as_ptr().cast()) }
        .ok_or_else(std::io::Error::last_os_error)?;
    // SAFETY: DeleteAppContainerProfile takes the profile's NUL-terminated name, as userenv.h
    // declares it.
    let answered = unsafe {
        std::mem::transmute::<unsafe extern "system" fn() -> isize, Delete>(delete)(name.as_ptr())
    };
    if answered < 0 {
        return Err(std::io::Error::other(format!(
            "the profile was not deleted: {answered:#010x}"
        )));
    }
    Ok(())
}

/// The name of this program's AppContainer, and of its starts' turn, as the crate gives it from
/// the program's path.
pub(super) fn own_container_name() -> std::io::Result<String> {
    use std::os::windows::ffi::OsStrExt;
    let path: Vec<u16> = std::env::current_exe()?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let digest = path.iter().fold(0xcbf2_9ce4_8422_2325_u64, |hash, &unit| {
        (hash ^ u64::from(unit)).wrapping_mul(0x0100_0000_01b3)
    });
    Ok(format!("secret-protection-core.{digest:016x}"))
}

/// The session's name of this program's turn, NUL-terminated.
fn turn_name() -> Vec<u16> {
    format!("Local\\{}", own_container_name().unwrap())
        .encode_utf16()
        .chain([0])
        .collect()
}

/// The turn of this program's starts, held by another thread until this value is dropped.
pub(super) struct HeldTurn {
    release: Option<std::sync::mpsc::Sender<()>>,
    holder: Option<std::thread::JoinHandle<()>>,
}

/// Takes the turn of this program's starts on a thread of its own, as another process would.
pub(super) fn hold_turn() -> HeldTurn {
    use windows_sys::Win32::Foundation::{WAIT_ABANDONED, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        CreateMutexW, INFINITE, ReleaseMutex, WaitForSingleObject,
    };
    let (taken, held) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let name = turn_name();
        // SAFETY: the name ends with a NUL; the handle is closed below.
        let mutex = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
        assert!(!mutex.is_null());
        // SAFETY: waits on the mutex this thread opened.
        let waited = unsafe { WaitForSingleObject(mutex, INFINITE) };
        assert!(matches!(waited, WAIT_OBJECT_0 | WAIT_ABANDONED));
        taken.send(()).unwrap();
        let _ = released.recv();
        // SAFETY: releases the mutex this thread owns, and closes its handle, once.
        unsafe {
            ReleaseMutex(mutex);
            CloseHandle(mutex);
        }
    });
    held.recv().unwrap();
    HeldTurn {
        release: Some(release),
        holder: Some(holder),
    }
}

impl Drop for HeldTurn {
    fn drop(&mut self) {
        drop(self.release.take());
        if let Some(holder) = self.holder.take() {
            let _ = holder.join();
        }
    }
}

/// An event under the name of this program's turn, so that no start can open the turn's mutex;
/// closed when dropped.
pub(super) fn turn_name_taken() -> std::os::windows::io::OwnedHandle {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::System::Threading::CreateEventW;
    let name = turn_name();
    // SAFETY: the name ends with a NUL; the call returns a new handle, which the value owns.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, name.as_ptr()) };
    assert!(!event.is_null(), "{}", std::io::Error::last_os_error());
    // SAFETY: the handle was just made and nothing else owns it.
    unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(event.cast()) }
}
