//! Metadata read from a fresh AppContainer when strict admission fails in native CI, and the DLLs
//! the program that starts workers imports.
use std::mem::size_of;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TokenIntegrityLevel,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

use crate::patience::COMING;
use crate::snapshot::threads_of;

/// How many threads the worker starts as a sign that it works on a slow request: far more than
/// Windows starts or ends in it by itself.
pub(super) const MARKS: usize = 32;

/// Waits until the worker `id`, which its parent gave up, has no thread left.
pub(super) fn gone(id: u32) {
    let start = Instant::now();
    while !threads_of(id).is_empty() {
        assert!(start.elapsed() < COMING, "the worker is still there");
        std::thread::sleep(Duration::from_millis(10));
    }
}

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

/// Runs the check of a worker's channels in a process of its own that has closed the handles it
/// inherited: a runner passes on pipes that it reads from, about which Windows answers nothing
/// meanwhile, and an inventory with one of them is not whole.
pub(super) fn without_inherited_handles(role: &str) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env(super::ROLE, role)
        .output()
        .unwrap();
    super::support::role_ended(role, output.status, &output.stderr);
}

/// What Windows tells of `handle`, for one whose kind an inventory could not tell: each answer as
/// it comes, on a thread of its own, as a question about a file in use may wait for its end.
pub(super) fn told_of(handle: i32) -> String {
    use windows_sys::Wdk::Foundation::NtQueryObject;
    use windows_sys::Win32::Storage::FileSystem::GetFileType;
    use windows_sys::Win32::System::Pipes::GetNamedPipeInfo;
    use windows_sys::Win32::System::Threading::{GetProcessId, GetProcessIdOfThread};
    /// The text NtQueryObject begins its answer with, for the type (2) and the name (1).
    fn text(handle: HANDLE, class: i32) -> String {
        let mut buffer = [0_u64; 128];
        // SAFETY: writes at most the buffer's length into it; the UNICODE_STRING it begins with
        // points at text in the same buffer.
        unsafe {
            let status = NtQueryObject(
                handle,
                class,
                buffer.as_mut_ptr().cast(),
                size_of::<[u64; 128]>() as u32,
                ptr::null_mut(),
            );
            if status < 0 {
                return format!("{status:#x}");
            }
            let bytes = buffer.as_ptr().cast::<u16>().read();
            let text = buffer.as_ptr().cast::<*const u16>().add(1).read();
            if text.is_null() {
                return "none".to_owned();
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(text, usize::from(bytes / 2)))
        }
    }
    let (answer, answers) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let handle: HANDLE = ptr::without_provenance_mut(handle.cast_unsigned() as usize);
        let _ = answer.send(format!("handle {handle:?}, type {}", text(handle, 2)));
        // SAFETY: each asks about a handle of this process and writes into this frame alone.
        unsafe {
            let ids = (GetProcessId(handle), GetProcessIdOfThread(handle));
            let _ = answer.send(format!("of process {ids:?}"));
            let mut basic = [0_u32; 14];
            let status = NtQueryObject(handle, 0, basic.as_mut_ptr().cast(), 56, ptr::null_mut());
            let _ = answer.send(format!("rights {:#x} ({status:#x})", basic[1]));
            let file = GetFileType(handle);
            let _ = answer.send(format!("file type {file}, error {}", GetLastError()));
            let mut flags = 0;
            let none = ptr::null_mut();
            let pipe = GetNamedPipeInfo(handle, &mut flags, none, none, none);
            let _ = answer.send(format!("pipe {pipe}, error {}", GetLastError()));
        }
        let _ = answer.send(format!("name {}", text(handle, 1)));
    });
    let mut told = Vec::new();
    while let Ok(next) = answers.recv_timeout(std::time::Duration::from_secs(1)) {
        told.push(next);
    }
    told.join(", ")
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
    /// The mutex of the turn.
    mutex: std::os::windows::io::OwnedHandle,
}

impl HeldTurn {
    /// What `start` answers, and whether it came to the turn meanwhile: this process opened the
    /// mutex once more, on which the start then waits. Another process that opens it, as a second
    /// run of this program does, is not counted. A start that ends before that says nothing of the
    /// turn. The [`Looks`] tell what a start that was not seen there may have done unseen.
    pub(super) fn reached_by<T>(&self, start: impl FnOnce(&Looks) -> T) -> (T, Looks) {
        self.watched(Duration::from_millis(2), start)
    }

    /// The late answer of `start`, a worker's start with `within` as its time, which was seen to
    /// wait for the turn. One during which nobody looked, as where the machine holds up the thread
    /// that looks, tells nothing of that and is made again.
    pub(super) fn waited_on_by<T: std::fmt::Debug>(
        &self,
        within: Duration,
        start: impl Fn() -> T,
    ) -> T {
        let begun = Instant::now();
        loop {
            let (late, looks) = self.reached_by(|_| start());
            if looks.came() {
                return late;
            }
            // Of its time, all but what came before the turn was spent there.
            let unseen = looks.unseen();
            assert!(
                unseen >= within / 2 && begun.elapsed() < COMING,
                "late before it came to the turn, unseen for {unseen:?} at most: {late:?}"
            );
        }
    }

    /// As [`Self::reached_by`], with a pause of `look` between two looks.
    fn watched<T>(&self, look: Duration, start: impl FnOnce(&Looks) -> T) -> (T, Looks) {
        use std::sync::mpsc::RecvTimeoutError;
        let before = own_handles_to(&self.mutex);
        let looks = Looks::default();
        let started = Instant::now();
        let answer = std::thread::scope(|scope| {
            // Dropped at the end of the start, a panic of it included.
            let (ended, ends) = std::sync::mpsc::channel::<()>();
            let looks = &looks;
            scope.spawn(move || {
                let mut last = started;
                loop {
                    let begun = Instant::now();
                    if own_handles_to(&self.mutex) > before {
                        return looks.came.store(true, Ordering::SeqCst);
                    }
                    looks.saw_nobody_since(last);
                    last = begun;
                    looks.done.fetch_add(1, Ordering::SeqCst);
                    if ends.recv_timeout(look) != Err(RecvTimeoutError::Timeout) {
                        return looks.saw_nobody_since(last);
                    }
                }
            });
            let answer = start(looks);
            drop(ended);
            answer
        });
        (answer, looks)
    }
}

/// The looks at the turn while a start runs.
#[derive(Default)]
pub(super) struct Looks {
    /// How many showed nobody.
    done: AtomicUsize,
    /// Set by the one that showed this process there, the last.
    came: AtomicBool,
    /// The longest time, in microseconds, that lay between two looks or beside them.
    unseen: AtomicU64,
}

impl Looks {
    /// Whether this process was seen at the turn.
    pub(super) fn came(&self) -> bool {
        self.came.load(Ordering::SeqCst)
    }

    /// The longest time for which it may have been there without being seen, where it was not.
    fn unseen(&self) -> Duration {
        Duration::from_micros(self.unseen.load(Ordering::SeqCst))
    }

    /// Takes in that what came after `look` began and went before now was not seen.
    fn saw_nobody_since(&self, look: Instant) {
        let since = u64::try_from(look.elapsed().as_micros()).unwrap();
        self.unseen.fetch_max(since, Ordering::SeqCst);
    }

    /// Waits for a whole look from now on.
    fn one_more(&self) {
        let start = Instant::now();
        // The next to end may have begun before.
        let enough = self.done.load(Ordering::SeqCst) + 2;
        while !self.came.load(Ordering::SeqCst) && self.done.load(Ordering::SeqCst) < enough {
            assert!(start.elapsed() < COMING, "nobody looks at the turn");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// How many handles of this process lead to what `handle` holds, asked of each of its type. One
/// that is closed meanwhile leads nowhere, and its number may then stand for a new one, of which
/// the answer is as true.
fn own_handles_to(handle: &std::os::windows::io::OwnedHandle) -> usize {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::CompareObjectHandles;
    let all = own_handles();
    let raw = handle.as_raw_handle();
    let known = all.iter().find(|entry| entry.value == raw.addr());
    let kind = known.expect("the turn's handle is not in the list").kind;
    let same = |entry: &&Entry| {
        let other = ptr::without_provenance_mut(entry.value);
        // SAFETY: compares what two handles lead to; one that is closed is told from the other.
        entry.kind == kind && unsafe { CompareObjectHandles(raw.cast(), other) } != 0
    };
    all.iter().filter(same).count()
}

/// `PROCESS_HANDLE_TABLE_ENTRY_INFO` of the Windows headers.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Entry {
    value: usize,
    handles: usize,
    pointers: usize,
    granted: u32,
    /// The number of the object's type.
    kind: u32,
    attributes: u32,
    reserved: u32,
}

/// The handles of this process, as Windows lists them.
fn own_handles() -> Vec<Entry> {
    use windows_sys::Wdk::System::Threading::{
        NtQueryInformationProcess, ProcessHandleInformation,
    };
    use windows_sys::Win32::Foundation::STATUS_INFO_LENGTH_MISMATCH;
    // The number of handles and a word reserved, which two entries hold more than, come first.
    const HEAD: usize = 2 * size_of::<usize>();
    let mut room = 1024;
    loop {
        let mut words = vec![0_usize; (HEAD + room * size_of::<Entry>()) / size_of::<usize>()];
        let bytes = u32::try_from(size_of_val(words.as_slice())).unwrap();
        // SAFETY: the call writes at most `bytes` of the words, which live for it.
        let status = unsafe {
            NtQueryInformationProcess(
                GetCurrentProcess(),
                ProcessHandleInformation,
                words.as_mut_ptr().cast(),
                bytes,
                ptr::null_mut(),
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            room *= 2;
            continue;
        }
        assert_eq!(status, 0, "the handles of this process: {status:#x}");
        let count = words[0];
        assert!(count <= room, "{count} handles");
        let entries = words[2..].as_ptr().cast::<Entry>();
        // SAFETY: the call wrote `count` entries after the two words, within the vector, which is
        // aligned for them.
        return unsafe { std::slice::from_raw_parts(entries, count) }.to_vec();
    }
}

/// Only a handle to the turn that this process opens is counted: not another process's, nor this
/// one's to another mutex, though that is of the same type and has as many handles as the turn has
/// before and while the other process holds one too. Each is held open for a whole look.
pub(super) fn only_this_process_comes_to_the_turn() {
    use std::io::Read;
    let held = hold_turn();
    let [two, three] = [2, 3].map(|handles| {
        let first = open_mutex(ptr::null());
        let more = (1..handles).map(|_| first.try_clone().unwrap());
        more.chain([first.try_clone().unwrap()]).collect::<Vec<_>>()
    });
    let ((), looks) = held.reached_by(|looks| {
        let mut run = std::process::Command::new(std::env::current_exe().unwrap())
            .env(super::ROLE, "turn-elsewhere")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let opened = run.stdout.as_mut().unwrap().read(&mut [0]);
        looks.one_more();
        // Closes its standard input, at which it ends.
        let run = run.wait_with_output().unwrap();
        super::support::role_ended("turn-elsewhere", run.status, &run.stderr);
        assert_eq!(opened.unwrap(), 1, "it said nothing of the turn");
    });
    assert!(!looks.came(), "another process's look at the turn counted");
    let ((), looks) = held.reached_by(|looks| {
        let _another = two[0].try_clone().unwrap();
        looks.one_more();
    });
    assert!(!looks.came(), "a handle to another mutex counted");
    let ((), looks) = held.reached_by(|looks| {
        let _turn = open_mutex(turn_name().as_ptr());
        looks.one_more();
    });
    assert!(
        looks.came(),
        "this process's own look at the turn did not count"
    );
    drop((two, three));
    // Looks that are far between may miss it, and tell for how long it may have been there.
    for look in [2, 400].map(Duration::from_millis) {
        let (open, looks) = held.watched(look, |_| {
            let turn = open_mutex(turn_name().as_ptr());
            let opened = Instant::now();
            std::thread::sleep(Duration::from_millis(50));
            let open = opened.elapsed();
            drop(turn);
            open
        });
        let unseen = looks.unseen();
        assert!(
            looks.came() || unseen >= open,
            "{look:?}: open {open:?}, unseen {unseen:?}"
        );
    }
}

/// The `turn-elsewhere` role: opens the turn's mutex, as a second run of this program does, says so
/// and holds it until its standard input ends.
pub(super) fn turn_elsewhere_role() {
    use std::io::{Read, Write};
    let _turn = open_mutex(turn_name().as_ptr());
    let mut output = std::io::stdout();
    output.write_all(b".").unwrap();
    output.flush().unwrap();
    assert_eq!(std::io::stdin().read(&mut [0]).unwrap(), 0);
}

/// The mutex of `name`, which ends with a NUL, or a new one without a name where it is null.
fn open_mutex(name: *const u16) -> std::os::windows::io::OwnedHandle {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    // SAFETY: the name is null or ends with a NUL; the handle is a new one, which the value owns.
    unsafe {
        let mutex = CreateMutexW(ptr::null(), 0, name);
        assert!(!mutex.is_null(), "{}", std::io::Error::last_os_error());
        OwnedHandle::from_raw_handle(mutex.cast())
    }
}

/// Takes the turn of this program's starts on a thread of its own, as another process would.
pub(super) fn hold_turn() -> HeldTurn {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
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
    let name = turn_name();
    // SAFETY: the name ends with a NUL; the call opens the mutex that the thread above holds.
    let mutex = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
    assert!(!mutex.is_null());
    // SAFETY: the handle was just made and nothing else owns it.
    let mutex = unsafe { OwnedHandle::from_raw_handle(mutex.cast()) };
    HeldTurn {
        release: Some(release),
        holder: Some(holder),
        mutex,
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

/// The `window-turn` role: after the entry for a program with a window, a start still waits for the
/// turn another holds, whose mutex this process made, until its deadline, and starts a worker once
/// it has it. One that is late before it comes to the turn tells nothing of that.
pub(super) fn window_turn_role() {
    use secret_protection_core::{Isolation, Options, Worker, WorkerError};
    let _isolation = Isolation::enter_for_window();
    let held = hold_turn();
    let late = |within| match Worker::start_within(Options::new(), &[], within) {
        Err(WorkerError::Start(error)) => {
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
        }
        other => panic!("{other:?}"),
    };
    let ((), looks) = held.reached_by(|_| late(Duration::ZERO));
    assert!(!looks.came(), "it came to the turn with no time left");
    let within = Duration::from_millis(1500);
    held.waited_on_by(within, || late(within));
    drop(held);
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    assert_eq!(worker.call(b"public", 100).unwrap().as_bytes(), b"cilbup");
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

/// A pipe of `name`, waiting for its client, as another program's worker pipe waits for its
/// worker. It does not block, so that [`Listener::untouched`] answers at once.
pub(super) struct Listener(std::os::windows::io::OwnedHandle);

impl Listener {
    pub(super) fn new(name: &str) -> Self {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows_sys::Win32::System::Pipes::{
            CreateNamedPipeW, PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        };
        let path: Vec<u16> = format!(r"\\.\pipe\{name}")
            .encode_utf16()
            .chain([0])
            .collect();
        // SAFETY: makes the first instance of a pipe of that name, its handle owned below.
        let pipe = unsafe {
            CreateNamedPipeW(
                path.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                ptr::null(),
            )
        };
        assert_ne!(
            pipe,
            INVALID_HANDLE_VALUE,
            "{}",
            std::io::Error::last_os_error()
        );
        // SAFETY: the handle was just made and nothing else owns it.
        let listener = Self(unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(pipe) });
        // The first call of a pipe that does not block may only make it ready; the later ones say
        // whether a client came.
        let _ = listener.untouched();
        listener
    }

    /// Whether no client opened the pipe since it was made: it still waits for one.
    pub(super) fn untouched(&self) -> bool {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::ERROR_PIPE_LISTENING;
        use windows_sys::Win32::System::Pipes::ConnectNamedPipe;
        // SAFETY: the pipe this value holds; one that does not block answers at once.
        let connected = unsafe { ConnectNamedPipe(self.0.as_raw_handle(), ptr::null_mut()) } != 0;
        // SAFETY: reads this thread's last error, which the call set.
        !connected && unsafe { GetLastError() } == ERROR_PIPE_LISTENING
    }
}
