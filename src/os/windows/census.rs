//! The census of open channels on Windows: the handles through which the process could still
//! reach a file, a pipe, a socket, a device, shared memory or another process, and its views of
//! shared memory it can write.
#![allow(
    unsafe_code,
    reason = "NtQueryInformationProcess, NtQueryObject, GetFileType, VirtualQuery and the other \
              calls are foreign functions"
)]

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::Duration;

use windows_sys::Wdk::Foundation::NtQueryObject;
use windows_sys::Wdk::System::Threading::NtQueryInformationProcess;
use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, ERROR_ACCESS_DENIED, GetHandleInformation, GetLastError, HANDLE,
    HANDLE_FLAG_INHERIT, NO_ERROR, STATUS_INFO_LENGTH_MISMATCH,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_STANDARD_INFO, FILE_TYPE_CHAR, FILE_TYPE_DISK, FILE_TYPE_PIPE, FileStandardInfo,
    GetFileInformationByHandleEx, GetFileType,
};
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Memory::{
    MEM_IMAGE, MEM_MAPPED, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, PAGE_READWRITE,
    VirtualQuery,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeInfo;
use windows_sys::Win32::System::ProcessStatus::K32GetMappedFileNameW;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessId, GetProcessIdOfThread,
};

use crate::channels::numbers_of;
use crate::{Channel, ChannelKind, InheritedError, Keep, OpenChannels, SharedMapping};

/// PROCESSINFOCLASS's ProcessHandleInformation (Windows 8 and later).
const PROCESS_HANDLE_INFORMATION: i32 = 51;
/// OBJECT_INFORMATION_CLASS's ObjectNameInformation and ObjectTypeInformation.
const OBJECT_NAME_INFORMATION: i32 = 1;
const OBJECT_TYPE_INFORMATION: i32 = 2;
/// How long the files' kinds may take: a query of a file opened for synchronous calls waits while
/// another thread waits on it, such as on a pipe or a console read.
const FILE_QUERIES: Duration = Duration::from_secs(2);
/// How long one file's kind may take before the next thread takes the rest.
const FILE_STEP: Duration = Duration::from_millis(200);
/// How many threads of the process may ask about files at once. A thread left waiting on a handle
/// counts until its call returns: censuses taken again and again while handles wait leave no more
/// threads than this, and find the kinds unknown once all are taken.
const ASKERS: usize = 16;
/// What each of the [`ASKERS`] asks about: 0 where no thread holds it, [`BETWEEN`] where one holds
/// it and asks about no file now, otherwise the handle it asks about. A thread left waiting on a
/// handle keeps it there until its call returns, so that no other thread waits on it too.
static ASKED: [AtomicUsize; ASKERS] = [const { AtomicUsize::new(0) }; ASKERS];
/// No handle of the table has this value, which stands for INVALID_HANDLE_VALUE.
const BETWEEN: usize = usize::MAX;
/// Held from a thread's look at [`ASKED`] to its claim of a handle there.
static CLAIMING: Mutex<()> = Mutex::new(());

/// One of the [`ASKERS`], held by the thread that asks and given back as it ends.
struct Asker(usize);

impl Asker {
    fn take() -> Option<Self> {
        ASKED
            .iter()
            .position(|place| {
                place
                    .compare_exchange(0, BETWEEN, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            })
            .map(Self)
    }

    /// The kind of the file handle `handle`; `Unknown` without asking where another thread asks
    /// about it now, as one left waiting on it does; `None` once the census has `retired` this
    /// thread's work. The look and the claim are one step, so that two threads never both wait on
    /// one handle, nor a thread left behind on a handle its census gave to the next.
    fn kind_of(&self, handle: usize, retired: &AtomicBool) -> Option<ChannelKind> {
        {
            let _turn = CLAIMING.lock().unwrap_or_else(PoisonError::into_inner);
            if retired.load(Ordering::SeqCst) {
                return None;
            }
            if ASKED
                .iter()
                .any(|place| place.load(Ordering::SeqCst) == handle)
            {
                return Some(ChannelKind::Unknown);
            }
            ASKED[self.0].store(handle, Ordering::SeqCst);
        }
        let kind = file_kind(ptr::without_provenance_mut(handle));
        ASKED[self.0].store(BETWEEN, Ordering::SeqCst);
        Some(kind)
    }
}

/// A census thread's work taken from it as its census goes on without it or ends, under the
/// claim's lock, so that the thread claims no handle after that.
struct Retire(Arc<AtomicBool>);

impl Drop for Retire {
    fn drop(&mut self) {
        let _turn = CLAIMING.lock().unwrap_or_else(PoisonError::into_inner);
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Drop for Asker {
    fn drop(&mut self) {
        ASKED[self.0].store(0, Ordering::SeqCst);
    }
}
/// The ends of the pipes to this process's workers. A call to a worker waits on one, and Windows
/// answers no question about a pipe while a read of it waits: a census takes them for what they are.
static WORKER_PIPES: Mutex<Vec<usize>> = Mutex::new(Vec::new());

fn worker_pipes() -> MutexGuard<'static, Vec<usize>> {
    WORKER_PIPES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The handles of this process's workers, which hold the rights to wait for one and to end it, and
/// not the one to ask whose they are: a census takes them for another process's.
static WORKER_PROCESSES: Mutex<Vec<usize>> = Mutex::new(Vec::new());

fn worker_processes() -> MutexGuard<'static, Vec<usize>> {
    WORKER_PROCESSES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// The handle of a worker's process, which a census knows while it is open.
pub(super) struct ProcessHandle(OwnedHandle);

impl ProcessHandle {
    pub(super) fn new(process: OwnedHandle) -> Self {
        worker_processes().push(process.as_raw_handle().addr());
        Self(process)
    }
}

impl std::ops::Deref for ProcessHandle {
    type Target = OwnedHandle;

    fn deref(&self) -> &OwnedHandle {
        &self.0
    }
}

impl Drop for ProcessHandle {
    /// As [`WorkerPipe`]'s.
    fn drop(&mut self) {
        let own = self.0.as_raw_handle().addr();
        worker_processes().retain(|&process| process != own);
    }
}

/// One end of the pipe to a worker, which a census knows while it is open.
pub(super) struct WorkerPipe(File);

impl WorkerPipe {
    pub(super) fn new(pipe: OwnedHandle) -> Self {
        worker_pipes().push(pipe.as_raw_handle().addr());
        Self(File::from(pipe))
    }

    /// The handle's value.
    pub(super) fn number(&self) -> usize {
        self.0.as_raw_handle().addr()
    }
}

impl Drop for WorkerPipe {
    /// Forgotten before it is closed, so that no other handle that gets its value is taken for it.
    fn drop(&mut self) {
        let own = self.number();
        worker_pipes().retain(|&pipe| pipe != own);
    }
}

impl Read for WorkerPipe {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.read(buffer)
    }
}

impl Write for WorkerPipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// The access rights that write: FILE_WRITE_DATA, FILE_APPEND_DATA, GENERIC_ALL and
/// GENERIC_WRITE for a file; SECTION_MAP_WRITE for shared memory; KEY_SET_VALUE and
/// KEY_CREATE_SUB_KEY for a registry key; PROCESS_VM_WRITE, PROCESS_CREATE_THREAD and
/// PROCESS_DUP_HANDLE for a process; THREAD_SET_CONTEXT for a thread.
/// For a file also FILE_WRITE_EA, FILE_WRITE_ATTRIBUTES and DELETE, which change it without its
/// data, and for a folder FILE_DELETE_CHILD, which removes what it holds. For every kind
/// WRITE_DAC, WRITE_OWNER and ACCESS_SYSTEM_SECURITY, which change its access list, owner or
/// audit list; for shared memory SECTION_EXTEND_SIZE and DELETE; for a key KEY_CREATE_LINK
/// and DELETE; for a process PROCESS_CREATE_PROCESS, which starts one in its name,
/// PROCESS_VM_OPERATION, which maps a section into it, and PROCESS_SET_INFORMATION; for a thread
/// THREAD_SET_INFORMATION and THREAD_SET_LIMITED_INFORMATION, which set text others read, as its
/// description, and THREAD_SET_THREAD_TOKEN.
const FILE_WRITES: u32 = 0x2
    | 0x4
    | 0x10
    | 0x40
    | 0x100
    | 0x1_0000
    | 0x4_0000
    | 0x8_0000
    | 0x100_0000
    | 0x1000_0000
    | 0x4000_0000;
/// A pipe's: all but FILE_WRITE_ATTRIBUTES, which a pipe's reading end carries and which
/// changes only how the handle waits.
const PIPE_WRITES: u32 = FILE_WRITES & !0x100;
/// WRITE_DAC, WRITE_OWNER and ACCESS_SYSTEM_SECURITY, which change any object's access list,
/// owner or audit list.
const SECURITY_WRITES: u32 = 0x4_0000 | 0x8_0000 | 0x100_0000;
const SECTION_WRITES: u32 = 0x2 | 0x10 | 0x1_0000 | 0x1000_0000 | 0x4000_0000 | SECURITY_WRITES;
const KEY_WRITES: u32 = 0x2 | 0x4 | 0x20 | 0x1_0000 | 0x1000_0000 | 0x4000_0000 | SECURITY_WRITES;
const PROCESS_WRITES: u32 = 0x2 | 0x8 | 0x20 | 0x40 | 0x80 | 0x200 | 0x1000_0000 | SECURITY_WRITES;
const THREAD_WRITES: u32 = 0x10 | 0x20 | 0x80 | 0x400 | 0x1000_0000 | SECURITY_WRITES;

/// PROCESS_HANDLE_TABLE_ENTRY_INFO of the Windows headers.
#[repr(C)]
#[derive(Clone, Copy)]
struct Entry {
    handle: HANDLE,
    handle_count: usize,
    pointer_count: usize,
    granted_access: u32,
    object_type_index: u32,
    handle_attributes: u32,
    reserved: u32,
}

/// The process's handles with their type index and rights; `None` where Windows cannot list them.
fn handles() -> Option<Vec<Entry>> {
    let mut buffer: Vec<u64> = vec![0; 4096];
    for _ in 0..8 {
        let bytes = u32::try_from(buffer.len() * 8).ok()?;
        let mut needed = 0_u32;
        // SAFETY: the call writes at most `bytes` into the buffer, which lives for it, and the
        // length it needed.
        let status = unsafe {
            NtQueryInformationProcess(
                GetCurrentProcess(),
                PROCESS_HANDLE_INFORMATION,
                buffer.as_mut_ptr().cast(),
                bytes,
                &raw mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            buffer.resize(usize::try_from(needed).ok()? / 8 + 1024, 0);
            continue;
        }
        if status < 0 {
            return None;
        }
        // The snapshot: the number of handles and a word reserved, then the entries.
        let count = usize::try_from(buffer[0]).ok()?;
        let entries = buffer.as_ptr().wrapping_add(2).cast::<Entry>();
        let room = (buffer.len() - 2) * 8 / size_of::<Entry>();
        if count > room {
            return None;
        }
        // SAFETY: the call wrote `count` entries after the two words, within the buffer.
        return Some(unsafe { std::slice::from_raw_parts(entries, count) }.to_vec());
    }
    None
}

/// UNICODE_STRING of the Windows headers.
#[repr(C)]
struct UnicodeString {
    /// In bytes.
    length: u16,
    room: u16,
    text: *const u16,
}

/// The names of the types of objects, by the numbers that the list of handles gives them.
#[derive(Default)]
struct Types(HashMap<u32, String>);

impl Types {
    /// The name of the type numbered `index`, as a handle of it answers with `asked`, or where it
    /// no longer does, closed since the list was made, as another handle of that number answered.
    /// `None` where none did, and where two answers differ: a handle closed meanwhile whose value
    /// went to an object of another type is not what the list says, and its answer, taken for all
    /// of its number, would pass over every file as an event, say.
    fn name(&mut self, index: u32, asked: Option<String>) -> Option<String> {
        let Some(asked) = asked else {
            return self.0.get(&index).cloned();
        };
        let known = self.0.entry(index).or_insert_with(|| asked.clone());
        (*known == asked).then_some(asked)
    }
}

/// The name of the type of the object behind `handle`, such as "File" or "Section".
fn type_name(handle: HANDLE) -> Option<String> {
    object_text(handle, OBJECT_TYPE_INFORMATION)
}

/// The text that NtQueryObject gives of `handle` in `class`: OBJECT_NAME_INFORMATION and
/// OBJECT_TYPE_INFORMATION both begin with it.
fn object_text(handle: HANDLE, class: i32) -> Option<String> {
    let mut buffer = [0_u64; 128];
    let mut needed = 0_u32;
    // SAFETY: the call writes at most the buffer's length into it, which lives for the call.
    let status = unsafe {
        NtQueryObject(
            handle,
            class,
            buffer.as_mut_ptr().cast(),
            size_of::<[u64; 128]>() as u32,
            &raw mut needed,
        )
    };
    if status < 0 {
        return None;
    }
    // The struct begins with the text, which lies in the same buffer.
    // SAFETY: the call wrote the struct at the buffer's start, aligned for it.
    let name = unsafe { &*buffer.as_ptr().cast::<UnicodeString>() };
    let length = usize::from(name.length / 2);
    let start = buffer.as_ptr().addr();
    let end = start + size_of::<[u64; 128]>();
    let at = name.text.addr();
    let inside = at >= start && at + length * 2 <= end;
    // SAFETY: the text lies inside the buffer, as just checked, written by the call.
    inside
        .then(|| String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(name.text, length) }))
}

/// What a file handle is, by calls that may wait on a file opened for synchronous calls.
fn file_kind(handle: HANDLE) -> ChannelKind {
    // SAFETY: each call asks about a handle of this process and writes only into locals.
    unsafe {
        match GetFileType(handle) {
            FILE_TYPE_DISK => {
                // The standard information needs no right: a folder opened only to pass through,
                // as the current folder is, tells it too.
                let mut information: FILE_STANDARD_INFO = std::mem::zeroed();
                let read = GetFileInformationByHandleEx(
                    handle,
                    FileStandardInfo,
                    (&raw mut information).cast(),
                    size_of::<FILE_STANDARD_INFO>() as u32,
                ) != 0;
                match (read, information.Directory != 0) {
                    (false, _) => ChannelKind::Unknown,
                    (true, false) => ChannelKind::File,
                    (true, true) => ChannelKind::Directory,
                }
            }
            FILE_TYPE_PIPE => {
                let mut flags = 0;
                let pipe = GetNamedPipeInfo(
                    handle,
                    &raw mut flags,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                ) != 0;
                // A socket is a pipe to GetFileType; the driver that holds it tells it. So is the
                // folder of named pipes itself, which Windows opens for anonymous pipes and keeps.
                if pipe {
                    ChannelKind::Pipe
                } else {
                    match object_text(handle, OBJECT_NAME_INFORMATION).as_deref() {
                        Some(name) if name.starts_with(r"\Device\Afd") => ChannelKind::Socket,
                        Some(r"\Device\NamedPipe" | r"\Device\NamedPipe\") => {
                            ChannelKind::Directory
                        }
                        _ => ChannelKind::Unknown,
                    }
                }
            }
            FILE_TYPE_CHAR => {
                let mut mode = 0;
                if GetConsoleMode(handle, &raw mut mode) == 0 {
                    ChannelKind::Device
                } else {
                    ChannelKind::Terminal
                }
            }
            // FILE_TYPE_UNKNOWN is a failure only where the last error says so; a device of a
            // type Windows does not know is something else.
            _ if GetLastError() != NO_ERROR => ChannelKind::Unknown,
            _ => ChannelKind::Other,
        }
    }
}

/// The kinds of the file handles `files`. A thread asks about them in turn; one that waits on a
/// handle longer than [`FILE_STEP`] is left there, that handle's kind unknown and the census
/// incomplete, and a new thread takes the handles after it, all within [`FILE_QUERIES`]: a file
/// opened for synchronous calls, such as a pipe inherited from a parent that reads it, waits
/// while another reads it. The handle is listed all the same, with its rights. A thread left
/// behind ends once its calls about that file return, its census having gone on without it; a
/// later census tells that file unknown at once and asks nothing more about it, though the thread
/// that asks about its files comes past it; while [`ASKERS`] threads are out no other starts, and
/// the kinds not yet told stay unknown.
fn file_kinds(files: &[usize]) -> (HashMap<usize, ChannelKind>, bool) {
    let deadline = std::time::Instant::now() + FILE_QUERIES;
    let mut kinds = HashMap::new();
    let mut complete = true;
    let mut next = 0;
    while next < files.len() {
        let Some(asker) = Asker::take() else {
            return (kinds, false);
        };
        let retired = Arc::new(AtomicBool::new(false));
        let _retire = Retire(Arc::clone(&retired));
        let batch = files[next..].to_vec();
        let (sender, receiver) = mpsc::channel();
        // A thread that does not start drops its closure, and the asker with it.
        let started = std::thread::Builder::new()
            .name("channel-census".to_owned())
            .spawn(move || {
                for handle in batch {
                    let Some(kind) = asker.kind_of(handle, &retired) else {
                        return;
                    };
                    if sender.send((handle, kind)).is_err() {
                        return;
                    }
                }
            });
        if started.is_err() {
            return (kinds, false);
        }
        loop {
            let now = std::time::Instant::now();
            let left = deadline.saturating_duration_since(now).min(FILE_STEP);
            match receiver.recv_timeout(left) {
                Ok((handle, kind)) => {
                    kinds.insert(handle, kind);
                    next += 1;
                    if next == files.len() {
                        return (kinds, complete);
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) if std::time::Instant::now() < deadline => {
                    // The handle at `next` waits: it stays unknown, the census incomplete,
                    // and the rest go on.
                    complete = false;
                    next += 1;
                    break;
                }
                Err(_) => return (kinds, false),
            }
        }
    }
    (kinds, complete)
}

/// Whether a file handle of `kind` with `access` writes: by any right that changes it, its data,
/// attributes, extended attributes, access list, owner or name, but a pipe's right to change
/// its attributes.
fn writes(kind: ChannelKind, access: u32) -> bool {
    let rights = if kind == ChannelKind::Pipe {
        PIPE_WRITES
    } else {
        FILE_WRITES
    };
    access & rights != 0
}

/// The standard handles, which come as descriptors 0, 1 and 2, as on Unix.
fn standard_numbers() -> [(usize, i32); 3] {
    [
        (STD_INPUT_HANDLE, 0),
        (STD_OUTPUT_HANDLE, 1),
        (STD_ERROR_HANDLE, 2),
    ]
    .map(|(which, number)| {
        // SAFETY: asks for a standard handle of this process.
        (unsafe { GetStdHandle(which) }.addr(), number)
    })
}

/// Whether a copy of `section`, a handle that only reads shared memory, may be made that writes to
/// it or changes its access list or owner: Windows gives a copy more rights than its original
/// where the object's access list allows them. Shared memory that no copy writes carries nothing
/// out, such as the desktop's theme, which Windows opens as user32.dll is loaded. An answer other
/// than a refusal counts as a copy.
fn a_copy_writes(section: HANDLE) -> bool {
    // SECTION_MAP_WRITE, SECTION_EXTEND_SIZE, DELETE, WRITE_DAC and WRITE_OWNER, each asked for
    // alone, as one refused would refuse them all.
    [0x2, 0x10, 0x1_0000, 0x4_0000, 0x8_0000]
        .into_iter()
        .any(|right| {
            let mut copy = ptr::null_mut();
            // SAFETY: the pseudo handle of this process needs no closing; the copy, inherited by
            // no child, is closed at once.
            unsafe {
                let own = GetCurrentProcess();
                if DuplicateHandle(own, section, own, &raw mut copy, right, 0, 0) == 0 {
                    return GetLastError() != ERROR_ACCESS_DENIED;
                }
                CloseHandle(copy);
            }
            true
        })
}

pub(crate) fn open_channels() -> io::Result<OpenChannels> {
    // First what nearly every Rust program does sooner or later and Windows opens something for
    // good at, so that it is in the first inventory and not new in the second: a map asks for
    // random bits, and the text of a system error (2, a file not found) opens the file with
    // Windows' messages.
    let mut types = Types::default();
    drop(io::Error::from_raw_os_error(2).to_string());
    let Some(entries) = handles() else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows did not list the process's handles",
        ));
    };
    let own_pipes = worker_pipes().clone();
    let own_workers = worker_processes().clone();
    // SAFETY: takes nothing and answers.
    let own = unsafe { GetCurrentProcessId() };
    let mut found = Vec::new();
    let mut files = Vec::new();
    let mut file_rights: HashMap<usize, u32> = HashMap::new();
    let mut complete = true;
    for entry in entries {
        let name = types.name(entry.object_type_index, type_name(entry.handle));
        let access = entry.granted_access;
        let handle = entry.handle.addr();
        let listed = match name.as_deref() {
            Some("File") if own_pipes.contains(&handle) => {
                Some((ChannelKind::Pipe, writes(ChannelKind::Pipe, access)))
            }
            Some("File") => {
                files.push(handle);
                file_rights.insert(handle, access);
                Some((ChannelKind::Unknown, access & FILE_WRITES != 0))
            }
            Some("Section") => {
                let writes = access & SECTION_WRITES != 0;
                (writes || a_copy_writes(entry.handle)).then_some((ChannelKind::Other, writes))
            }
            Some("Key") if access & KEY_WRITES != 0 => Some((ChannelKind::Other, true)),
            Some("Process") if own_workers.contains(&handle) => {
                Some((ChannelKind::Other, access & PROCESS_WRITES != 0))
            }
            // SAFETY: asks which process the handle is of; 0 where it may not be asked.
            Some("Process") => match unsafe { GetProcessId(entry.handle) } {
                id if id == own => None,
                0 => Some((ChannelKind::Unknown, access & PROCESS_WRITES != 0)),
                _ => Some((ChannelKind::Other, access & PROCESS_WRITES != 0)),
            },
            // SAFETY: as above, for a thread.
            Some("Thread") => match unsafe { GetProcessIdOfThread(entry.handle) } {
                id if id == own => None,
                0 => Some((ChannelKind::Unknown, access & THREAD_WRITES != 0)),
                _ => Some((ChannelKind::Other, access & THREAD_WRITES != 0)),
            },
            Some(_) => None,
            None => {
                complete = false;
                Some((ChannelKind::Unknown, true))
            }
        };
        if let Some((kind, writable)) = listed {
            found.push((handle, kind, writable));
        }
    }
    let (kinds, all_asked) = file_kinds(&files);
    complete &= all_asked;
    let standard = standard_numbers();
    let mut channels: Vec<Channel> = found
        .into_iter()
        .flat_map(|(handle, kind, writable)| {
            let kind = kinds.get(&handle).copied().unwrap_or(kind);
            let writable = match file_rights.get(&handle) {
                Some(&access) => writes(kind, access),
                None => writable,
            };
            numbers_of(handle, &standard)
                .into_iter()
                .map(move |descriptor| Channel {
                    descriptor,
                    kind,
                    writable: Some(writable),
                })
        })
        .collect();
    channels.sort_by_key(|channel| channel.descriptor);
    // A handle whose kind or process could not be told leaves the census incomplete.
    complete &= channels
        .iter()
        .all(|channel| channel.kind != ChannelKind::Unknown);
    Ok(OpenChannels {
        channels,
        shared_mappings: shared_mappings(),
        complete,
    })
}

/// Whether the process inherited `handle`: Windows keeps the flag that let it pass, and the
/// handles a process opens for itself, its loader's and its libraries' among them, lack it.
fn inherited(handle: HANDLE) -> Option<bool> {
    let mut flags = 0;
    // SAFETY: asks about a handle of this process, writing one word.
    (unsafe { GetHandleInformation(handle, &raw mut flags) } != 0)
        .then_some(flags & HANDLE_FLAG_INHERIT != 0)
}

/// Closes the handles the process inherited, but the standard ones and those `keep` keeps, then
/// reads the table back; answers the kept ones, sorted by value.
///
/// # Safety
///
/// As for [`crate::close_inherited`]: nothing in the process owns an inherited handle but the
/// standard ones.
pub(crate) unsafe fn close_inherited(keep: Keep) -> Result<Vec<i32>, InheritedError> {
    let standard: Vec<usize> = standard_numbers().iter().map(|(value, _)| *value).collect();
    let Some(entries) = handles() else {
        return Err(InheritedError::NoTable);
    };
    let mut types = Types::default();
    let mut kept = Vec::new();
    let mut maybe_pipes = Vec::new();
    let mut unknown = Vec::new();
    for entry in &entries {
        let value = entry.handle.addr();
        if standard.contains(&value) {
            continue;
        }
        let number = i32::try_from(value).unwrap_or(i32::MAX);
        match inherited(entry.handle) {
            Some(false) => continue,
            None => {
                unknown.push(number);
                continue;
            }
            Some(true) => {}
        }
        let name = types.name(entry.object_type_index, type_name(entry.handle));
        // A file open with no right to write stays where only those are closed; one with a
        // right to change it but not its data stays only where Windows tells it is a pipe.
        let access = entry.granted_access;
        let file = name.as_deref() == Some("File");
        if keep == Keep::ReadOnly && file && access & FILE_WRITES == 0 {
            kept.push(number);
        } else if keep == Keep::ReadOnly && file && access & PIPE_WRITES == 0 {
            maybe_pipes.push((entry.handle, number));
        } else {
            // SAFETY: closes a handle the process inherited, which the caller vouches nothing
            // owns.
            unsafe { CloseHandle(entry.handle) };
        }
    }
    let values: Vec<usize> = maybe_pipes
        .iter()
        .map(|(handle, _)| handle.addr())
        .collect();
    let (kinds, _) = file_kinds(&values);
    for (handle, number) in maybe_pipes {
        if kinds.get(&handle.addr()) == Some(&ChannelKind::Pipe) {
            kept.push(number);
        } else {
            // SAFETY: as above; a kind not told in time closes it.
            unsafe { CloseHandle(handle) };
        }
    }
    let Some(after) = handles() else {
        return Err(InheritedError::NoTable);
    };
    let mut still: Vec<i32> = after
        .iter()
        .filter(|entry| !standard.contains(&entry.handle.addr()))
        .filter(|entry| inherited(entry.handle) == Some(true))
        .map(|entry| i32::try_from(entry.handle.addr()).unwrap_or(i32::MAX))
        .filter(|number| !kept.contains(number))
        .collect();
    still.sort_unstable();
    if !still.is_empty() {
        return Err(InheritedError::StillOpen(still));
    }
    if !unknown.is_empty() {
        unknown.sort_unstable();
        return Err(InheritedError::Unreadable(unknown));
    }
    kept.sort_unstable();
    Ok(kept)
}

/// The views of shared memory the process can write: mapped, read-write, and the sections of
/// loaded images marked shared and writable, which every process that maps the image writes
/// alike; an image whose section table cannot be read counts as shared throughout.
fn shared_mappings() -> Vec<SharedMapping> {
    let mut mappings = Vec::new();
    // The shared, writable sections of each image, by its base; `None` where unread.
    let mut images: HashMap<usize, Option<Vec<(usize, usize)>>> = HashMap::new();
    let mut address = 0_usize;
    loop {
        // SAFETY: an all-zero MEMORY_BASIC_INFORMATION is valid; the call fills it.
        let mut region: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: asks about the address space of this process, writing into `region`.
        let written = unsafe {
            VirtualQuery(
                ptr::without_provenance(address),
                &raw mut region,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if written == 0 {
            return mappings;
        }
        // PAGE_GUARD, PAGE_NOCACHE and PAGE_WRITECOMBINE are set aside: the low byte is the
        // access. A copy on write never reaches the shared memory.
        let writes =
            |protection: u32| matches!(protection & 0xff, PAGE_READWRITE | PAGE_EXECUTE_READWRITE);
        let writable = writes(region.Protect) || writes(region.AllocationProtect);
        // An image's own sections are copied on write, but for those marked shared.
        let shared_image = region.Type == MEM_IMAGE && {
            let base = region.AllocationBase.addr();
            let sections = images.entry(base).or_insert_with(|| shared_sections(base));
            sections.as_ref().is_none_or(|sections| {
                overlaps(sections, region.BaseAddress.addr(), region.RegionSize)
            })
        };
        if (region.Type == MEM_MAPPED && writable) || shared_image {
            mappings.push(SharedMapping {
                start: region.BaseAddress.addr(),
                length: region.RegionSize,
                name: mapped_name(region.BaseAddress),
            });
        }
        let Some(next) = region.BaseAddress.addr().checked_add(region.RegionSize) else {
            return mappings;
        };
        if next <= address {
            return mappings;
        }
        address = next;
    }
}

/// Copies this process's memory at `address` into `buffer`, where it can be read: false where
/// any of it cannot.
fn read_own(address: usize, buffer: &mut [u8]) -> bool {
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    let mut read = 0;
    // SAFETY: the call checks that the memory can be read, and writes at most the buffer's
    // length into it.
    let done = unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            ptr::without_provenance(address),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &raw mut read,
        )
    } != 0;
    done && read == buffer.len()
}

/// The sections of the image loaded at `base` marked shared and writable (IMAGE_SCN_MEM_SHARED
/// and IMAGE_SCN_MEM_WRITE), as start and end addresses, from its section table; `None` where
/// the headers cannot be read.
fn shared_sections(base: usize) -> Option<Vec<(usize, usize)>> {
    const SHARED_AND_WRITABLE: u32 = 0x1000_0000 | 0x8000_0000;
    let word = |bytes: &[u8], at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
    };
    let mut dos = [0_u8; 64];
    if !read_own(base, &mut dos) || dos.get(..2) != Some(b"MZ") {
        return None;
    }
    // IMAGE_DOS_HEADER's e_lfanew, then "PE\0\0" and the IMAGE_FILE_HEADER of 20 bytes.
    let headers = base.checked_add(usize::try_from(word(&dos, 60)?).ok()?)?;
    let mut file = [0_u8; 24];
    if !read_own(headers, &mut file) || file.get(..4) != Some(b"PE\0\0") {
        return None;
    }
    let sections = usize::from(u16::from_le_bytes([file[6], file[7]]));
    let optional = usize::from(u16::from_le_bytes([file[20], file[21]]));
    let mut table = vec![0_u8; sections * 40];
    if !read_own(headers + 24 + optional, &mut table) {
        return None;
    }
    // IMAGE_SECTION_HEADER: VirtualSize at 8, VirtualAddress at 12, Characteristics at 36.
    table
        .as_chunks::<40>()
        .0
        .iter()
        .map(<[u8; 40]>::as_slice)
        .filter(|section| {
            word(section, 36).is_some_and(|c| c & SHARED_AND_WRITABLE == SHARED_AND_WRITABLE)
        })
        .map(|section| {
            let start = base.checked_add(usize::try_from(word(section, 12)?).ok()?)?;
            let size = usize::try_from(word(section, 8)?).ok()?.max(1);
            Some((start, start.checked_add(size.next_multiple_of(0x1000))?))
        })
        .collect()
}

/// Whether `length` bytes from `start` touch any of `sections`.
fn overlaps(sections: &[(usize, usize)], start: usize, length: usize) -> bool {
    let end = start.saturating_add(length);
    sections.iter().any(|&(from, to)| from < end && start < to)
}

/// The name of the file a view maps, as the kernel names it; empty for shared memory of no file.
fn mapped_name(address: *const core::ffi::c_void) -> String {
    let mut name = [0_u16; 512];
    // SAFETY: the call writes at most 512 units into the buffer, which lives for it.
    let length =
        unsafe { K32GetMappedFileNameW(GetCurrentProcess(), address, name.as_mut_ptr(), 512) };
    let length = usize::try_from(length).unwrap_or(0).min(name.len());
    String::from_utf16_lossy(&name[..length])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The right to delete what a folder holds writes, alone and beside a right to read.
    #[test]
    fn deleting_a_folder_entry_counts_as_writing() {
        const FILE_DELETE_CHILD: u32 = 0x40;
        const FILE_READ_ATTRIBUTES: u32 = 0x80;
        for access in [FILE_DELETE_CHILD, FILE_DELETE_CHILD | FILE_READ_ATTRIBUTES] {
            assert!(writes(ChannelKind::Unknown, access));
            assert!(access & FILE_WRITES != 0 && access & PIPE_WRITES != 0);
        }
        assert!(!writes(ChannelKind::Unknown, FILE_READ_ATTRIBUTES));
    }

    /// Rights that reach into another process, a thread, a key or shared memory without writing
    /// its data count as writing; the rights to read and wait do not.
    #[test]
    fn rights_that_reach_another_object_count_as_writing() {
        const SYNCHRONIZE: u32 = 0x10_0000;
        for (rights, writing) in [
            (0x8, PROCESS_WRITES),   // PROCESS_VM_OPERATION
            (0x200, PROCESS_WRITES), // PROCESS_SET_INFORMATION
            (0x20, THREAD_WRITES),   // THREAD_SET_INFORMATION
            (0x400, THREAD_WRITES),  // THREAD_SET_LIMITED_INFORMATION
            (0x80, THREAD_WRITES),   // THREAD_SET_THREAD_TOKEN
            (0x20, KEY_WRITES),      // KEY_CREATE_LINK
            (0x1_0000, KEY_WRITES),  // DELETE
            (0x10, SECTION_WRITES),  // SECTION_EXTEND_SIZE
        ] {
            assert!(rights & writing != 0, "{rights:#x}");
        }
        // ACCESS_SYSTEM_SECURITY, which sets the audit list, alone and with a right to read,
        // for every kind; a pipe keeps it too.
        const ACCESS_SYSTEM_SECURITY: u32 = 0x100_0000;
        for writing in [
            FILE_WRITES,
            PIPE_WRITES,
            SECTION_WRITES,
            KEY_WRITES,
            PROCESS_WRITES,
            THREAD_WRITES,
        ] {
            assert!(ACCESS_SYSTEM_SECURITY & writing != 0, "{writing:#x}");
            assert!((ACCESS_SYSTEM_SECURITY | 0x1 | SYNCHRONIZE) & writing != 0);
        }
        // PROCESS_QUERY_LIMITED_INFORMATION, THREAD_QUERY_LIMITED_INFORMATION, KEY_READ and
        // SECTION_QUERY | SECTION_MAP_READ, each with SYNCHRONIZE.
        assert_eq!((0x1000 | SYNCHRONIZE) & PROCESS_WRITES, 0);
        assert_eq!((0x800 | SYNCHRONIZE) & THREAD_WRITES, 0);
        assert_eq!((0x2_0019 | SYNCHRONIZE) & KEY_WRITES, 0);
        assert_eq!((0x1 | 0x4 | SYNCHRONIZE) & SECTION_WRITES, 0);
    }

    /// Each handle answers for itself: the first of a type, changed since the list was made, hides
    /// none of the others, whose answers then differ from its own and count as unknown.
    #[test]
    fn a_handle_that_changed_does_not_answer_for_its_type() {
        let named = |name: &str| Some(name.to_owned());
        let mut types = Types::default();
        assert_eq!(types.name(37, named("Event")), named("Event"));
        assert_eq!(types.name(37, named("File")), None);
        assert_eq!(types.name(40, None), None);
        assert_eq!(types.name(40, named("File")), named("File"));
        // One closed since is of its number's type.
        assert_eq!(types.name(40, None), named("File"));
    }

    /// The census lists a file this test opens for writing, as a writable file.
    #[test]
    fn the_census_finds_a_file_opened_for_writing() {
        use std::os::windows::io::AsRawHandle;
        let path = std::env::temp_dir().join(format!("spc-census-{}", std::process::id()));
        let file = std::fs::File::create_new(&path).unwrap();
        let census = open_channels().unwrap();
        let handle = i32::try_from(file.as_raw_handle().addr()).unwrap();
        let found = census
            .channels
            .iter()
            .find(|channel| channel.descriptor == handle);
        assert_eq!(
            found.map(|channel| (channel.kind, channel.writable)),
            Some((ChannelKind::File, Some(true))),
            "{census:?}"
        );
        // Other tests of this process may wait on pipes, which leaves the census incomplete
        // here; the `census` role checks a whole one in a process of its own.
        drop(file);
        std::fs::remove_file(&path).unwrap();
    }

    /// The program's own image marks no section shared: its written data is a copy of its own,
    /// which the census leaves out.
    #[test]
    fn an_image_with_no_shared_section_lists_none_of_it() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static WRITTEN: AtomicUsize = AtomicUsize::new(0);
        WRITTEN.store(1, Ordering::Relaxed);
        let address = (&raw const WRITTEN).addr();
        // SAFETY: an all-zero MEMORY_BASIC_INFORMATION is valid; the call fills it.
        let mut region: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: asks about this process's own memory, writing into `region`.
        let written = unsafe {
            VirtualQuery(
                (&raw const WRITTEN).cast(),
                &raw mut region,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        assert_ne!(written, 0);
        assert_eq!(region.Type, MEM_IMAGE);
        assert_eq!(
            shared_sections(region.AllocationBase.addr()),
            Some(Vec::new())
        );
        assert!(
            !shared_mappings()
                .iter()
                .any(|mapping| (mapping.start..mapping.start + mapping.length).contains(&address))
        );
    }
}
