//! Windows' lists of its processes and threads, each read whole: a walk that ends for any reason
//! but the list's own end fails its check, rather than pass off what it had read by then as all
//! there is.
#![allow(dead_code, reason = "each test program uses a part of it")]

use std::io;

#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

#[cfg(windows)]
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE};
#[cfg(windows)]
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
#[cfg(windows)]
use windows_sys::core::BOOL;

/// The error of a step past the last entry: `ERROR_NO_MORE_FILES`.
const END: i32 = 18;
#[cfg(windows)]
const _: () = assert!(END == ERROR_NO_MORE_FILES.cast_signed());

/// Every entry of the list that `step` walks, told whether it is the first step. The list is whole
/// once a step after an entry ends with [`END`]; any other error is the walk's, and so is that one
/// before an entry, as none of these lists is empty while this process runs.
fn whole<T>(mut step: impl FnMut(bool) -> io::Result<T>) -> io::Result<Vec<T>> {
    let mut entries = Vec::new();
    loop {
        match step(entries.is_empty()) {
            Ok(entry) => entries.push(entry),
            Err(error) if !entries.is_empty() && error.raw_os_error() == Some(END) => {
                return Ok(entries);
            }
            Err(error) => return Err(error),
        }
    }
}

/// The numbers of the threads the process `id` has now.
#[cfg(windows)]
pub(crate) fn threads_of(id: u32) -> Vec<u32> {
    let snapshot = snapshot_of(TH32CS_SNAPTHREAD);
    let threads = whole(|first| {
        let mut entry = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as u32,
            ..THREADENTRY32::default()
        };
        let step: unsafe extern "system" fn(HANDLE, *mut THREADENTRY32) -> BOOL =
            if first { Thread32First } else { Thread32Next };
        // SAFETY: fills `entry`, whose size it names, from the snapshot, which is open.
        if unsafe { step(snapshot.as_raw_handle(), &raw mut entry) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((entry.th32OwnerProcessID, entry.th32ThreadID))
    });
    (threads.unwrap().into_iter())
        .filter_map(|(owner, thread)| (owner == id).then_some(thread))
        .collect()
}

/// The number of the process that started the process `id`.
#[cfg(windows)]
pub(crate) fn parent_of(id: u32) -> u32 {
    let snapshot = snapshot_of(TH32CS_SNAPPROCESS);
    let processes = whole(|first| {
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..PROCESSENTRY32W::default()
        };
        let step: unsafe extern "system" fn(HANDLE, *mut PROCESSENTRY32W) -> BOOL = if first {
            Process32FirstW
        } else {
            Process32NextW
        };
        // SAFETY: fills `entry`, whose size it names, from the snapshot, which is open.
        if unsafe { step(snapshot.as_raw_handle(), &raw mut entry) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((entry.th32ProcessID, entry.th32ParentProcessID))
    });
    (processes.unwrap().into_iter())
        .find_map(|(process, parent)| (process == id).then_some(parent))
        .expect("the process is in the system's list")
}

/// The system's list `what` as it is now.
#[cfg(windows)]
fn snapshot_of(what: u32) -> OwnedHandle {
    // SAFETY: takes flags and a process number that these lists pass over.
    let snapshot = unsafe { CreateToolhelp32Snapshot(what, 0) };
    assert_ne!(
        snapshot,
        INVALID_HANDLE_VALUE,
        "{}",
        io::Error::last_os_error()
    );
    // SAFETY: the handle just made, which nothing else owns.
    unsafe { OwnedHandle::from_raw_handle(snapshot) }
}

/// A list read to its own end gives every entry, the last one too. An error at the first step or
/// among the entries, and an end before any entry, give the error and none of the entries. On
/// Windows a thread more is one more in the list, and gone soon after it has ended.
pub(crate) fn a_list_is_whole_or_an_error() {
    /// What a step may end with but the end: access denied, and too little memory.
    const DENIED: i32 = 5;
    const NO_MEMORY: i32 = 8;
    let read = |steps: &[Result<u8, i32>]| {
        let mut steps = steps.iter().enumerate();
        whole(|first| {
            let (number, step) = steps.next().expect("no step after the end");
            assert_eq!(first, number == 0);
            step.map_err(io::Error::from_raw_os_error)
        })
        .map_err(|error| error.raw_os_error())
    };
    assert_eq!(read(&[Ok(1), Err(END)]), Ok(vec![1]));
    assert_eq!(read(&[Ok(1), Ok(2), Ok(3), Err(END)]), Ok(vec![1, 2, 3]));
    assert_eq!(read(&[Err(DENIED)]), Err(Some(DENIED)));
    assert_eq!(read(&[Err(END)]), Err(Some(END)));
    assert_eq!(read(&[Ok(1), Err(NO_MEMORY)]), Err(Some(NO_MEMORY)));
    assert_eq!(read(&[Ok(1), Ok(2), Err(DENIED)]), Err(Some(DENIED)));
    #[cfg(windows)]
    {
        use std::time::{Duration, Instant};
        use windows_sys::Win32::System::Threading::GetCurrentThreadId;
        let (number, numbered) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            // SAFETY: reads the number of this thread.
            number.send(unsafe { GetCurrentThreadId() }).unwrap();
            std::thread::park();
        });
        let id = numbered.recv().unwrap();
        // SAFETY: as above.
        let own = unsafe { GetCurrentThreadId() };
        let with = threads_of(std::process::id());
        assert!(with.contains(&id) && with.contains(&own), "{with:?}");
        thread.thread().unpark();
        thread.join().unwrap();
        // That Windows lists none whose end it has told is nowhere promised.
        let deadline = Instant::now() + crate::patience::COMING;
        let mut without = threads_of(std::process::id());
        while without.contains(&id) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
            without = threads_of(std::process::id());
        }
        assert!(
            !without.contains(&id) && without.contains(&own),
            "{without:?}"
        );
    }
}
