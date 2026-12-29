//! The census of a Windows process's handles, as `open_channels` takes it: whole for a process
//! of one thread, each kind told, the rights that count as writing, and the process's threads
//! while a read waits.

use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;

use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INVALID_PARAMETER, ERROR_SUCCESS, GetHandleInformation, GetLastError,
    HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LUID, LocalFree, SetHandleInformation,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetThreadDescription, GetThreadIOPendingFlag, OpenProcess, OpenProcessToken,
    OpenThread, PROCESS_QUERY_LIMITED_INFORMATION, THREAD_QUERY_LIMITED_INFORMATION,
};

use crate::snapshot::{parent_of, threads_of};

/// The census of a process of one thread that closed what it inherited, as a program does
/// before it checks, is whole and tells every kind: the standard handles come as 0, 1 and 2, and a
/// file opened for writing is found as one.
pub(crate) fn census_role() {
    use secret_protection_core::{ChannelKind, Keep, close_inherited, open_channels};
    use std::os::windows::io::AsRawHandle;
    // SAFETY: nothing in this role owns an inherited handle but the standard ones.
    unsafe { close_inherited(Keep::Nothing) }.unwrap();
    let path = std::env::temp_dir().join(format!("spc-census-role-{}", std::process::id()));
    let file = std::fs::File::create_new(&path).unwrap();
    let census = open_channels().unwrap();
    assert!(census.complete, "{census:?}");
    let numbers: Vec<i32> = census
        .channels
        .iter()
        .map(|channel| channel.descriptor)
        .collect();
    assert!(numbers.starts_with(&[0, 1, 2]), "{census:?}");
    assert!(
        census
            .channels
            .iter()
            .all(|channel| channel.kind != ChannelKind::Unknown),
        "{census:?}"
    );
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
    drop(file);
    std::fs::remove_file(&path).unwrap();
    a_handle_of_several_streams_has_the_number_of_each();
    a_view_made_read_only_is_still_shared();
    shared_memory_only_read_is_listed_where_a_copy_writes();
    audit_list_rights_count_as_writing();
    censuses_while_a_read_waits_leave_few_threads();
}

/// What a program calls before it reads a secret opens no handle for good that the strict check
/// since the start would then refuse: each step is followed by that check, and what it finds new
/// is named with the step.
pub(crate) fn late_handles_role() {
    use secret_protection_core::{
        Isolation, Keep, Outcome, PathPlace, Protection, SaveOptions, Secret, StackProperties,
        StandardInput, StopHandling, WritableFolder, close_inherited, hardened_signature,
        hibernation_possible, open_channels, path_place, publish_new_file, run_on_protected_stack,
        swap_state, unencrypted_swap,
    };
    // SAFETY: nothing in this role owns an inherited handle but the standard ones.
    unsafe { close_inherited(Keep::Nothing) }.unwrap();
    // Before the start, as the texts ask: it loads user32.dll, whose sections of the desktop's
    // theme an administrator may change until the isolation.
    StopHandling::new().install().unwrap();
    let start = open_channels().unwrap();
    let place = std::env::temp_dir().join(format!("spc-late-{}", std::process::id()));
    // Each call must succeed: one that is refused at once opens nothing, and shows nothing here.
    let steps: [(&str, &dyn Fn()); 10] = [
        ("a second inventory", &|| {}),
        ("the text of a system error", &|| {
            let missing = std::fs::File::open(place.join("missing")).unwrap_err();
            assert!(!missing.to_string().is_empty());
        }),
        ("the place of a path", &|| {
            assert_eq!(path_place(place.join("saved")), PathPlace::LocalDrive);
        }),
        ("the state of the swap", &|| {
            swap_state().unwrap();
            unencrypted_swap().unwrap();
            hibernation_possible().unwrap();
            // Nothing to ask here: only macOS signs a program so.
            assert_eq!(hardened_signature(), None);
        }),
        ("a secret", &|| drop(Secret::locked(4096).unwrap())),
        ("standard input", &|| drop(StandardInput::open().unwrap())),
        ("a protected stack", &|| {
            run_on_protected_stack(1 << 16, StackProperties::default(), || ()).unwrap();
        }),
        ("a granted folder", &|| {
            WritableFolder::create(&place).unwrap();
        }),
        ("saves", &|| {
            SaveOptions::new().try_folder(&place).unwrap();
            publish_new_file(&place.join("saved"), |_| Ok(())).unwrap();
            drop(
                SaveOptions::new()
                    .reserve_file(&place.join("reserved"))
                    .unwrap(),
            );
            std::fs::remove_dir_all(&place).unwrap();
        }),
        ("the isolation", &|| {
            let isolation = Isolation::enter();
            let low = isolation.outcome(Protection::LowIntegrity);
            assert_eq!(low, Outcome::Confirmed, "{isolation:?}");
        }),
    ];
    let mut known = start;
    let mut late = Vec::new();
    for (step, call) in steps {
        call();
        let now = open_channels().unwrap();
        if let Err(found) = now.only_since(&known, &[]) {
            late.push(format!("{step}: {found:?}"));
        }
        known = now;
    }
    assert!(late.is_empty(), "{late:#?}");
}

/// A handle that stands for several standard streams is listed under the number of each, of the
/// same kind and rights, and not under its own value; a handle that stands for none any more is,
/// and two handles of one object are told apart.
fn a_handle_of_several_streams_has_the_number_of_each() {
    use secret_protection_core::OpenChannels;
    use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
    };
    const SLOTS: [u32; 3] = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE];
    let set = |handles: [HANDLE; 3]| {
        for (slot, handle) in SLOTS.into_iter().zip(handles) {
            // SAFETY: names an open handle of this process as a standard one, and closes none.
            assert_ne!(unsafe { SetStdHandle(slot, handle) }, 0);
        }
    };
    // SAFETY: asks for the standard handles of this process.
    let own = SLOTS.map(|slot| unsafe { GetStdHandle(slot) });
    let [input, output, error] = own;
    let mut copy = ptr::null_mut();
    // SAFETY: makes a second handle of standard output's object, closed below; the pseudo handles
    // of this process need no closing.
    let copied = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            output,
            GetCurrentProcess(),
            &mut copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    assert_ne!(copied, 0);
    for streams in [
        own,
        [input, output, output],
        [output, output, output],
        [input, output, copy],
    ] {
        set(streams);
        let census = std::panic::catch_unwind(|| whole_census(&[]));
        // Back before anything here can fail, so that the parent reads the failure from standard
        // error; what a failed census said went to the streams it found.
        set(own);
        let census = census.unwrap_or_else(|_| panic!("no whole census on {streams:?}"));
        let listed = |census: &OpenChannels, number: i32| {
            let mut found = census.channels.iter().filter(|c| c.descriptor == number);
            let first = found.next().map(|channel| (channel.kind, channel.writable));
            assert!(found.next().is_none(), "{number} twice: {census:?}");
            first
        };
        let numbers = [0, 1, 2].map(|number| listed(&census, number));
        assert!(numbers.iter().all(Option::is_some), "{census:?}");
        for (one, handle) in streams.into_iter().enumerate() {
            for (other, same) in streams.into_iter().enumerate() {
                assert!(
                    handle != same || numbers[one] == numbers[other],
                    "{census:?}"
                );
            }
        }
        for handle in [input, output, error, copy] {
            let value = i32::try_from(handle.addr()).unwrap();
            assert_eq!(
                listed(&census, value).is_none(),
                streams.contains(&handle),
                "{value}: {census:?}"
            );
        }
    }
    // SAFETY: closes the copy made above, once; no standard stream is it any more.
    unsafe { CloseHandle(copy) };
}

/// How many threads of censuses wait at most, however many handles keep them.
const ASKERS: usize = 16;

/// Censuses taken again and again while reads of pipes wait, each holding every other call on its
/// pipe's handle, are incomplete. One waiting handle keeps one thread on it, however many censuses
/// are taken; more than [`ASKERS`] keep that many, counted while every read waits, and an inherited
/// pipe to read, whose kind no thread is left to ask, is closed, not kept. Once the reads end, each
/// with the byte sent to it, those threads end and a census is whole again.
fn censuses_while_a_read_waits_leave_few_threads() {
    use secret_protection_core::{Keep, close_inherited, open_channels};
    use std::time::{Duration, Instant};
    let held_up = |times: usize| {
        for _ in 0..times {
            assert!(!open_channels().unwrap().complete);
        }
    };
    let before = Threads::settled(0);
    let first = WaitingRead::start();
    held_up(13);
    Threads::settled(1).others_at_most(before.others + 1);
    // One read more than threads may wait. A census goes on past some handles that wait and leaves
    // the rest to the next one.
    let more: Vec<WaitingRead> = (0..ASKERS).map(|_| WaitingRead::start()).collect();
    let deadline = Instant::now() + Duration::from_secs(60);
    while Threads::now().of_censuses < ASKERS {
        assert!(Instant::now() < deadline, "{:?}", Threads::now());
        held_up(1);
    }
    for _ in 0..3 {
        held_up(3);
        Threads::settled(ASKERS).others_at_most(before.others + 1 + ASKERS);
    }
    one_thread_too_many_is_counted();
    let (inherited, other_end) = inherited_read_end();
    // SAFETY: nothing in this role owns an inherited handle but this check, which hands it over.
    let kept = unsafe { close_inherited(Keep::ReadOnly) }.unwrap();
    assert!(
        !kept.contains(&i32::try_from(inherited.addr()).unwrap()),
        "{kept:?}"
    );
    let mut flags = 0;
    // SAFETY: asks about a handle value, writing one word; it fails for one closed.
    assert_eq!(unsafe { GetHandleInformation(inherited, &mut flags) }, 0);
    // SAFETY: closes the other end, made below and not inherited, once.
    unsafe { CloseHandle(other_end) };
    first.release();
    more.into_iter().for_each(WaitingRead::release);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let census = open_channels().unwrap();
        if census.complete {
            break;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "no whole census once the reads ended: {:?}, {before:?} before; {census:?}",
            Threads::now()
        );
        std::thread::sleep(left.min(Duration::from_millis(100)));
    }
    Threads::settled(0).others_at_most(before.others);
}

/// A thread of this check's own under the name of a census's, beside all that may wait, is one more
/// in the count, which is as before once it has ended.
fn one_thread_too_many_is_counted() {
    let (let_go, held) = std::sync::mpsc::channel::<()>();
    let extra = std::thread::Builder::new()
        .name(Threads::OF_A_CENSUS.to_owned())
        .spawn(move || {
            let _ = held.recv();
        })
        .unwrap();
    Threads::settled(ASKERS + 1);
    drop(let_go);
    extra.join().unwrap();
    Threads::settled(ASKERS);
}

/// The threads of this process now: those of its censuses, by the name the library gives them,
/// and all others.
#[derive(Debug)]
struct Threads {
    of_censuses: usize,
    others: usize,
}

impl Threads {
    const OF_A_CENSUS: &str = "channel-census";

    fn now() -> Self {
        let names: Vec<String> = threads_of(std::process::id())
            .into_iter()
            .filter_map(name_of)
            .collect();
        let of_censuses = (names.iter())
            .filter(|&name| name == Self::OF_A_CENSUS)
            .count();
        Self {
            of_censuses,
            others: names.len() - of_censuses,
        }
    }

    /// The threads once those of censuses are `of_censuses`, no more and no fewer: one that is
    /// through with its work is there for a moment yet. Fails where they are not within 10 seconds.
    fn settled(of_censuses: usize) -> Self {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let threads = Self::now();
            if threads.of_censuses == of_censuses {
                return threads;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{of_censuses} threads of censuses expected: {threads:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Fails where there are more others than `most`, this program's own, and a few that Windows
    /// may start for itself.
    fn others_at_most(&self, most: usize) {
        assert!(self.others <= most + 4, "{self:?}, others {most} expected");
    }
}

/// The name of the thread numbered `id`, empty where it has none; `None` for one that has ended
/// since it was listed.
fn name_of(id: u32) -> Option<String> {
    // SAFETY: opens the thread object, inheriting no handle.
    let thread = unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, id) };
    if thread.is_null() {
        let error = std::io::Error::last_os_error();
        let gone = ERROR_INVALID_PARAMETER.cast_signed();
        assert_eq!(error.raw_os_error(), Some(gone), "thread {id}: {error}");
        return None;
    }
    let mut text = ptr::null_mut();
    // SAFETY: asks about the thread just opened, which is closed right after, once, and writes
    // where its name lies.
    let told = unsafe {
        let told = GetThreadDescription(thread, &mut text);
        CloseHandle(thread);
        told
    };
    assert!(told >= 0 && !text.is_null(), "thread {id}: {told:#x}");
    // SAFETY: the name the call allocated, NUL-terminated, read up to its NUL and freed once.
    unsafe {
        let length = (0..).take_while(|&at| *text.add(at) != 0).count();
        let name = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Some(name)
    }
}

/// A read of a new pipe that waits on a thread of its own until `release`: every other call on
/// the pipe's reading end waits meanwhile, as the pipe takes synchronous calls.
struct WaitingRead {
    reading: HANDLE,
    writing: HANDLE,
    /// Gives whether the read was made, how many bytes it read and the byte.
    thread: std::thread::JoinHandle<(bool, u32, u8)>,
}

impl WaitingRead {
    /// Comes back once Windows says that the read waits.
    fn start() -> Self {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::ReadFile;
        use windows_sys::Win32::System::Pipes::CreatePipe;
        let (mut reading, mut writing) = (ptr::null_mut(), ptr::null_mut());
        // SAFETY: makes an anonymous pipe; `release` closes its ends.
        let made = unsafe { CreatePipe(&mut reading, &mut writing, ptr::null(), 0) };
        assert_ne!(made, 0);
        let reader = reading.addr();
        let thread = std::thread::spawn(move || {
            let (mut byte, mut read) = (0_u8, 0);
            // SAFETY: reads one byte into `byte`, waiting until the other end writes it.
            let made = unsafe {
                ReadFile(
                    ptr::without_provenance_mut(reader),
                    (&raw mut byte).cast(),
                    1,
                    &mut read,
                    ptr::null_mut(),
                )
            };
            (made != 0, read, byte)
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let mut waits = 0;
            // SAFETY: asks about the thread just started, whose handle is open, writing one word.
            let asked = unsafe { GetThreadIOPendingFlag(thread.as_raw_handle(), &mut waits) };
            assert_ne!(asked, 0, "{}", std::io::Error::last_os_error());
            if waits != 0 {
                break;
            }
            assert!(
                !thread.is_finished() && std::time::Instant::now() < deadline,
                "a read of an empty pipe does not wait"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        Self {
            reading,
            writing,
            thread,
        }
    }

    /// Writes the byte the read waits for, waits for the read to end with it and closes both ends.
    fn release(self) {
        use windows_sys::Win32::Storage::FileSystem::WriteFile;
        const BYTE: u8 = 1;
        let mut written = 0;
        // SAFETY: writes one byte of this frame to the pipe; the read takes it and ends.
        let wrote = unsafe {
            WriteFile(
                self.writing,
                [BYTE].as_ptr(),
                1,
                &mut written,
                ptr::null_mut(),
            )
        };
        assert_ne!(wrote, 0);
        assert_eq!(self.thread.join().unwrap(), (true, 1, BYTE));
        // SAFETY: closes the two ends `start` made, once each.
        unsafe {
            CloseHandle(self.reading);
            CloseHandle(self.writing);
        }
    }
}

/// A new pipe whose reading end is marked to pass to children, as one inherited is, and its writing
/// end, which is not.
fn inherited_read_end() -> (HANDLE, HANDLE) {
    use windows_sys::Win32::System::Pipes::CreatePipe;
    let (mut reading, mut writing) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: makes an anonymous pipe; the caller closes its ends.
    let made = unsafe { CreatePipe(&mut reading, &mut writing, ptr::null(), 0) };
    assert_ne!(made, 0);
    // SAFETY: marks the reading end just made, as a handle that passes to children.
    let marked = unsafe { SetHandleInformation(reading, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
    assert_ne!(marked, 0);
    (reading, writing)
}

/// A view of shared memory mapped for writing and then made read-only is still listed: its write
/// can come back.
fn a_view_made_read_only_is_still_shared() {
    use secret_protection_core::open_channels;
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, FILE_MAP_WRITE, MapViewOfFile, PAGE_READONLY, PAGE_READWRITE,
        UnmapViewOfFile, VirtualProtect,
    };
    // SAFETY: makes a section of 64 KiB backed by the page file; closed below.
    let section = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            ptr::null(),
            PAGE_READWRITE,
            0,
            1 << 16,
            ptr::null(),
        )
    };
    assert!(!section.is_null());
    // SAFETY: maps the whole section for writing; unmapped below.
    let view = unsafe { MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0) };
    assert!(!view.Value.is_null());
    let mut before = 0;
    // SAFETY: changes the protection of the view this test mapped, writing the old one.
    let changed = unsafe { VirtualProtect(view.Value, 1 << 16, PAGE_READONLY, &mut before) };
    assert_ne!(changed, 0);
    let census = open_channels().unwrap();
    let start = view.Value.addr();
    let listed = census
        .shared_mappings
        .iter()
        .any(|mapping| (mapping.start..mapping.start + mapping.length).contains(&start));
    // SAFETY: unmaps the view and closes the section made above, once each.
    unsafe {
        UnmapViewOfFile(view);
        CloseHandle(section);
    }
    assert!(listed, "{census:?}");
}

/// A handle that only reads shared memory is listed, as read-only, where the memory's access list
/// lets a copy of the handle write, and not at all where it lets no copy write or change the list.
fn shared_memory_only_read_is_listed_where_a_copy_writes() {
    use windows_sys::Win32::Foundation::DuplicateHandle;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::Memory::{CreateFileMappingW, PAGE_READWRITE};
    use windows_sys::core::w;
    /// SECTION_QUERY and SECTION_MAP_READ.
    const READS: u32 = 0x5;
    // The owner's rights are named too, as an owner may else always change the list.
    for (list, listed) in [
        (w!("D:P(A;;0x5;;;OW)(A;;0x5;;;WD)"), None),
        (w!("D:P(A;;0x7;;;OW)(A;;0x7;;;WD)"), Some(Some(false))),
    ] {
        let name: Vec<u16> = format!(
            "Local\\spc-census-copy-{}-{}",
            std::process::id(),
            listed.is_some()
        )
        .encode_utf16()
        .chain([0])
        .collect();
        let mut descriptor = ptr::null_mut();
        let mut reading = ptr::null_mut();
        // SAFETY: NUL-terminated texts; the descriptor is freed once the section is made with it,
        // and the section's first handle closed once it is copied, for reading alone.
        unsafe {
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    list,
                    SDDL_REVISION_1,
                    &mut descriptor,
                    ptr::null_mut(),
                ),
                0
            );
            let attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let section = CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                &attributes,
                PAGE_READWRITE,
                0,
                4096,
                name.as_ptr(),
            );
            assert!(!section.is_null(), "{}", std::io::Error::last_os_error());
            LocalFree(descriptor);
            let own = GetCurrentProcess();
            assert_ne!(
                DuplicateHandle(own, section, own, &mut reading, READS, 0, 0),
                0
            );
            CloseHandle(section);
        }
        let census = secret_protection_core::open_channels().unwrap();
        let number = i32::try_from(reading.addr()).unwrap();
        let found = census.channels.iter().find(|c| c.descriptor == number);
        assert_eq!(found.map(|c| c.writable), listed, "{census:?}");
        // SAFETY: closes the copy made above, once.
        unsafe { CloseHandle(reading) };
    }
}

/// Handles that hold the right to change an object's audit list (`ACCESS_SYSTEM_SECURITY`), with
/// a right to read to a section, a key, another process, a thread of it and a file, and alone to
/// the section, the key and the file: the census lists each as writable and stays whole, and the
/// same objects held with the right to read alone are read-only, a key not listed at all. A
/// process and a thread held with that right alone cannot be asked whose they are: each is listed
/// writable and of no known kind, and that census is not whole. Asking for the right needs the
/// security privilege, which an administrator holds, turned on; where it is not held, the role
/// says so.
fn audit_list_rights_count_as_writing() {
    use secret_protection_core::open_channels;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, FILE_MAP_READ, OpenFileMappingW, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, RegCloseKey, RegOpenKeyExW,
    };
    const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
    if !security_privilege_on() {
        eprintln!(
            "{}the census of handles that may change an audit list: the security privilege is \
             not held",
            crate::support::NOT_CHECKED
        );
        return;
    }
    let owned = |handle: HANDLE, what: &str| {
        assert!(
            !handle.is_null() && handle != INVALID_HANDLE_VALUE,
            "{what}: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: a handle just opened, which nothing else owns.
        unsafe { OwnedHandle::from_raw_handle(handle) }
    };
    // The rights to read each kind, and whether a handle with them alone is listed read-only.
    let name: Vec<u16> = format!("Local\\spc-census-audit-{}", std::process::id())
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: a new section of one page backed by the paging file, named for the opens below.
    let section = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            ptr::null(),
            PAGE_READWRITE,
            0,
            4096,
            name.as_ptr(),
        )
    };
    let _section = owned(section, "the section");
    // Another process, and one of its threads: the check that started this role, which waits for
    // it and starts nothing meanwhile.
    let other = parent_of(std::process::id());
    let thread = threads_of(other)
        .into_iter()
        .next()
        .expect("a thread of the parent process");
    let path = std::env::current_exe().unwrap();
    let wide_path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let open = |kind: &str, access: u32| -> OwnedHandle {
        // SAFETY: each call opens an object by its name or number for `access`, inheriting
        // nothing; a key is a handle too.
        let handle = unsafe {
            match kind {
                "section" => OpenFileMappingW(access, 0, name.as_ptr()),
                "process" => OpenProcess(access, 0, other),
                "thread" => OpenThread(access, 0, thread),
                "file" => CreateFileW(
                    wide_path.as_ptr(),
                    access,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    ptr::null(),
                    OPEN_EXISTING,
                    0,
                    ptr::null_mut(),
                ),
                _ => {
                    let mut key: HKEY = ptr::null_mut();
                    let opened = RegOpenKeyExW(
                        HKEY_CURRENT_USER,
                        windows_sys::core::w!("Software"),
                        0,
                        access,
                        &mut key,
                    );
                    if opened == 0 { key } else { ptr::null_mut() }
                }
            }
        };
        owned(handle, &format!("{kind} for {access:#x}"))
    };
    let kinds = [
        ("section", 0x1 | FILE_MAP_READ),
        ("key", KEY_QUERY_VALUE),
        ("process", PROCESS_QUERY_LIMITED_INFORMATION),
        ("thread", THREAD_QUERY_LIMITED_INFORMATION),
        ("file", FILE_READ_ATTRIBUTES),
    ];
    // The first census: every handle's object can be asked what it is, so it is whole.
    let mut held = Vec::new();
    for (kind, read) in kinds {
        let rights: &[(u32, bool)] = if matches!(kind, "process" | "thread") {
            &[(read, false), (ACCESS_SYSTEM_SECURITY | read, true)]
        } else {
            &[
                (read, false),
                (ACCESS_SYSTEM_SECURITY, true),
                (ACCESS_SYSTEM_SECURITY | read, true),
            ]
        };
        for &(rights, writable) in rights {
            held.push((kind, rights, writable, open(kind, rights)));
        }
    }
    let listed = |census: &secret_protection_core::OpenChannels, handle: &OwnedHandle| {
        let number = i32::try_from(handle.as_raw_handle().addr()).unwrap();
        census
            .channels
            .iter()
            .find(|channel| channel.descriptor == number)
            .map(|channel| (channel.kind, channel.writable))
    };
    let numbers: Vec<String> = held
        .iter()
        .map(|(kind, rights, _, handle)| {
            format!("{} {kind} {rights:#x}", handle.as_raw_handle().addr())
        })
        .collect();
    let census = whole_census(&numbers);
    for (kind, rights, writable, handle) in &held {
        let found = listed(&census, handle).map(|(_, writable)| writable);
        // A key that may not be written is no channel at all.
        let expected = if *kind == "key" && !writable {
            None
        } else {
            Some(Some(*writable))
        };
        assert_eq!(found, expected, "{kind} for {rights:#x}: {census:?}");
    }
    // The second: a process and a thread held with the audit right alone, which asks nothing of
    // them, are of a process the census cannot name; writable, and the census not whole.
    let bare = [
        ("process", open("process", ACCESS_SYSTEM_SECURITY)),
        ("thread", open("thread", ACCESS_SYSTEM_SECURITY)),
    ];
    let census = open_channels().unwrap();
    assert!(!census.complete, "{census:?}");
    for (kind, handle) in &bare {
        assert_eq!(
            listed(&census, handle),
            Some((secret_protection_core::ChannelKind::Unknown, Some(true))),
            "{kind} for the audit right alone: {census:?}"
        );
    }
    drop(bare);
    for (kind, _, _, handle) in held {
        if kind == "key" {
            // SAFETY: a key this role opened, closed once; the owner forgets it.
            unsafe { RegCloseKey(handle.as_raw_handle().cast()) };
            std::mem::forget(handle);
        }
    }
}

/// A whole census. A handle that another part of the process opens and closes while a census
/// lists it leaves that census incomplete, so it is taken again, five times at most; failing that,
/// the check fails with the `held` handles it named, by number, kind and rights.
fn whole_census(held: &[String]) -> secret_protection_core::OpenChannels {
    (0..5)
        .map(|_| {
            let census = secret_protection_core::open_channels().unwrap();
            if !census.complete {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            census
        })
        .find(|census| census.complete)
        .unwrap_or_else(|| {
            panic!(
                "no whole census in five, this check's handles {held:?}: {:?}",
                secret_protection_core::open_channels()
            )
        })
}

/// Turns on the security privilege in this process's token, and whether the token holds it.
fn security_privilege_on() -> bool {
    use windows_sys::Win32::Security::{SE_PRIVILEGE_ENABLED, SE_SECURITY_NAME};
    let mut token = ptr::null_mut();
    // SAFETY: opens the token of this process to change its privileges; closed below.
    let opened =
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) };
    assert_ne!(opened, 0);
    let mut privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: LUID::default(),
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: the name is NUL-terminated; the call writes the privilege's number.
    let found = unsafe {
        LookupPrivilegeValueW(
            ptr::null(),
            SE_SECURITY_NAME,
            &mut privileges.Privileges[0].Luid,
        )
    };
    // SAFETY: the list lives for the call, which is asked for no earlier state.
    let adjusted = found != 0
        && unsafe {
            AdjustTokenPrivileges(token, 0, &privileges, 0, ptr::null_mut(), ptr::null_mut())
        } != 0;
    // SAFETY: reads this thread's last error, which AdjustTokenPrivileges set.
    let error = unsafe { GetLastError() };
    // SAFETY: closes the token opened above, once.
    unsafe { CloseHandle(token) };
    adjusted && error == ERROR_SUCCESS
}
