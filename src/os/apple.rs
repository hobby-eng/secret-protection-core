//! macOS attempts debugger restrictions and a sandbox that writes only to `/dev/null` and the
//! process's own terminal. Both macOS and iOS check the process core-dump limit.
#![allow(
    unsafe_code,
    reason = "sysctl, ptrace, sandbox_init, the Mach statistics and the usage of the process are \
              foreign functions"
)]

use crate::protect::{Findings, Isolation, Options};
use crate::{Outcome, Protection};

/// Of the options of [`Options`] only [`Options::leave_terminal`] applies here, on macOS, and
/// first: the sandbox may refuse its calls. `folders` go into the macOS sandbox, which then lets
/// writes through beneath them.
pub(crate) fn enter_granting(options: Options, folders: &[&crate::WritableFolder]) -> Isolation {
    let mut found = Findings::new();
    #[cfg(target_os = "macos")]
    if options.leave_terminal {
        found.set(
            Protection::NoControllingTerminal,
            super::unix::terminal_given_up(),
            true,
        );
    } else {
        found.set(
            Protection::NoControllingTerminal,
            Outcome::NotRequested,
            true,
        );
    }
    #[cfg(not(target_os = "macos"))]
    let _ = options;
    found.check(
        Protection::NoCoreDumps,
        super::unix::forbid_core_dumps(),
        true,
    );
    found.set(
        Protection::NotAdministrator,
        super::unix::root::not_root(),
        true,
    );
    #[cfg(target_os = "macos")]
    {
        // Before the sandbox, which may not allow the calls.
        let reading = macos::memory_reading();
        let paths = macos::folder_paths(folders);
        let (sockets, files, granted) = macos::enter_sandbox(paths.as_deref().unwrap_or_default());
        let writes = match (folders.is_empty(), granted) {
            (true, _) => Outcome::NotRequested,
            (false, true) => Outcome::Confirmed,
            (false, false) => Outcome::Refused,
        };
        found.set(Protection::FolderWrites, writes, true);
        found.set(Protection::NoMemoryReading, reading, true);
        found.set(Protection::NoNewSockets, sockets, true);
        found.set(Protection::NoFileChanges, files, true);
        found.set(Protection::NoNewPrograms, macos::new_programs(), true);
    }
    #[cfg(not(target_os = "macos"))]
    let _ = folders;
    found.check(Protection::WholeProcess, true, true);
    found.finish()
}

/// The protections a program with a window keeps ([`Isolation::enter_for_window`]): no core dumps,
/// and on macOS debuggers refused under the hardened runtime with library validation, and whether
/// a user ID is root's; no sandbox, which would shut the window's file dialogs, drops and
/// services.
pub(crate) fn enter_for_window() -> Isolation {
    let mut found = Findings::none_requested();
    found.check(
        Protection::NoCoreDumps,
        super::unix::forbid_core_dumps(),
        true,
    );
    #[cfg(target_os = "macos")]
    found.set(
        Protection::NoMemoryReading,
        macos::memory_reading_for_window(),
        true,
    );
    found.set(
        Protection::NotAdministrator,
        super::unix::root::not_root(),
        true,
    );
    found.set(Protection::ProtectedReturns, Outcome::Unsupported, true);
    found.check(Protection::WholeProcess, true, true);
    found.finish()
}

#[cfg(target_os = "macos")]
mod macos {
    use std::io;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::Outcome;

    unsafe extern "C" {
        fn csops(
            pid: libc::pid_t,
            ops: libc::c_uint,
            status: *mut libc::c_void,
            size: libc::size_t,
        ) -> libc::c_int;
        fn sandbox_init(
            profile: *const libc::c_char,
            flags: u64,
            error: *mut *mut libc::c_char,
        ) -> libc::c_int;
        fn sandbox_free_error(error: *mut libc::c_char);
        /// Whether the sandbox of process `pid` refuses `operation` on what follows, of the
        /// kind `filter` names: 1 for refused, 0 for allowed, -1 for an error; libsystem_sandbox,
        /// whose sandbox.h is not public, though the call is stable and in wide use.
        fn sandbox_check(
            pid: libc::pid_t,
            operation: *const libc::c_char,
            filter: libc::c_int,
            ...
        ) -> libc::c_int;
        /// The flag that keeps a check out of the system log, as a refusal is otherwise logged;
        /// libsystem_sandbox exports its value.
        static SANDBOX_CHECK_NO_REPORT: libc::c_int;
    }

    /// SANDBOX_FILTER_NONE and SANDBOX_FILTER_PATH of the filter types, what follows the
    /// operation in [`sandbox_check`]: nothing, or a path.
    const FILTER_NONE: libc::c_int = 0;
    const FILTER_PATH: libc::c_int = 1;

    /// The names the start of a new program is asked by, in turn: a check looks up the operation
    /// by its exact name, and the profile language writes it both ways.
    const EXEC_OPERATIONS: [&std::ffi::CStr; 2] = [c"process-exec*", c"process-exec"];

    /// Whether this crate's sandbox refuses the process a new program and a fork, as the sandbox
    /// itself answers, which runs neither: `Confirmed` where it refuses both, `Refused` where it
    /// allows one or the profile is not in, `Unknown` where it cannot answer. The start of a
    /// program is asked by each name in [`EXEC_OPERATIONS`] until one gets an answer.
    pub(super) fn new_programs() -> Outcome {
        if !entered() {
            return Outcome::Refused;
        }
        // SAFETY: getpid takes nothing; the flag is a constant the library sets before any code of
        // the program runs; each check reads its NUL-terminated names, and the filter says how
        // many arguments follow: a path, or none.
        let (exec, fork) = unsafe {
            let pid = libc::getpid();
            let no_report = SANDBOX_CHECK_NO_REPORT;
            let exec = EXEC_OPERATIONS
                .iter()
                .map(|operation| {
                    sandbox_check(
                        pid,
                        operation.as_ptr(),
                        FILTER_PATH | no_report,
                        c"/bin/sh".as_ptr(),
                    )
                })
                .find(|answer| matches!(answer, 0 | 1))
                .unwrap_or(-1);
            (
                exec,
                sandbox_check(pid, c"process-fork".as_ptr(), FILTER_NONE | no_report),
            )
        };
        match (exec, fork) {
            (1, 1) => Outcome::Confirmed,
            (0, _) | (_, 0) => Outcome::Refused,
            _ => Outcome::Unknown,
        }
    }

    /// The sandbox refuses everything except reading files other than terminal devices (a name
    /// under /dev starting with tty, pty, cu. or console), `/dev/null`,
    /// the process's own terminal, the process itself, reading system settings and loading system
    /// libraries. That shuts the network, file writes, the system's services (clipboard, opening
    /// URLs, preferences), signals to others and the user's other terminals.
    ///
    /// The own terminal, named by path from the standard streams, gets data writes and ioctls,
    /// not mode or owner changes. The ioctls are not named, so the profile does not rely on
    /// refusing TIOCSTI, input the shell reads as the user's, through a controlling terminal: a
    /// worker has none (`setsid`).
    fn profile(folders: &[String]) -> Option<std::ffi::CString> {
        let terminals = own_terminals();
        let own: String = terminals
            .iter()
            .map(|path| format!(" (literal \"{path}\")"))
            .collect();
        // The terminal rules, for a program on a terminal only: one whose streams go elsewhere gets
        // none, so no TIOCSTI through /dev/tty either. A rule without a path would allow everything.
        let (read_own, tty, ioctl) = if terminals.is_empty() {
            (String::new(), "", String::new())
        } else {
            let tty = " (literal \"/dev/tty\")";
            (
                format!("(allow file-read*{tty}{own})"),
                tty,
                format!("(allow file-ioctl{tty}{own})"),
            )
        };
        // Beneath a granted folder: new regular files and folders only (no links, FIFOs or
        // devices), data, and removal of what is beneath, not of the folder itself; no modes,
        // owners, times or extended attributes. The sandbox cannot tell a new file from an old
        // one, so files there can be written again.
        let writes: String = folders
            .iter()
            .map(|path| {
                format!(
                    "(allow file-write-create (require-all (subpath \"{path}\") \
                     (require-any (vnode-type REGULAR-FILE) (vnode-type DIRECTORY))))\
                     (allow file-write-data (subpath \"{path}\"))\
                     (allow file-write-unlink (require-all (subpath \"{path}\") \
                     (require-not (literal \"{path}\"))))"
                )
            })
            .collect();
        let text = format!(
            "(version 1)(deny default)\
             (allow file-read* (require-not (regex #\"^/dev/(tty|pty|cu[.]|console)\"))){read_own}\
             (allow file-write-data (literal \"/dev/null\"){tty}{own}){ioctl}\
             (allow signal (target self))\
             (allow process-info* (target self))\
             (allow sysctl-read)\
             (allow file-map-executable (subpath \"/usr/lib\") (subpath \"/System\")){writes}"
        );
        std::ffi::CString::new(text).ok()
    }

    /// The terminals among the standard streams, by path; only plain device names, letters and
    /// digits with dots, dashes and underscores after the first (`/dev/cu.usbserial-10`), which
    /// the profile's text can hold as they are.
    fn own_terminals() -> Vec<String> {
        let mut found = Vec::new();
        for stream in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
            let mut name = [0 as libc::c_char; 128];
            // SAFETY: ttyname_r writes a NUL-terminated name of at most the buffer's length.
            if unsafe { libc::ttyname_r(stream, name.as_mut_ptr(), name.len()) } != 0 {
                continue;
            }
            // SAFETY: the call above wrote a NUL-terminated name into `name`.
            let path = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) };
            let path = path.to_string_lossy().into_owned();
            let plain = path.strip_prefix("/dev/").is_some_and(|rest| {
                rest.bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                    && (rest.bytes()).all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            });
            if plain && !found.contains(&path) {
                found.push(path);
            }
        }
        found
    }
    /// CS_OPS_STATUS of sys/codesign.h, and the status flags it reports: the hardened runtime, the
    /// get-task-allow entitlement, which lets a debugger in anyway, and library validation, kept
    /// (`CS_REQUIRE_LV`) or forced (`CS_FORCED_LV`), which the disable-library-validation
    /// entitlement turns off.
    const STATUS: libc::c_uint = 0;
    const RUNTIME: u32 = 0x0001_0000;
    const GET_TASK_ALLOW: u32 = 0x0000_0004;
    const LIBRARY_VALIDATION: u32 = 0x0000_2000 | 0x0000_0010;

    /// The code-signing status flags of this process, `None` when they cannot be read.
    fn status() -> Option<u32> {
        let mut flags = 0u32;
        // SAFETY: csops writes at most the four bytes of status into `flags`, which lives for
        // the call; getpid takes nothing.
        let read = unsafe {
            csops(
                libc::getpid(),
                STATUS,
                (&raw mut flags).cast(),
                size_of::<u32>(),
            )
        } == 0;
        read.then_some(flags)
    }

    /// Whether the code signature keeps other processes of the user from the memory: the hardened
    /// runtime, without get-task-allow. `None` when the status cannot be read.
    pub(super) fn hardened() -> Option<bool> {
        status().map(|flags| flags & RUNTIME != 0 && flags & GET_TASK_ALLOW == 0)
    }

    /// [`memory_reading`] for a program with a window, which no sandbox keeps from loading code:
    /// confirmed only where the status shows library validation too, as without library
    /// validation a plug-in from a folder the user's other programs can write, such as a colour
    /// picker of `~/Library/ColorPickers`, may load and run in it. The hardened runtime includes
    /// library validation, but signed ad hoc with it alone a program's status shows none, so it
    /// cannot be confirmed; `codesign --options runtime,library` sets it in the status.
    pub(super) fn memory_reading_for_window() -> Outcome {
        match memory_reading() {
            Outcome::Confirmed if status().is_none_or(|flags| flags & LIBRARY_VALIDATION == 0) => {
                Outcome::Unknown
            }
            outcome => outcome,
        }
    }

    /// What becomes of `NoMemoryReading`: debuggers refused from now on, which stops ptrace, not
    /// task_for_pid, so only the signature's hardened runtime, without get-task-allow, keeps a
    /// debugging tool of the user from the memory.
    pub(super) fn memory_reading() -> Outcome {
        match (refuse_debuggers(), hardened()) {
            (Outcome::Confirmed, Some(true)) => Outcome::Confirmed,
            (Outcome::Confirmed, _) => Outcome::Unknown,
            (refused, _) => refused,
        }
    }

    /// P_TRACED of sys/proc.h, as `kern.proc.pid` reports it in `kp_proc.p_flag`.
    const TRACED: i32 = 0x0000_0800;

    /// Refuses a debugger from now on (`PT_DENY_ATTACH`). A process that a debugger already traces
    /// would end at the call, so it is left as it is, and reads as refused. No public call reads
    /// the refusal back: the kernel's answer stands for it.
    pub(super) fn refuse_debuggers() -> Outcome {
        match traced() {
            None => Outcome::Unknown,
            Some(true) => Outcome::Refused,
            Some(false) => {
                // SAFETY: PT_DENY_ATTACH takes no process, address or data and touches no memory.
                let denied =
                    unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, ptr::null_mut(), 0) } == 0;
                if denied {
                    Outcome::Confirmed
                } else {
                    Outcome::Refused
                }
            }
        }
    }

    /// Whether a debugger traces this process, as `kern.proc.pid` reports it.
    fn traced() -> Option<bool> {
        let pid = libc::pid_t::try_from(std::process::id()).ok()?;
        super::process_record(pid).map(|record| record.flags & TRACED != 0)
    }

    /// Whether this crate's profile went in, in this process or one it was forked from: the
    /// sandbox is inherited, and a second profile is refused.
    static ENTERED: AtomicBool = AtomicBool::new(false);

    /// The folders the profile in place grants, once this crate put it in.
    static GRANTED: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

    /// Whether this crate's profile is in place.
    pub(super) fn entered() -> bool {
        ENTERED.load(Ordering::Relaxed)
    }

    /// PROC_PIDREGIONPATHINFO and struct proc_regionwithpathinfo of sys/proc_info.h, which libc
    /// lacks: a region, and the file it maps, left zero when it maps none.
    const PROC_PIDREGIONPATHINFO: libc::c_int = 8;
    #[repr(C)]
    struct RegionWithPath {
        region: RegionInfo,
        file: libc::vnode_info_path,
    }
    #[repr(C)]
    struct RegionInfo {
        protection: u32,
        max_protection: u32,
        inheritance: u32,
        flags: u32,
        offset: u64,
        behavior: u32,
        user_wired_count: u32,
        user_tag: u32,
        pages_resident: u32,
        pages_shared_now_private: u32,
        pages_swapped_out: u32,
        pages_dirtied: u32,
        ref_count: u32,
        shadow_depth: u32,
        share_mode: u32,
        private_pages_resident: u32,
        shared_pages_resident: u32,
        obj_id: u32,
        depth: u32,
        address: u64,
        size: u64,
    }
    /// PROC_REGION_SUBMAP and PROC_REGION_SHARED of sys/proc_info.h.
    const PROC_REGION_SUBMAP: u32 = 1;
    const PROC_REGION_SHARED: u32 = 2;
    /// The share modes of mach/vm_region.h that tell more than "shared".
    const SM_COW: u32 = 1;
    const SM_PRIVATE: u32 = 2;
    const SM_EMPTY: u32 = 3;
    const SM_TRUESHARED: u32 = 5;
    const SM_PRIVATE_ALIASED: u32 = 6;
    const SM_LARGE_PAGE: u32 = 8;
    /// VM_MEMORY_GENEALOGY of mach/vm_statistics.h: the tag of the buffer `os_log` shares with
    /// the log daemon, which the sandbox brings in as isolation starts.
    const LOG_BUFFER_TAG: u32 = 78;

    pub(super) fn shared_mappings() -> Option<Vec<crate::SharedMapping>> {
        let regions = regions()?;
        // How many of this process's own regions map each object, by its number and references:
        // a submap's belong to the system's shared map, and an empty one reads a count of 0.
        let mut ours = std::collections::BTreeMap::<(u32, u32), usize>::new();
        for (region, _, _) in &regions {
            if region.flags & PROC_REGION_SUBMAP == 0 && region.share_mode != SM_EMPTY {
                *ours.entry((region.obj_id, region.ref_count)).or_default() += 1;
            }
        }
        // The logging buffer is left out when it is the one region that looks like it: isolation
        // itself brings it in, and writes there reach the system log, as `os_log` calls do.
        let log_buffers = (regions.iter())
            .filter(|(region, _, maps_file)| log_buffer(region, *maps_file))
            .count();
        let mut found = Vec::new();
        for (region, path, maps_file) in regions {
            let elsewhere = usize::try_from(region.ref_count).ok()?
                > ours
                    .get(&(region.obj_id, region.ref_count))
                    .copied()
                    .unwrap_or(0);
            let reaches_others = match region.share_mode {
                // Taken to reach no one: an object above another (copy-on-write), nothing mapped
                // yet, superpages, and an object the system found only in this process.
                SM_COW | SM_EMPTY | SM_LARGE_PAGE | SM_PRIVATE_ALIASED => false,
                // An object of a pager, as a file's, mapped once with one more reference reads
                // as private and keeps a count of 2; so does a file mapped once, which reads 1
                // while written out, and a copy that holds all its pages, as dyld maps a
                // program's data: only a copy has pages found above another object, or swapped
                // out of itself.
                SM_PRIVATE => {
                    region.ref_count > 1
                        || (maps_file
                            && region.pages_shared_now_private == 0
                            && region.pages_swapped_out == 0)
                }
                // Not compared with this process's other regions by the system: an allocator's
                // guard pages, one object mapped twice, have no references beyond them.
                SM_TRUESHARED => elsewhere,
                // SM_SHARED and SM_SHARED_ALIASED: references beyond this process.
                _ => true,
            };
            // Memory a child of fork would share counts whatever its mode. A submap, as the
            // system's shared library cache is mapped, is no mapping of the program's.
            let shared = region.inheritance == libc::VM_INHERIT_SHARE as u32 || reaches_others;
            let shared = shared && region.flags & PROC_REGION_SUBMAP == 0;
            let left_out = log_buffers == 1 && log_buffer(&region, maps_file);
            if shared && !left_out && region.max_protection & libc::VM_PROT_WRITE as u32 != 0 {
                found.push(crate::SharedMapping {
                    start: usize::try_from(region.address).ok()?,
                    length: usize::try_from(region.size).ok()?,
                    name: String::from_utf8_lossy(&path).into_owned(),
                });
            }
        }
        Some(found)
    }

    /// Whether `region` looks like the buffer `os_log` shares with the log daemon: its tag, no
    /// file, kept from children, and shared. A region made to look the same cannot be told apart.
    fn log_buffer(region: &RegionInfo, maps_file: bool) -> bool {
        region.user_tag == LOG_BUFFER_TAG
            && !maps_file
            && region.inheritance == libc::VM_INHERIT_NONE as u32
            && region.flags & PROC_REGION_SHARED != 0
    }

    /// Every region of this process, the path of the file it maps, empty for none, and whether
    /// it maps one; `None` when the walk was cut short or missed the code, stack or heap of this
    /// process.
    fn regions() -> Option<Vec<(RegionInfo, Vec<u8>, bool)>> {
        let size = libc::c_int::try_from(std::mem::size_of::<RegionWithPath>()).ok()?;
        // SAFETY: getpid takes nothing and only answers.
        let pid = unsafe { libc::getpid() };
        let heap = std::hint::black_box(Box::new(0u8));
        let landmarks = [
            regions as *const () as usize as u64,
            &raw const size as usize as u64,
            &raw const *heap as usize as u64,
        ];
        let mut seen = [false; 3];
        let mut found = Vec::new();
        let mut address = 0u64;
        loop {
            let mut info = std::mem::MaybeUninit::<RegionWithPath>::zeroed();
            // SAFETY: the call writes at most `size` bytes, the size of the struct given.
            let got = unsafe {
                libc::proc_pidinfo(
                    pid,
                    PROC_PIDREGIONPATHINFO,
                    address,
                    info.as_mut_ptr().cast(),
                    size,
                )
            };
            if got == 0 {
                // EINVAL: no region at or after the address, the end; any other error leaves
                // the walk unread.
                if io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
                    break;
                }
                return None;
            }
            if got != size {
                return None;
            }
            // SAFETY: zeroed, then filled whole by the call that returned its size.
            let RegionWithPath { region, file } = unsafe { info.assume_init() };
            let end = region.address.checked_add(region.size)?;
            for (landmark, seen) in landmarks.iter().zip(&mut seen) {
                *seen |= (region.address..end).contains(landmark);
            }
            let path: Vec<u8> = (file.vip_path.as_flattened().iter())
                .map(|&unit| u8::from_ne_bytes(unit.to_ne_bytes()))
                .take_while(|&byte| byte != 0)
                .collect();
            let maps_file = file.vip_vi.vi_type != 0 || !path.is_empty();
            if end <= address {
                return None;
            }
            address = end;
            found.push((region, path, maps_file));
        }
        drop(heap);
        seen.iter().all(|&seen| seen).then_some(found)
    }

    /// The real paths of `folders`, for the profile, or `None` when one is no longer the new,
    /// empty folder made, or its path holds a character the profile's text cannot.
    pub(super) fn folder_paths(folders: &[&crate::WritableFolder]) -> Option<Vec<String>> {
        use std::os::fd::AsRawFd;
        folders
            .iter()
            .map(|folder| {
                if !folder.still_new() {
                    return None;
                }
                let mut path = [0 as libc::c_char; libc::PATH_MAX as usize];
                // SAFETY: F_GETPATH writes a NUL-terminated path of at most PATH_MAX bytes.
                if unsafe { libc::fcntl(folder.as_raw_fd(), libc::F_GETPATH, path.as_mut_ptr()) }
                    == -1
                {
                    return None;
                }
                // SAFETY: the call above wrote a NUL-terminated path into `path`.
                let path = unsafe { std::ffi::CStr::from_ptr(path.as_ptr()) };
                let path = path.to_str().ok()?;
                (path.starts_with('/') && !path.contains(['"', '\\'])).then(|| path.to_owned())
            })
            .collect()
    }

    /// Enters the sandbox, for the whole process and for good, and returns what became of the
    /// network and of file writes, and whether this call put it in with `folders`. A refusal read
    /// back without this crate's profile in place may come from the folder or from another
    /// sandbox, which says nothing of the rest: unknown.
    pub(super) fn enter_sandbox(folders: &[String]) -> (Outcome, Outcome, bool) {
        // One call at a time: of two at once the second is refused, and must still find the
        // first one's success.
        static ENTERING: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _entering = ENTERING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut granted = false;
        if !ENTERED.load(Ordering::Relaxed)
            && let Some(profile) = profile(folders)
        {
            let mut error = ptr::null_mut();
            // SAFETY: the profile is a NUL-terminated text; on a failure the call allocates a
            // message into `error`, freed below.
            let entered = unsafe { sandbox_init(profile.as_ptr(), 0, &mut error) } == 0;
            if !error.is_null() {
                // SAFETY: frees the message sandbox_init allocated, once.
                unsafe { sandbox_free_error(error) };
            }
            // Never back to false: a profile that went in stays in, with its folders.
            ENTERED.fetch_or(entered, Ordering::Relaxed);
            if entered {
                let _ = GRANTED.set(folders.to_vec());
            }
            granted = entered && !folders.is_empty();
        }
        let outcome = |refused: bool| match (ENTERED.load(Ordering::Relaxed), refused) {
            (true, true) => Outcome::Confirmed,
            (false, true) => Outcome::Unknown,
            (_, false) => Outcome::Refused,
        };
        // The probe keeps out of the folders the profile in place grants, whichever call put it.
        let grants = GRANTED.get().map_or(folders, Vec::as_slice);
        let files = file_writes_refused(grants).map_or(Outcome::Unknown, outcome);
        (outcome(network_refused()), files, granted)
    }

    /// Probes exclusive creation in the temporary directory, then /private/tmp, each where it
    /// exists outside the granted folders; a refusal that is not the sandbox's, as of a folder this
    /// user may not write to, tries the next, and `None` is none left. An existing file is never
    /// opened or truncated. After successful creation, cleanup attempts to unlink the probe path.
    fn file_writes_refused(folders: &[String]) -> Option<bool> {
        // As the sandbox may compare names: without regard to letter case.
        let granted = |place: &std::path::Path| {
            let place = std::fs::canonicalize(place)
                .unwrap_or_else(|_| place.to_owned())
                .to_string_lossy()
                .to_lowercase();
            (folders.iter())
                .any(|folder| std::path::Path::new(&place).starts_with(folder.to_lowercase()))
        };
        // Only folders that exist: a TMPDIR that leads nowhere answers NotFound, which says
        // nothing of the sandbox.
        let places = [std::env::temp_dir(), "/private/tmp".into()]
            .into_iter()
            .filter(|place| place.is_dir() && !granted(place));
        for place in places {
            // A name no other user can take first, as /private/tmp is everyone's.
            let mut random = [0u8; 8];
            // SAFETY: getentropy fills the 8 bytes given, well within its 256.
            if unsafe { libc::getentropy(random.as_mut_ptr().cast(), random.len()) } != 0 {
                return None;
            }
            let path = place.join(format!(
                "secret-protection-core-{}-{:016x}",
                std::process::id(),
                u64::from_ne_bytes(random)
            ));
            let made = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path);
            if made.is_ok() {
                let _ = std::fs::remove_file(&path);
            }
            // Untold by a name taken first, or a refusal that is not the sandbox's: the next place.
            if let Some(refused) = refusal(&made) {
                return Some(refused);
            }
        }
        None
    }

    /// Whether `made` met the sandbox's refusal, `EPERM`; `None` where it failed for another
    /// reason, which tells nothing of the sandbox, such as `EACCES`, a folder's own mode.
    fn refusal<T>(made: &io::Result<T>) -> Option<bool> {
        match made {
            Ok(_) => Some(false),
            Err(error) => (error.raw_os_error() == Some(libc::EPERM)).then_some(true),
        }
    }

    /// Whether the sandbox refuses to bind or connect a UDP socket on the loopback address, which
    /// sends nothing.
    fn network_refused() -> bool {
        refuses(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)), |socket| {
            // The discard port: nothing would answer even with a network.
            socket.connect((Ipv4Addr::LOCALHOST, 9))
        })
    }

    /// Whether the `bound` socket's bind or, once it was bound, its `connect` met the sandbox's
    /// refusal, `EPERM`. Not met by a success, nor by a failure for another reason, such as a system
    /// out of sockets, after which no connection is even tried.
    fn refuses<S>(bound: io::Result<S>, connect: impl FnOnce(S) -> io::Result<()>) -> bool {
        refusal(&bound.and_then(connect)) == Some(true)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// A file made shows that nothing refuses it, and only `EPERM` that the sandbox does: a
        /// folder's mode, a name taken or a volume that only reads says nothing of it.
        #[test]
        fn only_the_sandbox_s_refusal_of_a_file_counts() {
            assert_eq!(refusal(&Ok(())), Some(false));
            for (code, told) in [
                (libc::EPERM, Some(true)),
                (libc::EACCES, None),
                (libc::EEXIST, None),
                (libc::EROFS, None),
            ] {
                let made: io::Result<()> = Err(io::Error::from_raw_os_error(code));
                assert_eq!(refusal(&made), told, "{code}");
            }
        }

        /// Only `EPERM` counts, from the bind or the connection; a socket never bound is never
        /// connected, and what the report then says claims neither call went through.
        #[test]
        fn only_the_sandbox_s_refusal_of_a_socket_counts() {
            let failed = |code: libc::c_int| Err(io::Error::from_raw_os_error(code));
            assert!(refuses(Ok(()), |()| failed(libc::EPERM)));
            assert!(!refuses(Ok(()), |()| failed(libc::ENETUNREACH)));
            assert!(!refuses(Ok(()), |()| Ok(())));
            for (code, counts) in [(libc::EPERM, true), (libc::EMFILE, false)] {
                let bound: io::Result<()> = failed(code);
                let answer = refuses(bound, |()| unreachable!("connected without a socket"));
                assert_eq!(answer, counts, "{code}");
            }
            let said = super::super::evidence(crate::Protection::NoNewSockets, Outcome::Refused);
            assert!(
                said.is_some_and(|said| !said.contains("connected")),
                "{said:?}"
            );
        }
    }
}

/// What `kern.proc.pid` tells of a process: `p_flag` and `p_stat` of its `kp_proc`.
struct ProcessRecord {
    #[cfg_attr(
        not(target_os = "macos"),
        expect(dead_code, reason = "tracing is looked at on macOS alone")
    )]
    flags: i32,
    state: u8,
}

/// The record of the process `pid`; `None` where the system does not tell it.
fn process_record(pid: libc::pid_t) -> Option<ProcessRecord> {
    /// The size of `struct kinfo_proc` (sys/sysctl.h) on a 64-bit system, and the offsets in it of
    /// `p_flag`, `p_stat` and `p_pid` of its `kp_proc` (sys/proc.h), after a 16-byte union and two
    /// pointers.
    const BYTES: usize = 648;
    const FLAG: usize = 32;
    const STATE: usize = 36;
    const PID: usize = 40;
    let mut name = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
    let mut info = [0u8; BYTES];
    let mut size = info.len();
    // SAFETY: sysctl reads the four parts of the name and writes at most `size` bytes into `info`
    // and their number into `size`, all of which live for the call.
    let read = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            4,
            info.as_mut_ptr().cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    } == 0;
    let word = |at: usize| i32::from_ne_bytes([info[at], info[at + 1], info[at + 2], info[at + 3]]);
    (read && size == BYTES && word(PID) == pid).then_some(ProcessRecord {
        flags: word(FLAG),
        state: info[STATE],
    })
}

/// Whether the system has marked the process `pid` as stopped (`SSTOP`), which it does before it
/// holds its threads; `None` where it does not tell.
pub(super) fn marked_stopped(pid: libc::pid_t) -> Option<bool> {
    process_record(pid).map(|record| u32::from(record.state) == libc::SSTOP)
}

#[cfg(target_os = "macos")]
mod awake;
#[cfg(target_os = "macos")]
mod capture;
#[cfg(target_os = "macos")]
mod hibernation;
#[cfg(target_os = "macos")]
pub(crate) use awake::Awake;
#[cfg(target_os = "macos")]
pub(crate) use capture::exclude_from_capture;
#[cfg(target_os = "macos")]
mod acl;
#[cfg(target_os = "macos")]
pub(crate) use acl::{listed_access, owners_ignored};

/// [`crate::hardened_signature`].
#[cfg(target_os = "macos")]
pub(crate) fn hardened_signature() -> Option<bool> {
    macos::hardened()
}

/// What macOS reports of its swap (`vm.swapusage`), with the prefix of the swap files where it
/// reports it unencrypted ([`crate::swap_state`]).
#[cfg(target_os = "macos")]
pub(crate) fn swap_state() -> Result<crate::SwapState, crate::SwapError> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: xsw_usage holds integers alone, for which zero bytes are a value.
    let mut usage: libc::xsw_usage = unsafe { std::mem::zeroed() };
    let mut size = size_of::<libc::xsw_usage>();
    // SAFETY: the name is NUL-terminated; the call writes at most `size` bytes into `usage`, and
    // their number into `size`.
    let read = unsafe {
        libc::sysctlbyname(
            c"vm.swapusage".as_ptr(),
            (&raw mut usage).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } == 0;
    if !read || size != size_of::<libc::xsw_usage>() {
        return Err(crate::SwapError::Unreadable);
    }
    if let Some(state) = crate::swap::reported_swap(usage.xsu_encrypted != 0, usage.xsu_pagesize) {
        return Ok(state);
    }
    let mut prefix = [0_u8; 1024];
    let mut size = prefix.len();
    // SAFETY: as above, a text of at most `size` bytes into `prefix`.
    let read = unsafe {
        libc::sysctlbyname(
            c"vm.swapfileprefix".as_ptr(),
            prefix.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } == 0;
    let text = prefix.get(..size).unwrap_or_default();
    let text = text.split(|&byte| byte == 0).next().unwrap_or_default();
    if !read || text.is_empty() {
        return Err(crate::SwapError::Unreadable);
    }
    Ok(crate::SwapState::Unencrypted(vec![
        std::ffi::OsStr::from_bytes(text).into(),
    ]))
}

/// Whether macOS writes memory to its sleep image ([`crate::hibernation_possible`]): the mode it is
/// set to is other than 0, or where it has no such setting, the kernel's own, `kern.hibernatemode`.
/// A kernel without that one is built without hibernation, as the one of a virtual Mac on Apple
/// silicon: both come from one source file of xnu, `IOHibernateIO.cpp`.
#[cfg(target_os = "macos")]
pub(crate) fn hibernation_possible() -> Result<bool, crate::SwapError> {
    if let Some(mode) = hibernation::mode_set()? {
        return Ok(mode != 0);
    }
    let mut mode: libc::c_uint = 0;
    let mut size = size_of::<libc::c_uint>();
    // SAFETY: the name is NUL-terminated; the call writes at most `size` bytes into `mode`, and
    // their number into `size`.
    let read = unsafe {
        libc::sysctlbyname(
            c"kern.hibernatemode".as_ptr(),
            (&raw mut mode).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } == 0;
    if read && size == size_of::<libc::c_uint>() {
        Ok(mode != 0)
    } else if !read && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
        // An isolation that keeps the setting closed answers EPERM.
        Ok(false)
    } else {
        Err(crate::SwapError::Unreadable)
    }
}

/// The memory the system keeps wired for the process, which its locks are part of
/// ([`crate::lockable_bytes`]).
#[cfg(target_os = "macos")]
pub(crate) fn wired_bytes() -> Option<u64> {
    // SAFETY: rusage_info_v4 holds integers alone, for which zero bytes are a value.
    let mut usage: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    // SAFETY: writes the struct of the flavor named, which lives for the call.
    let read = unsafe {
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V4,
            (&raw mut usage).cast(),
        )
    } == 0;
    read.then_some(usage.ri_wired_size)
}

/// The bytes in the [`free_pages`] of the Mach statistics. The pages count in the kernel's size: an
/// Intel program under Rosetta 2 has pages of 4 KiB, a quarter of the kernel's, so `sysconf` would
/// tell a quarter.
pub(crate) fn free_memory() -> Option<u64> {
    unsafe extern "C" {
        /// Gives a send right back; mach/mach_port.h, which libc does not declare.
        fn mach_port_deallocate(
            task: libc::mach_port_t,
            name: libc::mach_port_t,
        ) -> libc::kern_return_t;
        /// The kernel's page size, from mach/vm_page_size.h.
        static vm_kernel_page_size: libc::vm_size_t;
    }
    // SAFETY: vm_statistics64 holds integers alone, for which zero bytes are a value.
    let mut statistics: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
    let mut count = libc::HOST_VM_INFO64_COUNT;
    #[allow(
        deprecated,
        reason = "libc points the Mach calls to the mach2 crate; the Mach API itself is stable"
    )]
    // SAFETY: mach_host_self returns a send right to the host port and takes nothing.
    let host = unsafe { libc::mach_host_self() };
    #[allow(
        deprecated,
        reason = "libc points the Mach calls to the mach2 crate; the Mach API itself is stable"
    )]
    // SAFETY: host_statistics64 writes at most `count` words, the size of vm_statistics64.
    let result = unsafe {
        libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            (&raw mut statistics).cast(),
            &raw mut count,
        )
    };
    // Each mach_host_self adds a send right, which would pile up in a program that asks again
    // and again; a failed release changes no answer.
    #[allow(
        deprecated,
        reason = "libc points the Mach calls to the mach2 crate; the Mach API itself is stable"
    )]
    // SAFETY: gives back the one right taken above, not used after.
    let _ = unsafe { mach_port_deallocate(libc::mach_task_self(), host) };
    if result != libc::KERN_SUCCESS {
        return None;
    }
    // SAFETY: the system library sets this constant before any code of the program runs.
    let page = u64::try_from(unsafe { vm_kernel_page_size }).ok()?;
    free_pages(&statistics).checked_mul(page)
}

/// The pages that the kernel gives a new allocation without swap ([`crate::available_memory`]), as
/// it counts them itself where it ends programs for want of memory: the free ones, and those of
/// files, which it drops or writes back there. The inactive ones are no such count: those of the
/// programs' own memory are among them, which it has to compress first, and then to swap out.
/// Pages read ahead of a file are in both figures, as speculative ones are among the free.
fn free_pages(statistics: &libc::vm_statistics64) -> u64 {
    let free = (statistics.free_count).saturating_sub(statistics.speculative_count);
    u64::from(free) + u64::from(statistics.external_page_count)
}

/// The shared mappings the process can write, region by region from the kernel: memory whose
/// writes reach a file or another holder, or which a child of fork would share, whose highest
/// protection allows writing. `None` when the walk cannot be read whole: an error other than its
/// end, or no region of the walk's own code, its stack or the heap. Not on iOS.
pub(crate) fn shared_mappings() -> Option<Vec<crate::SharedMapping>> {
    #[cfg(target_os = "macos")]
    return macos::shared_mappings();
    #[cfg(not(target_os = "macos"))]
    None
}

/// What a call observed for `protection` when it reports `outcome`, in words.
pub(crate) fn evidence(protection: Protection, outcome: Outcome) -> Option<&'static str> {
    use {Outcome as O, Protection as P};
    Some(match (protection, outcome) {
        (P::ProtectedReturns, O::Unsupported) => {
            "pointer authentication is the arm64e ABI, which Apple keeps for its own programs"
        }
        (P::NoCoreDumps, O::Confirmed) => "RLIMIT_CORE reads back 0",
        (P::NoCoreDumps, O::Refused) => "RLIMIT_CORE did not read back 0",
        (P::NotAdministrator, O::Confirmed | O::Refused) => {
            return super::unix::root::root_evidence(outcome);
        }
        (P::NotAdministrator, O::Unknown) => "the user IDs could not be read",
        (P::NoMemoryReading, O::Confirmed) => {
            "PT_DENY_ATTACH accepted with no debugger attached, under the hardened runtime without \
             get-task-allow"
        }
        (P::NoMemoryReading, O::Refused) => "a debugger is attached, or PT_DENY_ATTACH was refused",
        (P::NoMemoryReading, O::Unknown) => {
            "the process could not be asked whether it is traced, or it runs without the hardened \
             runtime or with get-task-allow, so a debugging tool of the user may read it, or, as a \
             program with a window, without library validation, so a plug-in may load in it"
        }
        (P::NoNewPrograms, O::Confirmed) => {
            "this crate's sandbox is in, and answers that it refuses a new program and a fork"
        }
        (P::NoNewPrograms, O::Unknown) => {
            "the sandbox could not answer whether it refuses a new program or a fork"
        }
        (P::NoNewPrograms, O::Refused) => {
            "the sandbox was not entered, or it allows a new program or a fork"
        }
        (P::NoNewSockets, O::Confirmed) => {
            "this crate's sandbox is in, and it refused the bind or the connection of a loopback \
             UDP socket"
        }
        (P::NoNewSockets, O::Refused) => {
            "the check with a UDP socket on the loopback address met no refusal by a sandbox (EPERM)"
        }
        (P::NoNewSockets, O::Unknown) => {
            "a UDP socket's bind or connection was refused, but this crate's sandbox profile is \
             not in"
        }
        (P::NoFileChanges, O::Confirmed) => {
            "this crate's sandbox is in, and a new file was refused"
        }
        (P::NoFileChanges, O::Refused) => "a new file was not refused",
        (P::NoFileChanges, O::Unknown) => {
            "a new file was refused, but this crate's sandbox profile is not in; or no trial told: \
             no folder to try one in lies outside the granted ones, there was no random name for \
             it, or it failed for a reason that is not the sandbox's (EPERM)"
        }
        (P::FolderWrites, O::Confirmed) => {
            "this call put the sandbox in with a write rule beneath each folder"
        }
        (P::FolderWrites, O::Refused) => {
            "a folder was no longer the new, empty one made, its path could not go into the \
             profile, or the sandbox was in already or refused"
        }
        (P::WholeProcess, O::Confirmed) => "this platform applies isolation at process scope",
        (P::NoControllingTerminal, O::Confirmed) => {
            "/dev/tty no longer opens: the process has no controlling terminal"
        }
        (P::NoControllingTerminal, O::Refused) => {
            "the process leads its session, which keeps its terminal, or TIOCNOTTY was refused"
        }
        (P::NoControllingTerminal, O::Unknown) => {
            "the terminal or the session and process IDs could not be checked"
        }
        _ => return None,
    })
}

/// The lowest address of the calling thread's stack: its top less its size, as the thread's own
/// record gives them, raised by a page; a record that gives none leaves a clearing below `here`
/// nothing to write. The page: on macOS on Apple silicon, whose pages are 16 KiB, a clearing of
/// the main thread that went 12 KiB above the record's end hit the guard page.
pub(crate) fn stack_end(here: usize, _step: usize) -> Option<super::StackEnd> {
    // SAFETY: both calls only read the calling thread's own record.
    let (top, size) = unsafe {
        let this = libc::pthread_self();
        (
            libc::pthread_get_stackaddr_np(this) as usize,
            libc::pthread_get_stacksize_np(this),
        )
    };
    let Some(end) = top.checked_sub(size).filter(|_| size > 0) else {
        return super::unread_end(here);
    };
    // A caller on another stack, as a coroutine's, gets nothing cleared.
    Some(super::StackEnd::at(if (end..top).contains(&here) {
        end.saturating_add(super::unix::page_size()).min(here)
    } else {
        here
    }))
}

#[cfg(test)]
mod tests {
    /// Memory that other programs wrote and do not use at the moment is not free, and a page read
    /// ahead of a file counts once.
    #[test]
    fn pages_that_go_to_swap_first_are_not_free() {
        // SAFETY: vm_statistics64 holds integers alone, for which zero bytes are a value.
        let mut told: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
        (told.free_count, told.speculative_count) = (100, 30);
        (told.external_page_count, told.internal_page_count) = (500, 4000);
        (told.active_count, told.inactive_count) = (2300, 2200);
        assert_eq!(super::free_pages(&told), 570);
    }
}
