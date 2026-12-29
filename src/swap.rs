// long: the swap checks of Linux and the cgroup readings share their readers, and the readers of
// the Windows registry's text stay here, apart from the system's calls, so that their tests and
// their fuzz target run on every host.
//! [`swap_state`] and [`unencrypted_swap`]: whether swap may write the memory of the process to a
//! disk unencrypted, [`swap_forbidden`]: whether the process's control group lets it use no swap at
//! all, and [`hibernation_possible`]: whether the system may write all memory to a disk. On
//! Linux and Android both read what the kernel writes, /proc/swaps, /proc/self/cgroup and
//! /proc/self/mountinfo, whose group names and mount points a user may choose; a form they do not
//! expect answers the cautious way. The swap check reads `vm.swapusage` and `vm.swapfileprefix` on
//! macOS and the registry's page files and their setting on Windows. The lists of groups and mounts
//! have the `cgroup` fuzz target, the numbers in a group's own files and the mount's in fdinfo
//! `proc_numbers`, and the registry's list of page files `page_files` (RUST-18). The kernel writes
//! `/proc/swaps` from the areas an administrator gave `swapon`, no input an attacker of the program
//! writes, so it has none.

use std::path::PathBuf;

/// Why [`swap_state`], [`unencrypted_swap`] or [`hibernation_possible`] could not tell.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapError {
    /// Swap is checked on Linux, Android, macOS and Windows only, hibernation on the same but
    /// Android.
    Unsupported,
    /// What the system says of its swap, /proc/swaps, the state macOS reports or the registry's
    /// settings on Windows, or of its hibernation, could not be read or has another form, so
    /// nothing is known.
    Unreadable,
}

impl std::fmt::Display for SwapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "swap or hibernation is not checked on this system",
            Self::Unreadable => "what the system says of its swap or hibernation could not be read",
        })
    }
}

impl std::error::Error for SwapError {}

/// What swap may do with the memory of the process, as [`swap_state`] found it.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwapState {
    /// There is no swap: nothing listed in /proc/swaps, a macOS that says it has none, a Windows
    /// without a page file. An administrator may still turn some on.
    Off,
    /// No swap is unencrypted: what there is, is encrypted or stays in memory, as zram without a
    /// backing device does. On Windows also where the list of page files could not be read and
    /// the setting that encrypts them holds: there may be none.
    Safe,
    /// These swap areas may write the memory to a disk unencrypted, named as
    /// [`unencrypted_swap`] names them.
    Unencrypted(Vec<PathBuf>),
}

/// The swap areas that may write the memory of the process to a disk unencrypted; empty when
/// there is none or all is safe, which [`swap_state`] tells apart. On Linux and Android their
/// paths in /proc/swaps, safe on dm-crypt as cryptsetup sets it up, LUKS2 on a drive that encrypts
/// by itself included, on LVM, RAID or dm-integrity built on it, on zram without a backing device,
/// or as a swap file on such a device; read it before isolation, which may refuse /proc and /sys.
/// On macOS the prefix of the
/// swap files where the system reports its swap unencrypted (`vm.swapusage`), as it is encrypted
/// on every Mac since OS X 10.7. On Windows the page files where the setting that encrypts them
/// (`NtfsEncryptPagingFile`) is off, or was changed since the start, as it takes effect at the
/// next; a page file on a volume that BitLocker encrypts is named all the same, as only that
/// setting counts. Neither system can keep a whole process out of swap, so a program may accept
/// encrypted swap where Linux offers a scope without it; locked pages stay out either way.
/// Hibernation writes all memory to a disk, locked pages too: see [`hibernation_possible`]. Show a
/// path through [`crate::displayable_os`].
pub fn unencrypted_swap() -> Result<Vec<PathBuf>, SwapError> {
    swap_state().map(unencrypted_of)
}

/// The areas of `state` that may write memory to a disk unencrypted.
fn unencrypted_of(state: SwapState) -> Vec<PathBuf> {
    match state {
        SwapState::Unencrypted(areas) => areas,
        SwapState::Off | SwapState::Safe => Vec::new(),
    }
}

/// Whether the system has swap, and whether what it has may write the memory of the process to a
/// disk unencrypted, as [`unencrypted_swap`] judges it: for a program that says which of the two
/// good answers holds.
pub fn swap_state() -> Result<SwapState, SwapError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::state_under(std::path::Path::new("/"))
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        crate::os::swap_state()
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        windows
    )))]
    {
        Err(SwapError::Unsupported)
    }
}

/// Whether the system may hibernate, which writes all memory to a disk, locked pages too: an
/// answer of this moment. On Linux, what the kernel offers in /sys/power/state, where it writes its
/// image to swap, encrypted as that is ([`swap_state`]), and which it does not offer while a
/// program holds secret memory (`memfd_secret`), this one included. On macOS, the mode `pmset`
/// shows as `hibernatemode` other than 0, as Mac laptops have it, read through IOKit, which
/// isolation closes: ask before it. On Windows, whether there is a hibernation file.
/// [`crate::KeepAwake`] keeps a system that may from going to sleep by itself. `Unsupported` on
/// Android and elsewhere.
pub fn hibernation_possible() -> Result<bool, SwapError> {
    #[cfg(target_os = "linux")]
    {
        linux::hibernation_under(std::path::Path::new("/"))
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        crate::os::hibernation_possible()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Err(SwapError::Unsupported)
    }
}

/// What macOS's `vm.swapusage` reports, `None` where it is swap that is not encrypted: `encrypted`
/// is its `xsu_encrypted`, and a page size of 0 its report where there is no swap at all, which
/// says unencrypted too.
#[cfg(any(target_os = "macos", test))]
pub(crate) const fn reported_swap(encrypted: bool, page_size: u32) -> Option<SwapState> {
    match (page_size, encrypted) {
        (0, _) => Some(SwapState::Off),
        (_, true) => Some(SwapState::Safe),
        (_, false) => None,
    }
}

/// What Windows's page files are to the memory of the process: `files` those it names, and
/// `encrypted` whether the setting that encrypts them holds since the start. Where it does, a list
/// that cannot be read changes nothing.
#[cfg(any(windows, test))]
pub(crate) fn page_file_state(
    files: Result<Vec<PathBuf>, SwapError>,
    encrypted: impl FnOnce() -> Result<bool, SwapError>,
) -> Result<SwapState, SwapError> {
    match files {
        Ok(files) if files.is_empty() => Ok(SwapState::Off),
        files => match encrypted()? {
            true => Ok(SwapState::Safe),
            false => files.map(SwapState::Unencrypted),
        },
    }
}

/// Whether a registry key written at `written` was written since Windows started, which `now`
/// less the `running` milliseconds Windows has run gives; times in FILETIME's 100 ns.
#[cfg(any(windows, test))]
pub(crate) fn written_since_start(written: u64, now: u64, running: u64) -> bool {
    /// A FILETIME counts 100 ns, 10,000 to a millisecond.
    const PER_MILLISECOND: u64 = 10_000;
    written > now.saturating_sub(running.saturating_mul(PER_MILLISECOND))
}

/// The page files a REG_MULTI_SZ value of Windows names, each as UTF-16: its strings end with a
/// NUL, and a NUL follows the last. `ExistingPageFiles` names each as `\??\C:\pagefile.sys`, with
/// the prefix of the system's object names, which is taken off, and `PagingFiles`, which is
/// `sized`, as `C:\pagefile.sys 0 0`, whose sizes are taken off too; in the other a name may end as
/// they do. `?:` for a drive Windows chooses stays.
#[cfg(any(windows, test, fuzzing))]
pub(crate) fn page_files(multi: &[u16], sized: bool) -> Vec<Vec<u16>> {
    let space = u16::from(b' ');
    let prefix: Vec<u16> = r"\??\".encode_utf16().collect();
    multi
        .split(|&unit| unit == 0)
        .filter(|text| !text.is_empty())
        .map(|text| {
            let mut path = text.strip_prefix(prefix.as_slice()).unwrap_or(text);
            // At most the two sizes, each a number after a space.
            for _ in 0..if sized { 2 } else { 0 } {
                if let Some(at) = path.iter().rposition(|&unit| unit == space)
                    && path[at + 1..]
                        .iter()
                        .all(|&unit| (u16::from(b'0')..=u16::from(b'9')).contains(&unit))
                    && at + 1 < path.len()
                {
                    path = &path[..at];
                }
            }
            path.to_vec()
        })
        .collect()
}

/// The page files Windows has, as [`page_files`] names them, from the values that `list` reads by
/// their names: those in use, an empty list where none is, or where that value is not there those
/// configured, which alone are given with sizes.
#[cfg(any(windows, test))]
pub(crate) fn page_files_of(
    list: impl Fn(&str) -> Result<Option<Vec<u16>>, SwapError>,
) -> Result<Vec<Vec<u16>>, SwapError> {
    Ok(match list("ExistingPageFiles")? {
        Some(used) => page_files(&used, false),
        None => page_files(&list("PagingFiles")?.unwrap_or_default(), true),
    })
}

/// Whether the control group of this process, or one above it, lets it use no swap now: cgroup
/// v2's `memory.swap.max` at 0, as `systemd-run -p MemorySwapMax=0` sets. A snapshot of the
/// policy, not of the memory, which docs/API.md details: ask before a secret is allocated. False
/// where that cannot be told for sure, as outside Linux and Android or outside the process's
/// cgroup namespace; read it before isolation.
pub fn swap_forbidden() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let membership = std::fs::read("/proc/self/cgroup").unwrap_or_default();
        let mounts = std::fs::read("/proc/self/mountinfo").unwrap_or_default();
        cgroup::swap_forbidden_with(&membership, &mounts, cgroup::limits_at)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        false
    }
}

/// What [`restart_without_swap`] found where it did not start the program again.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoSwap {
    /// The process's group lets it use no swap, as [`swap_forbidden`] reads it, whether the program
    /// was started so or started again.
    Forbidden,
    /// The variable `marker` is there already, and no limit reads back: mostly the program started
    /// again in a scope whose limit did not take, as under cgroup v1 or where the kernel does not
    /// count swap, but a variable the program inherited reads the same. It is not started again.
    NotTaken,
    /// The user's systemd made no scope that allows no swap: no user manager, as over SSH without
    /// lingering, in a container or WSL, or no `/usr/bin/systemd-run` or `/bin/echo`; or no first
    /// scope answered `/bin/echo $$` with `$$`, so the arguments could not be passed unchanged.
    NoScope,
    /// The program was not started again: `marker` is no variable name, its file at its path is
    /// not the one running, replaced or deleted since its start, or systemd-run did not start.
    NotStarted,
    /// Swap is kept off on Linux only.
    Unsupported,
    /// The process's group, or one above it, limits its memory (cgroup v2's `memory.max` or
    /// `memory.high`, or cgroup v1's memory controller), or that could not be read for sure, as in
    /// a cgroup namespace of its own. The scope would lie outside that group, and the limit would
    /// be lost: the program is not started again.
    MemoryLimited,
}

/// On Linux, where the process's group lets it use swap, starts this program again with its
/// arguments in a scope of the user's systemd that allows it none (`systemd-run --user --scope -p
/// MemorySwapMax=0`), with the variable `marker` set, a name of the program's own; started again,
/// it says what holds there. systemd-run expands `${…}` and `$$` in a scope's command line unless
/// told `--expand-environment=no`, an option of version 254 on: a first scope runs `/bin/echo $$`
/// with the option, and where that answers `$$` the restart passes it too; where systemd-run does
/// not know it, a scope without it must answer `$$`, as before version 254. Where neither does, the
/// program goes on as it is (`NoScope`), as it does where no scope starts. Call it at the start of
/// `main`, after [`crate::serve`] and [`crate::close_inherited`] where the program uses them: the
/// process is replaced, and what it held or had not written out goes. It is started
/// again by its path, where the file there is the one running, by device and inode: a file put
/// there since that check, as an update does, starts instead, with the same arguments, which reach
/// it unchanged and are kept out of the scope's description, which systemd writes to the journal.
/// It is not started again where its group limits its memory, which the scope, another
/// group, would not (`MemoryLimited`). Where it cannot, it says why.
/// [`unencrypted_swap`] then tells what swap may still take.
pub fn restart_without_swap(marker: &str) -> NoSwap {
    #[cfg(target_os = "linux")]
    {
        restart::without_swap(marker)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = marker;
        NoSwap::Unsupported
    }
}

/// The start in a scope without swap.
#[cfg(target_os = "linux")]
mod restart {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    use super::NoSwap;

    /// The program that asks the user's systemd for a scope, by its own path: no search of PATH.
    const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
    /// A scope of the user's whose processes may use no swap; its name and the program follow. It
    /// is described in words of its own: systemd writes the description to the user's journal,
    /// which stays on the disk, and without one that is the program's whole command line.
    const NO_SWAP_SCOPE: [&str; 7] = [
        "--user",
        "--scope",
        "--quiet",
        "--collect",
        "-p",
        "MemorySwapMax=0",
        "--description=A program without swap",
    ];

    /// The option that keeps systemd-run from expanding `${…}` and `$$` in a scope's command line,
    /// which it does from version 254, the version that brought the option.
    const LITERAL: &str = "--expand-environment=no";

    fn scope(name: Option<String>, literal: bool) -> Command {
        let mut command = Command::new(SYSTEMD_RUN);
        (command.args(NO_SWAP_SCOPE).args(literal.then_some(LITERAL)))
            .args(name)
            .arg("--");
        command
    }

    /// Whether `path` and `running` lead to one regular file, by device and inode: false where
    /// either cannot be read. `/proc/self/exe` leads to the program running, deleted or not.
    pub(super) fn same_file(path: &std::path::Path, running: &std::path::Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(path), std::fs::metadata(running)) {
            (Ok(named), Ok(running)) => {
                named.is_file() && (named.dev(), named.ino()) == (running.dev(), running.ino())
            }
            _ => false,
        }
    }

    /// How a scope passes a command line unchanged: with the option where a first scope with it
    /// answers `/bin/echo $$` with `$$`, without it where one without it does, as a systemd-run
    /// that does not know the option; `None` where neither does, or no scope starts.
    fn literal_scope() -> Option<bool> {
        let unchanged = |literal| {
            let output = scope(None, literal)
                .args(["/bin/echo", "$$"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .ok()?;
            Some(output.status.success() && output.stdout == b"$$\n")
        };
        if unchanged(true)? {
            return Some(true);
        }
        unchanged(false)?.then_some(false)
    }

    pub(super) fn without_swap(marker: &str) -> NoSwap {
        if marker.is_empty() || marker.contains(['=', '\0']) {
            return NoSwap::NotStarted;
        }
        if super::swap_forbidden() {
            return NoSwap::Forbidden;
        }
        // Started again already: a limit that did not take does not start it again and again.
        if std::env::var_os(marker).is_some() {
            return NoSwap::NotTaken;
        }
        if super::cgroup::memory_limited() {
            return NoSwap::MemoryLimited;
        }
        // A scope tried first, as the program is gone once systemd-run has taken its place; it
        // tells too how the command line reaches the program unchanged.
        let Some(literal) = literal_scope() else {
            return NoSwap::NoScope;
        };
        // A program file replaced or deleted since its start is not started again: the file at
        // the path must be the one running, by device and inode, not one that only takes the
        // place, or the name with " (deleted)" that Linux gives a deleted program. The file is
        // started by its path: one put there after this look, as an update does, starts instead.
        let Some(program) = std::env::current_exe()
            .ok()
            .filter(|path| same_file(path, std::path::Path::new("/proc/self/exe")))
        else {
            return NoSwap::NotStarted;
        };
        // A name of its own: systemd names a scope after the process, which keeps its number and
        // may already be in the scope of that name.
        let started = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        let name = format!("--unit=no-swap-{}-{started}", std::process::id());
        in_place_of_this(
            scope(Some(name), literal)
                .arg(program)
                .args(std::env::args_os().skip(1))
                .env(marker, "1"),
        );
        NoSwap::NotStarted
    }

    /// Starts `command` in this program's place: comes back only where that failed, as for a list
    /// of arguments too long with the scope's own.
    fn in_place_of_this(command: &mut Command) {
        let _ = crate::os::keeping_sigpipe(|| command.exec());
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_option_comes_before_the_program() {
            let command = scope(Some("--unit=name".to_owned()), true);
            let options: Vec<_> = command.get_args().collect();
            assert_eq!(
                options[NO_SWAP_SCOPE.len()..],
                [LITERAL, "--unit=name", "--"]
            );
            assert_eq!(scope(None, false).get_args().last(), Some("--".as_ref()));
        }

        #[test]
        fn a_start_that_fails_leaves_a_closed_pipe_an_error_in_a_process_of_its_own() {
            crate::os::alone(
                module_path!(),
                "a_start_that_fails_leaves_a_closed_pipe_an_error",
            );
        }

        /// The program goes on after a start that failed: a write to a pipe no one reads is still
        /// the error it was, and does not end it.
        #[test]
        #[ignore = "run in a process of its own by the check above"]
        fn a_start_that_fails_leaves_a_closed_pipe_an_error() {
            use std::io::Write;
            if !crate::os::is_alone() {
                return;
            }
            let (reader, mut writer) = std::io::pipe().unwrap();
            drop(reader);
            let mut broken = || writer.write(b"x").map_err(|error| error.kind());
            assert_eq!(broken(), Err(std::io::ErrorKind::BrokenPipe));
            in_place_of_this(&mut Command::new("/nonexistent/program"));
            assert_eq!(broken(), Err(std::io::ErrorKind::BrokenPipe));
        }

        /// The program is started again only from a path to the very file running: not from a
        /// file put in its place, nor from one named as Linux names a deleted program; a file
        /// renamed, or whose own name ends so, still is the one.
        #[test]
        fn only_the_file_running_is_started_again() {
            use std::os::fd::AsRawFd;
            let base = crate::fixture_root("restart-identity");
            let program = base.join("program");
            std::fs::write(&program, "running").unwrap();
            let held = std::fs::File::open(&program).unwrap();
            let running = std::path::PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
            assert!(same_file(&program, &running));
            let renamed = base.join("program (deleted)");
            std::fs::rename(&program, &renamed).unwrap();
            assert!(same_file(&renamed, &running));
            std::fs::remove_file(&renamed).unwrap();
            // The kernel's name of the deleted file, and a file put at the old path.
            std::fs::write(&renamed, "another").unwrap();
            std::fs::write(&program, "another").unwrap();
            assert!(!same_file(&renamed, &running));
            assert!(!same_file(&program, &running));
            assert!(!same_file(&base.join("missing"), &running));
            assert!(!same_file(&base, &base));
            drop(held);
            std::fs::remove_dir_all(&base).unwrap();
        }
    }
}

/// The process's group in cgroup v2, the only version that says in one file that a group may use
/// no swap, and the room its memory controller leaves, in v1 or v2. The /proc files are read as
/// bytes, split at line breaks alone: a group's name keeps every byte, a carriage return too, and
/// a record of another form answers false or tells no room.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) mod cgroup {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path, PathBuf};

    /// Where the process's group lies: the cgroup2 mount, or v1's of the memory controller, by
    /// the ID mountinfo gives it, the group's folder under that mount's point, and how many groups
    /// above it the mount shows.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) struct Place {
        pub(crate) mount: u64,
        pub(crate) folder: PathBuf,
        pub(crate) above: usize,
    }

    /// [`super::swap_forbidden`] for the given /proc files, with `limits` reading the
    /// `memory.swap.max` files at the group's place.
    pub(super) fn swap_forbidden_with(
        membership: &[u8],
        mounts: &[u8],
        limits: impl Fn(&Place) -> Option<Vec<Vec<u8>>>,
    ) -> bool {
        (place(membership, mounts).and_then(|place| limits(&place)))
            .is_some_and(|limits| limits.iter().any(|max| max.trim_ascii() == b"0"))
    }

    /// The `memory.swap.max` of the group at `place` and of each group above it on that mount, as
    /// [`files_up`] reads them; a group without the file is passed over.
    pub(super) fn limits_at(place: &Place) -> Option<Vec<Vec<u8>>> {
        let levels = files_up(place, &["memory.swap.max"])?;
        Some(levels.into_iter().flatten().flatten().collect())
    }

    /// [`memory_limited`]'s files of each group; [`memory_room`] counts both too.
    #[cfg(target_os = "linux")]
    const LIMITS: [&str; 2] = ["memory.max", "memory.high"];

    /// PROC_CGROUP_INIT_INO: the first cgroup namespace, whose number the kernel fixes. Another
    /// shows a part of the hierarchy as all of it, and a limit above that part not at all.
    #[cfg(target_os = "linux")]
    const FIRST_NAMESPACE: &str = "cgroup:[4026531835]";

    /// Whether the process's group, or one above it, may limit its memory: cgroup v2's
    /// `memory.max` or `memory.high` other than "max". Where that cannot be told for sure it counts
    /// as limited, as under v1's memory controller, whose groups are no longer read here, or in a
    /// cgroup namespace of its own.
    #[cfg(target_os = "linux")]
    pub(super) fn memory_limited() -> bool {
        let membership = std::fs::read("/proc/self/cgroup").unwrap_or_default();
        let mounts = std::fs::read("/proc/self/mountinfo").unwrap_or_default();
        !std::fs::read_link("/proc/self/ns/cgroup").is_ok_and(|name| name == *FIRST_NAMESPACE)
            || memory_limited_with(&membership, &mounts, |place| {
                each_up(place, &LIMITS, |file| file)
            })
    }

    /// [`memory_limited`] for the given /proc files, with `files` finding [`LIMITS`] of each group.
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn memory_limited_with(
        membership: &[u8],
        mounts: &[u8],
        files: impl Fn(&Place) -> Option<Vec<Vec<Found>>>,
    ) -> bool {
        let Some(place) = place(membership, mounts) else {
            return true;
        };
        // The mount shows every group above, only where it holds the hierarchy's root.
        let groups = groups(membership).and_then(|groups| groups.unified);
        let all = groups.map(|group| Path::new(OsStr::from_bytes(group)).components().skip(1));
        if all.map(Iterator::count) != Some(place.above) {
            return true;
        }
        let Some(levels) = files(&place) else {
            return true;
        };
        (levels.iter().flatten()).any(|file| match file {
            Found::Text(limit) => limit.trim_ascii() != b"max",
            Found::Missing => false,
            Found::Unread => true,
        })
    }

    /// A file of a group, as it was found.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Found {
        Text(Vec<u8>),
        /// The group has no such file, as the hierarchy's root or a group without the controller.
        Missing,
        /// It is there and could not be read, or lies on another mount.
        Unread,
    }

    /// Files of each group, the group's own first: `None` for one a group lacks.
    pub(crate) type Levels = Vec<Vec<Option<Vec<u8>>>>;

    /// The files `names` of the group at `place` and of each group above it on that mount, the
    /// group's own first, read through the group's folder, opened once: `None` unless the folder
    /// lies on that mount and lists this process in `cgroup.procs`, so that no mount moved or bound
    /// over the path, and no link above it, puts another folder there. A file a group lacks, or one
    /// on another mount, or one that cannot be read, is `None`.
    pub(crate) fn files_up(place: &Place, names: &[&str]) -> Option<Levels> {
        // A file that opens but cannot be read is one the group lacks, as one that does not open:
        // the other files of the group, and the other groups, still count.
        each_up(place, names, |file| match file {
            Found::Text(text) => Some(text),
            Found::Missing | Found::Unread => None,
        })
    }

    /// [`files_up`], each file as `take` takes it.
    fn each_up<T>(place: &Place, names: &[&str], take: impl Fn(Found) -> T) -> Option<Vec<Vec<T>>> {
        use std::os::fd::AsRawFd;
        let on_mount = |file: &File| mount_of_file(file) == Some(place.mount);
        let folder = open(&place.folder, libc::O_DIRECTORY).ok()?;
        // This thread's view: its descriptor table need not be the main thread's.
        let mut up = PathBuf::from(format!("/proc/thread-self/fd/{}", folder.as_raw_fd()));
        let members = (open(&up.join("cgroup.procs"), 0).ok())
            .filter(on_mount)
            .and_then(read)?;
        let own = std::process::id().to_string();
        if !members
            .split(|&byte| byte == b'\n')
            .any(|pid| pid == own.as_bytes())
        {
            return None;
        }
        let mut levels = Vec::with_capacity(place.above + 1);
        for _ in 0..=place.above {
            let mut files = Vec::with_capacity(names.len());
            for name in names {
                files.push(take(match open(&up.join(name), 0) {
                    Ok(file) if on_mount(&file) => read(file).map_or(Found::Unread, Found::Text),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Found::Missing,
                    _ => Found::Unread,
                }));
            }
            levels.push(files);
            up.push("..");
        }
        Some(levels)
    }

    /// Which cgroup version holds the memory controller of the process.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Version {
        V1,
        V2,
    }

    /// Without a limit, cgroup v1 shows `PAGE_COUNTER_MAX` pages, near 2^63 bytes: from 2^62 up a
    /// limit is none.
    const V1_NO_LIMIT_FROM: u64 = 1 << 62;

    /// The least room the process's groups leave for new memory, from its own up: a group's limit
    /// less what it uses, but for the file cache the kernel drops before it runs out; `None` where
    /// no group has a limit or the groups cannot be read for sure. Past `memory.high` the kernel
    /// ends nothing, but swaps the group's memory out and slows it down, so the lower of the two
    /// counts.
    pub(crate) fn memory_room() -> Option<u64> {
        let membership = std::fs::read("/proc/self/cgroup").unwrap_or_default();
        let mounts = std::fs::read("/proc/self/mountinfo").unwrap_or_default();
        memory_room_with(&membership, &mounts, files_up)
    }

    /// [`memory_room`] for the given /proc files, with `files` reading a group's files as
    /// [`files_up`] does.
    pub(super) fn memory_room_with(
        membership: &[u8],
        mounts: &[u8],
        files: impl Fn(&Place, &[&str]) -> Option<Levels>,
    ) -> Option<u64> {
        let (version, place) = memory_place(membership, mounts)?;
        let names: &[&str] = match version {
            Version::V2 => &["memory.max", "memory.current", "memory.stat", "memory.high"],
            Version::V1 => &["memory.stat", "memory.usage_in_bytes"],
        };
        let levels = files(&place, names)?;
        levels.iter().filter_map(|level| room(version, level)).min()
    }

    /// The room one group leaves, from its files as [`memory_room_with`] names them: `None` for a
    /// group without a limit. A use that cannot be read takes the whole limit.
    pub(crate) fn room(version: Version, files: &[Option<Vec<u8>>]) -> Option<u64> {
        let text = |at: usize| files.get(at).and_then(Option::as_deref);
        let (limit, used, stat, cache) = match version {
            Version::V2 => {
                let limits = [text(0), text(3)].into_iter().flatten();
                let limit = limits.filter_map(number).min()?;
                (limit, text(1), text(2), &b"inactive_file"[..])
            }
            Version::V1 => {
                let stat = text(0)?;
                let limit = stat_value(stat, b"hierarchical_memory_limit")?;
                if limit >= V1_NO_LIMIT_FROM {
                    return None;
                }
                (limit, text(1), Some(stat), &b"total_inactive_file"[..])
            }
        };
        let Some(used) = used.and_then(number) else {
            return Some(0);
        };
        let dropped = stat.and_then(|stat| stat_value(stat, cache)).unwrap_or(0);
        Some(limit.saturating_sub(used.saturating_sub(dropped)))
    }

    /// A number as the kernel writes it in a control file, decimal and then a line break.
    fn number(text: &[u8]) -> Option<u64> {
        std::str::from_utf8(text).ok()?.trim_ascii().parse().ok()
    }

    /// A value of memory.stat, whose lines are "name value".
    fn stat_value(stat: &[u8], name: &[u8]) -> Option<u64> {
        stat.split(|&byte| byte == b'\n').find_map(|line| {
            let value = line.strip_prefix(name)?.strip_prefix(b" ")?;
            number(value)
        })
    }

    /// `path` opened for reading as it is, no link, without waiting and as no controlling
    /// terminal, whatever turns up there, at a number above standard error, so that a closed
    /// standard input never reads it.
    fn open(path: &Path, flags: libc::c_int) -> std::io::Result<File> {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
        let file = (std::fs::OpenOptions::new().read(true))
            .custom_flags(flags)
            .open(path)?;
        crate::os::above_streams(file.into()).map(File::from)
    }

    fn read(mut file: File) -> Option<Vec<u8>> {
        let mut text = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut text).ok()?;
        Some(text)
    }

    /// The ID of the mount `file` lies on, from this thread's fdinfo, as mountinfo numbers mounts.
    pub(super) fn mount_of_file(file: &File) -> Option<u64> {
        use std::os::fd::AsRawFd;
        mount_id(&std::fs::read(format!("/proc/thread-self/fdinfo/{}", file.as_raw_fd())).ok()?)
    }

    /// The mount's ID in the text of a file of fdinfo.
    pub(crate) fn mount_id(info: &[u8]) -> Option<u64> {
        let line = info
            .split(|&byte| byte == b'\n')
            .find_map(|line| line.strip_prefix(b"mnt_id:"))?;
        std::str::from_utf8(line).ok()?.trim().parse().ok()
    }

    /// Where the process's group lies, under the last cgroup2 mount that holds it; `None` where
    /// cgroup v1's memory controller holds the process, or the group is outside the namespace
    /// (`..`) or every mount.
    pub(crate) fn place(membership: &[u8], mounts: &[u8]) -> Option<Place> {
        let groups = groups(membership)?;
        if groups.memory_v1.is_some() {
            return None;
        }
        place_under(groups.unified?, &mounts_of(mounts)?, |mount| {
            mount.kind == b"cgroup2"
        })
    }

    /// Where the process's memory controller lies: under the last mount of v1's memory hierarchy
    /// that holds its group there, where a v1 record names the controller, else under the last
    /// cgroup2 mount, as [`place`] finds it.
    pub(crate) fn memory_place(membership: &[u8], mounts: &[u8]) -> Option<(Version, Place)> {
        let groups = groups(membership)?;
        let mounts = mounts_of(mounts)?;
        match groups.memory_v1 {
            Some(group) => place_under(group, &mounts, |mount| {
                mount.kind == b"cgroup"
                    && (mount.options.split(|&byte| byte == b',')).any(|option| option == b"memory")
            })
            .map(|place| (Version::V1, place)),
            None => place_under(groups.unified?, &mounts, |mount| mount.kind == b"cgroup2")
                .map(|place| (Version::V2, place)),
        }
    }

    /// Where `group` lies under the last mount that `takes` and whose root holds it; `None` for a
    /// group outside the namespace (`..`) or every such mount.
    fn place_under(
        group: &[u8],
        mounts: &[Mount],
        takes: impl Fn(&Mount) -> bool,
    ) -> Option<Place> {
        let group = Path::new(OsStr::from_bytes(group));
        if (group.components()).any(|part| matches!(part, Component::ParentDir | Component::CurDir))
        {
            return None;
        }
        let (mount, below) = mounts.iter().rev().find_map(|mount| {
            let below = group
                .strip_prefix(Path::new(OsStr::from_bytes(&mount.root)))
                .ok()?;
            takes(mount).then_some((mount, below))
        })?;
        Some(Place {
            mount: mount.id,
            folder: mount.point.join(below),
            above: below.components().count(),
        })
    }

    /// The process's groups, from /proc/self/cgroup: cgroup v2's one `0::path` record, and the
    /// path of a v1 hierarchy that holds the memory controller.
    struct Groups<'a> {
        unified: Option<&'a [u8]>,
        memory_v1: Option<&'a [u8]>,
    }

    /// [`Groups`] from /proc/self/cgroup; `None` where a record has another form, as a name with
    /// a line break would make, or where either comes twice.
    fn groups(membership: &[u8]) -> Option<Groups<'_>> {
        let records = membership.strip_suffix(b"\n").unwrap_or(membership);
        let mut groups = Groups {
            unified: None,
            memory_v1: None,
        };
        for record in records.split(|&byte| byte == b'\n') {
            let mut fields = record.splitn(3, |&byte| byte == b':');
            let (Some(hierarchy), Some(controllers), Some(path)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return None;
            };
            if hierarchy.is_empty()
                || !hierarchy.iter().all(u8::is_ascii_digit)
                || !path.starts_with(b"/")
            {
                return None;
            }
            let memory = (controllers.split(|&byte| byte == b',')).any(|name| name == b"memory");
            let twice = if memory {
                groups.memory_v1.replace(path).is_some()
            } else {
                hierarchy == b"0"
                    && controllers.is_empty()
                    && groups.unified.replace(path).is_some()
            };
            if twice {
                return None;
            }
        }
        Some(groups)
    }

    /// A mount, from a line of /proc/self/mountinfo: "id parent major:minor root mount-point
    /// options [optional fields] - type source super-options".
    struct Mount {
        id: u64,
        root: Vec<u8>,
        point: PathBuf,
        kind: Vec<u8>,
        options: Vec<u8>,
    }

    /// Every mount of mountinfo; `None` where a line has another form.
    fn mounts_of(mounts: &[u8]) -> Option<Vec<Mount>> {
        let lines = mounts.strip_suffix(b"\n").unwrap_or(mounts);
        (lines.split(|&byte| byte == b'\n')).map(mount_of).collect()
    }

    fn mount_of(line: &[u8]) -> Option<Mount> {
        let mut fields = line.split(|&byte| byte == b' ');
        // The ID as the kernel writes it, decimal without a sign or leading zeros.
        let field = fields.next()?;
        let id: u64 = std::str::from_utf8(field).ok()?.parse().ok()?;
        if id.to_string().as_bytes() != field {
            return None;
        }
        let (_parent, _device) = (fields.next()?, fields.next()?);
        let (root, point) = (unescape(fields.next()?)?, unescape(fields.next()?)?);
        // The kernel writes both from the root down, but a root as a pseudo filesystem names its
        // object; another form is no line of its own.
        if !(root.starts_with(b"/") || pseudo_object(&root)) || !point.starts_with(b"/") {
            return None;
        }
        // After the separator, the type, the source and the super-options, as the kernel writes.
        let mut after = fields.skip_while(|&field| field != b"-");
        after.next()?;
        let kind = after.next()?.to_vec();
        let (_source, options) = (after.next()?, after.next()?);
        Some(Mount {
            id,
            root,
            point: PathBuf::from(OsStr::from_bytes(&point)),
            kind,
            options: options.to_vec(),
        })
    }

    /// Whether `root` names an object of a pseudo filesystem, as nsfs writes a namespace bound to a
    /// path, `mnt:[4026531841]`: snapd and `ip netns` make such mounts.
    fn pseudo_object(root: &[u8]) -> bool {
        let Some(colon) = root.iter().position(|&byte| byte == b':') else {
            return false;
        };
        let (name, rest) = root.split_at(colon);
        let object = (rest.strip_prefix(b":[")).and_then(|rest| rest.strip_suffix(b"]"));
        !name.is_empty()
            && name
                .iter()
                .all(|&byte| byte.is_ascii_lowercase() || byte == b'_')
            && object.is_some_and(|object| !object.is_empty())
    }

    /// A path as mountinfo writes it, a space, tab, line break and backslash as \040, \011, \012
    /// and \134; `None` for another escape.
    fn unescape(field: &[u8]) -> Option<Vec<u8>> {
        let mut bytes = Vec::with_capacity(field.len());
        let mut rest = field;
        while let Some(at) = rest.iter().position(|&byte| byte == b'\\') {
            bytes.extend_from_slice(rest.get(..at)?);
            let byte = match rest.get(at + 1..at + 4)? {
                b"040" => b' ',
                b"011" => b'\t',
                b"012" => b'\n',
                b"134" => b'\\',
                _ => return None,
            };
            bytes.push(byte);
            rest = rest.get(at + 4..)?;
        }
        bytes.extend_from_slice(rest);
        Some(bytes)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const MOUNTS: &[u8] = b"22 1 8:2 / / rw - ext4 /dev/sda2 rw\n\
            30 22 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n";

        /// The place `membership` and `mounts` give, as (mount, folder, groups above).
        fn at(membership: &[u8], mounts: &[u8]) -> Option<(u64, Vec<u8>, usize)> {
            let place = place(membership, mounts)?;
            Some((
                place.mount,
                place.folder.as_os_str().as_bytes().to_vec(),
                place.above,
            ))
        }

        /// The group's folder under the last cgroup2 mount that holds it, with the groups above it
        /// there; no place where cgroup v1 holds the memory controller, outside the namespace or
        /// without a mount.
        #[test]
        fn a_group_lies_under_the_last_mount_that_holds_it() {
            let run = b"0::/user.slice/run.scope\n";
            let folder = b"/sys/fs/cgroup/user.slice/run.scope".to_vec();
            assert_eq!(at(run, MOUNTS), Some((30, folder, 2)));
            assert_eq!(
                at(b"0::/\n", MOUNTS),
                Some((30, b"/sys/fs/cgroup/".to_vec(), 0))
            );
            assert_eq!(at(b"4:memory:/docker/abc\n0::/\n", MOUNTS), None);
            assert_eq!(at(b"0::/../outside\n", MOUNTS), None);
            assert_eq!(at(run, b""), None);
            let subtree = b"31 22 0:27 /app /mnt/cg\\040x rw - cgroup2 cgroup2 rw\n";
            let both = [MOUNTS, subtree].concat();
            assert_eq!(
                at(b"0::/app/job\n", &both),
                Some((31, b"/mnt/cg x/job".to_vec(), 1))
            );
            assert_eq!(
                at(b"0::/other\n", &both),
                Some((30, b"/sys/fs/cgroup/other".to_vec(), 1))
            );
            assert_eq!(unescape(b"/a\\040b\\134c"), Some(b"/a b\\c".to_vec()));
            assert_eq!(unescape(b"/x\\y"), None);
        }

        /// A group's name keeps its carriage return, and a record of another form, a second group
        /// record or a mountinfo line of another form gives no place.
        #[test]
        fn a_group_is_read_byte_for_byte_or_not_at_all() {
            let folder = b"/sys/fs/cgroup/app\r".to_vec();
            assert_eq!(at(b"0::/app\r\n", MOUNTS), Some((30, folder, 1)));
            for refused in [
                &b"0::/job\n0::/other\n"[..],
                b"0::/x\nfree text\n0::/job\n",
                b"0::job\n",
                b"x::/job\n",
            ] {
                assert_eq!(at(refused, MOUNTS), None, "{refused:?}");
            }
            // A namespace bound to a path, as snapd binds them, is a line of the kernel's, and the
            // group is still found.
            let namespace = b"40 22 0:5 mnt:[4026533218] /run/snapd/ns/a.mnt rw - nsfs nsfs rw\n";
            assert_eq!(
                at(b"0::/\n", &[MOUNTS, namespace].concat()),
                Some((30, b"/sys/fs/cgroup/".to_vec(), 0))
            );
            // A root or a mount point not from the root down, or an ID of another form, is no line
            // of the kernel's.
            let relative = b"30 22 0:27  /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n";
            assert_eq!(at(b"0::/\n", relative), None);
            for root in [
                &b"mnt"[..],
                b"mnt:[]",
                b":[1]",
                b"Mnt:[1]",
                b"mnt:[1",
                b"mnt:1]",
            ] {
                let line = [b"40 22 0:5 ", root, b" /run/a rw - nsfs nsfs rw\n"].concat();
                assert_eq!(at(b"0::/\n", &[MOUNTS, &line].concat()), None, "{root:?}");
            }
            assert_eq!(at(b"0::/\n", b"30 22 0:27 / /x rw - cgroup2"), None);
            for id in [&b"030"[..], b"+30", b" 30"] {
                let line = [id, b" 22 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"].concat();
                assert_eq!(at(b"0::/\n", &line), None, "{id:?}");
            }
        }

        /// Swap is forbidden where the group's limit or one above it is 0; not where none is, and
        /// not where the limits cannot be read.
        #[test]
        fn swap_is_forbidden_by_the_group_or_one_above_it() {
            let run = b"0::/user.slice/run.scope\n";
            let limits = |texts: &'static [&'static str]| {
                move |_: &Place| Some(texts.iter().map(|text| text.as_bytes().to_vec()).collect())
            };
            assert!(swap_forbidden_with(run, MOUNTS, limits(&["max\n", "0\n"])));
            assert!(!swap_forbidden_with(
                run,
                MOUNTS,
                limits(&["max\n", "1G\n"])
            ));
            assert!(!swap_forbidden_with(run, MOUNTS, |_: &Place| None));
            assert!(!swap_forbidden_with(
                b"0::/../x\n",
                MOUNTS,
                limits(&["0\n"])
            ));
        }

        /// Any limit of the group's memory or of one above counts, a file that cannot be read
        /// too; "max", and groups without the files, are none. What cannot be told for sure is
        /// limited: v1's memory controller, no place, and a mount that starts below the root.
        #[test]
        fn a_limit_of_the_memory_is_found_or_taken_for_granted() {
            let run = b"0::/user.slice/run.scope\n";
            let text = |text: &str| Found::Text(text.into());
            let limited = |level: fn() -> Vec<Found>| {
                memory_limited_with(run, MOUNTS, |place| {
                    assert_eq!(place.above, 2);
                    let none = || vec![Found::Text(b"max\n".to_vec()), Found::Missing];
                    Some(vec![none(), level(), vec![Found::Missing, Found::Missing]])
                })
            };
            assert!(!limited(|| vec![
                Found::Text(b"max\n".to_vec()),
                Found::Text(b"max\n".to_vec())
            ]));
            assert!(limited(|| vec![
                Found::Text(b"1073741824\n".to_vec()),
                Found::Missing
            ]));
            assert!(limited(|| vec![
                Found::Missing,
                Found::Text(b"0\n".to_vec())
            ]));
            assert!(limited(|| vec![Found::Missing, Found::Unread]));
            let free = |_: &Place| Some(vec![vec![text("max\n"), text("max\n")]]);
            assert!(!memory_limited_with(b"0::/\n", MOUNTS, free));
            assert!(memory_limited_with(b"4:memory:/a\n0::/\n", MOUNTS, free));
            assert!(memory_limited_with(b"0::/../a\n", MOUNTS, free));
            assert!(memory_limited_with(b"", b"", free));
            assert!(memory_limited_with(run, MOUNTS, |_: &Place| None));
            let below = b"30 22 0:27 /user.slice /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n";
            assert!(memory_limited_with(run, below, free));
        }

        /// A file a group lacks is told apart from one that cannot be read, here a folder, and
        /// from one on another mount.
        #[test]
        fn a_missing_file_is_no_unread_one() {
            let base = crate::fixture_root("cgroup-limits");
            std::fs::write(
                base.join("cgroup.procs"),
                format!("{}\n", std::process::id()),
            )
            .unwrap();
            std::fs::write(base.join("memory.max"), "max\n").unwrap();
            std::fs::create_dir(base.join("unread")).unwrap();
            let place = Place {
                mount: mount_of_file(&File::open(&base).unwrap()).unwrap(),
                folder: base.clone(),
                above: 0,
            };
            let found = each_up(&place, &["memory.max", "memory.high", "unread"], |file| {
                file
            });
            assert_eq!(
                found,
                Some(vec![vec![
                    Found::Text(b"max\n".to_vec()),
                    Found::Missing,
                    Found::Unread
                ]])
            );
            std::fs::remove_dir_all(&base).unwrap();
        }

        /// Files of each group, the group's own first, as `files_up` gives them.
        fn levels(
            levels: &'static [&'static [Option<&'static str>]],
        ) -> impl Fn(&Place, &[&str]) -> Option<Levels> {
            move |_: &Place, names: &[&str]| {
                assert!(levels.iter().all(|level| level.len() == names.len()));
                let text = |file: &Option<&str>| file.map(|text| text.as_bytes().to_vec());
                Some(
                    levels
                        .iter()
                        .map(|level| level.iter().map(text).collect())
                        .collect(),
                )
            }
        }

        /// In cgroup v2 a group leaves its limit less its use, but for the file cache the kernel
        /// drops; the least of the group and those above it counts, and none without a limit. A
        /// use that cannot be read takes the whole limit.
        #[test]
        fn the_room_is_the_least_any_group_leaves() {
            let run = b"0::/user.slice/run.scope\n";
            let room = |files| memory_room_with(run, MOUNTS, files);
            const CACHE: Option<&str> = Some("anon 1\ninactive_file 104857600\nactive_file 5\n");
            const MAX: Option<&str> = Some("max\n");
            assert_eq!(
                room(levels(&[
                    &[Some("1073741824\n"), Some("629145600\n"), CACHE, MAX],
                    &[MAX, Some("1\n"), None, MAX],
                    &[None, None, None, None],
                ])),
                Some(1_073_741_824 - 524_288_000)
            );
            assert_eq!(
                room(levels(&[
                    &[Some("1073741824\n"), Some("104857600\n"), None, None],
                    &[Some("2147483648\n"), Some("2040109465\n"), None, MAX],
                ])),
                Some(2_147_483_648 - 2_040_109_465)
            );
            assert_eq!(room(levels(&[&[MAX, Some("9\n"), None, MAX]])), None);
            assert_eq!(room(levels(&[&[Some("4096\n"), None, None, MAX]])), Some(0));
            assert_eq!(
                room(levels(&[&[Some("4096\n"), Some("8192\n"), None, None]])),
                Some(0)
            );
            // The bound from which the kernel swaps counts as the one from which it ends a program,
            // whichever is lower, in the group itself and above it.
            let high = Some("1073741824\n");
            for (max, high) in [(MAX, high), (Some("2147483648\n"), high), (high, MAX)] {
                assert_eq!(
                    memory_room_with(run, MOUNTS, |_: &Place, _: &[&str]| {
                        let of = |file: Option<&str>| file.map(|text| text.as_bytes().to_vec());
                        let group = [max, Some("629145600\n"), CACHE, high].map(of);
                        Some(vec![vec![of(MAX), None, None, of(MAX)], group.to_vec()])
                    }),
                    Some(1_073_741_824 - 524_288_000)
                );
            }
            assert_eq!(
                memory_room_with(run, MOUNTS, |_: &Place, _: &[&str]| None),
                None
            );
        }

        /// Where a v1 hierarchy holds the memory controller, its mount and its group count, with
        /// the limit that holds with every group above and the cache of the group and its
        /// children; a v1 record without such a mount gives no place.
        #[test]
        fn cgroup_v1_memory_counts_where_it_holds_the_controller() {
            let v1 = b"35 22 0:30 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,cpu,memory\n";
            let mounts = [MOUNTS, v1].concat();
            let membership = b"5:cpu,memory:/docker/abc\n0::/\n";
            let (version, found) = memory_place(membership, &mounts).unwrap();
            assert_eq!(
                (version, found.mount, found.folder, found.above),
                (
                    Version::V1,
                    35,
                    PathBuf::from("/sys/fs/cgroup/memory/docker/abc"),
                    2
                )
            );
            assert_eq!(place(membership, &mounts), None);
            assert_eq!(memory_place(membership, MOUNTS), None);
            let stat =
                "cache 1\nhierarchical_memory_limit 1073741824\ntotal_inactive_file 1048576\n";
            let none = "hierarchical_memory_limit 9223372036854771712\n";
            let room = memory_room_with(membership, &mounts, |_: &Place, names: &[&str]| {
                assert_eq!(names, ["memory.stat", "memory.usage_in_bytes"]);
                let level = |stat: &str, used: &str| vec![Some(stat.into()), Some(used.into())];
                Some(vec![level(stat, "537919488\n"), level(none, "1\n")])
            });
            assert_eq!(room, Some(1_073_741_824 - 536_870_912));
            let (version, found) = memory_place(b"0::/job\n", MOUNTS).unwrap();
            assert_eq!((version, found.mount, found.above), (Version::V2, 30, 1));
        }

        /// The limits are read only through a folder on the mount named that lists this process,
        /// and never through a link; the group's own comes first.
        #[test]
        fn limits_come_only_from_the_process_own_folder() {
            let base = crate::fixture_root("cgroup");
            let folder = base.join("slice/job");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join("memory.swap.max"), "max\n").unwrap();
            std::fs::write(base.join("slice/memory.swap.max"), "0\n").unwrap();
            let procs = folder.join("cgroup.procs");
            // This process may itself be the first of its PID namespace, as in a container.
            let own = std::process::id();
            let other = if own == 1 { 2 } else { 1 };
            std::fs::write(&procs, format!("{other}\n{own}\n")).unwrap();
            let link = base.join("link");
            std::os::unix::fs::symlink(&folder, &link).unwrap();
            let mount = mount_of_file(&File::open(&folder).unwrap()).unwrap();
            let place = |folder: &Path, mount, above| Place {
                mount,
                folder: folder.to_owned(),
                above,
            };
            let both = Some(vec![b"max\n".to_vec(), b"0\n".to_vec()]);
            assert_eq!(limits_at(&place(&folder, mount, 1)), both);
            // A thread with a descriptor table of its own reads through its own descriptors.
            let apart = std::thread::scope(|scope| {
                let reader = scope.spawn(|| {
                    if !crate::os::own_descriptor_table() {
                        return None;
                    }
                    let _taken = (0..8).map(|_| File::open(&base)).collect::<Vec<_>>();
                    Some(limits_at(&place(&folder, mount, 1)))
                });
                reader.join().unwrap()
            });
            // Where no table of its own can be had, the case is skipped, and said so; CI must run
            // it.
            match apart {
                Some(apart) => assert_eq!(apart, both),
                None => {
                    assert!(std::env::var_os("CI").is_none(), "unshare refused on CI");
                    crate::os::not_checked("limits read by a thread with its own descriptors");
                }
            }
            assert_eq!(
                limits_at(&place(&folder, mount, 0)),
                Some(vec![b"max\n".to_vec()])
            );
            assert_eq!(limits_at(&place(&folder, mount + 1, 1)), None);
            assert_eq!(limits_at(&place(&link, mount, 1)), None);
            std::fs::write(&procs, format!("{other}\n")).unwrap();
            assert_eq!(limits_at(&place(&folder, mount, 1)), None);
            std::fs::remove_dir_all(&base).unwrap();
        }

        /// A file that opens but cannot be read, here a folder in its place, is one the group
        /// lacks, not the loss of every group: a known limit whose use cannot be read leaves no
        /// room, and the limit above it still counts.
        #[test]
        fn an_unreadable_file_is_one_the_group_lacks() {
            let base = crate::fixture_root("cgroup-unreadable");
            let folder = base.join("slice/job");
            std::fs::create_dir_all(folder.join("memory.current")).unwrap();
            std::fs::write(folder.join("memory.max"), "1048576\n").unwrap();
            std::fs::write(base.join("slice/memory.max"), "4194304\n").unwrap();
            std::fs::write(base.join("slice/memory.current"), "1024\n").unwrap();
            let procs = format!("{}\n", std::process::id());
            std::fs::write(folder.join("cgroup.procs"), procs).unwrap();
            let mount = mount_of_file(&File::open(&folder).unwrap()).unwrap();
            let place = Place {
                mount,
                folder: folder.clone(),
                above: 1,
            };
            let names = ["memory.max", "memory.current", "memory.stat"];
            let levels = files_up(&place, &names).unwrap();
            let own = vec![Some(b"1048576\n".to_vec()), None, None];
            let above = vec![Some(b"4194304\n".to_vec()), Some(b"1024\n".to_vec()), None];
            assert_eq!(levels, vec![own, above]);
            let rooms: Vec<_> = levels
                .iter()
                .map(|files| room(Version::V2, files))
                .collect();
            assert_eq!(rooms, [Some(0), Some(4_194_304 - 1024)]);
            std::fs::remove_dir_all(&base).unwrap();
        }
    }
}

/// /proc/swaps and the devices below each area in /sys.
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::ffi::OsStringExt;
    use std::path::{Path, PathBuf};

    use super::{SwapError, SwapState};

    /// The columns the first line of /proc/swaps names (Linux, mm/swapfile.c).
    const COLUMNS: [&[u8]; 5] = [b"Filename", b"Type", b"Size", b"Used", b"Priority"];
    /// Device stacks are shallow; a loop in a strange /sys must not hang the check.
    const DEEPEST: usize = 8;

    /// The swap under `root`: the areas that are not encrypted or not known to be, where there
    /// are any.
    pub(super) fn state_under(root: &Path) -> Result<SwapState, SwapError> {
        state_by(root, |path, partition| {
            number(&under(root, path), partition)
        })
    }

    /// Whether the kernel offers to hibernate, `disk` in /sys/power/state, which it leaves out
    /// where it was built or started without it, locked down, or holds secret memory. A /sys
    /// without its power folder, as in some containers, tells nothing.
    #[cfg(target_os = "linux")]
    pub(super) fn hibernation_under(root: &Path) -> Result<bool, SwapError> {
        let states = fs::read(root.join("sys/power/state")).map_err(|_| SwapError::Unreadable)?;
        Ok(fields(&states).contains(&&b"disk"[..]))
    }

    /// As [`state_under`], with `number` giving the device number behind an area: of the
    /// block device itself for a partition, of the device that holds it for a file.
    fn state_by(
        root: &Path,
        number: impl Fn(&Path, bool) -> Option<u64>,
    ) -> Result<SwapState, SwapError> {
        let table = fs::read(root.join("proc/swaps")).map_err(|_| SwapError::Unreadable)?;
        let mut lines = table.split(|&byte| byte == b'\n').filter(|l| !l.is_empty());
        if fields(lines.next().ok_or(SwapError::Unreadable)?) != COLUMNS {
            return Err(SwapError::Unreadable);
        }
        let (mut any, mut risky) = (false, Vec::new());
        for line in lines {
            any = true;
            let [path, kind, _, _, _] = fields(line)[..] else {
                return Err(SwapError::Unreadable);
            };
            let path = unescape(path).ok_or(SwapError::Unreadable)?;
            let device = match kind {
                b"partition" => number(&path, true),
                b"file" => number(&path, false),
                _ => return Err(SwapError::Unreadable),
            };
            let device = device.and_then(|device| block_name(root, device));
            if !device.is_some_and(|name| encrypted(root, &name, 0)) {
                risky.push(path);
            }
        }
        Ok(match (any, risky.is_empty()) {
            (false, _) => SwapState::Off,
            (true, true) => SwapState::Safe,
            (true, false) => SwapState::Unencrypted(risky),
        })
    }

    fn fields(line: &[u8]) -> Vec<&[u8]> {
        (line.split(u8::is_ascii_whitespace))
            .filter(|field| !field.is_empty())
            .collect()
    }

    /// A path as /proc/swaps writes it: a backslash and three octal digits for an ASCII byte.
    fn unescape(path: &[u8]) -> Option<PathBuf> {
        let mut bytes = Vec::with_capacity(path.len());
        let mut rest = path;
        while let Some(at) = rest.iter().position(|&byte| byte == b'\\') {
            bytes.extend_from_slice(rest.get(..at)?);
            let octal = rest.get(at + 1..at + 4)?;
            if !octal.iter().all(|digit| (b'0'..=b'7').contains(digit)) {
                return None;
            }
            let code =
                (octal.iter()).fold(0_u16, |code, &digit| code * 8 + u16::from(digit - b'0'));
            bytes.push(u8::try_from(code).ok().filter(u8::is_ascii)?);
            rest = rest.get(at + 4..)?;
        }
        bytes.extend_from_slice(rest);
        Some(PathBuf::from(OsString::from_vec(bytes)))
    }

    /// `path` under `root`.
    fn under(root: &Path, path: &Path) -> PathBuf {
        root.join(path.strip_prefix("/").unwrap_or(path))
    }

    /// The device number of the block device at `path` for a partition, by the node itself, not
    /// its name, which an alias node need not share; of the device that holds the file for a file.
    fn number(path: &Path, partition: bool) -> Option<u64> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let metadata = fs::metadata(path).ok()?;
        if !partition {
            return Some(metadata.dev());
        }
        metadata
            .file_type()
            .is_block_device()
            .then(|| metadata.rdev())
    }

    /// The kernel's name of the block device numbered `device`, such as dm-0 or sda2, from
    /// /sys/dev/block.
    fn block_name(root: &Path, device: u64) -> Option<String> {
        let (major, minor) = (libc::major(device), libc::minor(device));
        let link = root.join(format!("sys/dev/block/{major}:{minor}"));
        let resolved = fs::canonicalize(link).ok()?;
        Some(resolved.file_name()?.to_string_lossy().into_owned())
    }

    /// The kinds of device cryptsetup makes that encrypt, as it writes them after `CRYPT-` at the
    /// start of a device-mapper UUID. It names its dm-integrity and dm-verity devices the same way
    /// (`INTEGRITY`, `SUBDEV`, `VERITY`), and those encrypt nothing.
    const ENCRYPTING: [&str; 7] = [
        "BITLK", "FVAULT2", "LOOPAES", "LUKS1", "LUKS2", "PLAIN", "TCRYPT",
    ];

    /// Whether a device-mapper UUID is that of a device cryptsetup made to encrypt.
    fn encrypts(uuid: &str) -> bool {
        uuid.strip_prefix("CRYPT-")
            .and_then(|rest| rest.split_once('-'))
            .is_some_and(|(kind, _)| ENCRYPTING.contains(&kind))
    }

    /// Whether a block device is encrypted: dm-crypt, zram without a backing device, or built only
    /// on such devices.
    fn encrypted(root: &Path, name: &str, depth: usize) -> bool {
        if depth > DEEPEST {
            return false;
        }
        if name.starts_with("zram") {
            // A zram device written back to a disk keeps idle pages there unencrypted. A kernel
            // without writeback has no backing_dev: RAM only. An attribute that cannot be read, or
            // a device missing from /sys, tells nothing.
            let device = root.join("sys/block").join(name);
            return match fs::read_to_string(device.join("backing_dev")) {
                Ok(backing) => backing.trim() == "none",
                Err(error) => error.kind() == std::io::ErrorKind::NotFound && device.is_dir(),
            };
        }
        let device = root.join("sys/class/block").join(name);
        if fs::read_to_string(device.join("dm/uuid")).is_ok_and(|uuid| encrypts(&uuid)) {
            return true;
        }
        let Ok(entries) = fs::read_dir(device.join("slaves")) else {
            return false;
        };
        // An entry that cannot be read leaves the stack unknown, which counts as not encrypted.
        let mut below = Vec::new();
        for entry in entries {
            let Ok(entry) = entry else {
                return false;
            };
            below.push(entry.file_name().to_string_lossy().into_owned());
        }
        !below.is_empty() && below.iter().all(|slave| encrypted(root, slave, depth + 1))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::symlink;

        /// An empty folder for a pretended root, gone with its value.
        struct Root(PathBuf);

        impl Root {
            fn new(name: &str) -> Self {
                let path = crate::fixture_root(name);
                Self(path)
            }

            fn write(&self, path: &str, text: &str) {
                let path = self.0.join(path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, text).unwrap();
            }
        }

        /// The areas a state names.
        fn areas(state: Result<SwapState, SwapError>) -> Vec<PathBuf> {
            match state.unwrap() {
                SwapState::Unencrypted(areas) => areas,
                other => panic!("{other:?}"),
            }
        }

        impl Drop for Root {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn escapes_are_undone_and_a_stray_backslash_is_refused() {
            let path = |text: &str| PathBuf::from(text);
            assert_eq!(unescape(b"/swap\\040file"), Some(path("/swap file")));
            assert_eq!(unescape(b"/a\\134b"), Some(path("/a\\b")));
            for refused in [&b"/a\\9"[..], b"/a\\377", b"/a\\+12", b"/a\\"] {
                assert_eq!(unescape(refused), None, "{refused:?}");
            }
        }

        #[test]
        fn zram_is_safe_only_without_a_backing_device() {
            let root = Root::new("zram");
            let attribute = "sys/block/zram0/backing_dev";
            assert!(!encrypted(&root.0, "zram0", 0), "missing from /sys");
            fs::create_dir_all(root.0.join("sys/block/zram0")).unwrap();
            assert!(encrypted(&root.0, "zram0", 0), "a kernel without writeback");
            root.write(attribute, "none\n");
            assert!(encrypted(&root.0, "zram0", 0));
            root.write(attribute, "/dev/sda3\n");
            assert!(!encrypted(&root.0, "zram0", 0));
            // A folder is read by nobody, not even by root, whom no mode stops.
            let attribute = root.0.join(attribute);
            fs::remove_file(&attribute).unwrap();
            fs::create_dir(&attribute).unwrap();
            let error = fs::read_to_string(&attribute).unwrap_err();
            assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
            assert!(!encrypted(&root.0, "zram0", 0), "an unreadable attribute");
        }

        #[test]
        fn each_area_is_judged_by_the_devices_below_it() {
            let root = Root::new("swaps");
            root.write(
                "proc/swaps",
                "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n\
                 /dev/dm-0          partition\t1000\t0\t-2\n\
                 /dev/mapper/lvm    partition\t1000\t0\t-3\n\
                 /dev/zram0         partition\t1000\t0\t100\n\
                 /dev/sda2          partition\t1000\t0\t-4\n\
                 /tmp/dm-0          partition\t1000\t0\t-5\n\
                 /swap\\040file     file\t\t1000\t0\t-6\n",
            );
            // Device numbers by path, as the nodes give them: /tmp/dm-0 is an alias of sda2 whose
            // name is that of the encrypted dm-0; the swap file lies on sdz9.
            let numbers = [
                ("/dev/dm-0", (253, 0), "dm-0"),
                ("/dev/mapper/lvm", (253, 1), "dm-1"),
                ("/dev/zram0", (252, 0), "zram0"),
                ("/dev/sda2", (8, 2), "sda2"),
                ("/tmp/dm-0", (8, 2), "sda2"),
                ("/swap file", (8, 89), "sdz9"),
            ];
            for (_, (major, minor), name) in numbers {
                fs::create_dir_all(root.0.join("sys/devices").join(name)).unwrap();
                fs::create_dir_all(root.0.join("sys/dev/block")).unwrap();
                let link = root.0.join(format!("sys/dev/block/{major}:{minor}"));
                let _ = symlink(root.0.join("sys/devices").join(name), link);
            }
            let number = |path: &Path, _: bool| {
                (numbers.iter())
                    .find(|(each, ..)| Path::new(each) == path)
                    .map(|&(_, (major, minor), _)| libc::makedev(major, minor))
            };
            root.write("sys/class/block/dm-0/dm/uuid", "CRYPT-LUKS2-0123-swap\n");
            root.write("sys/class/block/dm-1/slaves/dm-0", "");
            fs::create_dir_all(root.0.join("sys/block/zram0")).unwrap();
            let risky = areas(state_by(&root.0, number));
            let plain = [PathBuf::from("/dev/sda2"), PathBuf::from("/tmp/dm-0")];
            assert_eq!(risky, [&plain[..], &[PathBuf::from("/swap file")]].concat());
            // cryptsetup's name of a device that encrypts nothing makes no area safe, nor does one
            // of a kind not known here; what such a device is built on may.
            let uuid = "sys/class/block/sdz9/dm/uuid";
            for kind in ["INTEGRITY", "VERITY", "SUBDEV", "TEMP", "LUKS"] {
                root.write(uuid, &format!("CRYPT-{kind}-home\n"));
                let risky = areas(state_by(&root.0, number));
                assert!(risky.contains(&PathBuf::from("/swap file")), "{kind}");
            }
            // Named here again, not taken from the list that the code goes by.
            for kind in [
                "LUKS1", "LUKS2", "PLAIN", "LOOPAES", "TCRYPT", "BITLK", "FVAULT2",
            ] {
                root.write(uuid, &format!("CRYPT-{kind}-0456-home\n"));
                assert_eq!(areas(state_by(&root.0, number)), plain, "{kind}");
            }
            // LUKS2 on a self-encrypting drive, where the name does not tell whether dm-crypt
            // encrypts too.
            root.write(uuid, "CRYPT-LUKS2-OPAL-0456-home\n");
            assert_eq!(areas(state_by(&root.0, number)), plain);
            root.write(uuid, "CRYPT-INTEGRITY-home\n");
            root.write("sys/class/block/sdz9/slaves/dm-0", "");
            assert_eq!(areas(state_by(&root.0, number)), plain);
            // Safe areas alone are swap all the same.
            let table = "Filename Type Size Used Priority\n/dev/zram0 partition 1 0 5\n";
            let listed = fs::read_to_string(root.0.join("proc/swaps")).unwrap();
            root.write("proc/swaps", table);
            assert_eq!(state_by(&root.0, number), Ok(SwapState::Safe));
            root.write("proc/swaps", &listed);
            // A node that is no block device, as a plain file here, is not known to be safe.
            root.write("dev/dm-0", "");
            let risky = areas(state_under(&root.0));
            assert!(risky.contains(&PathBuf::from("/dev/dm-0")));
        }

        #[test]
        fn a_table_that_cannot_be_read_tells_nothing() {
            let root = Root::new("no-swaps");
            assert_eq!(state_under(&root.0), Err(SwapError::Unreadable));
            root.write("proc/swaps", "Filename Type Size Used\n");
            assert_eq!(state_under(&root.0), Err(SwapError::Unreadable));
            let header = "Filename Type Size Used Priority\n";
            root.write("proc/swaps", &format!("{header}/dev/sda2 disk 1 0 -2\n"));
            assert_eq!(state_under(&root.0), Err(SwapError::Unreadable));
            root.write("proc/swaps", header);
            assert_eq!(state_under(&root.0), Ok(SwapState::Off));
        }

        /// A table that opens and is not read to its end, or whose first line is cut short, is no
        /// answer, as none at all is.
        #[test]
        fn a_table_not_read_whole_is_no_answer() {
            let whole = "Filename\tType\tSize\tUsed\tPriority\n";
            let root = Root::new("unread");
            assert_eq!(state_under(&root.0), Err(SwapError::Unreadable));
            for cut in [
                "",
                "\n",
                "Filename\tType\tSize\tUsed\tPrio",
                "Filename\tType\n",
            ] {
                root.write("proc/swaps", cut);
                assert_eq!(state_under(&root.0), Err(SwapError::Unreadable), "{cut:?}");
            }
            root.write("proc/swaps", whole);
            assert_eq!(state_under(&root.0), Ok(SwapState::Off));
            let table = root.0.join("proc/swaps");
            fs::remove_file(&table).unwrap();
            fs::create_dir(&table).unwrap();
            assert!(
                fs::File::open(&table).is_ok(),
                "a folder opens, and is not read"
            );
            assert_eq!(state_under(&root.0), Err(SwapError::Unreadable));
        }

        /// The kernel names `disk` among its sleep states only where it would hibernate; no
        /// file, no answer.
        #[cfg(target_os = "linux")]
        #[test]
        fn hibernation_is_the_kernels_offer() {
            let root = Root::new("hibernation");
            assert_eq!(hibernation_under(&root.0), Err(SwapError::Unreadable));
            root.write("sys/power/state", "freeze mem disk\n");
            assert_eq!(hibernation_under(&root.0), Ok(true));
            root.write("sys/power/state", "freeze mem\n");
            assert_eq!(hibernation_under(&root.0), Ok(false));
            let states = root.0.join("sys/power/state");
            fs::remove_file(&states).unwrap();
            fs::create_dir(&states).unwrap();
            assert!(
                fs::File::open(&states).is_ok(),
                "a folder opens, and is not read"
            );
            assert_eq!(hibernation_under(&root.0), Err(SwapError::Unreadable));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The areas named are those of the state, and none where swap is off or safe.
    #[test]
    fn the_areas_named_are_those_of_the_state() {
        let areas = || vec![PathBuf::from("/dev/sda2"), PathBuf::from("/swapfile")];
        assert_eq!(unencrypted_of(SwapState::Unencrypted(areas())), areas());
        assert_eq!(unencrypted_of(SwapState::Safe), Vec::<PathBuf>::new());
        assert_eq!(unencrypted_of(SwapState::Off), Vec::<PathBuf>::new());
    }

    /// What `read` gives while `state` stays as it is, with that: a reading beside a change of the
    /// swap, which the system may make at any moment, is taken again.
    fn unchanged<S: PartialEq, T>(state: impl Fn() -> S, read: impl Fn() -> T) -> (S, T) {
        for _ in 0..100 {
            let (before, found) = (state(), read());
            if state() == before {
                return (before, found);
            }
        }
        panic!("the swap changed at every look");
    }

    /// A reading beside a change is not the answer, and one between two equal states is.
    #[test]
    fn a_reading_beside_a_change_is_taken_again() {
        let looks = std::cell::Cell::new(0);
        let state = || {
            looks.set(looks.get() + 1);
            looks.get().min(4)
        };
        assert_eq!(unchanged(state, || looks.get()), (4, 5));
    }

    /// Whether the process reads the kernel's table of swap to its end, its first line whole: a
    /// file that opens may still refuse to be read.
    fn reads_the_table() -> bool {
        std::fs::read_to_string("/proc/swaps").is_ok_and(|table| {
            let columns = ["Filename", "Type", "Size", "Used", "Priority"];
            let first = table.split_once('\n').map(|(first, _)| first);
            first.is_some_and(|first| first.split_whitespace().eq(columns))
        })
    }

    /// Every Mac encrypts its swap, so macOS names no area; a Windows page file is one that
    /// Windows's own tool shows in the registry. Linux and Android read `/proc/swaps`, which
    /// Android's SELinux refuses to apps and to the shell: where this process cannot read it, the
    /// answer is `Unreadable`.
    #[test]
    fn swap_is_read_where_the_system_says_what_it_is() {
        let (state, found) = unchanged(swap_state, unencrypted_swap);
        assert_eq!(found, state.map(unencrypted_of));
        let of_the_kernel = cfg!(any(target_os = "linux", target_os = "android"));
        if of_the_kernel && !reads_the_table() {
            assert_eq!(found, Err(SwapError::Unreadable));
        } else if cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            windows
        )) {
            assert!(found.is_ok(), "{found:?}");
        } else {
            assert_eq!(found, Err(SwapError::Unsupported));
        }
        if cfg!(target_os = "macos") {
            assert_eq!(found, Ok(Vec::new()));
        }
        #[cfg(windows)]
        if found != Ok(Vec::new()) {
            let (found, shown) = unchanged(unencrypted_swap, shown_page_files);
            for path in found.unwrap() {
                let name = path.to_string_lossy();
                // The tool writes in the console's code page, which may lack other letters.
                if name.is_ascii() {
                    assert!(shows_whole(&shown, &name), "{name}: {shown}");
                } else {
                    crate::os::not_checked("a page file with other letters than ASCII in its name");
                }
            }
        }
    }

    /// What `reg query` puts between the entries of a list for these tests: no path holds it, while
    /// the `\0` it puts there by itself is also how a name that begins with a zero follows its
    /// folder.
    const BETWEEN: &str = "|";

    /// Whether `shown` by `reg query`, with [`BETWEEN`] between the entries, has one that is `name`
    /// whole, past the prefix of object names where it has that: of the files in use; where none
    /// are listed as in use, of those configured, less the sizes that follow.
    fn shows_whole(shown: &str, name: &str) -> bool {
        let list = |value: &str| {
            shown.lines().find_map(|line| {
                let list = line.trim_start().strip_prefix(value)?.trim_start();
                Some(list.strip_prefix("REG_MULTI_SZ")?.trim_matches(' '))
            })
        };
        // The least and the greatest size: a third number belongs to the name.
        let unsized_name = |entry: &str| {
            let mut words: Vec<_> = entry.split(' ').collect();
            for _ in 0..2 {
                let size =
                    |word: &&str| !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit());
                if words.len() > 1 && words.last().is_some_and(size) {
                    words.pop();
                }
            }
            words.join(" ")
        };
        let whole = |entry: &str| entry.strip_prefix(r"\??\").unwrap_or(entry) == name;
        !name.is_empty()
            && match list("ExistingPageFiles") {
                Some(used) => used.split(BETWEEN).any(whole),
                None => (list("PagingFiles").unwrap_or_default().split(BETWEEN))
                    .any(|entry| whole(&unsized_name(entry))),
            }
    }

    /// The check of the page files' names takes none that a reader cut short, among the files in
    /// use and among those configured, whose sizes follow the name.
    #[test]
    fn a_page_file_name_cut_short_is_not_shown_whole() {
        let used = r"    ExistingPageFiles    REG_MULTI_SZ    \??\C:\pagefile.sys|\??\D:\swap 2|\??\F:\0page.sys";
        let sized = r"    PagingFiles    REG_MULTI_SZ    C:\pagefile.sys 0 0|D:\swap 2 16 4096|F:\0page.sys 0 0|E:\one";
        for whole in [r"C:\pagefile.sys", r"D:\swap 2", r"F:\0page.sys"] {
            assert!(shows_whole(used, whole), "{whole}");
            assert!(shows_whole(sized, whole), "{whole}");
        }
        assert!(shows_whole(sized, r"E:\one"));
        for cut in [
            "",
            r"C:\page",
            r"D:\swap",
            r"D:\swa",
            // Without its drive, or its folder too.
            r":\pagefile.sys",
            r"\pagefile.sys",
            "pagefile.sys",
            "swap 2",
            "2",
            // On either side of a zero that begins a name.
            "page.sys",
            "0page.sys",
            r"F:",
            r"F:\",
            // With a size, or the prefix.
            r"C:\pagefile.sys 0",
            r"C:\pagefile.sys 0 0",
            r"D:\swap 2 16",
            r"\??\C:\pagefile.sys",
        ] {
            assert!(!shows_whole(used, cut), "{cut}");
            assert!(!shows_whole(sized, cut), "{cut}");
        }
    }

    /// The check of the names and the reader of the registry's list agree on every entry, of both
    /// lists: with the prefix and without it, with sizes, one size or none, and a name that ends in
    /// a number.
    #[test]
    fn the_check_of_page_file_names_agrees_with_the_reader() {
        let entries = [
            r"\??\C:\pagefile.sys",
            r"C:\pagefile.sys 0 0",
            r"\??\C:\pagefile.sys 0 0",
            r"D:\swap 2 16 4096",
            r"D:\swap 2 16 4096 8",
            r"E:\my files 2\page 10 0 0",
            r"E:\one 7",
            r"F:\0page.sys",
            r"?:\pagefile.sys",
        ];
        for (value, sized) in [("ExistingPageFiles", false), ("PagingFiles", true)] {
            for entry in entries {
                let shown = format!("    {value}    REG_MULTI_SZ    {entry}");
                let list: Vec<u16> = entry.encode_utf16().chain([0, 0]).collect();
                let [name] = page_files(&list, sized).try_into().unwrap();
                let name = String::from_utf16(&name).unwrap();
                assert!(shows_whole(&shown, &name), "{value} {entry}: {name}");
                // Nothing longer or shorter is taken for it.
                for other in [&format!("{name} 0"), &name[..name.len() - 1], &name[1..]] {
                    assert!(!shows_whole(&shown, other), "{value} {entry}: {other}");
                }
            }
        }
    }

    /// The system's own tool shows two entries apart, also where a name begins with a zero: tried
    /// on a key of this test's, which goes again.
    #[cfg(windows)]
    #[test]
    fn a_name_that_begins_with_a_zero_is_shown_whole_by_the_tool() {
        let key = format!(
            r"HKCU\Software\secret-protection-core-test-{}",
            std::process::id()
        );
        let pair = [r"\??\C:\0pagefile.sys", r"\??\D:\swap 2"].join(BETWEEN);
        let list = ["/v", "ExistingPageFiles", "/t", "REG_MULTI_SZ"];
        let _ = reg(&[
            &["add", &key][..],
            &list,
            &["/s", BETWEEN, "/d", &pair, "/f"],
        ]
        .concat());
        let shown = std::panic::catch_unwind(|| shown_lists(&key));
        let _ = reg(&["delete", &key, "/f"]);
        let shown = shown.unwrap();
        for whole in [r"C:\0pagefile.sys", r"D:\swap 2"] {
            assert!(shows_whole(&shown, whole), "{whole}: {shown}");
        }
        for cut in ["pagefile.sys", "0pagefile.sys", r"C:", r"D:\swap"] {
            assert!(!shows_whole(&shown, cut), "{cut}: {shown}");
        }
    }

    /// What `reg` says when run with `arguments`, which it must take.
    #[cfg(windows)]
    fn reg(arguments: &[&str]) -> String {
        let output = std::process::Command::new("reg")
            .args(arguments)
            .output()
            .unwrap();
        assert!(output.status.success(), "{arguments:?}: {output:?}");
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// What `reg query` shows of `key`, its lists with [`BETWEEN`] between their entries.
    #[cfg(windows)]
    fn shown_lists(key: &str) -> String {
        reg(&["query", key, "/se", BETWEEN])
    }

    /// What `reg query` shows of the key that names the page files.
    #[cfg(windows)]
    fn shown_page_files() -> String {
        shown_lists(r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management")
    }

    /// macOS names its swap files only where it reports swap there and unencrypted; no swap at
    /// all, which reads unencrypted with a page size of 0, names none.
    #[test]
    fn mac_swap_is_named_only_where_there_is_swap_unencrypted() {
        assert_eq!(reported_swap(false, 4096), None);
        assert_eq!(reported_swap(true, 4096), Some(SwapState::Safe));
        assert_eq!(reported_swap(false, 0), Some(SwapState::Off));
        assert_eq!(reported_swap(true, 0), Some(SwapState::Off));
    }

    /// Windows without a page file has no swap, whatever its setting; with one, the setting
    /// decides, also where the files cannot be named, and without it an unread list is no answer.
    #[test]
    fn page_files_are_safe_only_where_the_setting_holds() {
        let files = || Ok(vec![PathBuf::from("C:\\pagefile.sys")]);
        let unread = || Err(SwapError::Unreadable);
        assert_eq!(page_file_state(Ok(Vec::new()), unread), Ok(SwapState::Off));
        assert_eq!(page_file_state(files(), || Ok(true)), Ok(SwapState::Safe));
        assert_eq!(
            page_file_state(files(), || Ok(false)),
            files().map(SwapState::Unencrypted)
        );
        assert_eq!(page_file_state(files(), unread), Err(SwapError::Unreadable));
        let unlisted = || Err(SwapError::Unreadable);
        assert_eq!(
            page_file_state(unlisted(), || Ok(true)),
            Ok(SwapState::Safe)
        );
        assert_eq!(
            page_file_state(unlisted(), || Ok(false)),
            Err(SwapError::Unreadable)
        );
    }

    /// The mode in what `pmset -g` shows, `None` where it shows none, as on a Mac without the
    /// setting: a line that names the setting and gives no mode is no such Mac.
    fn hibernate_mode_in(shown: &str) -> Option<i64> {
        let mut lines = shown.lines().map(str::split_whitespace);
        let mut words =
            lines.find_map(|mut words| (words.next()? == "hibernatemode").then_some(words))?;
        let mode = words.next().and_then(|mode| mode.parse().ok());
        assert!(mode.is_some(), "no mode after hibernatemode: {shown}");
        mode
    }

    /// The mode is read from the line of its setting alone, and where that line has none, the
    /// check fails instead of taking the Mac for one without the setting.
    #[test]
    fn the_mode_pmset_shows_is_read_or_told_as_absent() {
        let around = |line: &str| format!("Currently in use:\n standby 1\n{line}\n sleep 1\n");
        for (line, mode) in [
            (" hibernatemode        3", Some(3)),
            (" hibernatemode        0", Some(0)),
            (" hibernatemode        25 (changed)", Some(25)),
            (" hibernatefile        /var/vm/sleepimage", None),
            ("", None),
        ] {
            assert_eq!(hibernate_mode_in(&around(line)), mode, "{line}");
        }
        for line in [" hibernatemode", " hibernatemode        on"] {
            let shown = around(line);
            let said = crate::panics::panic_of(|| hibernate_mode_in(&shown));
            let expected = format!("no mode after hibernatemode: {shown}");
            assert_eq!(said, Some(expected), "{line}");
        }
    }

    /// The mode `pmset` shows, `None` where this Mac has none.
    #[cfg(target_os = "macos")]
    fn shown_by_pmset() -> Option<i64> {
        let output = std::process::Command::new("/usr/bin/pmset")
            .arg("-g")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        hibernate_mode_in(&String::from_utf8(output.stdout).unwrap())
    }

    /// Hibernation is told on Linux, macOS and Windows; a Linux container may hide it.
    #[test]
    fn hibernation_is_read_where_the_system_tells() {
        let found = hibernation_possible();
        if cfg!(any(target_os = "macos", windows)) {
            assert!(found.is_ok(), "{found:?}");
            #[cfg(target_os = "macos")]
            match shown_by_pmset() {
                Some(shown) => assert_eq!(found, Ok(shown != 0), "pmset shows {shown}"),
                None => crate::os::not_checked("the hibernation mode: pmset shows none here"),
            }
        } else if cfg!(target_os = "linux") {
            let told = std::fs::read("/sys/power/state").is_ok();
            assert_eq!(found.is_ok(), told, "{found:?}");
        } else {
            assert_eq!(found, Err(SwapError::Unsupported));
        }
    }

    /// A key written after the start counts as written since it, one written at or before it
    /// does not, and an uptime longer than the time since the clock's origin puts the start at
    /// its origin.
    #[test]
    fn a_write_after_the_start_is_since_the_start() {
        let now = 134_000_000_000_000_000;
        let running = 3_600_000;
        let start = now - running * 10_000;
        assert!(written_since_start(start + 1, now, running));
        assert!(!written_since_start(start, now, running));
        assert!(!written_since_start(start - 1, now, running));
        assert!(written_since_start(1, 5, u64::MAX));
        assert!(!written_since_start(0, 5, u64::MAX));
    }

    /// A page file in use is named whole but for the prefix of object names, also where its name
    /// ends as a size does.
    #[test]
    fn a_page_file_in_use_keeps_its_whole_name() {
        let wide = |text: &str| -> Vec<u16> { text.encode_utf16().collect() };
        let value = wide(concat!(
            "\\??\\C:\\pagefile.sys\0\\??\\D:\\swap 2\0",
            "\\??\\D:\\my 0 0\0\\??\\E:\\my files 2\\page 10\0\0",
        ));
        assert_eq!(
            page_files(&value, false),
            [
                wide("C:\\pagefile.sys"),
                wide("D:\\swap 2"),
                wide("D:\\my 0 0"),
                wide("E:\\my files 2\\page 10"),
            ]
        );
        assert_eq!(
            page_files(&wide("D:\\swap 2 0 0\0\0"), true),
            [wide("D:\\swap 2")]
        );
    }

    /// The page files in use come first, whole and also where there are none; those configured
    /// stand in only where that value is missing, and lose their sizes; a value unread is no
    /// answer.
    #[test]
    fn page_files_in_use_come_before_those_configured() {
        let wide = |text: &str| -> Vec<u16> { text.encode_utf16().collect() };
        let of = |used: Result<Option<&str>, SwapError>, configured: Option<&str>| {
            page_files_of(|name| match name {
                "ExistingPageFiles" => used.map(|text| text.map(wide)),
                "PagingFiles" => Ok(configured.map(wide)),
                _ => panic!("{name}"),
            })
        };
        let configured = Some("D:\\swap 2 0 0\0\0");
        let used = Ok(Some("\\??\\C:\\swap 1\0\0"));
        assert_eq!(of(used, configured), Ok(vec![wide("C:\\swap 1")]));
        assert_eq!(of(Ok(Some("\0")), configured), Ok(Vec::new()));
        assert_eq!(of(Ok(None), configured), Ok(vec![wide("D:\\swap 2")]));
        assert_eq!(of(Ok(None), None), Ok(Vec::new()));
        let unread = Err(SwapError::Unreadable);
        assert_eq!(of(unread, configured), Err(SwapError::Unreadable));
    }

    /// A page file is named without the prefix of object names or its sizes, as Windows writes
    /// both values, a path with a space in it whole, and nothing for an empty value.
    #[test]
    fn page_files_are_named_as_paths() {
        let wide = |text: &str| -> Vec<u16> { text.encode_utf16().collect() };
        let value = wide(
            "\\??\\C:\\pagefile.sys\0D:\\swap files\\pagefile.sys 1024 4096\0?:\\pagefile.sys\0\0",
        );
        assert_eq!(
            page_files(&value, true),
            [
                wide("C:\\pagefile.sys"),
                wide("D:\\swap files\\pagefile.sys"),
                wide("?:\\pagefile.sys"),
            ]
        );
        assert!(page_files(&[0, 0], true).is_empty());
        assert_eq!(page_files(&wide("E:\\x 12\0\0"), true), [wide("E:\\x")]);
        assert_eq!(page_files(&wide("E:\\ 12\0"), true), [wide("E:\\")]);
    }
}
