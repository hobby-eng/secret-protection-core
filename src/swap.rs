//! [`unencrypted_swap`]: whether swap may write the memory of the process to a disk unencrypted,
//! and [`swap_forbidden`]: whether the process's control group lets it use no swap at all. Both
//! read what the kernel writes, /proc/swaps, /proc/self/cgroup and /proc/self/mountinfo, whose
//! group names and mount points a user may choose; a form they do not expect answers the cautious
//! way. The cgroup files have the `cgroup` fuzz target (RUST-18). The kernel writes `/proc/swaps`
//! from the areas an administrator gave `swapon`, no input an attacker of the program writes, so
//! it has none.

use std::path::PathBuf;

/// Why [`unencrypted_swap`] could not tell.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapError {
    /// Swap is checked on Linux and Android only.
    Unsupported,
    /// /proc/swaps could not be read or has another form, so nothing is known.
    Unreadable,
}

impl std::fmt::Display for SwapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "swap is not checked on this system",
            Self::Unreadable => "the table of swap areas could not be read",
        })
    }
}

impl std::error::Error for SwapError {}

/// The swap areas that may write the memory of the process to a disk unencrypted, by their paths
/// in /proc/swaps; empty when there is none or all is safe: on dm-crypt, also below LVM or RAID,
/// zram without a backing device, or a swap file on such a device. Hibernation writes all memory
/// there, locked pages too. Show a path through [`crate::displayable_os`]. Read it before isolation,
/// which may refuse /proc and /sys.
pub fn unencrypted_swap() -> Result<Vec<PathBuf>, SwapError> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::unencrypted_under(std::path::Path::new("/"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        Err(SwapError::Unsupported)
    }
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
    /// The process's group lets it use no swap, as [`swap_forbidden`] reads it: as the program
    /// was started, or as it was started again.
    Forbidden,
    /// Started again in a scope asked to allow no swap, whose limit does not read back, as under
    /// cgroup v1 or where the kernel does not count swap.
    NotTaken,
    /// The user's systemd made no scope that allows no swap: no user manager, as over SSH without
    /// lingering, in a container or WSL, or no `/usr/bin/systemd-run`.
    NoScope,
    /// The program was not started again: `marker` is no variable name, or its file or
    /// systemd-run did not start.
    NotStarted,
    /// Swap is kept off on Linux only.
    Unsupported,
}

/// On Linux, where the process's group lets it use swap, starts this program again with its
/// arguments in a scope of the user's systemd that allows it none (`systemd-run --user --scope
/// -p MemorySwapMax=0`), with the variable `marker` set, a name of the program's own; started
/// again, it says what holds there. Call it first in `main`: the process is replaced, and what it
/// held or had not written out goes. Where it cannot, it says why. [`unencrypted_swap`] then tells
/// what swap may still take.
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
    /// A scope of the user's whose processes may use no swap; its name and the program follow.
    const NO_SWAP_SCOPE: [&str; 6] = [
        "--user",
        "--scope",
        "--quiet",
        "--collect",
        "-p",
        "MemorySwapMax=0",
    ];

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
        let scope = |name: Option<String>| {
            let mut command = Command::new(SYSTEMD_RUN);
            command.args(NO_SWAP_SCOPE).args(name).arg("--");
            command
        };
        // A scope tried first, as the program is gone once systemd-run has taken its place.
        let made = scope(None)
            .arg("/bin/true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success());
        if !made {
            return NoSwap::NoScope;
        }
        // A program file replaced since its start reads as deleted, and is not started again.
        let Some(program) = std::env::current_exe().ok().filter(|path| path.is_file()) else {
            return NoSwap::NotStarted;
        };
        // A name of its own: systemd names a scope after the process, which keeps its number and
        // may already be in the scope of that name.
        let started = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        let name = format!("--unit=no-swap-{}-{started}", std::process::id());
        // Comes back only where the start failed.
        let _ = scope(Some(name))
            .arg(program)
            .args(std::env::args_os().skip(1))
            .env(marker, "1")
            .exec();
        NoSwap::NotStarted
    }
}

/// The process's group in cgroup v2, the only version that says in one file that a group may use
/// no swap. The /proc files are read as bytes, split at line breaks alone: a group's name keeps
/// every byte, a carriage return too, and a record of another form answers false.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) mod cgroup {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path, PathBuf};

    /// Where the process's group lies: the cgroup2 mount, by the ID mountinfo gives it, the
    /// group's folder under that mount's point, and how many groups above it the mount shows.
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

    /// The `memory.swap.max` of the group at `place` and of each group above it on that mount,
    /// read through the group's folder, opened once: `None` unless the folder lies on that mount
    /// and lists this process in `cgroup.procs`, so that no mount moved or bound over the path,
    /// and no link above it, puts another folder there. A group without the file is passed over.
    pub(super) fn limits_at(place: &Place) -> Option<Vec<Vec<u8>>> {
        use std::os::fd::AsRawFd;
        let on_mount = |file: &File| mount_of_file(file) == Some(place.mount);
        let folder = open(&place.folder, libc::O_DIRECTORY)?;
        // This thread's view: its descriptor table need not be the main thread's.
        let mut up = PathBuf::from(format!("/proc/thread-self/fd/{}", folder.as_raw_fd()));
        let members = open(&up.join("cgroup.procs"), 0)
            .filter(on_mount)
            .and_then(read)?;
        let own = std::process::id().to_string();
        if !members
            .split(|&byte| byte == b'\n')
            .any(|pid| pid == own.as_bytes())
        {
            return None;
        }
        let mut limits = Vec::new();
        for _ in 0..=place.above {
            if let Some(max) = open(&up.join("memory.swap.max"), 0).filter(on_mount) {
                limits.push(read(max)?);
            }
            up.push("..");
        }
        Some(limits)
    }

    /// `path` opened for reading as it is, no link, without waiting and as no controlling
    /// terminal, whatever turns up there.
    fn open(path: &Path, flags: libc::c_int) -> Option<File> {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
        (std::fs::OpenOptions::new().read(true))
            .custom_flags(flags)
            .open(path)
            .ok()
    }

    fn read(mut file: File) -> Option<Vec<u8>> {
        let mut text = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut text).ok()?;
        Some(text)
    }

    /// The ID of the mount `file` lies on, from this thread's fdinfo, as mountinfo numbers mounts.
    pub(super) fn mount_of_file(file: &File) -> Option<u64> {
        use std::os::fd::AsRawFd;
        let info = std::fs::read(format!("/proc/thread-self/fdinfo/{}", file.as_raw_fd())).ok()?;
        let line = info
            .split(|&byte| byte == b'\n')
            .find_map(|line| line.strip_prefix(b"mnt_id:"))?;
        std::str::from_utf8(line).ok()?.trim().parse().ok()
    }

    /// Where the process's group lies, under the last cgroup2 mount that holds it; `None` where
    /// cgroup v1's memory controller holds the process, or the group is outside the namespace
    /// (`..`) or every mount.
    pub(crate) fn place(membership: &[u8], mounts: &[u8]) -> Option<Place> {
        let group = Path::new(OsStr::from_bytes(unified_group(membership)?));
        if (group.components()).any(|part| matches!(part, Component::ParentDir | Component::CurDir))
        {
            return None;
        }
        let mounts = mounts_of(mounts)?;
        let (mount, below) = mounts.iter().rev().find_map(|mount| {
            let below = group
                .strip_prefix(Path::new(OsStr::from_bytes(&mount.root)))
                .ok()?;
            (mount.kind == b"cgroup2").then_some((mount, below))
        })?;
        Some(Place {
            mount: mount.id,
            folder: mount.point.join(below),
            above: below.components().count(),
        })
    }

    /// The process's group path in cgroup v2, from /proc/self/cgroup's one `0::path` record;
    /// `None` where cgroup v1's memory controller holds the process, where a record has another
    /// form, as a name with a line break would make, or where there is not exactly one such record.
    fn unified_group(membership: &[u8]) -> Option<&[u8]> {
        let records = membership.strip_suffix(b"\n").unwrap_or(membership);
        let mut unified = None;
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
            if controllers
                .split(|&byte| byte == b',')
                .any(|name| name == b"memory")
            {
                return None;
            }
            if hierarchy == b"0" && controllers.is_empty() && unified.replace(path).is_some() {
                return None;
            }
        }
        unified
    }

    /// A mount, from a line of /proc/self/mountinfo: "id parent major:minor root mount-point
    /// options [optional fields] - type source super-options".
    struct Mount {
        id: u64,
        root: Vec<u8>,
        point: PathBuf,
        kind: Vec<u8>,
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
        let (_source, _options) = (after.next()?, after.next()?);
        Some(Mount {
            id,
            root,
            point: PathBuf::from(OsStr::from_bytes(&point)),
            kind,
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

        /// The limits are read only through a folder on the mount named that lists this process,
        /// and never through a link; the group's own comes first.
        #[test]
        fn limits_come_only_from_the_process_own_folder() {
            let base = std::env::temp_dir().join(format!("spc-cgroup-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            let folder = base.join("slice/job");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join("memory.swap.max"), "max\n").unwrap();
            std::fs::write(base.join("slice/memory.swap.max"), "0\n").unwrap();
            let procs = folder.join("cgroup.procs");
            std::fs::write(&procs, format!("1\n{}\n", std::process::id())).unwrap();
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
                    #[expect(clippy::print_stderr, reason = "a case that cannot run says so")]
                    {
                        eprintln!("skipped: this thread cannot have a descriptor table of its own");
                    }
                }
            }
            assert_eq!(
                limits_at(&place(&folder, mount, 0)),
                Some(vec![b"max\n".to_vec()])
            );
            assert_eq!(limits_at(&place(&folder, mount + 1, 1)), None);
            assert_eq!(limits_at(&place(&link, mount, 1)), None);
            std::fs::write(&procs, "1\n").unwrap();
            assert_eq!(limits_at(&place(&folder, mount, 1)), None);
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

    use super::SwapError;

    /// The columns the first line of /proc/swaps names (Linux, mm/swapfile.c).
    const COLUMNS: [&[u8]; 5] = [b"Filename", b"Type", b"Size", b"Used", b"Priority"];
    /// Device stacks are shallow; a loop in a strange /sys must not hang the check.
    const DEEPEST: usize = 8;

    /// The areas under `root` that are not encrypted or not known to be.
    pub(super) fn unencrypted_under(root: &Path) -> Result<Vec<PathBuf>, SwapError> {
        unencrypted_by(root, |path, partition| {
            number(&under(root, path), partition)
        })
    }

    /// As [`unencrypted_under`], with `number` giving the device number behind an area: of the
    /// block device itself for a partition, of the device that holds it for a file.
    fn unencrypted_by(
        root: &Path,
        number: impl Fn(&Path, bool) -> Option<u64>,
    ) -> Result<Vec<PathBuf>, SwapError> {
        let table = fs::read(root.join("proc/swaps")).map_err(|_| SwapError::Unreadable)?;
        let mut lines = table.split(|&byte| byte == b'\n').filter(|l| !l.is_empty());
        if fields(lines.next().ok_or(SwapError::Unreadable)?) != COLUMNS {
            return Err(SwapError::Unreadable);
        }
        let mut risky = Vec::new();
        for line in lines {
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
        Ok(risky)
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
        if fs::read_to_string(device.join("dm/uuid")).is_ok_and(|uuid| uuid.starts_with("CRYPT-")) {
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
        use std::os::unix::fs::{PermissionsExt, symlink};

        /// An empty folder for a pretended root, gone with its value.
        struct Root(PathBuf);

        impl Root {
            fn new(name: &str) -> Self {
                let path = std::env::temp_dir().join(format!("spc-{name}-{}", std::process::id()));
                let _ = fs::remove_dir_all(&path);
                fs::create_dir_all(&path).unwrap();
                Self(path)
            }

            fn write(&self, path: &str, text: &str) {
                let path = self.0.join(path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, text).unwrap();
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
            let attribute = root.0.join(attribute);
            fs::set_permissions(&attribute, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::read_to_string(&attribute).is_err() {
                assert!(!encrypted(&root.0, "zram0", 0), "an unreadable attribute");
            }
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
            let risky = unencrypted_by(&root.0, number).unwrap();
            let plain = [PathBuf::from("/dev/sda2"), PathBuf::from("/tmp/dm-0")];
            assert_eq!(risky, [&plain[..], &[PathBuf::from("/swap file")]].concat());
            root.write("sys/class/block/sdz9/dm/uuid", "CRYPT-PLAIN-0456-home\n");
            assert_eq!(unencrypted_by(&root.0, number).unwrap(), plain);
            // A node that is no block device, as a plain file here, is not known to be safe.
            root.write("dev/dm-0", "");
            let risky = unencrypted_under(&root.0).unwrap();
            assert!(risky.contains(&PathBuf::from("/dev/dm-0")));
        }

        #[test]
        fn a_table_that_cannot_be_read_tells_nothing() {
            let root = Root::new("no-swaps");
            assert_eq!(unencrypted_under(&root.0), Err(SwapError::Unreadable));
            root.write("proc/swaps", "Filename Type Size Used\n");
            assert_eq!(unencrypted_under(&root.0), Err(SwapError::Unreadable));
            let header = "Filename Type Size Used Priority\n";
            root.write("proc/swaps", &format!("{header}/dev/sda2 disk 1 0 -2\n"));
            assert_eq!(unencrypted_under(&root.0), Err(SwapError::Unreadable));
            root.write("proc/swaps", header);
            assert_eq!(unencrypted_under(&root.0), Ok(Vec::new()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swap_is_read_where_the_system_has_a_table() {
        let found = unencrypted_swap();
        if cfg!(any(target_os = "linux", target_os = "android")) {
            assert_ne!(found, Err(SwapError::Unsupported));
        } else {
            assert_eq!(found, Err(SwapError::Unsupported));
        }
    }
}
