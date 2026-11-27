//! [`unencrypted_swap`]: whether swap may write the memory of the process to a disk unencrypted,
//! and [`swap_forbidden`]: whether the process's control group lets it use no swap at all. Both
//! read what the kernel writes, /proc/swaps, /proc/self/cgroup and /proc/self/mountinfo, whose
//! mount points a user may name; a form they do not expect answers the cautious way (RUST-18).
//! The kernel writes `/proc/swaps`, from the areas an administrator gave `swapon`: no input an
//! attacker of the program writes, so it has no fuzz target (RUST-18).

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
/// there, locked pages too. Show a path through [`crate::displayable`]. Read it before isolation,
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
/// v2's `memory.swap.max` at 0, as `systemd-run -p MemorySwapMax=0` sets. Pages swapped out
/// before, a limit changed later, and hibernation, which writes all memory to swap, stay as
/// [`unencrypted_swap`] tells them. False where that cannot be read, outside Linux and Android,
/// and for a group outside the process's cgroup namespace; read it before isolation.
pub fn swap_forbidden() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let read = |path: &std::path::Path| std::fs::read_to_string(path).ok();
        let membership = read(std::path::Path::new("/proc/self/cgroup")).unwrap_or_default();
        let mounts = read(std::path::Path::new("/proc/self/mountinfo")).unwrap_or_default();
        cgroup::swap_forbidden_with(&membership, &mounts, read)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        false
    }
}

/// The process's group in cgroup v2, the only version that says in one file that a group may use
/// no swap.
#[cfg(any(target_os = "linux", target_os = "android"))]
mod cgroup {
    use std::path::{Path, PathBuf};

    /// [`super::swap_forbidden`] for the given /proc files, reading control files through `read`.
    pub(super) fn swap_forbidden_with(
        membership: &str,
        mounts: &str,
        read: impl Fn(&Path) -> Option<String>,
    ) -> bool {
        let Some(group) = unified_group(membership) else {
            return false;
        };
        // A group outside the namespace shows as `..`: its limits are not seen from here.
        if Path::new(&group).components().any(|part| {
            matches!(
                part,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        }) {
            return false;
        }
        // The mount whose root holds the group, of those of cgroup2: a group outside every
        // mounted part, as in a container without its own namespace, is not seen.
        let Some((below, mount_point)) = unified_mounts(mounts).find_map(|(root, point)| {
            let below = Path::new(&group).strip_prefix(&root).ok()?.to_path_buf();
            Some((below, point))
        }) else {
            return false;
        };
        mount_point
            .join(below)
            .ancestors()
            .take_while(|directory| directory.starts_with(&mount_point))
            .any(|directory| {
                read(&directory.join("memory.swap.max")).is_some_and(|max| max.trim() == "0")
            })
    }

    /// The process's group path in cgroup v2, from /proc/self/cgroup's `0::path` line; none
    /// where cgroup v1's memory controller holds the process.
    fn unified_group(membership: &str) -> Option<String> {
        let mut unified = None;
        for line in membership.lines() {
            let mut fields = line.splitn(3, ':');
            let (Some(hierarchy), Some(controllers), Some(path)) =
                (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            if controllers.split(',').any(|name| name == "memory") {
                return None;
            }
            if hierarchy == "0" && controllers.is_empty() {
                unified = Some(path.to_owned());
            }
        }
        unified
    }

    /// The root and the mount point of each cgroup2 mount, from /proc/self/mountinfo: "id parent
    /// device root mount-point options [optional fields] - type source super-options".
    fn unified_mounts(mounts: &str) -> impl Iterator<Item = (String, PathBuf)> + '_ {
        mounts.lines().filter_map(|line| {
            let (mount, file_system) = line.split_once(" - ")?;
            let mut fields = mount.split(' ');
            let (root, point) = (fields.nth(3)?, fields.next()?);
            (file_system.split(' ').next()? == "cgroup2")
                .then(|| (unescape(root), PathBuf::from(unescape(point))))
        })
    }

    /// mountinfo writes a space, tab, line break and backslash in a path as \040, \011, \012 and
    /// \134.
    fn unescape(field: &str) -> String {
        let mut text = String::with_capacity(field.len());
        let mut rest = field;
        while let Some(index) = rest.find('\\') {
            text.push_str(rest.get(..index).unwrap_or_default());
            let code = rest.get(index + 1..index + 4);
            match code.and_then(|digits| u8::from_str_radix(digits, 8).ok()) {
                Some(byte) => {
                    text.push(char::from(byte));
                    rest = rest.get(index + 4..).unwrap_or_default();
                }
                None => {
                    text.push('\\');
                    rest = rest.get(index + 1..).unwrap_or_default();
                }
            }
        }
        text.push_str(rest);
        text
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::collections::HashMap;

        /// A fake /sys/fs/cgroup: control files and their contents.
        fn files(entries: &[(&str, &str)]) -> impl Fn(&Path) -> Option<String> {
            let map: HashMap<PathBuf, String> = entries
                .iter()
                .map(|(path, text)| (PathBuf::from(path), (*text).to_owned()))
                .collect();
            move |path: &Path| map.get(path).cloned()
        }

        /// Swap is forbidden by the group or one above it; not by a group without the limit, nor
        /// where cgroup v1 holds the memory controller.
        #[test]
        fn swap_is_forbidden_by_the_group_or_one_above_it() {
            let mounts = "30 25 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n";
            let membership = "0::/user.slice/run.scope\n";
            let above = files(&[("/sys/fs/cgroup/user.slice/memory.swap.max", "0\n")]);
            assert!(swap_forbidden_with(membership, mounts, above));
            let allowed = files(&[(
                "/sys/fs/cgroup/user.slice/run.scope/memory.swap.max",
                "max\n",
            )]);
            assert!(!swap_forbidden_with(membership, mounts, allowed));
            let v1 = "4:memory:/docker/abc\n0::/\n";
            assert!(!swap_forbidden_with(v1, mounts, files(&[])));
            assert!(!swap_forbidden_with(membership, "", files(&[])));
        }

        /// A group outside the namespace is not judged by the namespace's root; a mount of a
        /// sub-tree, an escaped mount point and a second mount are followed.
        #[test]
        fn only_the_group_the_process_is_in_decides() {
            let mounts = "30 25 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n";
            let root_forbids = files(&[("/sys/fs/cgroup/memory.swap.max", "0\n")]);
            assert!(!swap_forbidden_with(
                "0::/../outside\n",
                mounts,
                root_forbids
            ));
            let subtree = "31 25 0:28 /app /mnt/cg\\040x rw - cgroup2 cgroup2 rw\n";
            let both = format!("{mounts}{subtree}");
            let read = files(&[("/mnt/cg x/job/memory.swap.max", "0\n")]);
            assert!(swap_forbidden_with("0::/app/job\n", subtree, read));
            let read = files(&[("/sys/fs/cgroup/app/job/memory.swap.max", "0\n")]);
            assert!(swap_forbidden_with("0::/app/job\n", &both, read));
        }

        /// An escaped mount point is read back, and a stray backslash kept.
        #[test]
        fn mount_points_are_unescaped() {
            assert_eq!(unescape("/a\\040b\\134c"), "/a b\\c");
            assert_eq!(unescape("/x\\y"), "/x\\y");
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
