//! [`unencrypted_swap`]: whether swap may write the memory of the process to a disk unencrypted.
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
/// there, locked pages too. Filter a path's control characters before showing it. Read it before
/// isolation, which may refuse /proc and /sys.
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
                b"partition" => device_name(root, &path),
                b"file" => device_of_file(root, &path),
                _ => return Err(SwapError::Unreadable),
            };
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

    /// The kernel's name of a block device, such as dm-0 or sda2, from its path in /dev.
    fn device_name(root: &Path, path: &Path) -> Option<String> {
        let resolved = fs::canonicalize(under(root, path)).ok()?;
        Some(resolved.file_name()?.to_string_lossy().into_owned())
    }

    /// The block device that holds a swap file, by the file's device number.
    fn device_of_file(root: &Path, path: &Path) -> Option<String> {
        use std::os::unix::fs::MetadataExt;
        let device = fs::metadata(under(root, path)).ok()?.dev();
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
        let below: Vec<String> = (entries.flatten())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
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
                 /swap\\040file     file\t\t1000\t0\t-5\n",
            );
            for device in ["dm-0", "dm-1", "zram0", "sda2"] {
                root.write(&format!("dev/{device}"), "");
            }
            fs::create_dir_all(root.0.join("dev/mapper")).unwrap();
            symlink("../dm-1", root.0.join("dev/mapper/lvm")).unwrap();
            root.write("sys/class/block/dm-0/dm/uuid", "CRYPT-LUKS2-0123-swap\n");
            root.write("sys/class/block/dm-1/slaves/dm-0", "");
            fs::create_dir_all(root.0.join("sys/block/zram0")).unwrap();
            // The swap file lies on the test's own device, which the pretended /sys names sdz9.
            root.write("swap file", "");
            let device = fs::metadata(root.0.join("swap file")).unwrap();
            let number = std::os::unix::fs::MetadataExt::dev(&device);
            let (major, minor) = (libc::major(number), libc::minor(number));
            fs::create_dir_all(root.0.join("sys/devices/sdz9")).unwrap();
            fs::create_dir_all(root.0.join("sys/dev/block")).unwrap();
            let link = root.0.join(format!("sys/dev/block/{major}:{minor}"));
            symlink(root.0.join("sys/devices/sdz9"), link).unwrap();
            let risky = unencrypted_under(&root.0).unwrap();
            assert_eq!(
                risky,
                [PathBuf::from("/dev/sda2"), PathBuf::from("/swap file")]
            );
            root.write("sys/class/block/sdz9/dm/uuid", "CRYPT-PLAIN-0456-home\n");
            let risky = unencrypted_under(&root.0).unwrap();
            assert_eq!(risky, [PathBuf::from("/dev/sda2")]);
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
