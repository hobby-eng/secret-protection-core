//! What `swap_forbidden` and `available_memory` make of /proc/self/cgroup and /proc/self/mountinfo,
//! whose group names and mount points a user may choose. The first byte picks the form: raw files,
//! the second byte splitting the rest between them, or the group, a mount's root and point, and a
//! later mount's point, apart at each 0xFF byte, put in files of the kernel's form, the later
//! mount's point also as the object of a namespace bound to a path, and the group also as one of
//! cgroup v1's memory controller.
#![no_main]

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

use libfuzzer_sys::fuzz_target;
use secret_protection_core::fuzzing;

fuzz_target!(|bytes: &[u8]| {
    let [form, rest @ ..] = bytes else {
        return;
    };
    let (membership, mounts) = if form & 1 == 0 {
        let [split, rest @ ..] = rest else {
            return;
        };
        let (membership, mounts) = rest.split_at(usize::from(*split).min(rest.len()));
        (membership.to_vec(), mounts.to_vec())
    } else {
        let mut parts = rest.split(|&byte| byte == 0xff);
        let mut part = || parts.next().unwrap_or_default();
        let (group, root, point, later) = (part(), part(), part(), part());
        let mut membership = [b"1:name=systemd:/x\n0::/", group, b"\n"].concat();
        let mut mounts = [
            b"22 1 8:2 / / rw - ext4 /dev/sda2 rw\n30 22 0:27 /",
            root,
            b" /sys/fs/cgroup/",
            point,
            b" rw shared:9 - cgroup2 cgroup2 rw\n",
        ]
        .concat();
        if form & 2 != 0 {
            mounts.extend([b"40 30 0:50 / /", later, b" rw - tmpfs tmpfs rw\n"].concat());
        }
        if form & 4 != 0 {
            mounts.extend([b"50 22 0:5 mnt:[", later, b"] /run/ns rw - nsfs nsfs rw\n"].concat());
        }
        if form & 8 != 0 {
            membership.extend([b"7:memory:/", group, b"\n"].concat());
            mounts.extend(b"60 22 0:40 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n");
        }
        (membership, mounts)
    };
    // The memory controller lies on a mount of the version named, by its ID: cgroup2, or v1's
    // that holds the controller.
    if let Some((v1, mount, _, _)) = fuzzing::cgroup_memory_place(&membership, &mounts) {
        let id = format!("{mount} ");
        let kind: &[u8] = if v1 { b" - cgroup " } else { b" - cgroup2 " };
        assert!((mounts.split(|&byte| byte == b'\n')).any(|line| {
            line.starts_with(id.as_bytes())
                && line.windows(kind.len()).any(|part| part == kind)
                && (!v1 || line.windows(6).any(|part| part == b"memory"))
        }));
    }
    let Some((mount, folder, above)) = fuzzing::cgroup_place(&membership, &mounts) else {
        return;
    };
    // A place comes only from exactly one group record, split at line breaks alone, inside the
    // namespace.
    let records = membership.strip_suffix(b"\n").unwrap_or(&membership);
    let groups: Vec<&[u8]> = (records.split(|&byte| byte == b'\n'))
        .filter_map(|record| record.strip_prefix(b"0::"))
        .collect();
    let [group] = groups[..] else {
        panic!("a place without exactly one group record: {groups:?}");
    };
    let group = Path::new(OsStr::from_bytes(group));
    assert!(
        !(group.components()).any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    );
    // The mount is a cgroup2 line of mountinfo, by its ID.
    let id = format!("{mount} ");
    assert!(
        (mounts.split(|&byte| byte == b'\n')).any(|line| line.starts_with(id.as_bytes())
            && line.windows(11).any(|part| part == b" - cgroup2 "))
    );
    // The folder ends in the group's last names, byte for byte, as many as groups above it.
    assert_eq!(last(&folder, above), last(group, above));
});

/// The last `count` names of `path`, the last first.
fn last(path: &Path, count: usize) -> Vec<Component<'_>> {
    path.components().rev().take(count).collect()
}
