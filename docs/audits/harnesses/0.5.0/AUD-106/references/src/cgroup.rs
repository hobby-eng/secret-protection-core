//! Where the process's control group lies, from `/proc/self/cgroup` and `/proc/self/mountinfo`:
//! `docs/TECHNICAL.md`, "Swap" and "Free memory", with cgroups(7) and proc_pid_mountinfo(5) for the
//! form of the lines. Both files are split at line breaks alone. One line of another form, a second
//! `0::` record or a group with `..` gives no place; else it is under the last mount of the right kind
//! whose root holds the group: v1's with `memory` among its options where a v1 record lists that
//! controller, which `swap_forbidden` never takes, and cgroup2's where none does.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use secret_protection_core::fuzzing;

/// Why a file gives nothing to compare with.
#[derive(Clone, Copy, Debug, PartialEq)]
enum No {
    /// A line of another form, or a group that has no place.
    Place,
    /// No document says what the library makes of such a line, which the kernel does not write.
    Said,
}

struct Mount {
    id: u64,
    root: Vec<u8>,
    point: Vec<u8>,
    kind: Vec<u8>,
    options: Vec<u8>,
}

fn split(text: &[u8], at: u8) -> Vec<&[u8]> {
    text.split(|&byte| byte == at).collect()
}

fn digits(text: &[u8]) -> bool {
    !text.is_empty() && text.iter().all(u8::is_ascii_digit)
}

/// The parts of all lines; one of another form counts before one of which nothing is said.
fn lines<'a, T>(text: &'a [u8], part: impl Fn(&'a [u8]) -> Result<T, No>) -> Result<Vec<T>, No> {
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let read: Vec<_> = split(text, b'\n').into_iter().map(part).collect();
    match read.iter().any(|line| matches!(line, Err(No::Place))) {
        true => Err(No::Place),
        false => read.into_iter().collect(),
    }
}

/// A record: its hierarchy, its controllers and its group.
fn record(line: &[u8]) -> Result<(&[u8], &[u8], &[u8]), No> {
    let mut parts = line.splitn(3, |&byte| byte == b':');
    let (Some(id), Some(controllers), Some(group)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(No::Place);
    };
    if !group.starts_with(b"/") {
        return Err(No::Place);
    }
    // Hierarchy 0 is v2's, without controllers; every other one has some or a name.
    let known = digits(id) && (id == b"0" || id[0] != b'0') && (id == b"0") == controllers.is_empty();
    if known { Ok((id, controllers, group)) } else { Err(No::Said) }
}

/// `field` with the four characters back that the kernel writes as a backslash and octal digits.
fn plain(field: &[u8]) -> Result<Vec<u8>, No> {
    let (mut found, mut at) = (Vec::new(), 0);
    while at < field.len() {
        if field[at] != b'\\' {
            found.push(field[at]);
            at += 1;
            continue;
        }
        found.push(match field.get(at + 1..at + 4) {
            Some(b"040") => b' ',
            Some(b"011") => b'\t',
            Some(b"012") => b'\n',
            Some(b"134") => b'\\',
            _ => return Err(No::Said),
        });
        at += 4;
    }
    Ok(found)
}

fn mount(line: &[u8]) -> Result<Mount, No> {
    let fields = split(line, b' ');
    let object = |root: &[u8]| {
        let inside = root.strip_suffix(b"]").map(|root| split(root, b'['));
        inside.is_some_and(|parts| parts.len() == 2 && parts[0].ends_with(b":") && digits(parts[1]))
    };
    let [id, parent, device, root, point, options, ..] = fields[..] else {
        return Err(if digits(fields[0]) { No::Said } else { No::Place });
    };
    if !digits(id) || (id.len() > 1 && id[0] == b'0') || !point.starts_with(b"/") {
        return Err(No::Place);
    }
    if !root.starts_with(b"/") && !object(root) {
        return Err(if root.contains(&b':') { No::Said } else { No::Place });
    }
    let device = split(device, b':');
    let dash = (fields.iter().skip(6).position(|field| *field == b"-")).ok_or(No::Said)? + 6;
    let [kind, source, last] = fields[dash + 1..] else {
        return Err(No::Said);
    };
    let whole = [parent, options, kind, source, last].iter().all(|field| !field.is_empty());
    let whole = whole && fields[..dash].iter().all(|field| !field.is_empty() && *field != b"-");
    if !whole || !digits(parent) || device.len() != 2 || !device.iter().all(|part| digits(part)) {
        return Err(No::Said);
    }
    let id = std::str::from_utf8(id).unwrap().parse().map_err(|_| No::Said)?;
    let (root, point) = (plain(root)?, plain(point)?);
    Ok(Mount { id, root, point, kind: plain(kind)?, options: last.to_vec() })
}

/// The names of a path from the root down; one with an empty name or a dot is none of the kernel's.
fn names(path: &[u8]) -> Result<Vec<&[u8]>, No> {
    let names = if path == b"/" { Vec::new() } else { split(&path[1..], b'/') };
    match names.iter().any(|name| name.is_empty() || *name == b".") {
        true => Err(No::Said),
        false => Ok(names),
    }
}

type Place = (bool, u64, PathBuf, usize);

/// Where the memory controller lies, and whether that is a hierarchy of v1.
fn place(membership: &[u8], mounts: &[u8]) -> Result<Place, No> {
    let records = lines(membership, record)?;
    let of = |v1: bool| {
        let lists = move |&&(id, controllers, _): &&(&[u8], &[u8], &[u8])| match v1 {
            true => split(controllers, b',').contains(&&b"memory"[..]),
            false => id == b"0",
        };
        records.iter().filter(lists).map(|&(.., group)| group).collect::<Vec<_>>()
    };
    let (unified, memory) = (of(false), of(true));
    if unified.len() > 1 && memory.is_empty() {
        return Err(No::Place);
    }
    let v1 = !memory.is_empty();
    let group = match (&memory[..], &unified[..]) {
        ([group], [] | [_]) | ([], [group]) => names(group)?,
        ([], _) => return Err(No::Place),
        _ => return Err(No::Said),
    };
    if group.contains(&&b".."[..]) {
        return Err(No::Place);
    }
    let mut found = Err(No::Place);
    for mount in lines(mounts, mount)? {
        let right = match v1 {
            true => mount.kind == b"cgroup" && split(&mount.options, b',').contains(&&b"memory"[..]),
            false => mount.kind == b"cgroup2",
        };
        if !right || !mount.root.starts_with(b"/") {
            continue;
        }
        let root = names(&mount.root)?;
        if group.starts_with(&root) {
            let below = &group[root.len()..];
            let mut folder = mount.point.clone();
            below.iter().for_each(|name| folder.extend([b"/", *name].concat()));
            let folder = PathBuf::from(OsStr::from_bytes(&folder));
            found = Ok((v1, mount.id, folder, below.len()));
        }
    }
    found
}

const RECORDS: [&[u8]; 20] = [
    b"0::/", b"0::/a", b"0::/a/b\n", b"1:name=systemd:/x\n", b"7:memory:/a", b"5:cpu,memory:/a/b\n",
    b"6:cpu,cpuacct:/a\n", b"0::", b"7:memory:", b"a", b"b", b"/", b"..", b".", b" ", b":", b"\n", b"\r",
    b"\xc3\xa9", b"\\040",
];
const MOUNTS: [&[u8]; 40] = [
    b"22 1 8:2 / / rw - ext4 /dev/sda2 rw\n", b"30 22 0:27 / /sys/fs/cgroup rw shared:9 - cgroup2 cgroup2 rw\n",
    b"41 30 0:27 /a /mnt/a rw - cgroup2 none rw\n", b"42 30 0:27 /a/b /mnt/ab rw - cgroup2 none rw\n",
    b"43 30 0:40 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n",
    b"44 30 0:40 /a /mnt/v1 rw - cgroup cgroup rw,cpu,memory\n", b"45 30 0:41 / /mnt/cpu rw - cgroup cgroup rw,cpu\n",
    b"46 22 0:5 mnt:[4026533218] /run/ns rw - nsfs nsfs rw\n", b"50 30 0:27 ", b"51 30 0:40 ", b"/", b"/a", b"/a/b",
    b"/b", b"a", b"/..", b" /mnt/c", b" /mnt\\040c", b" /mnt\\134c\\012", b" rw", b" shared:9", b" master:1",
    b" - cgroup2 none rw\n", b" - cgroup none rw,memory\n", b" - cgroup none memory\n", b" - cgroup none rw,xmemory\n",
    b" - tmpfs tmpfs rw\n", b"mnt:[4026533218]", b"\n", b" ", b"0", b"+", b"-", b"52", b"\\", b"\r", b"\xff",
    b"/a ", b" x", b":",
];

/// Both files in pieces, apart at a byte of 255, where the first byte is 128 and more; else the forms of
/// the library's own target `cgroup`, whose corpus then fits: raw, or a group and mounts put in lines.
pub fn compare(bytes: &[u8]) {
    let [form, rest @ ..] = bytes else {
        return;
    };
    let (membership, mounts) = if form & 0x80 != 0 {
        let (one, other) = rest.split_at(rest.iter().position(|&at| at == 255).unwrap_or(rest.len()));
        let built = |of: &[u8], from: &[&[u8]]| {
            of.iter().flat_map(|&at| from[usize::from(at) % from.len()]).copied().collect::<Vec<u8>>()
        };
        (built(one, &RECORDS), built(other.get(1..).unwrap_or_default(), &MOUNTS))
    } else if form & 1 == 0 {
        let Some((&at, rest)) = rest.split_first() else {
            return;
        };
        let (one, other) = rest.split_at(usize::from(at).min(rest.len()));
        (one.to_vec(), other.to_vec())
    } else {
        let parts = split(rest, 255);
        let part = |at: usize| parts.get(at).copied().unwrap_or_default();
        let (group, later) = (part(0), part(3));
        let mut one = [b"1:name=systemd:/x\n0::/", group, b"\n"].concat();
        let mut other = b"22 1 8:2 / / rw - ext4 /dev/sda2 rw\n30 22 0:27 /".to_vec();
        let end = b" rw shared:9 - cgroup2 cgroup2 rw\n";
        other.extend([part(1), b" /sys/fs/cgroup/", part(2), end].concat());
        if form & 2 != 0 {
            other.extend([b"40 30 0:50 / /", later, b" rw - tmpfs tmpfs rw\n"].concat());
        }
        if form & 4 != 0 {
            other.extend([b"50 22 0:5 mnt:[", later, b"] /run/ns rw - nsfs nsfs rw\n"].concat());
        }
        if form & 8 != 0 {
            one.extend([b"7:memory:/", group, b"\n"].concat());
            other.extend(b"60 22 0:40 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n");
        }
        (one, other)
    };
    let expected = place(&membership, &mounts);
    if expected == Err(No::Said) {
        return;
    }
    let shown = || format!("{}\n{}", membership.escape_ascii(), mounts.escape_ascii());
    let expected = expected.ok();
    assert_eq!(fuzzing::cgroup_memory_place(&membership, &mounts), expected, "{}", shown());
    let unified = expected.filter(|(v1, ..)| !v1).map(|(_, id, folder, above)| (id, folder, above));
    assert_eq!(fuzzing::cgroup_place(&membership, &mounts), unified, "{}", shown());
}

pub fn vectors() {
    let at = |v1: bool, id: u64, folder: &str, above: usize| Ok((v1, id, PathBuf::from(folder), above));
    let v2 = "30 22 0:27 / /sys/fs/cgroup rw,nosuid shared:9 - cgroup2 cgroup2 rw,nsdelegate\n";
    let part = "41 30 0:27 /a /mnt/a\\040b rw - cgroup2 none rw\n";
    let v1 = "43 30 0:40 / /cg/memory rw - cgroup cgroup rw,memory\n";
    let object = "46 22 0:5 mnt:[4026533218] /run/ns rw - nsfs nsfs rw\n";
    for (membership, mounts, expected) in [
        ("0::/\n", v2.to_owned(), at(false, 30, "/sys/fs/cgroup", 0)),
        ("0::/a/b\n", v2.to_owned(), at(false, 30, "/sys/fs/cgroup/a/b", 2)),
        // The last mount that holds the group, its point without the escape; not one beside it.
        ("0::/a/b\n", [v2, part].concat(), at(false, 41, "/mnt/a b/b", 1)),
        ("0::/a/b\n", [part, v2].concat(), at(false, 30, "/sys/fs/cgroup/a/b", 2)),
        ("0::/ab\n", [v2, part].concat(), at(false, 30, "/sys/fs/cgroup/ab", 1)),
        ("0::/ab\n", part.to_owned(), Err(No::Place)),
        ("0::/a\n", [object, v2].concat(), at(false, 30, "/sys/fs/cgroup/a", 1)),
        // The controller of v1 goes before the unified hierarchy.
        ("7:memory:/a\n0::/b\n", [v1, v2].concat(), at(true, 43, "/cg/memory/a", 1)),
        ("5:cpu,memory:/a\n", v2.to_owned(), Err(No::Place)),
        ("6:cpu:/a\n0::/b\n", [v1, v2].concat(), at(false, 30, "/sys/fs/cgroup/b", 1)),
        ("0::/../a\n", v2.to_owned(), Err(No::Place)),
        ("0::/a\n0::/b\n", v2.to_owned(), Err(No::Place)),
        ("0::/a\nb\n", v2.to_owned(), Err(No::Place)),
        ("0::/a\n", ["+", v2].concat(), Err(No::Place)),
        ("0::/a\n", ["0", v2].concat(), Err(No::Place)),
        ("0::/a\n", v2.replace(" /sys", " sys"), Err(No::Place)),
        ("0::/a\n", [v2, "x\n"].concat(), Err(No::Place)),
        ("", v2.to_owned(), Err(No::Place)),
        ("0::/a\n", String::new(), Err(No::Place)),
    ] {
        assert_eq!(place(membership.as_bytes(), mounts.as_bytes()), expected, "{membership:?} {mounts:?}");
    }
}
