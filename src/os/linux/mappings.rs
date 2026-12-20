//! This crate's own secret memory, by address, and the shared mappings of the process that the
//! channel check names: memory that carries data out with no descriptor open.

#[cfg(target_os = "linux")]
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Where this crate's secret memory starts, in slots that a `fork` can copy at any moment, as it
/// cannot a lock another thread holds. Twice the 2,048 mappings of one page each that a lock limit
/// of 8 MiB holds; a secret that finds no free slot takes ordinary pages instead (`remember`).
static OWN: [AtomicUsize; 4096] = [const { AtomicUsize::new(0) }; 4096];

/// The process the slots belong to, by its mark: a child of `fork` inherits them without the
/// secrets, which it does not map, and so has none of its own until it makes one.
static OWNER: crate::os::unix::forks::AtomicMark = crate::os::unix::forks::AtomicMark::new(0);

/// The name the kernel gives memory of `memfd_secret`: a mapping is this crate's only with it
/// and at a remembered start, as a child of `fork` may map other memory where a secret was.
const SECRET_NAME: &str = "/secretmem (deleted)";

/// Whether a slot took `start`. Without one the check would name the secret a shared mapping, and
/// `OpenChannels::only` would refuse: the caller gives the secret memory back instead.
#[cfg(target_os = "linux")]
pub(in crate::os) fn remember(start: NonNull<u8>) -> bool {
    let start = start.as_ptr() as usize;
    let own = crate::os::unix::forks::mark();
    // The inherited slots are emptied before the owner names this process, so that no check in
    // between takes them for its own; the allocation gate keeps a second writer out.
    if OWNER.load(Ordering::Acquire) != own {
        for slot in &OWN {
            slot.store(0, Ordering::Release);
        }
        OWNER.store(own, Ordering::Release);
    }
    take_slot(&OWN, start)
}

#[cfg(target_os = "linux")]
pub(in crate::os) fn forget(start: NonNull<u8>) {
    free_slot(&OWN, start.as_ptr() as usize);
}

/// Whether a free slot of `table` took `start`.
#[cfg(any(target_os = "linux", test))]
fn take_slot(table: &[AtomicUsize], start: usize) -> bool {
    table.iter().any(|slot| {
        slot.compare_exchange(0, start, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    })
}

/// Frees the slot of `table` that holds `start`, if one does.
#[cfg(any(target_os = "linux", test))]
fn free_slot(table: &[AtomicUsize], start: usize) {
    let _ = table.iter().any(|slot| {
        slot.compare_exchange(start, 0, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    });
}

/// The shared mappings the process can write, from /proc/self/smaps: those with `sh` and `mw`
/// (may write, after `mprotect` too) among their flags, without this crate's secret memory.
/// `None` when the list cannot be read whole, as when a mapping comes without its flags.
pub(crate) fn shared_mappings() -> Option<Vec<crate::SharedMapping>> {
    let text = std::fs::read_to_string("/proc/self/smaps").ok()?;
    let mut found = Vec::new();
    let mut current: Option<crate::SharedMapping> = None;
    for line in text.split_terminator('\n') {
        if let Some(flags) = line.strip_prefix("VmFlags:") {
            let mapping = current.take()?;
            let flags: Vec<&str> = flags.split_whitespace().collect();
            if flags.contains(&"sh") && flags.contains(&"mw") && !own(&mapping) {
                found.push(mapping);
            }
        } else if let Some(mapping) = header(line)
            && current.replace(mapping).is_some()
        {
            return None;
        }
    }
    current.is_none().then_some(found)
}

fn own(mapping: &crate::SharedMapping) -> bool {
    mapping.name == SECRET_NAME
        && OWNER.load(Ordering::Acquire) == crate::os::unix::forks::mark()
        && OWN
            .iter()
            .any(|slot| slot.load(Ordering::Acquire) == mapping.start)
}

/// A mapping's first line in /proc/self/smaps: "start-end perms offset device inode name".
fn header(line: &str) -> Option<crate::SharedMapping> {
    // The kernel pads the fixed columns with spaces. Once the path begins, every
    // byte is part of the name, including tabs, repeated spaces and trailing CR.
    let (range, mut rest) = line.split_once(' ')?;
    let (start, end) = range.split_once('-')?;
    let start = usize::from_str_radix(start, 16).ok()?;
    let end = usize::from_str_radix(end, 16).ok()?;
    for _ in 0..3 {
        rest = rest.trim_start_matches(' ').split_once(' ')?.1;
    }
    let inode_and_path = rest.trim_start_matches(' ');
    if inode_and_path.is_empty() {
        return None;
    }
    let name = inode_and_path
        .split_once(' ')
        .map_or("", |(_, path)| path.trim_start_matches(' '));
    Some(crate::SharedMapping {
        start,
        length: end.checked_sub(start)?,
        name: name.to_owned(),
    })
}

#[cfg(all(fuzzing, target_os = "linux"))]
pub(crate) fn mapping_header(line: &str) -> Option<crate::SharedMapping> {
    header(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Key lines are no mapping, and a mapping is read with its name, spaces included.
    #[test]
    fn a_header_is_read_and_a_key_line_is_not() {
        let mapping = header("7f00a000-7f00c000 rw-s 00000000 00:01 42   /tmp/a b (deleted)");
        assert_eq!(
            mapping,
            Some(crate::SharedMapping {
                start: 0x7f00_a000,
                length: 0x2000,
                name: "/tmp/a b (deleted)".to_owned(),
            })
        );
        assert_eq!(header("Size:                  8 kB"), None);
        assert_eq!(header("VmFlags: rd wr sh mr mw me"), None);
    }

    #[test]
    fn the_path_after_the_inode_is_not_a_list_of_fields() {
        for suffix in ["", "/a  b\tc \r", "/a\u{a0}b", "[anon:two  words]"] {
            let line = format!("10-20 rw-s 0 00:01 0    {suffix}");
            assert_eq!(header(&line).unwrap().name, suffix);
        }
        assert_eq!(header("10-20 rw-s 0 00:01 0").unwrap().name, "");
        assert!(header("20-10 rw-s 0 00:01 0").is_none());
    }

    /// Once every slot is taken a start finds none, so that its caller gives the secret memory
    /// back for ordinary pages; a start forgotten frees its slot again. A table of the test's own,
    /// as other tests' secrets take and free slots of the process's one meanwhile.
    #[test]
    fn a_full_table_takes_no_more_starts() {
        let table: [AtomicUsize; 4] = [const { AtomicUsize::new(0) }; 4];
        let start = |index: usize| (index + 1) << 12;
        assert!((0..table.len()).all(|index| take_slot(&table, start(index))));
        assert!(!take_slot(&table, start(table.len())));
        free_slot(&table, start(0));
        assert!(take_slot(&table, start(table.len())));
        free_slot(&table, start(table.len() + 1));
        assert!(!take_slot(&table, start(table.len() + 2)));
    }
}
