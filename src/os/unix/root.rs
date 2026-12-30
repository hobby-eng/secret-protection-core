//! Whether the process runs as root, by the user IDs that it has and could take again.
#![allow(
    unsafe_code,
    reason = "getresuid, getuid, geteuid, getpid and getauxval are foreign functions"
)]

/// What becomes of `NotAdministrator`: whether no user ID of the process is root's, the real, the
/// effective and the saved one, through which a process could become root again (Linux, Android and
/// macOS; elsewhere the first two). `Unknown` where they cannot be read. Root's is 0, but on Linux
/// in a user namespace of its own, as Flatpak, bubblewrap and rootless containers make, where the
/// kernel tells it ([`beside_roots`]). Where that tells nothing, as in the namespace of a Linux
/// isolation, which has no map, what was told before stands.
pub(in crate::os) fn not_root() -> crate::Outcome {
    #[cfg(target_os = "linux")]
    {
        use std::sync::atomic::{AtomicU8, Ordering};
        /// What was last told for certain, as `Outcome::to_bits`, or 255 for nothing yet.
        static TOLD: AtomicU8 = AtomicU8::new(u8::MAX);
        let ids = user_ids();
        let told = if crate::os::linux::in_first_user_namespace() {
            Some(root_outcome(ids))
        } else {
            ids.and_then(|ids| beside_roots(ids, began_apart))
        };
        if let Some(told) = told {
            TOLD.store(told.to_bits(), Ordering::Relaxed);
            return told;
        }
        crate::Outcome::from_bits(TOLD.load(Ordering::Relaxed)).unwrap_or(crate::Outcome::Unknown)
    }
    #[cfg(not(target_os = "linux"))]
    root_outcome(user_ids())
}

/// What `ids`, read in this process's user namespace, say beside the number that the system's root
/// has there, however many namespaces lie between: a file of the kernel's own belongs to it. An ID
/// without a number in the namespace shows as one that stands for all of those. Where root's and one
/// of `ids` show it both, the kernel is asked whether the file is this process's own, which it goes
/// by the effective one for. That answers for all three where they are one ID, such as a
/// container's `nobody`: they show one number, which has a user in the namespace, and the program
/// did not `begin_apart`. (One that was root alone, gave up its effective ID itself and moved to
/// such a namespace then is not told apart from that user.) Else, as where the file cannot be asked, `None`.
#[cfg(target_os = "linux")]
fn beside_roots(
    ids: [libc::uid_t; 3],
    begin_apart: impl FnOnce() -> bool,
) -> Option<crate::Outcome> {
    use crate::Outcome::{Confirmed, Refused};
    use std::os::unix::fs::MetadataExt;
    let file = "/proc/sys/kernel/ostype";
    let roots = std::fs::metadata(file).ok()?.uid();
    if !ids.contains(&roots) {
        return Some(Confirmed);
    }
    let of_none = std::fs::read_to_string("/proc/sys/kernel/overflowuid").ok()?;
    if of_none.trim().parse() != Ok(roots) {
        return Some(Refused);
    }
    if ids != [roots; 3] || begin_apart() {
        return None;
    }
    if is_own(file.as_ref())? {
        return Some(Refused);
    }
    let map = std::fs::read_to_string("/proc/self/uid_map").ok()?;
    map_id(&map, roots).map(|_| Confirmed)
}

/// Whether the program began with two IDs that differ, or with rights that its file gave it, as the
/// kernel tells each program at its start.
#[cfg(target_os = "linux")]
fn began_apart() -> bool {
    // SAFETY: takes a number and only answers.
    unsafe { libc::getauxval(libc::AT_SECURE) != 0 }
}

/// Whether the file at `path` belongs to the effective user, whatever numbers the user namespace
/// shows for the two: the kernel leaves a file's reading time alone for its owner only, or for who
/// may act as that in a namespace where the owner has a number. `None` where it does not open.
#[cfg(target_os = "linux")]
fn is_own(path: &std::path::Path) -> Option<bool> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut asked = std::fs::OpenOptions::new();
    match asked.read(true).custom_flags(libc::O_NOATIME).open(path) {
        Ok(_) => Some(true),
        Err(error) if error.raw_os_error() == Some(libc::EPERM) => Some(false),
        Err(_) => None,
    }
}

/// What `NotAdministrator`'s outcome says of the user IDs it read, the same on every Unix: iOS
/// lets a program read no saved ID, and the effective one stands for it there.
pub(in crate::os) fn root_evidence(outcome: crate::Outcome) -> Option<&'static str> {
    #[cfg(target_os = "ios")]
    const READ: [&str; 2] = [
        "neither the real nor the effective user ID is root's",
        "the real or the effective user ID is root's",
    ];
    #[cfg(not(target_os = "ios"))]
    const READ: [&str; 2] = [
        "none of the real, effective and saved user IDs is root's",
        "a real, effective or saved user ID is root's",
    ];
    match outcome {
        crate::Outcome::Confirmed => Some(READ[0]),
        crate::Outcome::Refused => Some(READ[1]),
        _ => None,
    }
}

/// What the real, effective and saved user IDs say of root: refused where one is 0, confirmed where
/// none is, unknown where they could not be read.
fn root_outcome(ids: Option<[libc::uid_t; 3]>) -> crate::Outcome {
    match ids {
        Some(ids) if ids.contains(&0) => crate::Outcome::Refused,
        Some(_) => crate::Outcome::Confirmed,
        None => crate::Outcome::Unknown,
    }
}

/// The ID that `id` maps to through `map`, the text of a `uid_map`: lines of three numbers, the
/// first ID inside, the first outside and how many IDs the range has, the first included.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn map_id(map: &str, id: libc::uid_t) -> Option<libc::uid_t> {
    map.lines().find_map(|line| {
        let mut numbers = line.split_whitespace().map(|word| word.parse::<u64>().ok());
        let (inside, outside, count) = (numbers.next()??, numbers.next()??, numbers.next()??);
        let offset = u64::from(id)
            .checked_sub(inside)
            .filter(|&offset| offset < count)?;
        libc::uid_t::try_from(outside.checked_add(offset)?).ok()
    })
}

/// The real, effective and saved user IDs of the process; the saved one is the effective one where
/// the system keeps no saved ID a program can read.
fn user_ids() -> Option<[libc::uid_t; 3]> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let (mut real, mut effective, mut saved) = (0, 0, 0);
        // SAFETY: getresuid writes the three IDs, which live for the call.
        let read = unsafe { libc::getresuid(&mut real, &mut effective, &mut saved) } == 0;
        read.then_some([real, effective, saved])
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: getpid takes nothing and cannot fail.
        let info = super::process_info(unsafe { libc::getpid() })?;
        Some([info.pbi_ruid, info.pbi_uid, info.pbi_svuid])
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    // SAFETY: getuid and geteuid take nothing and cannot fail.
    unsafe {
        let effective = libc::geteuid();
        Some([libc::getuid(), effective, effective])
    }
}

#[cfg(test)]
mod tests {
    use super::{map_id, root_outcome};
    use crate::Outcome;

    #[cfg(target_os = "linux")]
    #[test]
    fn three_ids_that_show_as_nobodys_may_be_three_users_in_a_process_of_its_own() {
        crate::os::alone(
            module_path!(),
            "three_ids_that_show_as_nobodys_may_be_three_users",
        );
    }

    /// In a namespace whose one user bears the number that stands for all without one, root shows
    /// it too, and so would a real or saved ID of root's: a program that began as one user alone is
    /// told that it is not root.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "run in a process of its own by the check above"]
    fn three_ids_that_show_as_nobodys_may_be_three_users() {
        if !crate::os::is_alone() {
            return;
        }
        assert!(!super::began_apart(), "the tests run as one user");
        // SAFETY: takes nothing and only answers.
        let user = unsafe { libc::geteuid() };
        if user == 0 {
            return crate::os::not_checked("users who show as nobody: run as root");
        }
        let nobody = std::fs::read_to_string("/proc/sys/kernel/overflowuid").unwrap();
        let nobody: libc::uid_t = nobody.trim().parse().unwrap();
        // SAFETY: the child ends with `_exit`; no other thread of this process holds a lock.
        let child = unsafe { libc::fork() };
        if child == 0 {
            let done = std::panic::catch_unwind(|| {
                // SAFETY: takes flags; this process has one thread.
                let moved = unsafe { libc::unshare(libc::CLONE_NEWUSER) } == 0;
                let map = format!("{nobody} {user} 1\n");
                if !moved || std::fs::write("/proc/self/uid_map", map).is_err() {
                    return crate::os::not_checked_without_namespaces(
                        "users who show as nobody: no namespace",
                    );
                }
                let ids = super::user_ids().unwrap();
                assert_eq!(ids, [nobody; 3]);
                let told = [false, true].map(|apart| super::beside_roots(ids, || apart));
                assert_eq!(told, [Some(Outcome::Confirmed), None]);
                // One of another number: the two that are left may be root's.
                let other = [nobody, nobody, nobody - 1];
                assert_eq!(super::beside_roots(other, || false), None);
            });
            // SAFETY: ends the child at once.
            unsafe { libc::_exit(i32::from(done.is_err())) };
        }
        let mut status = 0;
        // SAFETY: waits for the child just made, writing its status.
        assert_eq!(unsafe { libc::waitpid(child, &raw mut status, 0) }, child);
        assert_eq!(status, 0);
    }

    /// The kernel tells a file of this user's from one of root's, and nothing of one that is not
    /// there.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_is_told_from_another_users() {
        let root = crate::fixtures::fixture_root("own");
        let mine = root.join("mine");
        std::fs::write(&mine, b"mine").unwrap();
        assert_eq!(super::is_own(&mine), Some(true));
        assert_eq!(super::is_own(&root.join("none")), None);
        std::fs::remove_dir_all(&root).unwrap();
        // SAFETY: takes nothing and only answers.
        let runs_as_root = unsafe { libc::geteuid() } == 0;
        let of_roots = super::is_own("/proc/sys/kernel/ostype".as_ref());
        if runs_as_root {
            crate::os::not_checked("a file of root's that is not this user's: run as root");
        } else {
            assert_eq!(of_roots, Some(false));
        }
    }

    /// Root's ID in any of the three refuses, whichever it is; none confirms; IDs that could not be
    /// read leave it unknown.
    #[test]
    fn any_id_of_root_refuses() {
        for ids in [[0, 1000, 1000], [1000, 0, 1000], [1000, 1000, 0], [0, 0, 0]] {
            assert_eq!(root_outcome(Some(ids)), Outcome::Refused, "{ids:?}");
        }
        assert_eq!(root_outcome(Some([1000, 1001, 1002])), Outcome::Confirmed);
        assert_eq!(root_outcome(None), Outcome::Unknown);
    }

    /// An ID maps through the line whose range holds it, at its offset there; one that no line
    /// holds, as the overflow ID of a namespace without a map, maps to nothing, and so does a line
    /// of another form.
    #[test]
    fn an_id_maps_through_the_line_that_holds_it() {
        let map = "         0       1000          1\n      1000     100000      65536\n";
        assert_eq!(map_id(map, 0), Some(1000));
        assert_eq!(map_id(map, 1000), Some(100_000));
        assert_eq!(map_id(map, 66_535), Some(165_535));
        assert_eq!(map_id(map, 66_536), None);
        assert_eq!(map_id(map, 1), None);
        assert_eq!(map_id("", 65_534), None);
        assert_eq!(map_id("0 1000", 0), None);
        assert_eq!(map_id("0 4294967295 2", 1), None);
    }
}
