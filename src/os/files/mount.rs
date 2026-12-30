//! The volumes that the tests of the saves stand in for, such as a network folder or a drive taken
//! out: what a call of [`super::place`] or [`super::removal`] answers there, for the calling thread
//! alone.
use std::ffi::{CStr, OsStr};
use std::fs::File;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use super::c_path;
use super::place::{Identity, LOOK, open_at};

/// Gives `made` the rights that a test's mount gives everything on it, whatever it was made with
/// and whatever umask the process has.
pub(super) fn as_mounted(made: &File) {
    use std::os::unix::fs::PermissionsExt;
    if MOUNT.get().without_modes {
        let folder = made.metadata().unwrap().is_dir();
        let mode = if folder { 0o755 } else { 0o644 };
        made.set_permissions(std::fs::Permissions::from_mode(mode))
            .unwrap();
    }
}

/// What a test has this thread's saves meet, as on a volume that is not there to be mounted.
/// What number an empty file shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Empties {
    /// The one it keeps.
    #[default]
    Lasting,
    /// One made up for it, as with FAT on macOS.
    MadeUp,
    /// One that all of them show, as with FAT on older versions of macOS.
    One,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Mount {
    /// Every file gets rights for everyone, whatever mode it is made with.
    pub(crate) without_modes: bool,
    /// Neither a hard link nor a rename that refuses a taken name.
    pub(crate) plain_renames: bool,
    /// Another program removes a name reserved and puts a file of its own there: just after it was
    /// reserved (0), or once the rename over it failed (1).
    pub(crate) taken_over: Option<u8>,
    /// The look at a name reserved fails, the first (0) or the one after a failed rename (1).
    pub(crate) unseen: Option<u8>,
    /// The rename over a name reserved fails.
    pub(crate) stuck: bool,
    /// The empty file that shows what the volume keeps cannot be removed, for this reason.
    pub(crate) trial_stays: Option<io::ErrorKind>,
    /// What the save made and refuses cannot be removed again.
    pub(crate) refused_stays: bool,
    /// Another program moves what the save made and refuses to `moved`, and puts its own at the
    /// name, just before the save takes it back.
    pub(crate) swapped: bool,
    /// The drive was taken out and its folders cannot be read, as Linux shows a FAT one: no name is
    /// found but that of what the save holds open, no removal finds one, and a folder lists
    /// nothing.
    pub(crate) unread: bool,
    /// The drive was taken out while its folders are in the system's memory: a removal changes them
    /// there, and nothing more reaches the drive.
    pub(crate) unwritten: bool,
    /// Whatever is opened is not found, a folder held itself neither: on macOS as on a volume that
    /// is gone, elsewhere as a FUSE file system that goes by paths answers once the folder it shows
    /// is gone.
    pub(crate) finds_nothing: bool,
    /// What `unread` and `finds_nothing` say holds of a folder that someone removed alone: its
    /// volume is there.
    pub(crate) removed_alone: bool,
    /// Another program puts its own at the name of a folder just made, before the first look at it.
    pub(crate) put: Option<Put>,
    /// The removal of a file that is still open gives it another name in its folder, as on NFS and
    /// many FUSE file systems, which remove that once the file is closed.
    pub(crate) keeps_open: bool,
    /// What `keeps_open` keeps gets a name that no list knows ([`Mount::UNKNOWN_KEPT`]), and nothing
    /// tells when a file was made, as with NTFS through FUSE.
    pub(crate) unknown_driver: bool,
    /// The clock that gives files their times goes on in steps of 10 ms, as Linux's can before 6.13
    /// and where a file system does not ask for finer ones.
    pub(crate) slow_clock: bool,
    /// The times of files, not the clock, go in steps of so many nanoseconds, as file systems keep
    /// them: a second with ext3, 100 with NTFS.
    pub(crate) times_in: Option<u32>,
    /// All entries were made in the same tick, even on a slow test host.
    pub(crate) same_birth: bool,
    /// Whether the file system is one of those that count a file's names, whichever it is.
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android")),
        expect(dead_code, reason = "Linux's file systems alone are told apart so")
    )]
    pub(crate) counts_names: Option<bool>,
    /// The volume is one of those that know no numbers, as FAT, whichever it is.
    pub(crate) numbers_go: bool,
    /// The number an empty file shows until its first bytes.
    pub(crate) empties: Empties,
    /// Each name of a file shows a number of its own, as with sshfs: what a hard link would name is
    /// a file of its own here.
    pub(crate) own_numbers: bool,
    /// A number is one of a name, as macOS makes them up on an SMB share set up for Macs: what is
    /// renamed shows that of its new name from then on, by the name and to who holds it, and what
    /// is put at the name later shows the same.
    pub(crate) renumbers: bool,
    /// The server gives a name, and its answer is lost: any name, but with `own_numbers` a file's
    /// second one alone, which shows how the mount numbers names.
    pub(crate) link_unanswered: Option<Unanswered>,
    /// Everything shows one number, as from a server that knows none.
    pub(crate) one_number: bool,
    /// What bears the first inode shows the second one, as of a file removed whose number the file
    /// system gave to one made since.
    pub(crate) reused: Option<(u64, u64)>,
    /// A file cannot be cut to a length, as macOS's sandbox says of one open since before it.
    pub(crate) uncut: bool,
    /// The volume knows no full flush, all that Apple's `sync_all` asks for, and answers it so.
    pub(crate) no_full_flush: Option<libc::c_int>,
    /// Every call for a name that holds the byte `ff` is refused with this error, as on a volume
    /// that takes no name that is not its text: `EINVAL` or `EILSEQ`.
    pub(crate) refuses_name: Option<libc::c_int>,
    /// No flush waits for the drive, and no removal for the time to go on, as a test that asks
    /// thousands of times has no need of it.
    pub(crate) unflushed: bool,
    /// No folder opens to be flushed: the error of each try, as `EMFILE` without a free descriptor.
    pub(crate) unopened: Option<libc::c_int>,
}

/// What the save finds out itself about a file's second name whose answer was lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unanswered {
    /// A look finds it.
    Seen,
    /// The look fails too, as the connection is still broken.
    Unseen,
}

/// What a call answers whose connection to the server broke.
pub(super) fn broken() -> io::Error {
    io::Error::from_raw_os_error(libc::EIO)
}

/// What another program puts at a folder's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Put {
    /// A named pipe, which an open that takes any file waits at.
    Pipe,
    /// A folder of the user's, private, that holds a file.
    Filled,
    /// Nothing: it only removes the folder.
    Nothing,
}

impl Mount {
    /// The names that `keeps_open` gives a file, the second with `unknown_driver`.
    pub(crate) const KEPT: &CStr = c".nfs-kept";
    pub(crate) const UNKNOWN_KEPT: &CStr = c"$kept-0001";

    pub(crate) const NONE: Self = Self {
        without_modes: false,
        plain_renames: false,
        taken_over: None,
        unseen: None,
        stuck: false,
        trial_stays: None,
        refused_stays: false,
        swapped: false,
        unread: false,
        unwritten: false,
        finds_nothing: false,
        removed_alone: false,
        put: None,
        keeps_open: false,
        unknown_driver: false,
        slow_clock: false,
        times_in: None,
        same_birth: false,
        counts_names: None,
        numbers_go: false,
        empties: Empties::Lasting,
        own_numbers: false,
        renumbers: false,
        link_unanswered: None,
        one_number: false,
        reused: None,
        uncut: false,
        no_full_flush: None,
        refuses_name: None,
        unflushed: false,
        unopened: None,
    };
}

/// What a test does with the folder held that it is given.
type OfAFolder = Box<dyn Fn(&std::fs::File)>;

thread_local! {
    pub(crate) static MOUNT: std::cell::Cell<Mount> = const { std::cell::Cell::new(Mount::NONE) };
    /// How many names in a folder a cleanup looked at for what it removed.
    #[cfg(target_os = "linux")]
    pub(crate) static LOOKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many files a mount that `keeps_open` was asked to remove.
    pub(crate) static REMOVALS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// What happens right after the next removal of a reserved file by its path.
    #[cfg(target_os = "linux")]
    pub(crate) static REMOVED: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
    /// How many flushes come before the one that the drive refuses, and that one alone: a system
    /// tells once that a write failed.
    pub(crate) static REFUSES_AFTER: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
    /// How many looks at what was made, by its name or held, at a folder held or at what volume it
    /// lies on, come before the one that fails, and that one alone, as on a drive that a moment's
    /// fault keeps from answering.
    pub(crate) static FAILS_LOOK: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
    /// How many come between that one and a second that fails.
    pub(crate) static FAILS_THEN: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
    /// What happens once right after the drive refused a flush, before anyone else knows of it.
    pub(crate) static ONCE_REFUSED: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
    /// What happens right before each flush that asks whether a removal reached the drive.
    pub(crate) static BEFORE_FLUSH: std::cell::RefCell<Option<OfAFolder>> =
        const { std::cell::RefCell::new(None) };
    /// The drive of this thread's test, one of its own, so that what it refuses is known to no
    /// other test on the same volume: also that of a thread that a test starts and gives it to.
    static DRIVE: std::cell::Cell<u64> = std::cell::Cell::new(new_drive());
    /// The folders that a test takes for those of drives of their own, each with that one's number.
    static DRIVES: std::cell::RefCell<Vec<(Identity, u64)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// The descriptor of a folder held whose volume is gone, as one forced off macOS.
    pub(crate) static GONE: std::cell::Cell<Option<libc::c_int>> =
        const { std::cell::Cell::new(None) };
    /// The numbers of what got a name on a mount that `renumbers`, by inode.
    static NUMBERS: std::cell::RefCell<std::collections::BTreeMap<u128, u128>> =
        const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
}

/// The number of the drive that what bears the numbers `identity` lies on, for a test.
pub(super) fn drive_of(identity: Identity) -> u64 {
    let own = DRIVES.with_borrow(|drives| {
        let of_it = drives.iter().find(|(folder, _)| *folder == identity);
        of_it.map(|(_, number)| *number)
    });
    // Beyond the number that the system gives the volume.
    identity.0 ^ own.unwrap_or(DRIVE.get()) << 32
}

/// Ends all that [`as_a_drive`] made up for this thread.
#[cfg(target_os = "linux")]
pub(crate) fn no_drives() {
    let numbers = DRIVES.with_borrow(|drives| {
        let numbers = drives
            .iter()
            .map(|(folder, number)| folder.0 ^ number << 32);
        Vec::from_iter(numbers)
    });
    super::drive::forget(&numbers);
    DRIVES.take();
}

/// Takes `folders`, but nothing in them, for those of one drive of their own from now on.
#[cfg(target_os = "linux")]
pub(crate) fn as_a_drive(folders: &[&Path]) {
    let number = new_drive();
    DRIVES.with_borrow_mut(|drives| {
        for folder in folders {
            let identity = super::place::identity_of(&std::fs::metadata(folder).unwrap());
            drives.retain(|(other, _)| *other != identity);
            drives.push((identity, number));
        }
    });
}

/// Has this thread's test go on with another drive than that of `folder` until now, which refused
/// nothing yet.
pub(crate) fn another_drive(folder: &Path) {
    let folder = super::place::identity_of(&std::fs::metadata(folder).unwrap());
    super::drive::forget(&[drive_of(folder)]);
    DRIVE.set(new_drive());
}

fn new_drive() -> u64 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed).into()
}

/// `work` for a thread that a test starts, on the drive of that test.
pub(crate) fn on_this_drive<T>(work: impl FnOnce() -> T) -> impl FnOnce() -> T {
    let drive = DRIVE.get();
    move || {
        DRIVE.set(drive);
        work()
    }
}

/// The answer of a volume that finds nothing at `name` in the folder `dir`, whatever lies there, or
/// takes no such name.
pub(super) fn not_found(dir: libc::c_int, name: &CStr) -> io::Result<()> {
    if MOUNT.get().finds_nothing && super::removal::is_so_mounted(dir) {
        return Err(io::Error::from_raw_os_error(libc::ENOENT));
    }
    name_refused(dir, name)
}

/// The answer of a volume that takes no such `name`, as [`Mount::refuses_name`] asks. In a folder
/// that was removed the system finds nothing by itself, and asks no volume.
pub(super) fn name_refused(dir: libc::c_int, name: &CStr) -> io::Result<()> {
    match MOUNT.get().refuses_name {
        Some(code) if name.to_bytes().contains(&0xff) && !super::removal::was_removed(dir) => {
            Err(io::Error::from_raw_os_error(code))
        }
        _ => Ok(()),
    }
}

/// Whether the drive refuses this flush, as [`REFUSES_AFTER`] asks.
pub(super) fn flush_refused() -> bool {
    let after = REFUSES_AFTER.get();
    REFUSES_AFTER.set(after.and_then(|earlier| earlier.checked_sub(1)));
    after == Some(0)
}

/// The answer of the look that [`FAILS_LOOK`] asks to fail, or [`FAILS_THEN`] after it.
pub(super) fn look_failed() -> io::Result<()> {
    let after = FAILS_LOOK.get();
    FAILS_LOOK.set(match after {
        Some(0) => FAILS_THEN.take(),
        after => after.map(|earlier| earlier - 1),
    });
    if after == Some(0) {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    Ok(())
}

/// Why the empty file of this thread's trials cannot be removed.
pub(crate) fn trial_stays() -> Option<io::ErrorKind> {
    MOUNT.get().trial_stays
}

std::thread_local! {
    /// Whether the last file that [`trial_stays`] kept was the volume's trial's, not the save's own.
    static VOLUMES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Tells whose file stays, for [`the_volumes_stayed`].
pub(crate) fn stays_as(volumes: bool) {
    VOLUMES.set(volumes);
}

/// Whether the file that stayed last was the one that shows what a volume keeps.
pub(crate) fn the_volumes_stayed() -> bool {
    VOLUMES.get()
}

/// Lets the empty file of this thread's trials stay, for the reason `kind`, or go again.
pub(crate) fn let_trials_stay(kind: Option<io::ErrorKind>) {
    MOUNT.set(Mount {
        trial_stays: kind,
        ..Mount::default()
    });
}

/// While it is `on`, what this thread's calls make is refused and cannot be removed again.
pub(crate) fn refuse_what_is_made(on: bool) {
    MOUNT.set(Mount {
        without_modes: on,
        refused_stays: on,
        ..Mount::default()
    });
}

/// The number that a test's mount shows for `inode`, or for an `empty` file that bears it.
pub(super) fn number_shown(inode: u128, empty: bool) -> u128 {
    match MOUNT.get().empties {
        Empties::MadeUp if empty => return !inode,
        Empties::One if empty => return 999_999_999,
        _ => {}
    }
    match MOUNT.get() {
        Mount {
            one_number: true, ..
        } => 1,
        Mount {
            reused: Some((made, removed)),
            ..
        } if inode == u128::from(made) => removed.into(),
        Mount {
            renumbers: true, ..
        } => NUMBERS.with_borrow(|numbers| numbers.get(&inode).copied().unwrap_or(inode)),
        _ => inode,
    }
}

/// Forgets the numbers given for names, which a later file of the same inode would show too.
pub(crate) fn no_numbers() {
    NUMBERS.take();
}

/// Gives what just got the name `name` in the folder `dir`, made or renamed, the number of that
/// name in that folder, where a test's mount does so.
pub(crate) fn renumber_where_asked(dir: libc::c_int, name: &CStr) {
    use std::hash::{DefaultHasher, Hash, Hasher};
    if MOUNT.get().renumbers {
        let named = open_at(dir, name, LOOK).unwrap().metadata().unwrap();
        let path = Path::new(OsStr::from_bytes(name.to_bytes()));
        // The folder counts too: what is staged in a private folder has its last name there.
        let folder = c_path(&Path::new(".").join(path.parent().unwrap())).unwrap();
        let folder = open_at(dir, &folder, LOOK).unwrap().metadata().unwrap();
        let mut number = DefaultHasher::new();
        (folder.ino(), path.file_name()).hash(&mut number);
        // Past every inode.
        let number = u128::from(number.finish()) << 64;
        NUMBERS.with_borrow_mut(|numbers| numbers.insert(u128::from(named.ino()), number));
    }
}
