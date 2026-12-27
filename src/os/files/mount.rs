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
use super::place::{LOOK, open_at};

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
    /// Another program puts its own at the name of a folder just made, before the first look at it.
    pub(crate) put: Option<Put>,
    /// The removal of a file that is still open gives it another name in its folder, as on NFS and
    /// many FUSE file systems, which remove that once the file is closed.
    pub(crate) keeps_open: bool,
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
    /// A file cannot be cut to a length, as macOS's sandbox says of one open since before it.
    pub(crate) uncut: bool,
    /// The volume knows no full flush, all that Apple's `sync_all` asks for, and answers it so.
    pub(crate) no_full_flush: Option<libc::c_int>,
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
}

impl Mount {
    const NONE: Self = Self {
        without_modes: false,
        plain_renames: false,
        taken_over: None,
        unseen: None,
        stuck: false,
        trial_stays: None,
        swapped: false,
        unread: false,
        unwritten: false,
        finds_nothing: false,
        put: None,
        keeps_open: false,
        own_numbers: false,
        renumbers: false,
        link_unanswered: None,
        one_number: false,
        uncut: false,
        no_full_flush: None,
    };
}

thread_local! {
    pub(crate) static MOUNT: std::cell::Cell<Mount> = const { std::cell::Cell::new(Mount::NONE) };
    /// The numbers of what got a name on a mount that `renumbers`, by inode.
    static NUMBERS: std::cell::RefCell<std::collections::BTreeMap<u128, u128>> =
        const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
}

/// The number that a test's mount shows for `inode`.
pub(super) fn number_shown(inode: u128) -> u128 {
    match MOUNT.get() {
        Mount {
            one_number: true, ..
        } => 1,
        Mount {
            renumbers: true, ..
        } => NUMBERS.with_borrow(|numbers| numbers.get(&inode).copied().unwrap_or(inode)),
        _ => inode,
    }
}

/// Gives what just got the name `name` in the folder `dir`, made or renamed, the number of that
/// name in that folder, where a test's mount does so.
pub(super) fn renumber_where_asked(dir: libc::c_int, name: &CStr) {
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
