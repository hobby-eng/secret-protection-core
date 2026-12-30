//! What tells a file or folder once its name does not: by this a cleanup finds, in the folder that
//! it removed something from, what lies there still under another name.
//!
//! Two things give it one. Someone may have renamed it before, to any name, which every file there
//! is looked at for. And a file system may do so at the removal, where it cannot keep a file that
//! has no name for the program that has it open: NFS, SMB, AFS and those made with FUSE, each with
//! names of its own. The folder's list tells such a file by its number, whatever the name: only
//! what bears the number of what is sought is looked at, and what bears a name known to be a file
//! system's ([`HIDING`]), as a list may give other numbers than a look. FAT and exFAT know no
//! numbers: Linux makes them up, and gives a file another one once it forgot it, as macOS does with
//! its first bytes or a new name. There one that was renamed is told by the time it was made too,
//! where the system tells that, and nothing that was made at another time is ([`numbers_go`]). Where
//! the system does not tell whether a volume is one of those, whatever tells a file on either does.
//!
//! The number is not enough: a file system gives the number of what is gone to the next file, so
//! that one made since could be taken for it. On Linux those that do so on a drive, as ext4, count
//! the names of a file, and are asked whether the removal left it one, while it is held and its
//! number is no other's ([`Going`]). Elsewhere the times tell: the next file was made later, or
//! written later where the file system does not tell when a file was made, later by the file
//! system's clock too, for whose next step a removal waits. Nor is the number enough for a file that was saved,
//! which bears it under the name given, or another one by now: a copy is there while the folder
//! lists the number twice.
#![allow(unsafe_code, reason = "statx and clock_gettime are foreign functions")]

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::time::SystemTime;

use super::super::unix::wide;
use super::place::{Identity, identity_in, identity_of, is_folder, shown_at};
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::place::{LOOK, open_at};
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::removal::kind_of_volume;
use super::removal::{Entry, Listing, is_fat};

/// How the names begin that a file system gives a file removed while it is open, where that is
/// known: NFS, FUSE by its library, NTFS through FUSE (lowntfs-3g), AFS and SMB on Linux, the last
/// also by its first version, and SMB and AFP on macOS.
const HIDING: [&[u8]; 8] = [
    b".nfs",
    b".fuse_hidden",
    b".ghost-ntfs-3g-",
    b".__afs",
    b".__smb",
    b"cifs",
    b".smbdelete",
    b".afpDeleted",
];

fn is_hiding(name: &CStr) -> bool {
    HIDING
        .iter()
        .any(|given| name.to_bytes().starts_with(given))
}

/// Under which names something may lie in the folder that a removal took it from, or took a name
/// of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Names {
    /// Any, as someone may have renamed it.
    Any,
    /// One of the file system's: its one name was removed.
    Kept,
    /// Besides that one its own, as it was saved, which someone may have renamed.
    Saved,
    /// None: the file system said that the last one went.
    Gone,
}

/// What tells one file or folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Mark {
    number: Identity,
    folder: bool,
    /// When it was made, where the file system tells.
    born: Option<SystemTime>,
    /// When it was last written, and how long it was then.
    written: Option<SystemTime>,
    len: u64,
    names: Names,
    /// The number is the one it has right now, as who holds it was told: nothing else there has it.
    now: bool,
}

impl Mark {
    /// Of what `name` in the folder `dir` leads to, a link not followed.
    pub(super) fn at(dir: libc::c_int, name: &CStr) -> io::Result<Self> {
        #[cfg(test)]
        super::mount::not_found(dir, name)?;
        #[cfg(test)]
        super::mount::look_failed()?;
        #[cfg(target_os = "linux")]
        if let Some(mark) = told(dir, name, libc::AT_SYMLINK_NOFOLLOW)? {
            return Ok(mark);
        }
        shown_at(dir, name).map(|found| Self::of(&found))
    }

    /// Of the file or folder held as `made`.
    fn held(made: &File) -> io::Result<Self> {
        #[cfg(test)]
        super::mount::look_failed()?;
        #[cfg(target_os = "linux")]
        if let Some(mark) = told(made.as_raw_fd(), c"", libc::AT_EMPTY_PATH)? {
            return Ok(mark);
        }
        made.metadata().map(|found| Self::told_by(&found))
    }

    /// Of what `found` shows, which who holds it asked for.
    pub(super) fn told_by(found: &std::fs::Metadata) -> Self {
        let time = |told: io::Result<SystemTime>| {
            let since = told.ok()?.duration_since(SystemTime::UNIX_EPOCH).ok()?;
            file_time(since.as_secs().try_into().ok()?, since.subsec_nanos())
        };
        Self {
            number: identity_of(found),
            folder: found.is_dir(),
            born: time(found.created()).filter(|_| tells_births()),
            written: time(found.modified()),
            len: found.len(),
            names: Names::Any,
            now: false,
        }
        .shown()
    }

    /// Of the file or folder held as `made`, to be looked for at once.
    pub(super) fn now(made: &File) -> io::Result<Self> {
        Self::held(made).map(|mark| Self { now: true, ..mark })
    }

    pub(super) const fn number(&self) -> Identity {
        self.number
    }

    pub(super) const fn is_folder(&self) -> bool {
        self.folder
    }

    /// Whether the name that was removed was its last one.
    pub(super) fn had_one_name(&self) -> bool {
        [Names::Kept, Names::Gone].contains(&self.names)
    }

    /// Whether it, told by who holds it right now, is `found`, which was looked at right now. Two
    /// empty files are not told apart where a system gives each of those one number.
    pub(super) fn is_now(&self, found: &Self) -> bool {
        self.number == found.number && self.folder == found.folder
    }

    /// Of what a look `found`, without the time it was made where only another call tells that.
    #[allow(
        clippy::cast_sign_loss,
        clippy::useless_conversion,
        reason = "no length is below 0, and the type of a time differs between systems"
    )]
    fn of(found: &wide::stat) -> Self {
        Self {
            number: identity_in(found),
            folder: is_folder(found),
            born: born_in(found).filter(|_| tells_births()),
            written: file_time(found.st_mtime.into(), found.st_mtime_nsec),
            len: found.st_size as u64,
            names: Names::Any,
            now: false,
        }
        .shown()
    }

    /// As a test's mount shows it.
    #[cfg_attr(
        not(test),
        expect(clippy::missing_const_for_fn, reason = "a test asks its stand-in")
    )]
    fn shown(self) -> Self {
        #[cfg(test)]
        if super::mount::MOUNT.get().same_birth {
            return Self {
                born: Some(SystemTime::UNIX_EPOCH),
                ..self
            };
        }
        self
    }

    /// Of what a look `found` at `name` in the folder `dir`, with the time that another one tells
    /// where the first does not.
    fn seen(dir: libc::c_int, name: &CStr, found: &wide::stat) -> Self {
        let mark = Self::of(found);
        if mark.born.is_some() {
            return mark;
        }
        let told = Self::at(dir, name).ok();
        told.filter(|told| told.number == mark.number)
            .unwrap_or(mark)
    }

    /// Once the name that `found` was seen at is removed: nothing else named it where that was its
    /// one name.
    pub(super) fn removed(self, found: &wide::stat) -> Self {
        let names = if found.st_nlink <= 1 || self.folder {
            Names::Kept
        } else {
            self.names
        };
        Self { names, ..self }
    }

    /// Once it was saved: it has a name that is none of a copy.
    pub(super) fn saved(self) -> Self {
        let names = match self.names {
            Names::Gone => Names::Gone,
            _ => Names::Saved,
        };
        Self { names, ..self }
    }

    /// The hundredth of a second that it was made in, as closely as FAT and exFAT keep that.
    fn made_in(&self) -> Option<u128> {
        let since = self.born?.duration_since(SystemTime::UNIX_EPOCH).ok()?;
        Some(since.as_millis() / 10)
    }

    /// Whether it is `found`, which a look in the folder shows, under this name or another. Without the
    /// times their number and kind tell it: a copy that may lie there is named, not forgotten.
    /// Where `numbers_go`, one of the same number is another where it was made at another time.
    fn is(&self, found: &Self, numbers_go: bool) -> bool {
        let made = self.made_in().zip(found.made_in());
        self.number == found.number
            && self.folder == found.folder
            && !is_later(found.born, self.born)
            && !(numbers_go && made.is_some_and(|(one, other)| one != other))
    }

    /// A match can justify reporting a possible copy without proving that the removal
    /// accounted for the original. Two empty files on FAT can share both number and tick, and a
    /// volume that is not told may be one.
    pub(super) fn accounted_for_by(&self, removed: &Self, folder: &File) -> bool {
        numbers_go(folder) == Some(false) && self.is(removed, false)
    }

    /// Whether what a look `found` under a name that is not known for a file system's, one of
    /// `listed` with its number in the folder, is what was to go.
    fn stays_as(&self, found: &Self, listed: usize) -> bool {
        match self.names {
            Names::Any => true,
            Names::Kept => self.len == found.len && !is_later(found.written, self.written),
            Names::Saved => listed > 1,
            Names::Gone => false,
        }
    }

    /// Waits until the clock that gives files their times shows a later one than this file's, so
    /// that the next file has another. That clock goes on in steps of 1 to 10 ms, and Linux since
    /// 6.13 gives a file a time between two of them where it has to, so one may be a step ahead: only
    /// a file as young as that is waited for, and none whose time is another machine's, far ahead.
    /// The file system may keep a time a little shorter than the clock gives it, as NTFS does
    /// ([`FINEST_STEP`]). One that keeps whole seconds is not waited for: a copy would stay as long.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn let_its_time_pass(&self) {
        #[cfg(test)]
        if super::mount::MOUNT.get().unflushed {
            return;
        }
        let Some(its) = self.born.or(self.written) else {
            return;
        };
        let soon = coarse_now().and_then(|now| now.checked_add(LONGEST_STEP * 2));
        if soon.is_none_or(|soon| its >= soon) {
            return;
        }
        for _ in 0..LONGEST_STEP.as_millis() * 4 {
            let passed = |now| its.checked_add(FINEST_STEP).is_none_or(|next| now >= next);
            if coarse_now().is_none_or(passed) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}

/// What is removed next from a folder, as a look right before found it.
pub(super) struct Going {
    pub(super) mark: Mark,
    /// Held, where that is a file's one name and its file system counts them: until it has told that
    /// the last one went, no other file gets the number.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    held: Option<File>,
}

impl Going {
    /// What a look `found` at `name` in the folder `dir`, right before that name is removed. Where
    /// it is a file's one name, the removal frees the number, which the next file can get.
    pub(super) fn of(dir: libc::c_int, name: &CStr, found: &wide::stat) -> Self {
        let mark = Mark::seen(dir, name, found);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let frees = found.st_nlink <= 1 && !mark.folder;
            let held = frees
                .then(|| held_where_counted(dir, name, found))
                .flatten();
            if frees && held.is_none() {
                mark.let_its_time_pass();
            }
            Self { mark, held }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        Self { mark }
    }

    /// What tells it once that name, which `found` was seen at, is removed.
    pub(super) fn removed(self, found: &wide::stat) -> Mark {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(names) = self.names_left() {
            return Mark { names, ..self.mark };
        }
        self.mark.removed(found)
    }

    /// Which names are left of the file held: none only where it is the one that went, and says so.
    /// Someone may have given it another one just before, which was its last by the look.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn names_left(&self) -> Option<Names> {
        use std::os::unix::fs::MetadataExt;
        let held = self.held.as_ref()?;
        #[cfg(test)]
        let shown = super::mount::look_failed().and_then(|()| held.metadata());
        #[cfg(not(test))]
        let shown = held.metadata();
        let gone = shown.is_ok_and(|now| now.nlink() == 0 && identity_of(&now) == self.mark.number);
        Some(if gone { Names::Gone } else { Names::Any })
    }
}

/// The file at `name` in the folder `dir`, as a look `found` it, held by its place alone, where its
/// file system is one of [`COUNTS_NAMES`]: any other may give it a name of its own as long as it is
/// held, or count a name that it only changed. Those lie on a drive, and others mostly do not: a
/// server is not asked what it is.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn held_where_counted(dir: libc::c_int, name: &CStr, found: &wide::stat) -> Option<File> {
    let stood_in = count_override();
    if stood_in == Some(false) || (stood_in.is_none() && libc::major(found.st_dev) == 0) {
        return None;
    }
    let held = open_at(dir, name, LOOK).ok()?;
    counts_names(&held).then_some(held)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn count_override() -> Option<bool> {
    #[cfg(test)]
    {
        let mount = super::mount::MOUNT.get();
        // Which keeps a file under another name as long as it is held.
        let kept = mount.keeps_open.then_some(false);
        kept.or(mount.counts_names)
    }
    #[cfg(not(test))]
    None
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn counts_names(held: &File) -> bool {
    count_override()
        .unwrap_or_else(|| kind_of_volume(held).is_ok_and(|kind| COUNTS_NAMES.contains(&kind)))
}

/// The file systems of Linux that give the number of a file that is gone to the next one, and count
/// the names of each file, which none but a program gives it: ext2, ext3 and ext4, XFS and F2FS, by
/// the numbers that `statfs` answers.
#[cfg(any(target_os = "linux", target_os = "android"))]
const COUNTS_NAMES: [u32; 3] = [0xEF53, 0x5846_5342, 0xF2F5_2010];

/// More than file systems as NTFS cut off a time that they keep, and less than the clock's shortest
/// step.
#[cfg(any(target_os = "linux", target_os = "android"))]
const FINEST_STEP: std::time::Duration = std::time::Duration::from_micros(500);

/// The longest step of that clock on Linux, at 100 a second.
#[cfg(any(target_os = "linux", target_os = "android"))]
const LONGEST_STEP: std::time::Duration = std::time::Duration::from_millis(10);

/// The clock by which Linux gives files their times.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(
    clippy::useless_conversion,
    reason = "the type of a time differs between systems"
)]
fn coarse_now() -> Option<SystemTime> {
    // SAFETY: a zeroed timespec is valid; the call writes it, which lives for it.
    let now = unsafe {
        let mut now: libc::timespec = std::mem::zeroed();
        (libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &raw mut now) == 0).then_some(now)
    }?;
    time(now.tv_sec.into(), now.tv_nsec)
}

fn is_later(one: Option<SystemTime>, other: Option<SystemTime>) -> bool {
    one.zip(other).is_some_and(|(one, other)| one > other)
}

/// Whether the file system may tell when something was made, which one that a test stands in for
/// does not ([`super::mount::Mount::unknown_driver`]).
#[cfg_attr(
    not(test),
    expect(clippy::missing_const_for_fn, reason = "a test asks its stand-in")
)]
fn tells_births() -> bool {
    #[cfg(test)]
    return !super::mount::MOUNT.get().unknown_driver;
    #[cfg(not(test))]
    true
}

/// When what a look `found` was made, where that tells it.
#[cfg(target_vendor = "apple")]
fn born_in(found: &wide::stat) -> Option<SystemTime> {
    file_time(found.st_birthtime, found.st_birthtime_nsec)
}

#[cfg(not(target_vendor = "apple"))]
const fn born_in(_found: &wide::stat) -> Option<SystemTime> {
    None
}

/// The time `seconds` and `nanoseconds` after the start of 1970; `None` before that, which no file
/// of a save is.
fn time(seconds: i64, nanoseconds: impl TryInto<u32>) -> Option<SystemTime> {
    let nanoseconds = nanoseconds.try_into().ok()?;
    #[cfg(test)]
    let nanoseconds = match super::mount::MOUNT.get().slow_clock {
        true => nanoseconds - nanoseconds % 10_000_000,
        false => nanoseconds,
    };
    let since = std::time::Duration::new(seconds.try_into().ok()?, nanoseconds);
    SystemTime::UNIX_EPOCH.checked_add(since)
}

/// The same as a time that a file system gives a file.
fn file_time(seconds: i64, nanoseconds: impl TryInto<u32>) -> Option<SystemTime> {
    let nanoseconds = nanoseconds.try_into().ok()?;
    #[cfg(test)]
    let nanoseconds = nanoseconds - nanoseconds % super::mount::MOUNT.get().times_in.unwrap_or(1);
    time(seconds, nanoseconds)
}

/// The mark of what `name` in the folder `dir` leads to, or with the flag `AT_EMPTY_PATH` of what
/// `dir` itself holds, with the time it was made, from what the system knows already
/// (`AT_STATX_DONT_SYNC`): someone else's folder there may be the mount of a server that answers no
/// more. `None` where the system has no such call, or a filter refuses it.
#[cfg(target_os = "linux")]
fn told(dir: libc::c_int, name: &CStr, flag: libc::c_int) -> io::Result<Option<Mark>> {
    let mut found = std::mem::MaybeUninit::<libc::statx>::uninit();
    let flags = flag | libc::AT_NO_AUTOMOUNT | libc::AT_STATX_DONT_SYNC;
    let times = libc::STATX_BTIME | libc::STATX_MTIME;
    let asked = libc::STATX_INO | libc::STATX_TYPE | libc::STATX_SIZE | times;
    let call = libc::SYS_statx;
    // SAFETY: a C string and a struct that live for the call, which fills the struct where it
    // succeeds.
    let answer =
        unsafe { libc::syscall(call, dir, name.as_ptr(), flags, asked, found.as_mut_ptr()) };
    if answer != 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENOSYS | libc::EPERM) => Ok(None),
            _ => Err(error),
        };
    }
    // SAFETY: filled by the call that just succeeded.
    let found = unsafe { found.assume_init() };
    let folder = libc::mode_t::from(found.stx_mode) & libc::S_IFMT == libc::S_IFDIR;
    let number = u128::from(found.stx_ino);
    #[cfg(test)]
    let number = super::mount::number_shown(number, found.stx_size == 0 && !folder);
    let (born, tells) = (found.stx_btime, found.stx_mask & libc::STATX_BTIME != 0);
    let written = found.stx_mtime;
    Ok(Some(
        Mark {
            number: (
                libc::makedev(found.stx_dev_major, found.stx_dev_minor),
                number,
            ),
            folder,
            born: (tells && tells_births())
                .then(|| file_time(born.tv_sec, born.tv_nsec))
                .flatten(),
            written: file_time(written.tv_sec, written.tv_nsec),
            len: found.stx_size,
            names: Names::Any,
            now: false,
        }
        .shown(),
    ))
}

/// Whether a file in `folder` may change its number though nothing happened to it but that its
/// first bytes were written or the system forgot it: on FAT and exFAT, which know none. `None` where
/// the system does not tell what the volume is: then it may be one of those, and may be any other.
pub(super) fn numbers_go(folder: &File) -> Option<bool> {
    #[cfg(test)]
    super::mount::look_failed().ok()?;
    #[cfg(test)]
    if super::mount::MOUNT.get().numbers_go {
        return Some(true);
    }
    is_fat(folder).ok()
}

/// What the list of a folder tells of something sought in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Lies {
    /// It lies there, or what cannot be told from it.
    There,
    Not,
    /// Nothing shows it, but it may lie there: numbers go or may go there, and neither who holds it
    /// told the one that it has now nor anything when it was made.
    Untold,
}

/// Whether the folder `folder` lists each of `sought` under a name that is not `apart`, told in its
/// turn. Where the volume is not told, whatever tells a file on any of them does ([`numbers_go`]).
/// A number that the folder bears too, from a server that knows none, tells nothing. What
/// cannot be one of them is not looked at, by its number, name and kind, and a folder that answers
/// no look is none where the list gives it another number: someone else's may be the mount of a
/// server that is gone.
pub(super) fn listed_of(folder: File, sought: &[Mark], apart: &[CString]) -> io::Result<Vec<Lies>> {
    let mut lists = vec![Lies::Not; sought.len()];
    let own = identity_of(&folder.metadata()?);
    // A folder that was removed has no other name: no file system gives it one.
    let sought = sought.iter().enumerate();
    let mut sought = Vec::from_iter(sought.filter(|(_, mark)| match mark.names {
        Names::Any => mark.number != own,
        Names::Kept | Names::Saved => mark.number != own && !mark.folder,
        Names::Gone => false,
    }));
    if sought.is_empty() {
        return Ok(lists);
    }
    let told = numbers_go(&folder);
    let (numbers_go, numbers_last) = (told == Some(true), told == Some(false));
    if numbers_go {
        // Those know no second names, so that nothing is left of what was removed at its own, or of
        // the copy of what was saved.
        sought.retain(|(_, mark)| mark.names == Names::Any);
    }
    let renamed = Vec::from_iter(sought.iter().filter(|(_, mark)| mark.names == Names::Any));
    let files = renamed.iter().any(|(_, mark)| !mark.folder);
    let folders = renamed.iter().any(|(_, mark)| mark.folder);
    // Several may have been made in one moment, or have borne one number, one after the other.
    let mut by_time: BTreeMap<(u128, bool), Vec<usize>> = BTreeMap::new();
    for (at, mark) in renamed
        .iter()
        .filter(|(_, mark)| !numbers_last && !mark.now)
    {
        match mark.made_in() {
            Some(made) => by_time.entry((made, mark.folder)).or_default().push(*at),
            None => lists[*at] = Lies::Untold,
        }
    }
    let mut by_number: BTreeMap<Identity, Vec<(usize, &Mark)>> = BTreeMap::new();
    for (at, mark) in &sought {
        by_number.entry(mark.number).or_default().push((*at, mark));
    }
    // On these drives only a user can have given a file a name like "cifs-report".
    // Elsewhere a driver may keep a file open under a name the listing numbers differently.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let hidden_names =
        !(sought.iter()).any(|(_, mark)| mark.names == Names::Saved) || !counts_names(&folder);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let hidden_names = true;
    let mut listing = Listing::of(folder)?;
    let entries = listing.entries()?;
    // How many entries bear each number sought.
    let numbers = by_number.keys().map(|(_, number)| (*number, 0));
    let mut times: BTreeMap<_, _> = numbers.collect();
    for entry in &entries {
        if let Some(times) = times.get_mut(&entry.inode) {
            *times += 1;
        }
    }
    let mut unfound = sought.len();
    for Entry { name, kind, inode } in entries {
        if unfound == 0 {
            break;
        }
        let hiding = is_hiding(&name);
        let times = times.get(&inode).copied();
        let listed = times.is_some();
        let looked_at = match kind {
            libc::DT_REG => files || hiding || listed,
            libc::DT_DIR => folders,
            libc::DT_UNKNOWN => files || folders || hiding || listed,
            _ => false,
        };
        // Nor is anything of the save the folder itself, or the one above, which it lists too.
        let own = [c".", c".."].contains(&name.as_c_str());
        if !looked_at || own || apart.contains(&name) {
            continue;
        }
        #[cfg(all(test, target_os = "linux"))]
        super::mount::LOOKS.set(super::mount::LOOKS.get() + 1);
        let dir = listing.dir();
        match Mark::at(dir, &name) {
            Ok(found) => {
                let alike = by_number.get(&found.number).into_iter().flatten();
                let stays = |mark: &Mark| {
                    (hiding && (mark.names != Names::Saved || hidden_names))
                        || mark.stays_as(&found, times.unwrap_or(0))
                };
                let alike = alike.filter(|(_, mark)| mark.is(&found, numbers_go) && stays(mark));
                let made = found.made_in().map(|made| (made, found.folder));
                let made = made.and_then(|made| by_time.get(&made));
                for at in alike.map(|(at, _)| at).chain(made.into_iter().flatten()) {
                    let before = std::mem::replace(&mut lists[*at], Lies::There);
                    unfound -= usize::from(before != Lies::There);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) if kind == libc::DT_DIR && !listed => {}
            Err(error) => return Err(error),
        }
    }
    Ok(lists)
}

/// Whether the folder lists any of them.
pub(super) fn lists_any(folder: File, sought: &[Mark], apart: &[CString]) -> io::Result<bool> {
    listed_of(folder, sought, apart).map(|lists| lists.contains(&Lies::There))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(target_os = "linux"))]
    use std::os::fd::AsRawFd;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    fn scratch(name: &str) -> PathBuf {
        crate::fixture_root(&format!("mark-{name}"))
    }

    /// Whether `folder` lists what `mark` tells, but for the names `apart`.
    fn lists(folder: &Path, mark: Mark, apart: &[CString]) -> io::Result<bool> {
        lists_any(File::open(folder).unwrap(), &[mark], apart)
    }

    /// What someone renamed is found under any name, a file and a folder. What has only the name
    /// that a file system gives is a file, as a folder gets none: one written since is found under
    /// the names known alone, as it may be another one.
    #[test]
    fn what_was_renamed_or_kept_is_found_under_any_name() {
        let folder = scratch("names");
        for of_folder in [false, true] {
            let at = |name: &str| folder.join(name);
            if of_folder {
                std::fs::create_dir(at("made")).unwrap();
            } else {
                std::fs::write(at("made"), b"").unwrap();
            }
            let renamed = Mark::held(&File::open(at("made")).unwrap()).unwrap();
            let kept = Mark {
                names: Names::Kept,
                ..renamed
            };
            let written = renamed.written.unwrap() - Duration::from_millis(1);
            let since = [
                Mark {
                    written: Some(written),
                    ..kept
                },
                Mark { len: 1, ..kept },
            ];
            let names = [
                ("another", false),
                (".nfs000000000001", true),
                (".fuse_hidden0000000100000001", true),
                (".ghost-ntfs-3g-00000000000000000001", true),
                (".__afs1234", true),
                (".__smb0001", true),
                ("cifs1f", true),
                (".smbdeleteAAA", true),
                (".afpDeleted12", true),
            ];
            let mut name = "made";
            for (other, systems) in names {
                std::fs::rename(at(name), at(other)).unwrap();
                name = other;
                assert!(lists(&folder, renamed, &[]).unwrap(), "{name}");
                let found = lists(&folder, kept, &[]).unwrap();
                assert_eq!(found, !of_folder, "{name}, folder: {of_folder}");
                for since in since {
                    let found = lists(&folder, since, &[]).unwrap();
                    assert_eq!(found, systems && !of_folder, "{name}, folder: {of_folder}");
                }
                let apart = [CString::new(name).unwrap()];
                assert!(!lists(&folder, renamed, &apart).unwrap(), "{name} is known");
            }
            let taken = if of_folder {
                std::fs::remove_dir
            } else {
                std::fs::remove_file
            };
            taken(at(name)).unwrap();
            assert!(!lists(&folder, renamed, &[]).unwrap());
        }
        std::fs::remove_dir(folder).unwrap();
    }

    /// What was saved is no copy, whatever its name is by now, while that is its one name. Where
    /// numbers do not last there are no second names, and one that shows its number is another file.
    #[test]
    fn what_was_saved_is_a_copy_only_beside_its_own_name() {
        use super::super::{MOUNT, Mount};
        let folder = scratch("saved");
        let (own, copy) = (folder.join("own"), folder.join("copy"));
        std::fs::write(&own, b"public words").unwrap();
        let saved = Mark::held(&File::open(&own).unwrap()).unwrap().saved();
        assert!(!lists(&folder, saved, &[]).unwrap());
        match std::fs::hard_link(&own, &copy) {
            Ok(()) => {
                assert!(lists(&folder, saved, &[c"own".to_owned()]).unwrap());
                MOUNT.set(Mount {
                    numbers_go: true,
                    ..Mount::NONE
                });
                let told = lists(&folder, saved, &[c"own".to_owned()]);
                MOUNT.set(Mount::default());
                assert!(!told.unwrap());
                // As a backup made of hard links keeps one elsewhere.
                std::fs::create_dir(folder.join("backup")).unwrap();
                std::fs::rename(&own, folder.join("backup/own")).unwrap();
                assert!(!lists(&folder, saved, &[c"own".to_owned()]).unwrap());
            }
            Err(error) => crate::os::not_checked(&format!("a second name: {error}")),
        }
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Someone may have given a file that is removed another name before, and writes to it there.
    #[test]
    fn what_had_another_name_is_found_there_though_it_was_written_since() {
        let folder = scratch("linked");
        let (made, theirs) = (folder.join("made"), folder.join("theirs"));
        std::fs::write(&made, b"public words").unwrap();
        for linked in [false, true] {
            if linked && let Err(error) = std::fs::hard_link(&made, &theirs) {
                crate::os::not_checked(&format!("a second name: {error}"));
                break;
            }
            let dir = File::open(&folder).unwrap();
            let found = shown_at(dir.as_raw_fd(), c"made").unwrap();
            let mark = Mark::seen(dir.as_raw_fd(), c"made", &found).removed(&found);
            if linked {
                std::fs::remove_file(&made).unwrap();
            }
            let other = if linked { &theirs } else { &made };
            assert!(lists(&folder, mark, &[]).unwrap());
            std::fs::write(other, b"other public words").unwrap();
            assert_eq!(lists(&folder, mark, &[]).unwrap(), linked);
            std::fs::write(&made, b"public words").unwrap();
        }
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// A file made later is another one, whatever number it bears, and so is one of another kind.
    #[test]
    fn one_made_later_with_the_same_number_is_another() {
        use super::super::{MOUNT, Mount};
        MOUNT.set(Mount {
            keeps_open: true,
            ..Mount::NONE
        });
        let folder = scratch("later");
        std::fs::write(folder.join(".nfs1"), b"").unwrap();
        let there = Mark::held(&File::open(folder.join(".nfs1")).unwrap()).unwrap();
        for (ago, found) in [(0, true), (1, false)] {
            let born = there.born.map(|born| born - Duration::from_millis(ago));
            let gone = Mark { born, ..there };
            // Without the time the number tells it.
            let found = found || born.is_none();
            assert_eq!(lists(&folder, gone, &[]).unwrap(), found, "{ago} ms");
            for names in [Names::Kept, Names::Saved] {
                let gone = Mark { names, ..gone };
                let listed = lists(&folder, gone, &[]).unwrap();
                assert_eq!(listed, found, "{ago} ms, {names:?}");
            }
            let other = Mark {
                folder: true,
                ..gone
            };
            assert!(!lists(&folder, other, &[]).unwrap());
        }
        MOUNT.set(Mount::default());
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// What is made once the time of a file has passed has a later one, and no time far ahead, as
    /// another machine's clock may give, holds a removal up.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_file_made_after_a_removal_is_told_apart_by_its_time() {
        use super::super::{MOUNT, Mount};
        let folder = scratch("time-passes");
        // As NTFS keeps them, finer than any step of the clock.
        MOUNT.set(Mount {
            times_in: Some(100),
            ..Mount::NONE
        });
        let made = |name: &str| {
            std::fs::write(folder.join(name), b"public").unwrap();
            Mark::held(&File::open(folder.join(name)).unwrap()).unwrap()
        };
        let mut mark = made("first");
        for index in 0..40 {
            if index % 2 == 0 {
                // As where the file system does not tell that.
                mark.born = None;
            }
            mark.let_its_time_pass();
            let later = made(&format!("later-{index}"));
            let passed = match mark.born {
                Some(_) => is_later(later.born, mark.born),
                None => is_later(later.written, mark.written),
            };
            assert!(passed, "{mark:?} {later:?}");
            mark = later;
        }
        let now = coarse_now().unwrap();
        // Just made, by a clock that has not gone on since.
        let young = Mark {
            born: Some(now),
            ..mark
        };
        young.let_its_time_pass();
        assert!(coarse_now().unwrap() > now);
        // Given a time between two steps, as Linux does since 6.13, and up to one ahead of the clock.
        let now = coarse_now().unwrap();
        let ahead = Mark {
            born: Some(now + LONGEST_STEP),
            ..mark
        };
        ahead.let_its_time_pass();
        assert!(coarse_now().unwrap() > now + LONGEST_STEP);
        let far = Mark {
            born: Some(now + Duration::from_secs(3600)),
            ..mark
        };
        let ((), took) = crate::patience::unpaused(|_| {
            for _ in 0..1000 {
                far.let_its_time_pass();
            }
        });
        assert!(took < Duration::from_secs(1), "{took:?}");
        MOUNT.set(Mount::default());
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Where a server gives everything one number, that tells nothing of a file that lay there
    /// before: only the folder's own shows it.
    #[test]
    fn a_number_that_the_folder_bears_too_tells_nothing() {
        use super::super::{MOUNT, Mount};
        let folder = scratch("one-number");
        std::fs::write(folder.join("theirs"), b"").unwrap();
        let made = File::create(folder.join("made")).unwrap();
        for (one_number, told) in [(false, true), (true, false)] {
            for names in [Names::Any, Names::Kept] {
                MOUNT.set(Mount {
                    one_number,
                    ..Mount::default()
                });
                let mark = Mark {
                    names,
                    ..Mark::held(&made).unwrap()
                };
                let found = lists(&folder, mark, &[]);
                MOUNT.set(Mount::default());
                assert_eq!(found.unwrap(), told, "{names:?}");
            }
        }
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Where the file system counts the names of a file, one that goes with its last name is sought
    /// nowhere, also once it was saved. One that got another name right before is found under that.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_file_is_gone_with_its_last_name_alone() {
        use super::super::{MOUNT, Mount};
        let folder = scratch("last-name");
        let (made, other) = (folder.join("made"), folder.join("other"));
        for linked in [false, true] {
            std::fs::write(&made, b"public words").unwrap();
            let dir = File::open(&folder).unwrap();
            let found = shown_at(dir.as_raw_fd(), c"made").unwrap();
            MOUNT.set(Mount {
                counts_names: Some(true),
                ..Mount::NONE
            });
            let going = Going::of(dir.as_raw_fd(), c"made", &found);
            MOUNT.set(Mount::default());
            if linked && let Err(error) = std::fs::hard_link(&made, &other) {
                crate::os::not_checked(&format!("a second name: {error}"));
                break;
            }
            std::fs::remove_file(&made).unwrap();
            let mark = going.removed(&found);
            assert_eq!(mark.names == Names::Gone, !linked);
            assert_eq!(mark.saved().names == Names::Gone, !linked);
            assert_eq!(lists(&folder, mark, &[]).unwrap(), linked);
        }
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Where a number does not last, what was renamed is found by the time it was made, as closely as
    /// FAT and exFAT keep that, which may be less closely than the system told it before.
    #[cfg(target_os = "linux")]
    #[test]
    fn what_was_renamed_is_found_by_its_time_where_numbers_go() {
        use super::super::{MOUNT, Mount};
        use std::os::unix::fs::MetadataExt;
        let folder = scratch("numbers-go");
        let made = |name: &str| {
            std::fs::write(folder.join(name), b"").unwrap();
            Mark::held(&File::open(folder.join(name)).unwrap()).unwrap()
        };
        let mark = made("renamed");
        if mark.born.is_none() {
            crate::os::not_checked("when a file was made");
            return std::fs::remove_dir_all(folder).unwrap();
        }
        let inode = std::fs::metadata(folder.join("renamed")).unwrap().ino();
        for (numbers_go, times_in) in [(false, None), (true, None), (true, Some(10_000_000))] {
            MOUNT.set(Mount {
                numbers_go,
                times_in,
                // The number that the system gives it once it forgot the first one.
                reused: Some((inode, 1)),
                ..Mount::NONE
            });
            let told = [Names::Any, Names::Kept].map(|names| {
                let mark = Mark { names, ..mark };
                lists(&folder, mark, &[]).unwrap()
            });
            MOUNT.set(Mount::default());
            // No file system that makes up numbers keeps a removed file.
            assert_eq!(told, [numbers_go, false], "{times_in:?}");
        }
        // Nor beside one that was renamed, for which every file is looked at.
        let kept = Mark {
            names: Names::Kept,
            ..mark
        };
        let elsewhere = Mark {
            number: (mark.number.0, 2),
            born: mark.born.map(|born| born - Duration::from_secs(1)),
            ..mark
        };
        MOUNT.set(Mount {
            numbers_go: true,
            reused: Some((inode, 1)),
            ..Mount::NONE
        });
        let found = lists_any(File::open(&folder).unwrap(), &[kept, elsewhere], &[]);
        MOUNT.set(Mount::default());
        assert!(!found.unwrap());
        std::thread::sleep(Duration::from_millis(30));
        let later = made("later");
        std::fs::remove_file(folder.join("renamed")).unwrap();
        MOUNT.set(Mount {
            numbers_go: true,
            ..Mount::NONE
        });
        assert!(lists(&folder, later, &[]).unwrap());
        assert!(!lists(&folder, mark, &[]).unwrap(), "one made since");
        // As an empty one of somebody's, where all empty files show one number.
        let since = Mark {
            born: later.born.map(|born| born + Duration::from_secs(1)),
            ..later
        };
        assert!(!lists(&folder, since, &[]).unwrap(), "one made before");
        MOUNT.set(Mount::default());
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Of two files that bore one number, one after the other, each is found where it still lies.
    #[test]
    fn each_of_two_with_one_number_is_found() {
        use super::super::{MOUNT, Mount};
        let folder = scratch("two-with-one");
        let made = ["first", "second"].map(|name| {
            std::fs::write(folder.join(name), name).unwrap();
            std::thread::sleep(Duration::from_millis(30));
            Mark::held(&File::open(folder.join(name)).unwrap()).unwrap()
        });
        if made[0].born.is_none() {
            crate::os::not_checked("when a file was made");
            return std::fs::remove_dir_all(folder).unwrap();
        }
        let number = (made[0].number.0, 1);
        let sought = made.map(|mark| Mark { number, ..mark });
        for left in ["first", "second"] {
            let other = if left == "first" { "second" } else { "first" };
            std::fs::rename(folder.join(other), folder.with_extension("moved")).unwrap();
            MOUNT.set(Mount {
                numbers_go: true,
                ..Mount::NONE
            });
            let found = lists_any(File::open(&folder).unwrap(), &sought, &[]);
            MOUNT.set(Mount::default());
            assert!(found.unwrap(), "{left}");
            std::fs::rename(folder.with_extension("moved"), folder.join(other)).unwrap();
        }
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// A name that someone gave a file just before its one name was removed is any name, and the
    /// file is found there though it was written to since: its file system says that one is left, or
    /// does not answer.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn what_kept_a_name_after_its_removal_is_found_there() {
        use super::super::mount::FAILS_LOOK;
        use super::super::{MOUNT, Mount};
        for answers in [true, false] {
            let folder = scratch("raced");
            let dir = File::open(&folder).unwrap();
            std::fs::write(folder.join("made"), b"public words").unwrap();
            MOUNT.set(Mount {
                counts_names: Some(true),
                ..Mount::NONE
            });
            let found = shown_at(dir.as_raw_fd(), c"made").unwrap();
            let going = Going::of(dir.as_raw_fd(), c"made", &found);
            if let Err(error) = std::fs::hard_link(folder.join("made"), folder.join("copy")) {
                MOUNT.set(Mount::default());
                assert!(crate::os::no_hard_links(&error), "{error}");
                crate::os::not_checked(&format!("a second name: {error}"));
                return std::fs::remove_dir_all(folder).unwrap();
            }
            std::fs::write(folder.join("copy"), b"public words, and more").unwrap();
            std::fs::remove_file(folder.join("made")).unwrap();
            FAILS_LOOK.set((!answers).then_some(0));
            let mark = going.removed(&found);
            assert_eq!(FAILS_LOOK.take(), None);
            MOUNT.set(Mount::default());
            assert!(lists(&folder, mark, &[]).unwrap(), "answers: {answers}");
            std::fs::remove_dir_all(folder).unwrap();
        }
    }

    /// Where the system does not tell what the volume is, it may be one where numbers go as well as
    /// one where they last: whatever tells a file on either finds it, and nothing accounts for it.
    #[test]
    fn a_volume_that_is_not_told_may_be_of_either_kind() {
        use super::super::mount::FAILS_LOOK;
        use super::super::{MOUNT, Mount};
        let folder = scratch("untold-volume");
        std::fs::write(folder.join("renamed"), b"public words").unwrap();
        let mark = Mark::held(&File::open(folder.join("renamed")).unwrap()).unwrap();
        let dir = File::open(&folder).unwrap();
        let (volume, number) = mark.number;
        let renumbered = Mark {
            number: (volume, !number),
            ..mark
        };
        let born_later = Mark {
            born: mark.born.map(|born| born + Duration::from_secs(1)),
            ..mark
        };
        let elsewhere = Mark {
            born: born_later.born,
            ..renumbered
        };
        let dated = mark.born.is_some();
        // Whether each is found, and what lies there accounts for it.
        for (numbers_go, answers, finds, accounts) in [
            (false, true, [true, false, true, false], true),
            (true, true, [true, dated, !dated, false], false),
            (false, false, [true, dated, true, false], false),
            (true, false, [true, dated, true, false], false),
        ] {
            let asked = |ask: &dyn Fn() -> bool| {
                MOUNT.set(Mount {
                    numbers_go,
                    ..Mount::NONE
                });
                FAILS_LOOK.set((!answers).then_some(0));
                let told = ask();
                MOUNT.set(Mount::default());
                assert_eq!(FAILS_LOOK.take(), None);
                told
            };
            let told = [mark, renumbered, born_later, elsewhere]
                .map(|mark| asked(&|| lists(&folder, mark, &[]).unwrap()));
            assert_eq!(told, finds, "go: {numbers_go}, answers: {answers}");
            let told = asked(&|| mark.accounted_for_by(&mark, &dir));
            assert_eq!(told, accounts, "go: {numbers_go}, answers: {answers}");
            // Without the time that it was made only a number that lasts, or that who holds it was
            // told now, says that it is not there; one removed at its own name is gone from FAT.
            let undated = Mark {
                born: None,
                ..renumbered
            };
            let removed = Mark {
                names: Names::Kept,
                ..undated
            };
            let now = Mark {
                now: true,
                ..undated
            };
            let same = Mark { born: None, ..mark };
            let lasts = !numbers_go && answers;
            for (mark, says) in [
                (undated, if lasts { Lies::Not } else { Lies::Untold }),
                (removed, Lies::Not),
                (now, Lies::Not),
                (same, Lies::There),
            ] {
                let there = asked(&|| {
                    let folder = File::open(&folder).unwrap();
                    listed_of(folder, &[mark], &[]).unwrap() == [says]
                });
                assert!(there, "go: {numbers_go}, answers: {answers}, {mark:?}");
            }
        }
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// The time that a look tells is the one that the file held tells.
    #[test]
    fn a_look_tells_the_time_that_the_file_held_tells() {
        let folder = scratch("time");
        let file = File::create(folder.join("made")).unwrap();
        let dir = File::open(&folder).unwrap();
        let (held, seen) = (Mark::held(&file), Mark::at(dir.as_raw_fd(), c"made"));
        let (held, mut seen) = (held.unwrap(), seen.unwrap());
        if !cfg!(any(target_os = "linux", target_vendor = "apple")) {
            seen.born = held.born;
        }
        assert_eq!(held, seen);
        std::fs::remove_dir_all(folder).unwrap();
    }

    /// Someone else's folder that answers no look is none of the save's, and a file that answers
    /// none may be: a volume that refuses their names stands in for it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_folder_that_answers_no_look_is_someone_elses() {
        use super::super::{MOUNT, Mount};
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let folder = scratch("silent");
        let silent = folder.join(OsStr::from_bytes(b"theirs-\xff"));
        std::fs::create_dir(folder.join("made")).unwrap();
        let made = File::open(folder.join("made")).unwrap();
        let gone = Mark::held(&made).unwrap();
        std::fs::remove_dir(folder.join("made")).unwrap();
        let asked = |mark| {
            MOUNT.set(Mount {
                refuses_name: Some(libc::EIO),
                ..Mount::default()
            });
            let told = lists(&folder, mark, &[]);
            MOUNT.set(Mount::default());
            told.map_err(|error| error.raw_os_error())
        };
        std::fs::create_dir(&silent).unwrap();
        assert_eq!(asked(gone), Ok(false));
        let theirs = Mark::held(&File::open(&silent).unwrap()).unwrap();
        assert_eq!(
            asked(theirs),
            Err(Some(libc::EIO)),
            "its own number is told"
        );
        std::fs::remove_dir(&silent).unwrap();
        std::fs::write(&silent, b"").unwrap();
        let of_a_file = Mark {
            folder: false,
            ..gone
        };
        assert_eq!(asked(of_a_file), Err(Some(libc::EIO)));
        let kept = Mark {
            names: Names::Kept,
            ..of_a_file
        };
        assert_eq!(asked(kept), Ok(false), "neither its number nor its name");
        assert_eq!(asked(gone), Ok(false), "a file is no folder");
        std::fs::remove_dir_all(folder).unwrap();
    }
}
