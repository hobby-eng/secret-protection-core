//! [`open_channels`]: what a process still has open after isolation that could carry a secret out:
//! descriptors, and memory shared with something outside it.

use std::io;

/// What kind of thing a descriptor is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelKind {
    /// A socket, connected or not.
    Socket,
    /// A regular file.
    File,
    /// A pipe or a FIFO.
    Pipe,
    /// A terminal recognized by `isatty`. A terminal whose ioctls are denied can appear as a device.
    Terminal,
    /// Another device, such as /dev/null.
    Device,
    /// A directory.
    Directory,
    /// Something else, such as an event counter or an `io_uring` ring, which keeps running
    /// requests after isolation.
    Other,
    /// It could not be examined.
    Unknown,
}

/// One descriptor the process has open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channel {
    /// Its number.
    pub descriptor: i32,
    /// What it is.
    pub kind: ChannelKind,
    /// Whether the channel is writable. `None` means the mode could not be read. Windows
    /// also reports `Some(true)` for an unidentified object and marks the census incomplete.
    pub writable: Option<bool>,
}

/// Memory the process can write that is shared with whatever else maps the same memory or file:
/// after isolation a write there still reaches another process or a file, with no descriptor open.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedMapping {
    /// Where it starts.
    pub start: usize,
    /// How many bytes it spans.
    pub length: usize,
    /// What the system names it, such as a file's path, `/dev/zero (deleted)` for shared anonymous
    /// memory, `/SYSV…` or `/memfd:…`; empty when it has no name. On Linux a byte of the name that
    /// is not UTF-8 reads as U+FFFD.
    pub name: String,
}

/// The descriptors and shared memory found, and whether the look at them was whole.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenChannels {
    /// The descriptors, sorted by number, standard streams included.
    pub channels: Vec<Channel>,
    /// The shared mappings the process can write, now or after `mprotect`, sorted by address.
    /// This crate's own secret memory is left out, and on macOS the buffer `os_log` shares with
    /// the log daemon, which entering isolation brings in, when one region alone looks like it.
    pub shared_mappings: Vec<SharedMapping>,
    /// Whether every descriptor and mapping was listed and examined. When false, a channel may be
    /// missing or unknown, and empty lists prove nothing.
    pub complete: bool,
}

impl OpenChannels {
    /// `Ok` when the look was whole and found no descriptor beyond `expected` and no shared
    /// mapping: the check to make after isolation, before a secret is read, when the process can
    /// open no new channel itself. Else what was unexpected, with `complete` as found. Numbers
    /// only, of one moment and, on Linux, of the calling thread's table: check an expected
    /// descriptor by its purpose, and trust the peer of every endpoint kept, as a Unix socket can
    /// still receive a descriptor after the check. What this crate holds for the program counts
    /// too: `PrivateScreen::channel`, `StandardInput::channel`, `WritableFolder::channel`,
    /// [`crate::ReservedFile::channel`], [`crate::Worker::channels`] and
    /// [`crate::KeepAwake::channel`] tell its numbers, and on Unix `PrivateScreen::prepare` returns
    /// that of the descriptor it keeps. Nothing tells the one a worker holds while it serves, on
    /// Unix `/dev/null` or an ended pipe, on Windows its pipe, those of the terminal's copy that a
    /// `TerminalState`, a `HiddenEcho`, a `HiddenInput` or, on Windows, a `ControlSequences` holds
    /// while it lives, nor on macOS and iOS those of the pipe that [`crate::on_stop_signal`] keeps:
    /// check while none of them lives and before that call, or take them before the inventory that
    /// [`OpenChannels::only_since`] starts from. Nor does anything tell those of a save that left
    /// something, its private folder and on Unix the folder it saved into and a file staged beside
    /// the name, nor on Unix that of the folder in which an empty file or folder of a save's
    /// stayed: they stay open until [`crate::remove_left`] has removed what was left, on Unix to
    /// the end of the program where that lies on a drive taken out, but for such an empty one that
    /// a call finds and removes once its drive is back.
    ///
    /// Windows opens some handles in each process and shares some memory with it by itself, which
    /// this refuses: [`OpenChannels::only_since`] leaves them out.
    pub fn only(&self, expected: &[i32]) -> Result<(), Self> {
        let unexpected = Self {
            channels: (self.channels.iter())
                .filter(|channel| !expected.contains(&channel.descriptor))
                .copied()
                .collect(),
            shared_mappings: self.shared_mappings.clone(),
            complete: self.complete,
        };
        let clean = unexpected.complete
            && unexpected.channels.is_empty()
            && unexpected.shared_mappings.is_empty();
        if clean { Ok(()) } else { Err(unexpected) }
    }

    /// As [`OpenChannels::only`], for what came since `start`, an inventory taken early in `main`:
    /// what `start` lists and is listed here the same, a descriptor with its number, kind and
    /// right to write, a mapping with its place, length and name, is left out. For Windows, which
    /// opens handles and shares memory in a process before `main`.
    ///
    /// On Windows install [`crate::StopHandling`] before `start` is taken, as it loads user32.dll,
    /// whose handles of the desktop's theme an administrator's process could write through before
    /// its isolation. The first [`crate::Worker::start`] of a process leaves handles of Windows'
    /// own open, a registry key among them: check before it, and take `start` anew after it.
    ///
    /// It trusts all that `start` lists, so call [`close_inherited`] before `start` is taken: a
    /// socket that a launcher left open would pass here. A descriptor closed since, whose number
    /// another of the same kind took, passes too.
    pub fn only_since(&self, start: &Self, expected: &[i32]) -> Result<(), Self> {
        Self {
            channels: (self.channels.iter())
                .filter(|channel| !start.channels.contains(channel))
                .copied()
                .collect(),
            shared_mappings: (self.shared_mappings.iter())
                .filter(|mapping| !start.shared_mappings.contains(mapping))
                .cloned()
                .collect(),
            complete: self.complete,
        }
        .only(expected)
    }
}

/// The descriptors visible to the calling thread, and the shared memory of the process. On Linux
/// each thread can have a separate descriptor table, and another thread sharing that table may
/// open or close an entry meanwhile. Isolation keeps descriptors and mappings made before it
/// usable, so this shows what is left; [`OpenChannels::only`] requires that nothing else is.
/// On Windows the handles that reach outside the process, the standard ones as 0, 1 and 2, one
/// that stands for several of them under each of their numbers, and a file's kind `Unknown` where
/// Windows does not tell it in time, where a thread of an earlier inventory still waits on it, or
/// where 16 such threads are out; the pipe to a [`crate::Worker`] is told also while a call waits
/// on it. Fails where the system can't list them (`Unsupported` in
/// WebAssembly).
pub fn open_channels() -> io::Result<OpenChannels> {
    crate::os::open_channels()
}

/// The numbers a Windows handle is listed under: 0, 1 and 2 for each standard stream that
/// `standard` says it stands for, several where they share it, else its own value. Portable, so
/// that the tests on Unix check it too.
#[cfg(any(windows, all(test, unix)))]
pub(crate) fn numbers_of(handle: usize, standard: &[(usize, i32)]) -> Vec<i32> {
    let mut numbers: Vec<i32> = standard
        .iter()
        .filter(|(value, _)| *value == handle)
        .map(|(_, number)| *number)
        .collect();
    if numbers.is_empty() {
        numbers.push(i32::try_from(handle).unwrap_or(i32::MAX));
    }
    numbers
}

/// Which of the descriptors a program was started with [`close_inherited`] leaves open.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep {
    /// None: every descriptor from 3 on is closed.
    Nothing,
    /// Those open only for reading on a pipe, a folder or an ordinary file, such as what an
    /// AppImage's runtime hands over to keep its image mounted. Nothing is written through them,
    /// but a folder still opens the files in it, which isolation limits, and where Landlock alone
    /// limits the process, as on Linux without this crate's filter, a pipe kept can be opened
    /// again for writing through `/proc/self/fd`. On Windows: inherited handles of file objects,
    /// devices and consoles among them, with no right to write, and pipes whose one such right
    /// changes their attributes.
    ReadOnly,
}

/// Why [`close_inherited`] could not close what it should have.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InheritedError {
    /// WebAssembly is not closed this way.
    Unsupported,
    /// On Unix the system's list could not confirm the closing. Without a list before it, `close`
    /// was called on each open number from 3 up to the process's limit but those kept; where that
    /// limit cannot be read, nothing was closed. One that `close` failed on, one kept and one
    /// above a lowered limit may be open. On Windows the handle table could not be read: before
    /// the closing, and nothing was closed, or after it, and the closing is not confirmed.
    NoTable,
    /// These were open, sorted, when the table was read back after the closing.
    StillOpen(Vec<i32>),
    /// The state of these could not be read: open or not is unknown. On Unix, where the listing
    /// before the closing already failed so, nothing was closed.
    Unreadable(Vec<i32>),
}

impl std::fmt::Display for InheritedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("this system's inherited handles are not closed here"),
            Self::NoTable => {
                f.write_str("the system lists no descriptors: the closing is unconfirmed")
            }
            Self::StillOpen(open) => write!(f, "descriptors {open:?} are open after the closing"),
            Self::Unreadable(unknown) => {
                write!(f, "the state of descriptors {unknown:?} is unknown")
            }
        }
    }
}

impl std::error::Error for InheritedError {}

/// Closes the descriptors from 3 on that the program was started with, but those `keep` keeps,
/// so that one a launcher leaked carries no writes past isolation; on Windows the handles the
/// process inherited, but the standard ones. The table is read back after; the descriptors kept
/// come back sorted, as [`open_channels`] lists them, open and owned by nothing.
///
/// # Safety
///
/// Nothing in the process may own, borrow or be about to open a descriptor from 3 on: call it at
/// the start of `main`, after [`crate::serve`] where the program starts workers and before
/// [`crate::restart_without_swap`], any thread and anything that opens a file, a socket or a
/// pipe. On Windows nothing may own an inherited handle but the standard ones, and the program
/// must not have made an inheritable handle of its own yet.
#[expect(
    unsafe_code,
    reason = "an unsafe function: its caller vouches that nothing owns the descriptors it closes"
)]
pub unsafe fn close_inherited(keep: Keep) -> Result<Vec<i32>, InheritedError> {
    #[cfg(any(unix, windows))]
    {
        // SAFETY: the caller vouches that nothing owns a descriptor from 3 on, or on Windows an
        // inherited handle.
        unsafe { crate::os::close_inherited(keep) }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = keep;
        Err(InheritedError::Unsupported)
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    /// On Windows a handle that stands for several standard streams is listed under the number of
    /// each; one that stands for none under its own value alone.
    #[test]
    fn a_handle_is_listed_under_every_standard_stream_it_stands_for() {
        const RAW: usize = 0x40;
        let apart = [(4, 0), (8, 1), (12, 2)];
        assert_eq!([4, 8, 12].map(|h| numbers_of(h, &apart)), [[0], [1], [2]]);
        let shared = [(4, 0), (8, 1), (8, 2)];
        assert_eq!(numbers_of(4, &shared), [0]);
        assert_eq!(numbers_of(8, &shared), [1, 2]);
        assert_eq!(numbers_of(8, &[(8, 0), (8, 1), (8, 2)]), [0, 1, 2]);
        assert_eq!(numbers_of(RAW, &shared), [0x40]);
        assert_eq!(numbers_of(usize::MAX, &shared), [i32::MAX]);
    }

    /// What was open at the start passes while it is the same: another kind or right under its
    /// number does not, nor a mapping that grew, nor anything after an incomplete look.
    #[test]
    fn what_was_open_at_the_start_passes_unchanged_alone() {
        let channel = |descriptor, kind, writable| Channel {
            descriptor,
            kind,
            writable: Some(writable),
        };
        let mapping = |length| SharedMapping {
            start: 0x1000,
            length,
            name: "section".into(),
        };
        let start = OpenChannels {
            channels: vec![
                channel(4, ChannelKind::File, false),
                channel(8, ChannelKind::Pipe, true),
            ],
            shared_mappings: vec![mapping(4096)],
            complete: true,
        };
        assert_eq!(start.only_since(&start, &[]), Ok(()));
        let mut now = start.clone();
        now.channels[0].writable = Some(true);
        now.channels[1].kind = ChannelKind::Socket;
        now.channels.push(channel(12, ChannelKind::File, true));
        now.shared_mappings.push(mapping(8192));
        let left = now.only_since(&start, &[12]).unwrap_err();
        assert_eq!(left.channels, now.channels[..2]);
        assert_eq!(left.shared_mappings, now.shared_mappings[1..]);
        let blind = OpenChannels {
            complete: false,
            ..start.clone()
        };
        assert!(blind.only_since(&start, &[]).is_err());
    }

    #[test]
    fn open_channels_name_sockets_files_and_pipes() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let path = std::env::temp_dir().join(format!("spc-channels-{}", std::process::id()));
        let file = std::fs::File::create_new(&path).unwrap();
        // A size that a 32-bit system's plain `fstat` does not tell.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        file.set_len(1 << 31).unwrap();
        let reading = std::fs::File::open(&path).unwrap();
        let null = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap();
        let (pipe, _writer) = std::io::pipe().unwrap();
        let open = open_channels().unwrap();
        // iOS lists no shared mappings, so every inventory there is incomplete.
        assert_eq!(open.complete, !cfg!(target_os = "ios"));
        let of = |descriptor: i32| {
            open.channels
                .iter()
                .find(|channel| channel.descriptor == descriptor)
                .map(|channel| (channel.kind, channel.writable))
        };
        assert_eq!(
            of(socket.as_raw_fd()),
            Some((ChannelKind::Socket, Some(true)))
        );
        assert_eq!(of(file.as_raw_fd()), Some((ChannelKind::File, Some(true))));
        assert_eq!(
            of(reading.as_raw_fd()),
            Some((ChannelKind::File, Some(false)))
        );
        // A writable device is no file.
        assert_eq!(
            of(null.as_raw_fd()),
            Some((ChannelKind::Device, Some(true)))
        );
        assert_eq!(of(pipe.as_raw_fd()), Some((ChannelKind::Pipe, Some(false))));
        // The listing's own descriptor is closed by the time it is examined, and drops out.
        let numbers: Vec<i32> = open.channels.iter().map(|c| c.descriptor).collect();
        let mut sorted = numbers.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(numbers, sorted);
        drop((file, reading));
        std::fs::remove_file(&path).unwrap();
    }
}
