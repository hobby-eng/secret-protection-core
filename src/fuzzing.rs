//! What crosses between a worker, its parent and a window, and the /proc files a user may shape,
//! as the fuzz targets under `fuzz/` reach them. Built only with `--cfg fuzzing`, which cargo-fuzz
//! sets. Each function runs the crate's own reader on bytes from memory, as the program runs it on
//! a pipe, a socket or a terminal.

use std::io;

#[cfg(any(unix, windows))]
use crate::SecretLine;
use crate::{Isolation, Options, Secret};

/// What a worker writes to the terminal, cut into writes to its two streams as the first byte
/// says, through a [`crate::TerminalFilter`] of each of its three forms: what passes is only what
/// the filter is documented to let through, it passes a new filter unchanged, the screens told to
/// be up are those that the switches passed left up, and one given back is down. Panics where one
/// of the four fails.
pub fn terminal_filter(data: &[u8]) {
    crate::terminal_filter::filter_any(data);
}

/// The worker's reading of the setting its parent wrote.
pub fn setting(text: &str) -> Option<(u64, bool, &str)> {
    crate::worker::setting(text)
}

/// Whether `rest` names a worker's pipe and its nonce, as a Windows worker reads its setting.
pub fn windows_channel(terminal: bool, rest: Option<&str>) -> bool {
    crate::worker::windows_channel(terminal, rest)
}

/// How the name of a worker's pipe starts on Windows.
pub const PIPE_PREFIX: &str = crate::worker::PIPE_PREFIX;

/// The options that `bits` name, as bits again.
pub fn options_again(bits: u64) -> u64 {
    Options::from_bits(bits).to_bits()
}

/// Parses the isolation bytes in a startup report, excluding the separate clean-start flag.
pub fn report(bytes: &[u8]) -> Option<Isolation> {
    Isolation::from_bytes(bytes)
}

/// Encodes the isolation outcomes and their scope, the first part of a startup report.
pub fn report_bytes(isolation: Isolation) -> Vec<u8> {
    isolation.to_bytes().to_vec()
}

/// How long a whole startup report is: the isolation bytes and the clean-start flag.
pub const REPORT_BYTES: usize = crate::worker::REPORT_BYTES;

/// The parent's reading of a whole startup report: the isolation, and whether the start was
/// clean. `None` for bytes no worker sends, or of another length.
pub fn understood(bytes: &[u8]) -> Option<(Isolation, bool)> {
    crate::worker::understood(bytes.try_into().ok()?)
}

/// The requests a worker takes from `input`, each answered with its bytes reversed, and what it
/// writes back.
pub fn requests(input: &[u8], most: usize) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut stream = Stream {
        input,
        written: Vec::new(),
    };
    let mut taken = Vec::new();
    crate::worker::requests(&mut stream, most, |request| {
        taken.push(request.to_vec());
        let reversed: Vec<u8> = request.iter().rev().copied().collect();
        let mut reply = Secret::with_capacity(request.len());
        reply.push(&reversed).ok();
        reply
    });
    (taken, stream.written)
}

/// The parent's reading of an answer from `input`.
pub fn answer(input: &[u8], most: usize) -> io::Result<Vec<u8>> {
    let mut rest = input;
    crate::worker::read_answer(|buffer| io::Read::read_exact(&mut rest, buffer), most)
        .map(|answer| answer.as_bytes().to_vec())
}

/// The list of thread IDs a Windows worker reads from its parent during its census.
pub fn roster(input: &[u8], most: usize) -> io::Result<Option<Vec<u32>>> {
    crate::worker::read_roster(&mut &input[..], most)
}

/// What `read_hidden_line` makes of `input` on a Unix terminal, which sends UTF-8, with control
/// keys as `controls` says: how the line ended, and the line. Where there is a terminal to read:
/// Unix and Windows.
#[cfg(any(unix, windows))]
pub fn edit_utf8(
    input: &[u8],
    capacity: usize,
    controls: crate::ControlKeys,
) -> (io::Result<crate::LineEnd>, String) {
    let mut rest = input;
    edit(capacity, controls, || {
        crate::input::utf8_char(|byte| {
            let Some((&first, after)) = rest.split_first() else {
                return Ok(false);
            };
            *byte = first;
            rest = after;
            Ok(true)
        })
    })
}

/// As [`edit_utf8`] for the Windows console, which sends UTF-16.
#[cfg(any(unix, windows))]
pub fn edit_utf16(
    input: &[u16],
    capacity: usize,
    controls: crate::ControlKeys,
) -> (io::Result<crate::LineEnd>, String) {
    let mut rest = input;
    edit(capacity, controls, || {
        crate::input::utf16_char(|unit| {
            let Some((&first, after)) = rest.split_first() else {
                return Ok(false);
            };
            *unit = first;
            rest = after;
            Ok(true)
        })
    })
}

/// How much of the rest of a line too long `read_secret_line` drops at most.
#[cfg(any(unix, windows))]
pub const DROPPED_BYTES: usize = crate::input::DROPPED_BYTES;

/// The lines that `read_secret_line` takes from a script's standard input of `input`, each into
/// `capacity` bytes: their bytes or their refusal, until the end of the input or a refusal that
/// takes no byte, which comes last.
#[cfg(any(unix, windows))]
pub fn secret_lines(input: &[u8], capacity: usize) -> Vec<io::Result<Option<Vec<u8>>>> {
    let mut rest = input.iter();
    let mut lines = Vec::new();
    loop {
        let before = rest.len();
        let line = crate::input::line_of(capacity, DROPPED_BYTES, |byte| {
            Ok(rest.next().map(|&next| *byte = next).is_some())
        });
        // The end, or a refusal that took nothing, as one of memory, which would only come again.
        let last = matches!(line, Ok(None)) || (line.is_err() && rest.len() == before);
        lines.push(line.map(|line| line.map(|line| line.as_bytes().to_vec())));
        if last {
            return lines;
        }
    }
}

#[cfg(any(unix, windows))]
fn edit(
    capacity: usize,
    controls: crate::ControlKeys,
    next: impl FnMut() -> io::Result<Option<char>>,
) -> (io::Result<crate::LineEnd>, String) {
    let mut line = SecretLine::with_capacity(capacity);
    let ended = crate::input::edit(&mut line, controls, next);
    (ended, line.as_str().to_owned())
}

/// Where `swap_forbidden` looks for the process's group in the given /proc/self/cgroup and
/// /proc/self/mountinfo: the cgroup2 mount's ID, the group's folder, and how many groups above it
/// the mount shows; `None` where it answers false unread.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn cgroup_place(membership: &[u8], mounts: &[u8]) -> Option<(u64, std::path::PathBuf, usize)> {
    crate::swap::cgroup::place(membership, mounts)
        .map(|place| (place.mount, place.folder, place.above))
}

/// Where `available_memory` looks for the process's memory controller in the given /proc files:
/// whether cgroup v1 holds it, the mount's ID, the group's folder, and how many groups above it the
/// mount shows; `None` where it counts no group.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn cgroup_memory_place(
    membership: &[u8],
    mounts: &[u8],
) -> Option<(bool, u64, std::path::PathBuf, usize)> {
    use crate::swap::cgroup::Version;
    crate::swap::cgroup::memory_place(membership, mounts).map(|(version, place)| {
        (
            version == Version::V1,
            place.mount,
            place.folder,
            place.above,
        )
    })
}

/// The room that one memory control group leaves, as `available_memory` reads its files, each
/// `None` where the group lacks it: `memory.max`, `memory.current`, `memory.stat` and
/// `memory.high`, or where `v1` `memory.stat` and `memory.usage_in_bytes`; `None` for a group
/// without a limit.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn cgroup_room(v1: bool, files: &[Option<Vec<u8>>]) -> Option<u64> {
    use crate::swap::cgroup::Version;
    let version = if v1 { Version::V1 } else { Version::V2 };
    crate::swap::cgroup::room(version, files)
}

/// The ID of the mount that a file lies on, from the text of its file in /proc/self/fdinfo, as the
/// readings of a control group's files hold each to the group's mount.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn mount_id(fdinfo: &[u8]) -> Option<u64> {
    crate::swap::cgroup::mount_id(fdinfo)
}

/// The bytes that the line `name` of /proc/meminfo or of a status file gives in kB, as
/// `available_memory` and `lockable_bytes` read them.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn kib_field(text: &[u8], name: &[u8]) -> Option<u64> {
    crate::memory::kib_field(text, name)
}

/// The number of threads and whether `CAP_IPC_LOCK` is effective, from the text of a status file,
/// whose first line holds a name the program chooses.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn status_numbers(status: &[u8]) -> (Option<usize>, bool) {
    (
        crate::os::threads_in(status),
        crate::memory::locks_without_limit(status),
    )
}

/// Exercises the stack map reader on raw bytes, and the shared mapping parser on a line of them
/// as the reader of the smaps file takes each: a byte that is not UTF-8 reads as U+FFFD.
#[cfg(target_os = "linux")]
pub fn mapping_header(bytes: &[u8]) -> Option<crate::SharedMapping> {
    crate::os::check_stack_map(bytes);
    crate::os::mapping_header(bytes)
}

/// The shared mappings the process could write, as the census finds them in `bytes`, the bytes
/// of an smaps file.
#[cfg(target_os = "linux")]
pub fn shared_mappings(bytes: &[u8]) -> Option<Vec<crate::SharedMapping>> {
    crate::os::mappings_in(bytes)
}

/// The ID that `id` maps to through `map`, the text of a `/proc/self/uid_map`, by which
/// `NotAdministrator` tells whether a user has that number in a user namespace of its own.
#[cfg(target_os = "linux")]
pub fn uid_map(map: &str, id: u32) -> Option<u32> {
    crate::os::map_id(map, id)
}

/// The page files a REG_MULTI_SZ value of Windows names, as `unencrypted_swap` reads
/// `ExistingPageFiles` and, where `sized`, `PagingFiles`, which gives sizes after each name.
pub fn page_files(multi: &[u16], sized: bool) -> Vec<Vec<u16>> {
    crate::swap::page_files(multi, sized)
}

/// A worker's channel in memory: it reads `input` and keeps what is written.
struct Stream<'a> {
    input: &'a [u8],
    written: Vec<u8>,
}

impl io::Read for Stream<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.input.read(buffer)
    }
}

impl io::Write for Stream<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The bytes that a text `displayable_os` showed stands for, each escape read back.
pub fn read_back(shown: &str) -> Option<Vec<u8>> {
    crate::display::read_back(shown)
}
