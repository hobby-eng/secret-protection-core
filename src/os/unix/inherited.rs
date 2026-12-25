//! The descriptors a program was started with, closed at its start ([`crate::close_inherited`]),
//! then counted again from the system's own listing or, without one, number by number.
#![allow(
    unsafe_code,
    reason = "close, close_range, fcntl, fstat and sysconf are foreign functions"
)]

use super::wide;
use crate::{InheritedError, Keep};

/// The first descriptor after the standard streams.
const FIRST: i32 = 3;

/// Closes every descriptor from 3 on but those `keep` keeps, then reads the table back. Only the
/// system's listing, or `close_range` that closed them all, proves the closing; without either
/// `close` is called on each number below the limit, unconfirmed: [`InheritedError::NoTable`].
///
/// # Safety
///
/// As for [`crate::close_inherited`]: nothing in the process owns a descriptor from 3 on.
pub(crate) unsafe fn close_inherited(keep: Keep) -> Result<Vec<i32>, InheritedError> {
    let mut kept = Vec::new();
    let ranged = keep == Keep::Nothing && closed_by_range();
    if !ranged {
        let listed = listed_from_first()?;
        let unlisted = listed.is_none();
        for descriptor in listed.map_or_else(counted, Ok)? {
            if keep == Keep::ReadOnly && read_only_pipe_folder_or_file(descriptor) {
                kept.push(descriptor);
            } else {
                // SAFETY: close takes an integer; the caller vouches that nothing owns it.
                unsafe { libc::close(descriptor) };
            }
        }
        if unlisted {
            return Err(InheritedError::NoTable);
        }
    }
    let still: Vec<i32> = match listed_from_first()? {
        Some(open) => open
            .into_iter()
            .filter(|descriptor| !kept.contains(descriptor))
            .collect(),
        None if ranged => Vec::new(),
        None => return Err(InheritedError::NoTable),
    };
    if still.is_empty() {
        Ok(kept)
    } else {
        Err(InheritedError::StillOpen(still))
    }
}

/// `close_range` from 3 on, where the kernel has it (Linux 5.9); Android's filter may end a
/// process for it, so Android closes one by one.
#[cfg(target_os = "linux")]
fn closed_by_range() -> bool {
    // SAFETY: close_range takes integers; the caller of `close_inherited` vouches that nothing
    // owns a descriptor from 3 on.
    unsafe { libc::syscall(libc::SYS_close_range, FIRST, u32::MAX, 0) == 0 }
}

#[cfg(not(target_os = "linux"))]
const fn closed_by_range() -> bool {
    false
}

/// The open descriptors from 3 on, sorted, from the system's listing, whose own descriptor is
/// closed by the time each is looked at; `None` without a listing.
fn listed_from_first() -> Result<Option<Vec<i32>>, InheritedError> {
    let Some(listed) = super::listed_descriptors() else {
        return Ok(None);
    };
    let (mut open, mut unknown) = (Vec::new(), Vec::new());
    for descriptor in listed.into_iter().filter(|&descriptor| descriptor >= FIRST) {
        match open_state(descriptor) {
            Some(true) => open.push(descriptor),
            Some(false) => {}
            None => unknown.push(descriptor),
        }
    }
    if !unknown.is_empty() {
        unknown.sort_unstable();
        return Err(InheritedError::Unreadable(unknown));
    }
    open.sort_unstable();
    Ok(Some(open))
}

/// Whether `descriptor` is open: `None` where fcntl fails for another reason than a closed one.
fn open_state(descriptor: i32) -> Option<bool> {
    // SAFETY: fcntl with F_GETFD takes integers and only reads.
    if unsafe { libc::fcntl(descriptor, libc::F_GETFD) } != -1 {
        return Some(true);
    }
    failed_query(std::io::Error::last_os_error().raw_os_error())
}

/// Only EBADF proves that the descriptor was closed.
fn failed_query(code: Option<i32>) -> Option<bool> {
    (code == Some(libc::EBADF)).then_some(false)
}

/// Each number from 3 below the process's limit that is open, in order: a closing without a
/// listing, which a descriptor above the limit escapes.
fn counted() -> Result<Vec<i32>, InheritedError> {
    // SAFETY: sysconf takes an integer and returns the limit, or -1 without one.
    let limit = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    let limit = usize::try_from(limit).map_err(|_| InheritedError::NoTable)?;
    let last = i32::try_from(limit).unwrap_or(i32::MAX);
    Ok((FIRST..last)
        .filter(|&descriptor| open_state(descriptor) != Some(false))
        .collect())
}

/// Whether `descriptor` is open only for reading, on a pipe, a folder or an ordinary file.
fn read_only_pipe_folder_or_file(descriptor: i32) -> bool {
    // SAFETY: fcntl with F_GETFL takes an integer and returns the flags or -1.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
    if flags < 0 || flags & libc::O_ACCMODE != libc::O_RDONLY {
        return false;
    }
    // SAFETY: an all-zero `stat` is valid, and fstat writes it for the descriptor or fails.
    let mut status: wide::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above; fstat touches nothing else.
    if unsafe { wide::fstat(descriptor, &mut status) } != 0 {
        return false;
    }
    matches!(
        status.st_mode & libc::S_IFMT,
        libc::S_IFIFO | libc::S_IFDIR | libc::S_IFREG
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn only_what_reads_a_pipe_a_folder_or_a_file_is_kept() {
        let folder = std::fs::File::open("/").unwrap();
        let path = std::env::temp_dir().join(format!("spc-inherited-{}", std::process::id()));
        let written = std::fs::File::create_new(&path).unwrap();
        let read = std::fs::File::open(&path).unwrap();
        // A size that a 32-bit system's plain `fstat` does not tell.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        written.set_len(1 << 31).unwrap();
        let (reader, writer) = std::io::pipe().unwrap();
        let (socket, _other) = std::os::unix::net::UnixStream::pair().unwrap();
        let device = std::fs::File::open("/dev/null").unwrap();
        let kept = |descriptor: &dyn AsRawFd| read_only_pipe_folder_or_file(descriptor.as_raw_fd());
        assert!(kept(&folder) && kept(&read) && kept(&reader));
        assert!(!kept(&written) && !kept(&writer) && !kept(&socket) && !kept(&device));
        drop((written, read));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn the_open_descriptors_are_listed_from_three_on() {
        let (reader, writer) = std::io::pipe().unwrap();
        // Listed by the system, and counted one by one where it has no listing.
        for open in [listed_from_first().unwrap().unwrap(), counted().unwrap()] {
            assert!(open.contains(&reader.as_raw_fd()) && open.contains(&writer.as_raw_fd()));
            assert!(open.is_sorted() && open.iter().all(|&descriptor| descriptor >= FIRST));
        }
    }

    /// A closed descriptor is closed; one whose state fcntl cannot read is neither.
    #[test]
    fn a_closed_descriptor_is_told_from_an_unknown_one() {
        let (reader, _writer) = std::io::pipe().unwrap();
        assert_eq!(open_state(reader.as_raw_fd()), Some(true));
        for code in [Some(libc::EACCES), Some(libc::EPERM), None] {
            assert_eq!(failed_query(code), None);
        }
        assert_eq!(open_state(-1), Some(false));
    }
}
