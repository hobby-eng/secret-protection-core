//! The descriptors a program was started with, closed at its start ([`crate::close_inherited`]),
//! then counted again from the system's own listing or, without one, number by number.
#![allow(
    unsafe_code,
    reason = "close, close_range, fcntl, fstat and sysconf are foreign functions"
)]

use crate::{InheritedError, Keep};

/// The first descriptor after the standard streams.
const FIRST: i32 = 3;

/// Closes every descriptor from 3 on but those `keep` keeps, then reads the table back.
///
/// # Safety
///
/// As for [`crate::close_inherited`]: nothing in the process owns a descriptor from 3 on.
pub(crate) unsafe fn close_inherited(keep: Keep) -> Result<Vec<i32>, InheritedError> {
    let mut kept = Vec::new();
    if keep != Keep::Nothing || !closed_by_range() {
        for descriptor in open_from_first()? {
            if keep == Keep::ReadOnly && read_only_pipe_folder_or_file(descriptor) {
                kept.push(descriptor);
            } else {
                // SAFETY: close takes an integer; the caller vouches that nothing owns it.
                unsafe { libc::close(descriptor) };
            }
        }
    }
    let still: Vec<i32> = (open_from_first()?.into_iter())
        .filter(|descriptor| !kept.contains(descriptor))
        .collect();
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

/// The open descriptors from 3 on, sorted: from the system's listing, whose own descriptor is
/// closed by the time each is looked at, or else each number below the process's limit.
fn open_from_first() -> Result<Vec<i32>, InheritedError> {
    let mut open: Vec<i32> = match super::listed_descriptors() {
        Some(listed) => (listed.into_iter())
            .filter(|&descriptor| descriptor >= FIRST && super::is_open(descriptor))
            .collect(),
        None => counted()?,
    };
    open.sort_unstable();
    Ok(open)
}

/// Each number from 3 below the process's limit that is open, in order.
fn counted() -> Result<Vec<i32>, InheritedError> {
    // SAFETY: sysconf takes an integer and returns the limit, or -1 without one.
    let limit = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    let limit = usize::try_from(limit).map_err(|_| InheritedError::NoTable)?;
    let last = i32::try_from(limit).unwrap_or(i32::MAX);
    Ok((FIRST..last)
        .filter(|&descriptor| super::is_open(descriptor))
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
    let mut status: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above; fstat touches nothing else.
    if unsafe { libc::fstat(descriptor, &mut status) } != 0 {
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
        for open in [open_from_first().unwrap(), counted().unwrap()] {
            assert!(open.contains(&reader.as_raw_fd()) && open.contains(&writer.as_raw_fd()));
            assert!(open.is_sorted() && open.iter().all(|&descriptor| descriptor >= FIRST));
        }
    }
}
