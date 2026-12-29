//! What secret memory the kernel gives this process, asked apart from the crate, whose own answer
//! would else decide whether the checks that need a secret in it run.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// The number of `memfd_secret`, on the processors for which the crate asks for secret memory.
const MEMFD_SECRET: Option<libc::c_long> =
    if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        Some(447)
    } else {
        None
    };

/// Pages of secret memory that the kernel gave this process; they go back when this drops.
pub(crate) struct SecretPages {
    at: *mut libc::c_void,
    bytes: usize,
}

impl SecretPages {
    /// `pages` pages more, `None` where the kernel does not give this process so many now.
    pub(crate) fn new(pages: usize) -> Option<Self> {
        // SAFETY: sysconf takes an integer and only reports the process page size.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
        let bytes = pages * page;
        // SAFETY: memfd_secret takes one flags argument and returns a new descriptor or -1.
        let file = unsafe { libc::syscall(MEMFD_SECRET?, libc::O_CLOEXEC) };
        let file = libc::c_int::try_from(file).ok().filter(|&file| file >= 0)?;
        // SAFETY: the descriptor was just opened, and nothing else owns it.
        let file = unsafe { OwnedFd::from_raw_fd(file) };
        // SAFETY: ftruncate sizes the file of a descriptor held here.
        let sized = unsafe { libc::ftruncate(file.as_raw_fd(), bytes.try_into().unwrap()) };
        assert_eq!(sized, 0, "{}", std::io::Error::last_os_error());
        // SAFETY: a new shared mapping of that file, which takes no memory that anything else owns.
        let at = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if at == libc::MAP_FAILED {
            return None;
        }
        let given = Self { at, bytes };
        // A kernel that charges a page as it is touched refuses it to this call with an error. A
        // write of the program's own would end the process, as would the C library's `getrandom`,
        // which may write the byte without a call.
        let written = (0..pages).all(|number| {
            // SAFETY: getrandom writes one byte, into a page of the mapping held here.
            unsafe {
                let to = given.at.byte_add(number * page);
                libc::syscall(libc::SYS_getrandom, to, 1_usize, 0_u32) == 1
            }
        });
        written.then_some(given)
    }
}

impl Drop for SecretPages {
    fn drop(&mut self) {
        // SAFETY: gives back the mapping that this value alone holds.
        assert_eq!(unsafe { libc::munmap(self.at, self.bytes) }, 0);
    }
}

/// Whether the kernel gives this process `pages` pages more of secret memory now.
pub(crate) fn gives(pages: usize) -> bool {
    SecretPages::new(pages).is_some()
}
