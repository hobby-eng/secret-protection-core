//! Whether this system starts a program with a pidfd of it, found by a launch of its own, apart
//! from the crate's. The checks of what a worker or an abandoned child can be ended through ask it
//! what to expect: tests/worker.rs and the unit tests of src/os/unix/worker.rs.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;

/// glibc's `pidfd_spawn`, there since 2.39.
pub(crate) type PidfdSpawn = unsafe extern "C" fn(
    *mut libc::c_int,
    *const libc::c_char,
    *const libc::posix_spawn_file_actions_t,
    *const libc::posix_spawnattr_t,
    *const *mut libc::c_char,
    *const *mut libc::c_char,
) -> libc::c_int;

/// Why a program started here comes without a pidfd: `None` where the system gives one. A C library
/// that has the call is not enough, as the kernel or a filter may refuse what it needs.
pub(crate) fn no_pidfd() -> Option<String> {
    // SAFETY: dlsym reads the name, a C string, and only looks it up.
    let symbol = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"pidfd_spawn".as_ptr()) };
    // SAFETY: the function of that name has this type; null, where there is none, is `None`.
    no_pidfd_by(unsafe { std::mem::transmute::<*mut libc::c_void, Option<PidfdSpawn>>(symbol) })
}

/// [`no_pidfd`] by the call given, `None` where the C library has none.
pub(crate) fn no_pidfd_by(spawn: Option<PidfdSpawn>) -> Option<String> {
    let Some(spawn) = spawn else {
        return Some("the C library has no pidfd_spawn".to_owned());
    };
    let arguments = [c"true".as_ptr().cast_mut(), ptr::null_mut()];
    let environment = [ptr::null_mut()];
    let mut pidfd = -1;
    // SAFETY: the strings and the arrays, which end in null, live for the call; no actions and no
    // attributes are given.
    let refused = unsafe {
        spawn(
            &mut pidfd,
            c"/bin/true".as_ptr(),
            ptr::null(),
            ptr::null(),
            arguments.as_ptr(),
            environment.as_ptr(),
        )
    };
    match refused {
        0 => {}
        // How glibc, the kernel or a filter answers where there is no pidfd to be had.
        libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL | libc::EPERM => {
            let error = std::io::Error::from_raw_os_error(refused);
            return Some(format!("pidfd_spawn is refused: {error}"));
        }
        // Any other error is this launch's own, as on a system without /bin/true: it tells of no
        // lack of pidfds.
        _ => return None,
    }
    // SAFETY: the call succeeded and gave this process one open pidfd, owned here alone.
    let child = unsafe { OwnedFd::from_raw_fd(pidfd) };
    // Collected, whatever it answered.
    loop {
        // SAFETY: the struct holds integers alone, for which zero bytes are a value.
        let mut ended: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let id = child.as_raw_fd().cast_unsigned();
        // SAFETY: waitid writes the struct, which lives for the call.
        let waited = unsafe { libc::waitid(libc::P_PIDFD, id, &mut ended, libc::WEXITED) };
        if waited == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return None;
        }
    }
}
