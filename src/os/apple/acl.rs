//! What lets others past a file's mode on macOS: an access list that allows them something, or a
//! volume mounted to ignore owners.
#![allow(
    unsafe_code,
    reason = "acl_get_fd, the entry calls and fstatfs are foreign functions"
)]

use std::ffi::c_void;
use std::io;
use std::ptr;

unsafe extern "C" {
    fn acl_get_fd(descriptor: libc::c_int) -> *mut c_void;
    fn acl_get_entry(list: *mut c_void, which: libc::c_int, entry: *mut *mut c_void)
    -> libc::c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut libc::c_int) -> libc::c_int;
    fn acl_free(object: *mut c_void) -> libc::c_int;
}

/// ACL_FIRST_ENTRY, ACL_NEXT_ENTRY and ACL_EXTENDED_DENY of sys/acl.h: an entry of another kind
/// than a denial counts as allowing.
const FIRST: libc::c_int = 0;
const NEXT: libc::c_int = -1;
const DENY: libc::c_int = 2;

fn errno() -> Option<i32> {
    io::Error::last_os_error().raw_os_error()
}

fn clear_errno() {
    // SAFETY: the calling thread's errno, which this thread alone writes.
    unsafe { *libc::__error() = 0 };
}

/// Whether the access list of the folder held by `descriptor` allows anything to anyone, or
/// cannot be read.
pub(crate) fn listed_access(descriptor: std::os::fd::RawFd) -> bool {
    clear_errno();
    // SAFETY: reads the list of an open descriptor; a list returned is freed below.
    let list = unsafe { acl_get_fd(descriptor) };
    if list.is_null() {
        // ENOENT: no list at all.
        return errno() != Some(libc::ENOENT);
    }
    let mut which = FIRST;
    let allows = loop {
        let mut entry = ptr::null_mut();
        clear_errno();
        // SAFETY: the list read above; the call points `entry` at one of its entries.
        if unsafe { acl_get_entry(list, which, &mut entry) } != 0 {
            // EINVAL past the last entry.
            break errno() != Some(libc::EINVAL);
        }
        let mut tag = 0;
        // SAFETY: an entry of the list, which lives until the list is freed.
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 || tag != DENY {
            break true;
        }
        which = NEXT;
    };
    // SAFETY: frees the list read above, once.
    unsafe { acl_free(list) };
    allows
}

/// Whether the volume of `descriptor` is mounted to ignore owners and modes, as macOS mounts many
/// removable volumes, or cannot be told.
pub(crate) fn owners_ignored(descriptor: std::os::fd::RawFd) -> bool {
    let mut volume = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs fills the statfs when it succeeds.
    if unsafe { libc::fstatfs(descriptor, volume.as_mut_ptr()) } != 0 {
        return true;
    }
    // SAFETY: filled by the call that just succeeded.
    let volume = unsafe { volume.assume_init() };
    volume.f_flags & libc::MNT_IGNORE_OWNERSHIP.cast_unsigned() != 0
}
