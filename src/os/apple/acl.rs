//! What lets others past a file's mode on macOS: an access list that allows them something, or a
//! volume mounted to ignore owners.
#![allow(
    unsafe_code,
    reason = "acl_get_fd, acl_get_link_np, the entry calls and fstatfs are foreign functions"
)]

use std::ffi::{CStr, c_void};
use std::io;
use std::ptr;

unsafe extern "C" {
    fn acl_get_fd(descriptor: libc::c_int) -> *mut c_void;
    fn acl_get_link_np(path: *const libc::c_char, kind: libc::c_int) -> *mut c_void;
    fn acl_get_entry(list: *mut c_void, which: libc::c_int, entry: *mut *mut c_void)
    -> libc::c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut libc::c_int) -> libc::c_int;
    fn acl_get_permset(entry: *mut c_void, rights: *mut *mut c_void) -> libc::c_int;
    fn acl_get_perm_np(rights: *mut c_void, right: libc::c_int) -> libc::c_int;
    fn acl_free(object: *mut c_void) -> libc::c_int;
}

/// ACL_FIRST_ENTRY, ACL_NEXT_ENTRY, ACL_EXTENDED_DENY and ACL_TYPE_EXTENDED of sys/acl.h: an
/// entry of another kind than a denial counts as allowing.
const FIRST: libc::c_int = 0;
const NEXT: libc::c_int = -1;
const DENY: libc::c_int = 2;
const EXTENDED: libc::c_int = 0x100;

/// The rights of sys/acl.h that change what a folder holds or who may: ACL_ADD_FILE, ACL_DELETE,
/// ACL_ADD_SUBDIRECTORY, ACL_DELETE_CHILD, ACL_WRITE_SECURITY and ACL_CHANGE_OWNER.
const CHANGES: [libc::c_int; 6] = [1 << 2, 1 << 4, 1 << 5, 1 << 6, 1 << 12, 1 << 13];

fn errno() -> Option<i32> {
    io::Error::last_os_error().raw_os_error()
}

fn clear_errno() {
    // SAFETY: the calling thread's errno, which this thread alone writes.
    unsafe { *libc::__error() = 0 };
}

/// Whether `list`, which this frees, allows: with no `rights`, any entry but a denial; else an
/// entry, not a denial, that grants one of them. A null list is none where errno says ENOENT, and
/// a list that cannot be read or walked allows.
fn allows(list: *mut c_void, rights: &[libc::c_int]) -> bool {
    if list.is_null() {
        return errno() != Some(libc::ENOENT);
    }
    let mut which = FIRST;
    let allows = loop {
        let mut entry = ptr::null_mut();
        clear_errno();
        // SAFETY: the list read by the caller; the call points `entry` at one of its entries.
        if unsafe { acl_get_entry(list, which, &mut entry) } != 0 {
            // EINVAL past the last entry.
            break errno() != Some(libc::EINVAL);
        }
        which = NEXT;
        let mut tag = 0;
        // SAFETY: an entry of the list, which lives until the list is freed.
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 {
            break true;
        }
        if tag == DENY {
            continue;
        }
        if rights.is_empty() {
            break true;
        }
        let mut granted = ptr::null_mut();
        // SAFETY: as above; the call points `granted` at the entry's rights.
        if unsafe { acl_get_permset(entry, &mut granted) } != 0 {
            break true;
        }
        // An error counts as granted.
        if rights.iter().any(|&right| {
            // SAFETY: the entry's rights, which live with the list.
            unsafe { acl_get_perm_np(granted, right) != 0 }
        }) {
            break true;
        }
    };
    // SAFETY: frees the list the caller read, once.
    unsafe { acl_free(list) };
    allows
}

/// Whether the access list of the folder held by `descriptor` allows anything to anyone, or
/// cannot be read.
pub(crate) fn listed_access(descriptor: std::os::fd::RawFd) -> bool {
    clear_errno();
    // SAFETY: reads the list of an open descriptor; `allows` frees it.
    allows(unsafe { acl_get_fd(descriptor) }, &[])
}

/// Whether the access list of the folder at `path`, a link not followed, lets anyone add to it,
/// remove or rename what it holds, remove it, or change its rights or owner; or cannot be read.
pub(crate) fn others_may_change(path: &CStr) -> bool {
    clear_errno();
    // SAFETY: a NUL-terminated path; the call reads its extended list, which `allows` frees.
    allows(
        unsafe { acl_get_link_np(path.as_ptr(), EXTENDED) },
        &CHANGES,
    )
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
