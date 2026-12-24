use std::ffi::{CStr, CString, c_char, c_void};
use std::os::unix::ffi::OsStringExt;
use std::sync::atomic::{AtomicBool, Ordering};

static REPLACED: AtomicBool = AtomicBool::new(false);

/// Replaces the target immediately before the real cleanup unlink, then calls that unlink.
///
/// # Safety
///
/// `path` must be the NUL-terminated path argument supplied to POSIX `unlink`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn unlink(path: *const c_char) -> i32 {
    unsafe extern "C" {
        fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
        fn rename(old: *const c_char, new: *const c_char) -> i32;
    }
    type Unlink = unsafe extern "C" fn(*const c_char) -> i32;
    // SAFETY: RTLD_NEXT is -1 on glibc; the symbol name is NUL-terminated. The loader returns
    // the next unlink implementation, whose POSIX signature matches Unlink.
    let original = unsafe { dlsym((-1isize) as *mut c_void, c"unlink".as_ptr()) };
    assert!(!original.is_null());
    // SAFETY: dlsym returned the address of the function with the signature above.
    let real: Unlink = unsafe { std::mem::transmute(original) };
    let target = std::env::var_os("RACE_TARGET").unwrap().into_vec();
    let target = CString::new(target).unwrap();
    // SAFETY: the caller supplies a valid NUL-terminated unlink path.
    let is_target = unsafe { CStr::from_ptr(path) } == target.as_c_str();
    if is_target && !REPLACED.swap(true, Ordering::SeqCst) {
        let old = std::env::var_os("RACE_ORIGINAL").unwrap().into_vec();
        let old = CString::new(old).unwrap();
        // SAFETY: both paths are live NUL-terminated strings; the target was created by the
        // client and the destination does not exist.
        assert_eq!(unsafe { rename(path, old.as_ptr()) }, 0);
        std::fs::write(&*target.to_string_lossy(), b"replacement that must survive").unwrap();
        std::fs::write(
            std::env::var_os("RACE_MARK").unwrap(),
            b"replacement written",
        )
        .unwrap();
    }
    // SAFETY: forward the original argument to the real POSIX unlink after the controlled race.
    unsafe { real(path) }
}
