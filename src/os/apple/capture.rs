//! A window that screen captures leave out, through its sharing type, by messages of AppKit sent
//! through the Objective-C runtime, which every macOS program has.

use std::ffi::{CStr, c_void};
use std::ptr::NonNull;

use crate::CaptureExclusion;

/// An Objective-C object or selector, as the runtime hands it over.
type Id = *mut c_void;

#[link(name = "objc", kind = "dylib")]
unsafe extern "C" {
    /// The selector of a method's name.
    fn sel_registerName(name: *const libc::c_char) -> Id;
    /// The class of a name, nil where no loaded image defines it.
    fn objc_getClass(name: *const libc::c_char) -> Id;
    /// Sends a message, called as a function of the message's own signature.
    fn objc_msgSend();
}

/// NSWindowSharingNone of NSWindow.h: the window's contents may not be read by another process.
const SHARING_NONE: usize = 0;

/// Whether `object` is of the class named `class` or one that descends from it, by NSObject's
/// `isKindOfClass:`; false where no loaded image defines the class, as where AppKit is not loaded.
///
/// # Safety
///
/// `object` points to an object of a class that descends from NSObject, which lives for the call.
unsafe fn is_kind_of(object: Id, class: &CStr) -> bool {
    // SAFETY: the name is NUL-terminated, and the call only looks it up.
    let class = unsafe { objc_getClass(class.as_ptr()) };
    if class.is_null() {
        return false;
    }
    // SAFETY: the caller vouches for the object; isKindOfClass: is NSObject's, takes a class and
    // returns a BOOL, whose low byte is its value on every Mac.
    unsafe {
        let is_kind: unsafe extern "C" fn(Id, Id, Id) -> i8 =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        is_kind(object, sel_registerName(c"isKindOfClass:".as_ptr()), class) != 0
    }
}

/// Sets the sharing type of `window`, an `NSWindow`, or the window an `NSView` is in, as a
/// windowing library hands out either, to none, and reads it back, a mark that ScreenCaptureKit
/// does not keep to from macOS 15; refused off the main thread, as AppKit is called there alone,
/// for an object of another class and for a view in no window.
///
/// # Safety
///
/// `window` points to an object of a class that descends from NSObject, which lives for the call.
pub(crate) unsafe fn exclude_from_capture(window: NonNull<c_void>) -> CaptureExclusion {
    // SAFETY: pthread_main_np takes nothing and only answers.
    if unsafe { libc::pthread_main_np() } != 1 {
        return CaptureExclusion::Refused;
    }
    let mut window = window.as_ptr();
    // SAFETY: the caller vouches for the object.
    if unsafe { is_kind_of(window, c"NSView") } {
        // SAFETY: the object is an NSView, whose window takes nothing and returns the NSWindow
        // the view is in, or nil, which AppKit keeps alive while the view is in it.
        window = unsafe {
            let in_window: unsafe extern "C" fn(Id, Id) -> Id =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            in_window(window, sel_registerName(c"window".as_ptr()))
        };
        if window.is_null() {
            return CaptureExclusion::Refused;
        }
    }
    // SAFETY: as above, for the object given or the window its view is in.
    if !unsafe { is_kind_of(window, c"NSWindow") } {
        return CaptureExclusion::Refused;
    }
    // SAFETY: the object is an NSWindow: setSharingType: takes an NSWindowSharingType, an
    // NSUInteger, and returns nothing; sharingType returns one.
    let read = unsafe {
        let set: unsafe extern "C" fn(Id, Id, usize) =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        let get: unsafe extern "C" fn(Id, Id) -> usize =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        set(
            window,
            sel_registerName(c"setSharingType:".as_ptr()),
            SHARING_NONE,
        );
        get(window, sel_registerName(c"sharingType".as_ptr()))
    };
    // Marked, not excluded: from macOS 15 ScreenCaptureKit captures such a window all the same.
    if read == SHARING_NONE {
        CaptureExclusion::Marked
    } else {
        CaptureExclusion::Refused
    }
}
