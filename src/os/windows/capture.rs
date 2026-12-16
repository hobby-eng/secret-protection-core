//! A window that screen captures leave out, through its display affinity.

use std::ffi::c_void;
use std::ptr::NonNull;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR};

use super::user32::{User32, user32};
use crate::CaptureExclusion;

/// Sets `window`'s display affinity to `WDA_EXCLUDEFROMCAPTURE`, which before Windows 10 version
/// 2004 shows it black in captures, or where Windows refuses that, to `WDA_MONITOR`, which does
/// so everywhere, and reads each back; refused where user32.dll does not load.
///
/// # Safety
///
/// `window` is the `HWND` of a window of this process, which lives for the call.
pub(crate) unsafe fn exclude_from_capture(window: NonNull<c_void>) -> CaptureExclusion {
    let window: HWND = window.as_ptr();
    let Some(user32) = user32() else {
        return CaptureExclusion::Refused;
    };
    for (affinity, answer) in [
        (WDA_EXCLUDEFROMCAPTURE, CaptureExclusion::Excluded),
        (WDA_MONITOR, CaptureExclusion::Blackened),
    ] {
        // SAFETY: the caller vouches for the window; Windows refuses one of another process.
        let set = unsafe { (user32.set_display_affinity)(window, affinity) } != 0;
        if set && affinity_of(user32, window) == Some(affinity) {
            return answer;
        }
    }
    CaptureExclusion::Refused
}

/// The display affinity of `window`, as Windows reads it.
fn affinity_of(user32: &User32, window: HWND) -> Option<u32> {
    let mut affinity = 0;
    // SAFETY: the call writes one DWORD; a window that is no longer there fails it.
    let read = unsafe { (user32.get_display_affinity)(window, &mut affinity) } != 0;
    read.then_some(affinity)
}
