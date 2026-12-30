//! [`exclude_from_capture`]: a window that screen captures leave out.

use std::ffi::c_void;
use std::ptr::NonNull;

/// What became of a window's exclusion from screen capture ([`exclude_from_capture`]).
#[non_exhaustive]
#[must_use = "the answer says whether the window is kept out of captures"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureExclusion {
    /// Left out of the system's captures, as read back: on Windows the display affinity
    /// `WDA_EXCLUDEFROMCAPTURE`, which before Windows 10 version 2004 shows the window black in
    /// captures, as `WDA_MONITOR` does.
    Excluded,
    /// Shown black in captures, as read back: on Windows `WDA_MONITOR`, where the newer affinity
    /// was not confirmed, as it was refused, could not be read back or read back as another.
    Blackened,
    /// Marked to be left out of captures, as read back, where the system does not keep every
    /// capture to the mark: on macOS the sharing type none, which from macOS 15 ScreenCaptureKit,
    /// which the system's screenshots and recordings and most screen-sharing programs use,
    /// captures all the same. Show no secret in the window on the strength of it.
    Marked,
    /// The system refused, or the setting did not read back: on Windows a child window, as only
    /// top-level windows take an affinity, or a user32.dll that does not load; on macOS an object
    /// that is neither an `NSWindow` nor an `NSView` in one, or a call off the main thread, where
    /// AppKit may not be called.
    Refused,
    /// No such setting on this system.
    Unsupported,
}

/// Asks the system to leave `window` out of screen captures, so that a secret it shows does not
/// reach a recording or a screen share, and says what it read back. On Windows the window's
/// display affinity, `SetWindowDisplayAffinity`, read back with `GetWindowDisplayAffinity`: it
/// keeps the window out of what the desktop's own ways of capture take, `BitBlt`, the Desktop
/// Duplication API and Windows.Graphics.Capture, until the window is destroyed or code in the
/// process, its own or a DLL that a global hook of another program of the user puts in it,
/// sets another affinity. On macOS the sharing type of the window, or of the window a view is in,
/// `NSWindowSharingNone`, read back,
/// which [`CaptureExclusion::Marked`] says ScreenCaptureKit does not keep to. Neither keeps out a
/// camera or a capture with higher rights than the program's, as by a driver: the answer confirms
/// the setting, not a capture tried. Elsewhere [`CaptureExclusion::Unsupported`].
///
/// # Safety
///
/// On Windows `window` is the `HWND` of a window this process made, which lives for the call; on
/// macOS a pointer to an Objective-C object of a class that descends from `NSObject`, as every
/// AppKit object does, which lives for the call: an `NSWindow`, or an `NSView`, as
/// `raw-window-handle` hands out, whose window is taken. The call answers
/// [`CaptureExclusion::Refused`] off the main thread before it touches the object, and for an
/// object of another class.
#[expect(
    unsafe_code,
    reason = "an unsafe function: its caller vouches for the window it names"
)]
pub unsafe fn exclude_from_capture(window: NonNull<c_void>) -> CaptureExclusion {
    #[cfg(any(windows, target_os = "macos"))]
    {
        // SAFETY: the caller vouches for the window, as above.
        unsafe { crate::os::exclude_from_capture(window) }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = window;
        CaptureExclusion::Unsupported
    }
}

#[cfg(test)]
mod tests {
    /// Where the system has no such setting, the call says so, and touches nothing.
    #[cfg(not(any(windows, target_os = "macos")))]
    #[test]
    #[expect(unsafe_code, reason = "the call is an unsafe function")]
    fn a_system_without_the_setting_answers_unsupported() {
        let mut nothing = 0_u8;
        let window = std::ptr::NonNull::from(&mut nothing).cast();
        // SAFETY: on this system the call reads nothing at the pointer.
        let answer = unsafe { super::exclude_from_capture(window) };
        assert_eq!(answer, super::CaptureExclusion::Unsupported);
    }
}
