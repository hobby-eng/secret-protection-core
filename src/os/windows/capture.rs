//! A window that screen captures leave out, through its display affinity.

use std::ffi::c_void;
use std::ptr::NonNull;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR};

use super::user32::{User32, user32};
use crate::CaptureExclusion;

/// Sets `window`'s display affinity to `WDA_EXCLUDEFROMCAPTURE`, which before Windows 10 version
/// 2004 shows it black in captures, or where that is refused or does not read back as set, to
/// `WDA_MONITOR`, which does so everywhere, and reads each back; refused where user32.dll does not
/// load.
///
/// # Safety
///
/// `window` is the `HWND` of a window of this process, which lives for the call.
pub(crate) unsafe fn exclude_from_capture(window: NonNull<c_void>) -> CaptureExclusion {
    let window: HWND = window.as_ptr();
    let Some(user32) = user32() else {
        return CaptureExclusion::Refused;
    };
    first_confirmed(
        // SAFETY: the caller vouches for a window of this process that lives for the call.
        |affinity| unsafe { (user32.set_display_affinity)(window, affinity) } != 0,
        || affinity_of(user32, window),
    )
}

/// The answer for the first affinity that `set` takes and `read` then gives back; one set that
/// does not read back is not confirmed.
fn first_confirmed(
    mut set: impl FnMut(u32) -> bool,
    mut read: impl FnMut() -> Option<u32>,
) -> CaptureExclusion {
    for (affinity, answer) in [
        (WDA_EXCLUDEFROMCAPTURE, CaptureExclusion::Excluded),
        (WDA_MONITOR, CaptureExclusion::Blackened),
    ] {
        if set(affinity) && read() == Some(affinity) {
            return answer;
        }
    }
    CaptureExclusion::Refused
}

/// The display affinity of `window`, as Windows reads it.
fn affinity_of(user32: &User32, window: HWND) -> Option<u32> {
    let mut affinity = 0;
    // SAFETY: the call writes one DWORD; the window is the caller's, as above.
    let read = unsafe { (user32.get_display_affinity)(window, &mut affinity) } != 0;
    read.then_some(affinity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// An affinity counts once it was set and reads back: one that is refused, that cannot be read
    /// or that reads as another does not, and the next is tried.
    #[test]
    fn an_affinity_counts_once_it_reads_back() {
        const BOTH: [u32; 2] = [WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR];
        for (taken, readable, answer) in [
            (&BOTH[..], &BOTH[..], CaptureExclusion::Excluded),
            (&BOTH[1..], &BOTH[..], CaptureExclusion::Blackened),
            (&BOTH[..], &BOTH[1..], CaptureExclusion::Blackened),
            (&BOTH[..], &[], CaptureExclusion::Refused),
            (&[], &BOTH[..], CaptureExclusion::Refused),
        ] {
            let now = Cell::new(0);
            let found = first_confirmed(
                |asked| {
                    let takes = taken.contains(&asked);
                    if takes {
                        now.set(asked);
                    }
                    takes
                },
                || readable.contains(&now.get()).then_some(now.get()),
            );
            assert_eq!(found, answer, "{taken:?} {readable:?}");
        }
        // The first was taken and reads as another, and the second reads as set or not.
        for (reads, answer) in [
            (WDA_MONITOR, CaptureExclusion::Blackened),
            (0, CaptureExclusion::Refused),
        ] {
            assert_eq!(first_confirmed(|_| true, || Some(reads)), answer, "{reads}");
        }
    }
}
