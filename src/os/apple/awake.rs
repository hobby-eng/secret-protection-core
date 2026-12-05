//! [`crate::KeepAwake`] on macOS: a power assertion that the system not sleep when idle.

use std::ffi::{CString, c_char, c_void};
use std::{io, ptr};

/// A Core Foundation string.
type StringRef = *const c_void;

/// `kCFStringEncodingUTF8`.
const UTF8: u32 = 0x0800_0100;
/// `kIOPMAssertionLevelOn`.
const LEVEL_ON: u32 = 255;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringCreateWithCString(
        allocator: *const c_void,
        text: *const c_char,
        encoding: u32,
    ) -> StringRef;
    fn CFRelease(object: *const c_void);
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOPMAssertionCreateWithName(
        kind: StringRef,
        level: u32,
        name: StringRef,
        id: *mut u32,
    ) -> i32;
    fn IOPMAssertionRelease(id: u32) -> i32;
}

/// The assertion, held while this value lives.
pub(crate) struct Awake {
    id: u32,
}

impl Awake {
    pub(crate) fn new(reason: &str) -> io::Result<Self> {
        // `kIOPMAssertionTypePreventUserIdleSystemSleep`: no sleep after idleness; the lid, the
        // Apple menu and a low battery still put the system to sleep.
        let kind = Text::new("PreventUserIdleSystemSleep")?;
        let name = Text::new(reason)?;
        let mut id = 0;
        // SAFETY: both strings live for the call, which writes the assertion's number into `id`.
        let made = unsafe { IOPMAssertionCreateWithName(kind.0, LEVEL_ON, name.0, &raw mut id) };
        if made != 0 {
            return Err(io::Error::other(format!(
                "macOS made no power assertion (IOReturn {made:#x})"
            )));
        }
        Ok(Self { id })
    }

    pub(crate) fn channel(&self) -> Option<i32> {
        None
    }
}

impl Drop for Awake {
    fn drop(&mut self) {
        // SAFETY: releases the assertion `new` made, once.
        unsafe { IOPMAssertionRelease(self.id) };
    }
}

/// A Core Foundation string of this value's own, released on drop.
struct Text(StringRef);

impl Text {
    fn new(text: &str) -> io::Result<Self> {
        let text = CString::new(text)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "the reason holds a NUL"))?;
        // SAFETY: reads the NUL-terminated text, which lives for the call, into a new string.
        let made = unsafe { CFStringCreateWithCString(ptr::null(), text.as_ptr(), UTF8) };
        if made.is_null() {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        Ok(Self(made))
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        // SAFETY: releases the string `new` made, once.
        unsafe { CFRelease(self.0) };
    }
}
