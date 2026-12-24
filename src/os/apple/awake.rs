//! [`crate::KeepAwake`] on macOS: a power assertion that the system not sleep when idle. IOKit and
//! CoreFoundation are loaded at the first hold, not linked: a framework linked in would run at
//! every start of every program of this crate, and CoreFoundation sets a variable of its own in the
//! environment, which a worker would then find.

use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::OnceLock;
use std::{io, ptr};

/// A Core Foundation string.
type StringRef = *const c_void;

/// `kCFStringEncodingUTF8`.
pub(super) const UTF8: u32 = 0x0800_0100;
/// `kIOPMAssertionLevelOn`.
const LEVEL_ON: u32 = 255;

/// `CFStringCreateWithCString`, `CFRelease`, `IOPMAssertionCreateWithName` and
/// `IOPMAssertionRelease`, as their headers declare them.
type CreateString = unsafe extern "C" fn(*const c_void, *const c_char, u32) -> StringRef;
type Release = unsafe extern "C" fn(*const c_void);
type CreateAssertion = unsafe extern "C" fn(StringRef, u32, StringRef, *mut u32) -> i32;
type ReleaseAssertion = unsafe extern "C" fn(u32) -> i32;

/// The calls a hold makes, from the two frameworks.
struct Calls {
    create_string: CreateString,
    release: Release,
    create_assertion: CreateAssertion,
    release_assertion: ReleaseAssertion,
}

/// The calls, loaded once; `None` where a framework or a call is missing.
fn calls() -> Option<&'static Calls> {
    static CALLS: OnceLock<Option<Calls>> = OnceLock::new();
    CALLS
        .get_or_init(|| {
            let (foundation, iokit) = (foundation()?, iokit()?);
            // SAFETY: each name is the C function of that framework with this signature, which
            // the framework's headers declare; the frameworks stay loaded for the process's life.
            unsafe {
                Some(Calls {
                    create_string: std::mem::transmute::<*mut c_void, CreateString>(find(
                        foundation,
                        c"CFStringCreateWithCString",
                    )?),
                    release: std::mem::transmute::<*mut c_void, Release>(find(
                        foundation,
                        c"CFRelease",
                    )?),
                    create_assertion: std::mem::transmute::<*mut c_void, CreateAssertion>(find(
                        iokit,
                        c"IOPMAssertionCreateWithName",
                    )?),
                    release_assertion: std::mem::transmute::<*mut c_void, ReleaseAssertion>(find(
                        iokit,
                        c"IOPMAssertionRelease",
                    )?),
                })
            }
        })
        .as_ref()
}

/// CoreFoundation, loaded where it is not yet.
pub(super) fn foundation() -> Option<*mut c_void> {
    open(c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
}

/// IOKit, loaded where it is not yet.
pub(super) fn iokit() -> Option<*mut c_void> {
    open(c"/System/Library/Frameworks/IOKit.framework/IOKit")
}

/// A framework of the system, by its full path, which is never unloaded.
fn open(path: &CStr) -> Option<*mut c_void> {
    // SAFETY: dlopen takes a NUL-terminated path, which lives for the call.
    let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
    (!handle.is_null()).then_some(handle)
}

/// The address of `name` in the framework `handle`.
pub(super) fn find(handle: *mut c_void, name: &CStr) -> Option<*mut c_void> {
    // SAFETY: the handle is a framework dlopen gave, and the name is NUL-terminated.
    let address = unsafe { libc::dlsym(handle, name.as_ptr()) };
    (!address.is_null()).then_some(address)
}

/// The assertion, held while this value lives.
pub(crate) struct Awake {
    id: u32,
}

impl Awake {
    pub(crate) fn new(reason: &str) -> io::Result<Self> {
        let calls = calls().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "IOKit's power assertions could not be loaded",
            )
        })?;
        // `kIOPMAssertionTypePreventUserIdleSystemSleep`: no sleep after idleness; the lid, the
        // Apple menu and a low battery still put the system to sleep.
        let kind = Text::new(calls, "PreventUserIdleSystemSleep")?;
        let name = Text::new(calls, reason)?;
        let mut id = 0;
        // SAFETY: both strings live for the call, which writes the assertion's number into `id`.
        let made = unsafe { (calls.create_assertion)(kind.text, LEVEL_ON, name.text, &raw mut id) };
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
        // A hold exists only where the calls were loaded.
        if let Some(calls) = calls() {
            // SAFETY: releases the assertion `new` made, once.
            unsafe { (calls.release_assertion)(self.id) };
        }
    }
}

/// A Core Foundation string of this value's own, released on drop.
struct Text {
    text: StringRef,
    release: Release,
}

impl Text {
    fn new(calls: &Calls, text: &str) -> io::Result<Self> {
        let text = CString::new(text)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "the reason holds a NUL"))?;
        // SAFETY: reads the NUL-terminated text, which lives for the call, into a new string.
        let made = unsafe { (calls.create_string)(ptr::null(), text.as_ptr(), UTF8) };
        if made.is_null() {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        Ok(Self {
            text: made,
            release: calls.release,
        })
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        // SAFETY: releases the string `new` made, once.
        unsafe { (self.release)(self.text) };
    }
}

#[cfg(test)]
mod tests {
    /// The hold is listed among the system's power assertions while it lives, under its reason,
    /// and gone after it. The number of this process, in brackets, tells it from another run's.
    #[test]
    #[expect(clippy::print_stderr, reason = "a case that cannot run says so")]
    fn the_hold_is_listed_while_it_lives() {
        let reason = format!("secret-protection-core test hold ({})", std::process::id());
        let listed = || {
            let output = std::process::Command::new("/usr/bin/pmset")
                .args(["-g", "assertions"])
                .output();
            output.map(|output| {
                // A listing that failed says nothing about the hold.
                assert!(output.status.success(), "{output:?}");
                String::from_utf8_lossy(&output.stdout).contains(&reason)
            })
        };
        let Ok(before) = listed() else {
            eprintln!("not checked here: the hold in the power assertions: pmset could not be run");
            return;
        };
        assert!(!before);
        let hold = crate::KeepAwake::new(&reason).unwrap();
        assert!(listed().unwrap());
        drop(hold);
        assert!(!listed().unwrap());
    }
}
