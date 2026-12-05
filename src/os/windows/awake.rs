//! [`crate::KeepAwake`] on Windows: a power request that the system be kept running.
#![allow(
    unsafe_code,
    reason = "the power request calls are foreign functions, and a handle is a raw pointer"
)]

use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Power::{
    PowerClearRequest, PowerCreateRequest, PowerRequestSystemRequired, PowerSetRequest,
};
use windows_sys::Win32::System::Threading::{
    POWER_REQUEST_CONTEXT_SIMPLE_STRING, REASON_CONTEXT, REASON_CONTEXT_0,
};

/// The version of the reason's layout, `POWER_REQUEST_CONTEXT_VERSION` in winnt.h, which
/// windows-sys has only among the system services.
const POWER_REQUEST_CONTEXT_VERSION: u32 = 0;

/// The request, set while this value lives.
pub(crate) struct Awake {
    request: HANDLE,
}

// SAFETY: the handle belongs to this value alone, and Windows takes it from any thread.
unsafe impl Send for Awake {}
// SAFETY: a shared reference reaches nothing of the request.
unsafe impl Sync for Awake {}

impl Awake {
    pub(crate) fn new(reason: &str) -> io::Result<Self> {
        let mut text: Vec<u16> = reason.encode_utf16().chain([0]).collect();
        if text[..text.len() - 1].contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the reason holds a NUL",
            ));
        }
        let context = REASON_CONTEXT {
            Version: POWER_REQUEST_CONTEXT_VERSION,
            Flags: POWER_REQUEST_CONTEXT_SIMPLE_STRING,
            Reason: REASON_CONTEXT_0 {
                SimpleReasonString: text.as_mut_ptr(),
            },
        };
        // SAFETY: the context and its NUL-terminated text live for the call, which copies them.
        let request = unsafe { PowerCreateRequest(&raw const context) };
        if request.is_null() || request == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let awake = Self { request };
        // SAFETY: sets a request of this process's own, which the drop clears.
        if unsafe { PowerSetRequest(awake.request, PowerRequestSystemRequired) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(awake)
    }

    pub(crate) fn channel(&self) -> Option<i32> {
        None
    }
}

impl Drop for Awake {
    fn drop(&mut self) {
        // SAFETY: clears and closes the request `new` made; a request never set clears in vain.
        unsafe {
            PowerClearRequest(self.request, PowerRequestSystemRequired);
            CloseHandle(self.request);
        }
    }
}
