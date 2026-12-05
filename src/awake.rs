//! [`KeepAwake`]: the system kept from putting itself to sleep while secrets are in memory.

use std::{fmt, io};

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use crate::os::Awake as Hold;

/// While it lives, the system does not go to sleep after a time without use, so that hibernation
/// writes no secret to disk and no machine is left asleep with one in memory: a block inhibitor of
/// sleep in logind on Linux, a power assertion on macOS, a power request on Windows. The screen
/// still locks. What still puts the system to sleep on each system is in the API description.
pub struct KeepAwake {
    hold: Hold,
}

impl KeepAwake {
    /// Holds the system awake until the drop. `reason`, such as "a seed phrase is shown", is listed
    /// with the hold for anyone to read, so it names no secret. On Linux it runs `systemd-inhibit`:
    /// call it before isolation, which refuses a new program. `Unsupported` on other systems; where
    /// the system gives no hold, the error names the cause.
    pub fn new(reason: &str) -> io::Result<Self> {
        Hold::new(reason).map(|hold| Self { hold })
    }

    /// On Linux the descriptor whose open end keeps the hold, a pipe to the program logind holds
    /// it for, to name among the expected channels of [`crate::OpenChannels::only`]; a write to it
    /// ends the hold. `None` elsewhere.
    pub fn channel(&self) -> Option<i32> {
        self.hold.channel()
    }
}

impl fmt::Debug for KeepAwake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeepAwake")
    }
}

/// No hold where the system has none this crate asks for.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
struct Hold;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
impl Hold {
    fn new(_reason: &str) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn channel(&self) -> Option<i32> {
        None
    }
}
