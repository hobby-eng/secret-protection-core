//! The console control handler that stands for the stop signals on Windows. Windows runs it on a
//! thread of its own, so it may run the program's `on_stop_signal` work there too.
#![allow(
    unsafe_code,
    reason = "SetConsoleCtrlHandler and Sleep are foreign functions"
)]

use std::io;
use std::sync::OnceLock;

use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    SetConsoleCtrlHandler,
};
use windows_sys::Win32::System::Threading::Sleep;
use windows_sys::core::BOOL;

use crate::signals::{StopSignal, Suspend};

/// The work of `on_stop_signal`, set once.
static WORK: OnceLock<Box<dyn Fn(StopSignal) + Send + Sync>> = OnceLock::new();
/// How long Windows lets a handler of a closing console run, less a margin, in milliseconds.
const CLOSE_WAIT_MS: u32 = 4_500;
const STEP_MS: u32 = 50;

unsafe extern "system" fn on_event(event: u32) -> BOOL {
    let signal = match event {
        CTRL_C_EVENT | CTRL_BREAK_EVENT => StopSignal::Interrupt,
        CTRL_CLOSE_EVENT => StopSignal::Hangup,
        CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => StopSignal::Terminate,
        _ => return 0,
    };
    crate::signals::record(signal);
    crate::restore_terminal_on_signal();
    if let Some(work) = WORK.get() {
        work(signal);
    }
    // Windows ends the process once a closing console's handler returns: it waits for the
    // program's cleanup first, as long as Windows allows.
    if signal != StopSignal::Interrupt {
        let mut waited = 0;
        while !crate::signals::cleaned() && waited < CLOSE_WAIT_MS {
            // SAFETY: Sleep takes a duration only.
            unsafe { Sleep(STEP_MS) };
            waited += STEP_MS;
        }
    }
    1
}

/// Installs the console handler; Ctrl+Z is no signal on Windows, and calls are not cut short.
pub(crate) fn handle_stop_signals(_suspend: Suspend, _restart_calls: bool) -> io::Result<()> {
    // SAFETY: the handler is a function of this crate that lives for the whole run.
    if unsafe { SetConsoleCtrlHandler(Some(on_event), 1) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The handler runs `work` itself, on the thread Windows gives it.
pub(crate) fn on_stop_signal(work: Box<dyn Fn(StopSignal) + Send + Sync>) -> io::Result<()> {
    WORK.set(work)
        .map_err(|_| io::Error::new(io::ErrorKind::AlreadyExists, "a stop handler runs already"))
}

/// Nothing: the console's events reach every process attached to it.
pub(crate) fn pass_stop_signals_to(_command: Option<u32>) -> io::Result<()> {
    Ok(())
}
