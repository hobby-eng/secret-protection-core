//! The console control handler that stands for the stop signals on Windows. Windows runs it on a
//! thread of its own, so it may run the program's `on_stop_signal` work there too.
#![allow(
    unsafe_code,
    reason = "SetConsoleCtrlHandler and Sleep are foreign functions"
)]

use std::io;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    SetConsoleCtrlHandler,
};
use windows_sys::Win32::System::Threading::Sleep;
use windows_sys::core::BOOL;

use crate::signals::{StopSignal, Suspend};

/// The work of `on_stop_signal`, set once.
static WORK: OnceLock<Box<dyn Fn(StopSignal) + Send + Sync>> = OnceLock::new();
/// How long Windows lets a handler of a closing console run, less a margin, counted from the
/// signal, the program's work included.
const CLOSE_WAIT: Duration = Duration::from_millis(4_500);
/// How long each look for the cleanup sleeps, in milliseconds; a sleep can last a tick of the
/// system's timer longer, which the clock read between them takes into account.
const STEP_MS: u32 = 50;

unsafe extern "system" fn on_event(event: u32) -> BOOL {
    let signal = match event {
        CTRL_C_EVENT | CTRL_BREAK_EVENT => StopSignal::Interrupt,
        CTRL_CLOSE_EVENT => StopSignal::Hangup,
        CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => StopSignal::Terminate,
        _ => return 0,
    };
    stop(signal, signal != StopSignal::Interrupt);
    1
}

/// What a stop signal does, from the console's handler or from the hidden window: records it,
/// puts the terminal back, runs the program's work, and where `ending`, as Windows ends the process
/// once the handler or the window returns, waits for the program's cleanup as long as Windows
/// allows.
pub(super) fn stop(signal: StopSignal, ending: bool) {
    let until = Instant::now() + CLOSE_WAIT;
    crate::signals::record(signal);
    crate::restore_terminal_on_signal();
    if let Some(work) = WORK.get() {
        work(signal);
    }
    if ending {
        wait_for_cleanup(until, crate::signals::cleaned);
    }
}

/// Waits, in sleeps of [`STEP_MS`], until `cleaned` answers true or `until` has passed, by the
/// clock, which a sleep longer than asked does not stretch.
fn wait_for_cleanup(until: Instant, cleaned: impl Fn() -> bool) {
    while !cleaned() && Instant::now() < until {
        // SAFETY: Sleep takes a duration only.
        unsafe { Sleep(STEP_MS) };
    }
}

/// Installs the console handler, and the hidden window that takes the end of the session, each
/// tried whatever became of the other, and where `unblock` asks lets the process take Ctrl+C again,
/// which one started in a new process group ignores; an error names the first that did not take.
/// Ctrl+Z is no signal on Windows, and calls are not cut short.
pub(crate) fn handle_stop_signals(
    _suspend: Suspend,
    _restart_calls: bool,
    unblock: bool,
) -> io::Result<()> {
    // SAFETY: the handler is a function of this crate that lives for the whole run.
    let console = if unsafe { SetConsoleCtrlHandler(Some(on_event), 1) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    };
    // SAFETY: no handler: the call only sets whether the process takes Ctrl+C.
    let taking = if unblock && unsafe { SetConsoleCtrlHandler(None, 0) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    };
    let session = super::session::watch_session_end();
    console.and(taking).and(session)
}

/// The handler runs `work` itself, on the thread Windows gives it, and the hidden window on its
/// own thread.
pub(crate) fn on_stop_signal(work: Box<dyn Fn(StopSignal) + Send + Sync>) -> io::Result<()> {
    WORK.set(work)
        .map_err(|_| io::Error::new(io::ErrorKind::AlreadyExists, "a stop handler runs already"))
}

/// Nothing: the console's events reach every process attached to it.
pub(crate) fn pass_stop_signals_to(_command: Option<u32>) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    /// The wait ends once its time has passed, by the clock, and at once where the cleanup is
    /// done.
    #[test]
    fn the_wait_for_the_cleanup_ends_by_the_clock() {
        let started = Instant::now();
        super::wait_for_cleanup(started + Duration::from_millis(200), || false);
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(200) && waited < Duration::from_secs(2),
            "{waited:?}"
        );
        let started = Instant::now();
        super::wait_for_cleanup(started + Duration::from_secs(10), || true);
        assert!(started.elapsed() < Duration::from_millis(500));
    }
}
