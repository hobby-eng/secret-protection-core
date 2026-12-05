//! [`run_passing_stop_signals`]: a command, such as the program itself in a fresh process for one
//! step of a menu, that the stop signals reach while the program waits for it.

use std::io;
use std::path::PathBuf;
use std::process::{Command, ExitStatus};

use crate::StopSignal;

/// What a shell reports for a process a signal ended: 128 and the signal's number.
const SIGNAL_BASE: i32 = 128;

/// How a command ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommandEnd {
    code: i32,
    signal: Option<i32>,
}

impl CommandEnd {
    /// The exit code, as a shell reports it: 128 and the signal's number for a command a signal
    /// ended without its handler; on Windows the process's own code, an `NTSTATUS` for a crash.
    pub const fn code(self) -> i32 {
        self.code
    }

    /// The Unix signal that ended the command before it could clean up; `None` elsewhere.
    pub const fn signal(self) -> Option<i32> {
        self.signal
    }

    /// Whether the system ended it, so that it cleaned up nothing and its terminal is as it left
    /// it: a signal on Unix, a crash's negative status on Windows.
    pub const fn killed(self) -> bool {
        self.signal.is_some() || (cfg!(windows) && self.code < 0)
    }

    /// The stop signal that ended it outright, as one passed on just after its start, before it
    /// set its handlers, does.
    pub fn stop_signal(self) -> Option<StopSignal> {
        let all = [
            StopSignal::Interrupt,
            StopSignal::Quit,
            StopSignal::Terminate,
            StopSignal::Hangup,
        ];
        let signal = self.signal?;
        all.into_iter()
            .find(|stop| i32::from(stop.exit_status()) - SIGNAL_BASE == signal)
    }
}

/// This program's executable. On Linux the kernel's link to the running one, which starts even
/// once a newer build replaced its file, as when it is rebuilt while a menu is open; elsewhere
/// [`std::env::current_exe`].
pub fn own_program() -> io::Result<PathBuf> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let running = PathBuf::from("/proc/self/exe");
        if running.exists() {
            return Ok(running);
        }
    }
    std::env::current_exe()
}

/// Starts `command` and waits for it, passing the stop signals that [`crate::StopHandling`]
/// takes on to it meanwhile, followed by SIGCONT, so that it cleans up and ends too; a signal
/// that came just before goes to it at once. The command is reaped only after the signals stop
/// going to it, so its number reaches no other process. On Unix a stop of the command, which an
/// isolated command can make only for itself, stops this job too, so that the shell takes the
/// terminal back; the program waits again once continued, its own Ctrl+Z request cleared. On
/// Windows the console's events reach the command by themselves.
pub fn run_passing_stop_signals(command: &mut Command) -> io::Result<CommandEnd> {
    let mut child = command.spawn()?;
    crate::os::pass_stop_signals_to(Some(child.id()));
    #[cfg(unix)]
    let waited = crate::os::wait_unreaped(child.id());
    #[cfg(not(unix))]
    let waited: io::Result<()> = Ok(());
    crate::os::pass_stop_signals_to(None);
    crate::signals::clear_suspend();
    waited?;
    child.wait().map(end_of)
}

#[cfg(unix)]
fn end_of(status: ExitStatus) -> CommandEnd {
    use std::os::unix::process::ExitStatusExt as _;
    match status.signal() {
        Some(signal) => CommandEnd {
            code: SIGNAL_BASE + signal,
            signal: Some(signal),
        },
        None => CommandEnd {
            code: status.code().unwrap_or(0),
            signal: None,
        },
    }
}

#[cfg(not(unix))]
fn end_of(status: ExitStatus) -> CommandEnd {
    CommandEnd {
        code: status.code().unwrap_or(SIGNAL_BASE + 1),
        signal: None,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A command a signal ended outright names it; one that cleaned up and exited names none.
    #[test]
    fn an_end_by_a_signal_names_it() {
        let killed = CommandEnd {
            code: 143,
            signal: Some(libc::SIGTERM),
        };
        assert!(killed.killed());
        assert_eq!(killed.stop_signal(), Some(StopSignal::Terminate));
        let cleaned = CommandEnd {
            code: 130,
            signal: None,
        };
        assert!(!cleaned.killed());
        assert_eq!(cleaned.stop_signal(), None);
    }
}
