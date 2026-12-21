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
    refused: bool,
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

    /// Whether the system refused a stop signal or SIGCONT passed on to the command, so that it may
    /// have missed one: on Linux and Android a pidfd or a number the kernel would no longer send
    /// through, on macOS and iOS a `kill` refused; never where the system found the command gone
    /// (`ESRCH`), nor on Windows. A filter or a security module may refuse before the system looks
    /// for the command, also for one that has just ended.
    pub const fn signal_refused(self) -> bool {
        self.refused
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

/// This program's executable. On Linux and Android the kernel's link to the running one, which
/// starts even once a newer build replaced its file, as when it is rebuilt while a menu is open;
/// elsewhere [`std::env::current_exe`].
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

/// Starts `command` and waits for it, passing the stop signals that [`crate::StopHandling`] takes
/// on to it meanwhile, one command at a time (`ResourceBusy` while another runs), followed by
/// SIGCONT, so that it cleans up and ends too. On Unix a stop signal already recorded, which
/// [`crate::stop_signal`] names, goes to it at once, and a signal goes only to the command that
/// runs when its handler runs. The command is reaped only after the signals stop going to it, so
/// its number reaches no other process. On Linux and Android a thread of this process passes them
/// on through a pidfd, which names the process itself, the handler touching no descriptor; where
/// the kernel has no `pidfd_open` (before Linux 5.3), or a filter or a security module refuses it
/// or `pidfd_send_signal`, by the number; any other failure to hold it ends the command, reaped,
/// and is the error, and where the system refuses to end it, as for a command that changed its
/// user, waits for it to end by itself first; a signal the kernel refuses later is not sent another
/// way, and [`CommandEnd::signal_refused`] tells of it. `Unsupported` where SIGCHLD is ignored or
/// `SA_NOCLDWAIT` set, so that the system would reap the command by itself; a thread that reaps
/// any child is the program's to avoid, as wherever the signals go by number it could let that
/// number pass to another process. An abort on the thread starting the command, before the
/// signals go to it, hangs it up by its number while the start holds that number: not during the
/// spawn itself, before it, nor once a failed start has let it go. On Unix a stop of the command,
/// which an isolated command can make only for itself, stops this job too, so that the shell
/// takes the terminal back;
/// once continued the program sends the command SIGCONT, as one in a group of its own needs, and
/// waits again, its own Ctrl+Z request cleared. On Windows the console's events reach the command
/// by themselves as they come, where it shares the program's console, and nothing recorded before
/// is sent again: one started with `CREATE_NEW_CONSOLE` or `DETACHED_PROCESS` gets none of them;
/// one with `CREATE_NEW_PROCESS_GROUP` starts with Ctrl+C ignored, which it may take again
/// (`SetConsoleCtrlHandler(NULL, FALSE)`), and gets Ctrl+Break and the console's closing either
/// way; whether a process ignores Ctrl+C passes on to the processes it starts, so a program that
/// ignores it, as one started in a new process group does until it takes it again, starts its
/// commands ignoring it too.
///
/// A piped standard input is closed at once, so the command finds its input ended. Its output
/// is not drained: give it inherited, null or file output, as a command that fills a pipe never
/// ends.
pub fn run_passing_stop_signals(command: &mut Command) -> io::Result<CommandEnd> {
    // One command at a time takes the signals: a second is refused while the first runs.
    let _waiting = Waiting::take()?;
    // A command the system reaps by itself could pass its number on while the signals go to it.
    #[cfg(unix)]
    crate::os::children_kept()?;
    // An abort from now until the signals go to the command waits for that, to hang it up.
    #[cfg(unix)]
    let starting = crate::os::command_starting();
    let mut child = command.spawn()?;
    // The Unix stop-aware wait precedes Child::wait. No writer is returned to the caller.
    drop(child.stdin.take());
    let passed = crate::os::pass_stop_signals_to(Some(child.id()));
    #[cfg(unix)]
    drop(starting);
    if let Err(error) = passed {
        // No relay can be held for it: the command ends here, reaped, before the error goes back.
        collect_failed(&mut child);
        return Err(error);
    }
    #[cfg(unix)]
    let waited = crate::os::wait_unreaped(child.id());
    let _ = crate::os::pass_stop_signals_to(None);
    #[cfg(unix)]
    let refused = crate::os::passing_refused();
    #[cfg(not(unix))]
    let refused = false;
    crate::signals::clear_suspend();
    #[cfg(unix)]
    if let Err(error) = waited {
        collect_failed(&mut child);
        return Err(error);
    }
    child.wait().map(|status| CommandEnd {
        refused,
        ..end_of(status)
    })
}

/// The relay is disarmed. Only signal a child whose number is still held for us.
/// An error from waitid (even ECHILD from a policy) need not prevent Child::wait. A kill the
/// system refuses, as for a child that changed its user, leaves the wait to the child's own end.
fn collect_failed(child: &mut std::process::Child) {
    if matches!(child.try_wait(), Ok(None)) {
        let _ = child.kill();
    }
    let _ = child.wait();
}

/// The one command the stop signals go to, taken while it runs.
struct Waiting;

static WAITING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

impl Waiting {
    fn take() -> io::Result<Self> {
        if WAITING.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "another command waited for takes the stop signals",
            ));
        }
        Ok(Self)
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        WAITING.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(unix)]
fn end_of(status: ExitStatus) -> CommandEnd {
    use std::os::unix::process::ExitStatusExt as _;
    match status.signal() {
        Some(signal) => CommandEnd {
            code: SIGNAL_BASE + signal,
            signal: Some(signal),
            refused: false,
        },
        None => CommandEnd {
            code: status.code().unwrap_or(0),
            signal: None,
            refused: false,
        },
    }
}

#[cfg(not(unix))]
fn end_of(status: ExitStatus) -> CommandEnd {
    CommandEnd {
        code: status.code().unwrap_or(SIGNAL_BASE + 1),
        signal: None,
        refused: false,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// While one command takes the stop signals, a second is refused rather than share them.
    #[test]
    fn one_command_at_a_time_takes_the_signals() {
        use crate::os::waiting_command;
        let _turn = crate::os::relay_turn();
        let first = std::thread::spawn(|| run_passing_stop_signals(&mut waiting_command(2)));
        std::thread::sleep(std::time::Duration::from_millis(500));
        let second = run_passing_stop_signals(&mut waiting_command(0));
        assert_eq!(
            second.map(|_| ()).map_err(|error| error.kind()),
            Err(io::ErrorKind::ResourceBusy)
        );
        assert!(
            first
                .join()
                .unwrap()
                .is_ok_and(|end| end.code() == 0 && !end.signal_refused())
        );
    }

    /// A command a signal ended outright names it; one that cleaned up and exited names none.
    #[test]
    fn an_end_by_a_signal_names_it() {
        let killed = CommandEnd {
            code: 143,
            signal: Some(libc::SIGTERM),
            refused: false,
        };
        assert!(killed.killed());
        assert_eq!(killed.stop_signal(), Some(StopSignal::Terminate));
        let cleaned = CommandEnd {
            code: 130,
            signal: None,
            refused: false,
        };
        assert!(!cleaned.killed());
        assert_eq!(cleaned.stop_signal(), None);
    }
}
