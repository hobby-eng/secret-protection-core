//! [`StopHandling`]: the signals that end or stop a program, taken so that it puts its terminal
//! back and cleans up before it goes, and passed on to a command it waits for.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};

/// A signal that ends the program, or the Windows console event that stands for one.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StopSignal {
    /// SIGINT, Ctrl+C; on Windows Ctrl+C or Ctrl+Break.
    Interrupt,
    /// SIGQUIT, Ctrl+\.
    Quit,
    /// SIGTERM; on Windows the end of the session or a shutdown, and a request to close the
    /// hidden window [`StopHandling::install`] makes, as `taskkill` without `/F` sends.
    Terminate,
    /// SIGHUP, the terminal gone; on Windows the console window closed.
    Hangup,
}

impl StopSignal {
    /// The exit status a shell gives a program this signal ended: 128 and the signal's number.
    pub const fn exit_status(self) -> u8 {
        match self {
            Self::Interrupt => 130,
            Self::Quit => 131,
            Self::Terminate => 143,
            Self::Hangup => 129,
        }
    }

    /// Whether the person asked, by a key, rather than the system.
    pub const fn is_cancel(self) -> bool {
        matches!(self, Self::Interrupt | Self::Quit)
    }

    pub(crate) const fn index(self) -> u8 {
        match self {
            Self::Interrupt => 1,
            Self::Quit => 2,
            Self::Terminate => 3,
            Self::Hangup => 4,
        }
    }

    pub(crate) const fn of_index(index: u8) -> Option<Self> {
        match index {
            1 => Some(Self::Interrupt),
            2 => Some(Self::Quit),
            3 => Some(Self::Terminate),
            4 => Some(Self::Hangup),
            _ => None,
        }
    }
}

/// What Ctrl+Z, SIGTSTP, does while the handlers are in place. Windows has no such signal.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Suspend {
    /// It asks the program to stop: [`suspend_requested`] turns true, and the program puts its
    /// terminal back, calls [`suspend_now`] and takes the terminal again once continued.
    #[default]
    Request,
    /// It ends the program as Ctrl+C does, recorded as [`StopSignal::Interrupt`].
    AsInterrupt,
    /// Left as it was: by default it stops the program with its terminal as it is.
    Unhandled,
}

/// How [`StopHandling::install`] takes the signals.
#[derive(Clone, Copy, Debug, Default)]
pub struct StopHandling {
    suspend: Suspend,
    restart_calls: bool,
}

impl StopHandling {
    /// Ctrl+Z as a request, and a call that waits cut short by a signal.
    pub const fn new() -> Self {
        Self {
            suspend: Suspend::Request,
            restart_calls: false,
        }
    }

    /// What Ctrl+Z does.
    pub const fn suspend(mut self, suspend: Suspend) -> Self {
        self.suspend = suspend;
        self
    }

    /// A call that waits, such as a read, goes on after a signal (`SA_RESTART`), for a program
    /// that acts on the signal in [`on_stop_signal`] rather than where it waits. Unix only.
    pub const fn restart_calls(mut self) -> Self {
        self.restart_calls = true;
        self
    }

    /// Takes SIGINT, SIGQUIT, SIGTERM and SIGHUP, and SIGTSTP as asked: each records the first
    /// signal ([`stop_signal`]), puts back a terminal that a hidden reading switched, stops a
    /// private screen's writes, passes the signal on to the command being waited for and wakes
    /// [`on_stop_signal`]. SIGABRT, once, puts the terminal back, leaves a private screen, trying
    /// for a second at most, as no code of the program runs after it, and hangs the command up
    /// before the process ends; on Windows an abort runs no handler. On Windows a console control
    /// handler takes Ctrl+C, Ctrl+Break and the console's closing: it records the first, puts the
    /// terminal back, stops a private screen's writes and runs the work of [`on_stop_signal`], the
    /// closing waiting for [`cleanup_done`] up to 4.5 s from the signal; it passes nothing on, as a
    /// command that shares the console gets the console's events by itself. A hidden window, made
    /// once per process on a thread of its own, takes the end of the session (`WM_ENDSESSION`) as
    /// [`StopSignal::Terminate`] in the same way, as a process that loads `user32.dll` gets no
    /// console event for it, and a request to close it (`WM_CLOSE`) too, without the wait; the
    /// console's handler and the window's thread may run the work at once. The install is an error
    /// where the handler or the window could not be made, after both were tried, and the window's
    /// error stands for the rest of the process. Ctrl+C reaches the handler only where the process
    /// takes it: one that ignores Ctrl+C, as a process started in a new process group does until it
    /// calls `SetConsoleCtrlHandler(NULL, FALSE)`, gets none, and a console whose input mode lacks
    /// `ENABLE_PROCESSED_INPUT` reads Ctrl+C as a key, as `read_hidden_line`, which takes it as a
    /// cancel, and a `HiddenInput` opened with `CtrlC::Key`, which hands it to its caller as
    /// U+0003, make it while they read. The install changes neither. On Unix each handler is read
    /// back with its flags, and an error names the first that did not take, after all were tried;
    /// Windows lists no console handlers, so there its call's answer is all that is confirmed. An
    /// install that leaves Ctrl+Z alone ([`Suspend::Unhandled`]) leaves what an earlier one set for
    /// it.
    pub fn install(self) -> io::Result<()> {
        #[cfg(any(unix, windows))]
        return crate::os::handle_stop_signals(self.suspend, self.restart_calls);
        #[cfg(not(any(unix, windows)))]
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// The first ending signal received, as [`StopSignal::index`], in the low byte, and the first
/// signal of the system, which no cancel forgotten takes away, in the high byte; 0 for none. One
/// word, so that a reader sees it before a change or after, never between.
static PENDING: AtomicU16 = AtomicU16::new(0);
/// Whether Ctrl+Z asked the program to stop and it has not yet.
static SUSPEND: AtomicBool = AtomicBool::new(false);
/// Whether the program says its cleanup is done, for a Windows console that is closing.
static CLEANED: AtomicBool = AtomicBool::new(false);

/// Records `signal` unless one came before, and a signal of the system apart too, unless one of
/// those came before: atomics only, for a handler.
pub(crate) fn record(signal: StopSignal) {
    let index = u16::from(signal.index());
    let system = !signal.is_cancel();
    let _ = PENDING.try_update(Ordering::SeqCst, Ordering::SeqCst, |state| {
        let mut next = state;
        if next & 0xff == 0 {
            next |= index;
        }
        if system && next >> 8 == 0 {
            next |= index << 8;
        }
        (next != state).then_some(next)
    });
}

#[cfg(unix)]
pub(crate) fn request_suspend() {
    SUSPEND.store(true, Ordering::SeqCst);
}

/// Forgets a Ctrl+Z that a command waited for took for itself.
#[cfg(any(unix, windows))]
pub(crate) fn clear_suspend() {
    SUSPEND.store(false, Ordering::SeqCst);
}

#[cfg(windows)]
pub(crate) fn cleaned() -> bool {
    CLEANED.load(Ordering::SeqCst)
}

/// The first ending signal received since the handlers were installed; after a cancel forgotten,
/// the first signal of the system, also one that came after the cancel. `None` for none.
pub fn stop_signal() -> Option<StopSignal> {
    StopSignal::of_index(PENDING.load(Ordering::SeqCst).to_le_bytes()[0])
}

/// Records a Ctrl+C that a reading took as a key (`CtrlC::Key`), as the signal would be.
pub fn record_cancel() {
    record(StopSignal::Interrupt);
}

/// Forgets a Ctrl+C or Ctrl+\ that was meant for a step that has ended, such as a command of a
/// menu: it cancels nothing after. A signal of the system stays, one that came while the cancel
/// was recorded too.
pub fn forget_cancel() {
    let _ = PENDING.try_update(Ordering::SeqCst, Ordering::SeqCst, |state| {
        let [pending, system] = state.to_le_bytes();
        // The cancel gives way to the first signal of the system, or to none, in one step.
        StopSignal::of_index(pending)
            .is_some_and(StopSignal::is_cancel)
            .then(|| u16::from_le_bytes([system, system]))
    });
}

/// Whether Ctrl+Z asked the program to stop ([`Suspend::Request`]): it puts its terminal back
/// first, then calls [`suspend_now`].
pub fn suspend_requested() -> bool {
    SUSPEND.load(Ordering::SeqCst)
}

/// Stops the program's whole job, as Ctrl+Z would by default, so that the shell takes the
/// terminal back, and returns once it is continued, the handler in place again; the request is
/// cleared. Calls from other threads, and installs, wait their turn meanwhile, as each sets
/// what SIGTSTP does for the whole process. Nothing on Windows.
pub fn suspend_now() {
    SUSPEND.store(false, Ordering::SeqCst);
    #[cfg(unix)]
    crate::os::stop_job();
}

/// Runs `work` on a thread of its own with each stop signal that comes, also while the program
/// is deep in a computation: the handler only wakes the thread, which may do what a handler may
/// not, such as take locks, write and end the program. On Linux and Android the handler counts the
/// signal and wakes the thread through a futex, touching no descriptor, as a thread of a table of
/// descriptors of its own could take it: the work runs once for each signal, those that came
/// together by kind. On macOS and iOS the wake goes through a pipe: one that finds it full, behind
/// thousands of signals not yet taken, is dropped, and the work runs fewer times than signals
/// came; [`stop_signal`] still names the first. No program started later inherits the pipe, which
/// macOS marks so a moment after making it: a program that starts programs from other threads
/// calls this before them. On Windows the console's own handler thread runs it, or the hidden
/// window's thread for the end of the session and a request to close the window. Once per
/// process; a second call is `AlreadyExists`.
pub fn on_stop_signal(work: impl Fn(StopSignal) + Send + Sync + 'static) -> io::Result<()> {
    #[cfg(any(unix, windows))]
    return crate::os::on_stop_signal(Box::new(work));
    #[cfg(not(any(unix, windows)))]
    {
        let _ = work;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Says the program's cleanup after a stop signal is done, so that on Windows the handler of a
/// console that is closing, or the hidden window at the end of the session, lets the process end
/// at once. It holds for the rest of the process: a later end waits for no cleanup. Nothing
/// elsewhere.
pub fn cleanup_done() {
    CLEANED.store(true, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each signal has the status a shell gives it and comes back from its index.
    #[test]
    fn each_signal_has_its_shell_status() {
        let all = [
            StopSignal::Interrupt,
            StopSignal::Quit,
            StopSignal::Terminate,
            StopSignal::Hangup,
        ];
        assert_eq!(all.map(StopSignal::exit_status), [130, 131, 143, 129]);
        assert_eq!(all.map(StopSignal::is_cancel), [true, true, false, false]);
        for signal in all {
            assert_eq!(StopSignal::of_index(signal.index()), Some(signal));
        }
        assert_eq!(StopSignal::of_index(0), None);
    }
}
