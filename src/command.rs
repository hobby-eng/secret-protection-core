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
    /// The command's exit code. For a Unix signal this is 128 plus the signal number.
    /// Windows can report a negative code for a crash or a deliberate exit.
    pub const fn code(self) -> i32 {
        self.code
    }

    /// The Unix signal that ended the command, or `None` if none did or on Windows.
    pub const fn signal(self) -> Option<i32> {
        self.signal
    }

    /// True for a terminating signal on Unix or a negative exit code on Windows. A program
    /// can choose a negative code. The status alone cannot tell whether cleanup ran, and the
    /// terminal may be as the command left it.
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

/// This program's executable. On Linux and Android the kernel's link to the running one,
/// `/proc/self/exe`, which starts even once a newer build replaced its file, as when it is rebuilt
/// while a menu is open; where that link cannot be reached, and on other systems,
/// [`std::env::current_exe`], whose file may have been replaced.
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
/// SIGCONT, so that it cleans up and ends too. On Unix a key such as Ctrl+C can so reach the
/// command twice, as the terminal sends its signal to every program in front, the command among
/// them ([`crate::repeated_stop_signal`]). On Unix the first stop signal recorded by then,
/// which [`crate::stop_signal`] names, goes to it once, also where it came just as the command
/// started, but not a second one recorded before the signals go to the command; and a signal goes
/// only to the command that runs when its handler runs. The command is reaped only after the
/// signals stop going to it, so its number reaches no other process. On Linux and Android a thread
/// of this process passes them on through a pidfd, which names the process itself, the handler
/// touching no descriptor; where the kernel has no `pidfd_open` (before Linux 5.3), or a filter or
/// a security module refuses it or `pidfd_send_signal`, by the number; any other failure to hold it
/// ends the command, reaped, and is the error, and where the system refuses to end it, as for a
/// command that changed its user, waits for it to end by itself first; a signal the kernel refuses
/// later is not sent another way, and [`CommandEnd::signal_refused`] tells of it. `Unsupported`
/// where SIGCHLD is ignored or `SA_NOCLDWAIT` set, so that the system would reap the command by
/// itself; a thread that reaps any child is the program's to avoid, as wherever the signals go by
/// number it could let that number pass to another process. An abort on the thread starting the
/// command, before the signals go to it, hangs it up by its number while the start holds that
/// number: not during the spawn itself, before it, nor once a failed start has let it go. On Unix a
/// stop of the command, which an isolated command can make only for itself, stops this job too, so
/// that the shell takes the terminal back; once continued the program sends the command SIGCONT, as
/// one in a group of its own needs, and waits again. That stop answers every Ctrl+Z request the
/// program had by then, as [`crate::suspend_now`] would; one that comes after it stays, and so does
/// every request where the command does not stop: look at [`crate::suspend_requested`] after the
/// call. After a Ctrl+Z that counts as Ctrl+C ([`crate::Suspend::AsInterrupt`]) no stop of the
/// command stops this job: the command is continued instead; in that mode a stop counts as the
/// command's own only once no such key came for a second. On Windows the console's events reach
/// the command by themselves as they come, where it shares the program's console, and nothing
/// recorded before is sent again: one started with `CREATE_NEW_CONSOLE` or `DETACHED_PROCESS` gets
/// none of them; one with
/// `CREATE_NEW_PROCESS_GROUP` starts with Ctrl+C ignored, which it may take again
/// (`SetConsoleCtrlHandler(NULL, FALSE)`), and gets Ctrl+Break and the console's closing either
/// way; whether a process ignores Ctrl+C passes on to the processes it starts, so a program that
/// ignores it, as one started in a new process group does until it takes it again, starts its
/// commands ignoring it too.
///
/// A piped standard input is closed at once, so the command finds its input ended. Its output
/// is not drained: give it inherited, null or file output, as a command that fills a pipe never
/// ends.
///
/// On Unix a Ctrl+Z in the instant in which the system starts the command, before the command's own
/// program runs, can stop the start, as it can that of any [`Command::spawn`]: the call then waits
/// until the new process gets SIGCONT, as from `kill -CONT` in another terminal, and with
/// [`crate::StopHandling`] installed no key ends that wait.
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
    #[cfg(not(all(test, unix)))]
    let passed = crate::os::pass_stop_signals_to(Some(child.id()));
    // A test's relay that fails before it is armed.
    #[cfg(all(test, unix))]
    let passed = tests::relay_refused()
        .map_or_else(|| crate::os::pass_stop_signals_to(Some(child.id())), Err);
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
    #[cfg(not(all(test, unix)))]
    let kill = std::process::Child::kill;
    // A test's kill that the system refuses.
    #[cfg(all(test, unix))]
    let kill = tests::kill_as_tested;
    if matches!(child.try_wait(), Ok(None)) {
        let _ = kill(child);
    }
    let _waited = child.wait();
    #[cfg(all(test, unix))]
    tests::collected(&_waited);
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

    /// What a relay a test refuses says, which the start must give back as it is.
    #[cfg(unix)]
    const RELAY_REFUSED: &str = "no relay for this test";

    /// The writing end of the pipe that is the command's standard input, while it is open: the
    /// command ends by itself, with 7, once it is closed.
    #[cfg(unix)]
    type Gate = std::sync::Arc<std::sync::Mutex<Option<std::io::PipeWriter>>>;

    #[cfg(unix)]
    thread_local! {
        /// The gate, while a test refuses the relay and the kill on this thread.
        static GATE: std::cell::RefCell<Option<Gate>> = const { std::cell::RefCell::new(None) };
        /// How many kills were refused.
        static KILLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        /// The exit code the cleanup's wait collected, once it collected one.
        static COLLECTED: std::cell::Cell<Option<Option<i32>>> =
            const { std::cell::Cell::new(None) };
    }

    /// The relay's error where a test refuses it, before any relay is armed.
    #[cfg(unix)]
    pub(super) fn relay_refused() -> Option<io::Error> {
        GATE.with_borrow(Option::is_some)
            .then(|| io::Error::other(RELAY_REFUSED))
    }

    /// The system's kill, or where a test refuses it, a refusal, as for a command that changed
    /// its user, which lets the command end by itself: its standard input closes.
    #[cfg(unix)]
    pub(super) fn kill_as_tested(child: &mut std::process::Child) -> io::Result<()> {
        let Some(gate) = GATE.with_borrow(Clone::clone) else {
            return child.kill();
        };
        KILLS.set(KILLS.get() + 1);
        open_gate(&gate);
        Err(io::ErrorKind::PermissionDenied.into())
    }

    /// Records what the cleanup's wait collected, while a test refuses the kill.
    #[cfg(unix)]
    pub(super) fn collected(waited: &io::Result<std::process::ExitStatus>) {
        if GATE.with_borrow(Option::is_some) {
            COLLECTED.set(Some(waited.as_ref().ok().and_then(|status| status.code())));
        }
    }

    /// Closes the command's standard input; whether it was still open.
    #[cfg(unix)]
    fn open_gate(gate: &Gate) -> bool {
        let writer = gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        writer.is_some()
    }

    /// The stand-ins of one test on this thread, put back however it ends, and the guard that
    /// closes the command's input, should the command never end otherwise.
    #[cfg(unix)]
    struct StandIns {
        stop: Option<std::sync::mpsc::Sender<()>>,
        guard: Option<std::thread::JoinHandle<bool>>,
    }

    #[cfg(unix)]
    impl StandIns {
        fn set(writer: std::io::PipeWriter) -> Self {
            let gate: Gate = std::sync::Arc::new(std::sync::Mutex::new(Some(writer)));
            GATE.set(Some(std::sync::Arc::clone(&gate)));
            KILLS.set(0);
            COLLECTED.set(None);
            let (stop, stopped) = std::sync::mpsc::channel::<()>();
            let guard = std::thread::spawn(move || {
                let late = stopped.recv_timeout(crate::patience::COMING)
                    == Err(std::sync::mpsc::RecvTimeoutError::Timeout);
                late && open_gate(&gate)
            });
            Self {
                stop: Some(stop),
                guard: Some(guard),
            }
        }

        /// Stops the guard: whether it had to close the command's input.
        fn guard_opened(&mut self) -> bool {
            drop(self.stop.take());
            self.guard
                .take()
                .is_some_and(|guard| guard.join().unwrap_or(true))
        }
    }

    #[cfg(unix)]
    impl Drop for StandIns {
        fn drop(&mut self) {
            let _ = self.guard_opened();
            GATE.set(None);
        }
    }

    /// A start whose relay fails, for a command the system refuses to end: the cleanup tries one
    /// kill while the command runs, waits for it to end by itself and collects it, and the start
    /// gives back the relay's own error; the next command takes the signals.
    #[cfg(unix)]
    #[test]
    fn a_failed_relay_waits_for_a_command_it_may_not_end() {
        let _turn = crate::os::relay_turn();
        let (input, writer) = std::io::pipe().unwrap();
        let mut stand_ins = StandIns::set(writer);
        let mut command = crate::os::waiting_command(0);
        command.env(crate::os::WAIT_GATE, "1").stdin(input);
        let started = std::time::Instant::now();
        let ended = run_passing_stop_signals(&mut command)
            .map(|_| ())
            .map_err(|error| error.to_string());
        let took = started.elapsed();
        let late = stand_ins.guard_opened();
        let (kills, collected) = (KILLS.get(), COLLECTED.get());
        drop(stand_ins);
        assert!(!late, "the command did not end as its input closed");
        assert_eq!(ended, Err(RELAY_REFUSED.to_owned()));
        assert_eq!(kills, 1);
        assert_eq!(collected, Some(Some(7)));
        assert!(took < crate::patience::COMING, "{took:?}");
        let next = run_passing_stop_signals(&mut crate::os::waiting_command(0));
        assert!(next.is_ok_and(|end| end.code() == 0));
    }

    /// While one command takes the stop signals, a second is refused rather than share them. The
    /// first runs until its input ends, which is after the second was refused, and the second
    /// starts only once the first has taken the signals.
    #[test]
    fn one_command_at_a_time_takes_the_signals() {
        use crate::os::waiting_command;
        let _turn = crate::os::relay_turn();
        let (input, writer) = std::io::pipe().unwrap();
        let first = std::thread::spawn(move || {
            let mut command = waiting_command(0);
            command.env(crate::os::WAIT_GATE, "1").stdin(input);
            run_passing_stop_signals(&mut command)
        });
        let since = std::time::Instant::now();
        while !WAITING.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(!first.is_finished(), "the first command took no signals");
            assert!(since.elapsed() < crate::patience::COMING);
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let second = run_passing_stop_signals(&mut waiting_command(0));
        drop(writer);
        assert_eq!(
            second.map(|_| ()).map_err(|error| error.kind()),
            Err(io::ErrorKind::ResourceBusy)
        );
        assert!(
            first
                .join()
                .unwrap()
                .is_ok_and(|end| end.code() == 7 && !end.signal_refused())
        );
        let next = run_passing_stop_signals(&mut waiting_command(0));
        assert!(next.is_ok_and(|end| end.code() == 0), "the turn is free");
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
