//! [`StopHandling`]: the signals that end or stop a program, taken so that it puts its terminal
//! back and cleans up before it goes, and passed on to a command it waits for.

use std::io;
#[cfg(unix)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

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
    /// It counts as Ctrl+C: the terminal is put back, it is recorded as
    /// [`StopSignal::Interrupt`], and the program is not stopped. It goes on until it ends by
    /// itself, as after any other signal recorded ([`stop_signal`], [`on_stop_signal`]). The other
    /// programs of its job, which the key stops, such as a command it waits for or the next one of a
    /// pipeline, are continued with it, as far as the program may still signal them once isolated,
    /// and for 150 ms after the key: one that stops itself later stays stopped until the next such
    /// key, but the command of `run_passing_stop_signals` goes on whenever it stops. Where a program
    /// of the same job started this one, as a script or `make` does, the key stopped
    /// that too, and the shell shows the job as stopped: only that command goes on then, and `fg`
    /// continues the rest.
    AsInterrupt,
    /// Left as it was: by default it stops the program with its terminal as it is.
    Unhandled,
    /// As [`Suspend::Request`] while a `HiddenInput`, a `read_hidden_line` or a
    /// `HiddenEcho` has the terminal switched; the rest of the time it does what it did
    /// before this crate took it, by default stop the program at once, which a program that
    /// computes for long between two readings would otherwise do only at its next look. It is
    /// taken before the terminal is switched and given back once the settings are back, so that no
    /// stop leaves the shell without echo, but for one instant on Linux in a program of several
    /// threads: a stop under way on another thread as the reading begins. A request that comes too
    /// late for the reading to see stays: look at [`suspend_requested`] after it too. A
    /// `PrivateScreen` that is up does not count: a stop leaves it, with its text, on the terminal,
    /// so leave the screen before a long computation, or take [`Suspend::Request`].
    RequestWhileHidden,
}

/// How [`StopHandling::install`] takes the signals.
#[derive(Clone, Copy, Debug, Default)]
pub struct StopHandling {
    suspend: Suspend,
    restart_calls: bool,
    unblock: bool,
}

impl StopHandling {
    /// Ctrl+Z as a request, a call that waits cut short by a signal, and signals that the program
    /// was started with blocked left so.
    pub const fn new() -> Self {
        Self {
            suspend: Suspend::Request,
            restart_calls: false,
            unblock: false,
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

    /// Lets the signals reach their handlers where the program that started this one left them
    /// off. On Unix the calling thread's mask, which the threads it starts later take over, no
    /// longer blocks the signals handled, SIGABRT included, and an install where one still reads
    /// back as blocked is an error; a signal that waited is handled at once. On Windows the
    /// process takes Ctrl+C again (`SetConsoleCtrlHandler(NULL, FALSE)`), which one started in a
    /// new process group ignores; its call's answer is all that is confirmed. Call the install on
    /// the main thread before others start.
    pub const fn unblock_signals(mut self) -> Self {
        self.unblock = true;
        self
    }

    /// Installs the handlers. On Unix those of SIGINT, SIGQUIT, SIGTERM and SIGHUP record the first
    /// signal ([`stop_signal`]), put back a terminal that a hidden reading switched, stop a private
    /// screen's writes, pass the signal on to the command being waited for and wake
    /// [`on_stop_signal`]. SIGTSTP follows [`Suspend`]. Only [`Suspend::AsInterrupt`]
    /// treats it as an interrupt. The default, [`Suspend::Request`], sets a flag for the
    /// program to check. SIGABRT, once, puts the terminal back, leaves a private screen, trying
    /// for about a second, as no code of the program runs after it, and hangs the command up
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
    /// takes it: one that ignores Ctrl+C, as a process started in a new process group does, gets
    /// none without [`StopHandling::unblock_signals`], and a console whose input mode lacks
    /// `ENABLE_PROCESSED_INPUT` reads Ctrl+C as a key, as `read_hidden_line`, which takes it as a
    /// cancel, and a `HiddenInput` opened with `CtrlC::Key`, which hands it to its caller as
    /// U+0003, make it while they read. On Unix a signal the calling thread blocks reaches no
    /// handler there without that setting either. Each handler is read
    /// back with its flags, and an error names the first that did not take, after all were tried;
    /// Windows lists no console handlers, so there its call's answer is all that is confirmed. An
    /// install that leaves Ctrl+Z alone ([`Suspend::Unhandled`]) leaves what an earlier one set for
    /// it. A signal ignored at the start is taken too, such as the SIGHUP that `nohup` has a
    /// program ignore: it is then told of the closed terminal, and goes on only if it does so by
    /// itself.
    pub fn install(self) -> io::Result<()> {
        #[cfg(any(unix, windows))]
        return crate::os::handle_stop_signals(self.suspend, self.restart_calls, self.unblock);
        #[cfg(not(any(unix, windows)))]
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// The ending signals received ([`Pending`]) in one word, so that a reader sees them before a
/// change or after, never between.
static PENDING: AtomicU32 = AtomicU32::new(0);
/// Whether Ctrl+Z asked the program to stop and it has not yet.
static SUSPEND: AtomicBool = AtomicBool::new(false);
/// How often Ctrl+Z asked, so that a wait for a key tells a request it ended for from a new one.
#[cfg(unix)]
static SUSPENDS: AtomicUsize = AtomicUsize::new(0);
/// Whether the program says its cleanup is done, for a Windows console that is closing.
static CLEANED: AtomicBool = AtomicBool::new(false);

/// The signals received, each as [`StopSignal::index`], 0 for none: the first two, and the first
/// two of the system, which no cancel forgotten takes away. One that its handler sends on to the
/// command that takes the signals now has [`SENT_ON`] beside the index.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Pending {
    any: [u8; 2],
    system: [u8; 2],
}

/// The mark of a signal that the command of now gets from its handler, so that the command's start,
/// which looks for one that came before, does not send it a second time.
const SENT_ON: u8 = 0x80;

impl Pending {
    const fn of(word: u32) -> Self {
        let [first, second, system, again] = word.to_le_bytes();
        Self {
            any: [first, second],
            system: [system, again],
        }
    }

    const fn word(self) -> u32 {
        let ([first, second], [system, again]) = (self.any, self.system);
        u32::from_le_bytes([first, second, system, again])
    }

    /// With `signal`, which came after them, `sent_on` by its handler or not.
    fn and(mut self, signal: StopSignal, sent_on: bool) -> Self {
        let mark = if sent_on { SENT_ON } else { 0 };
        let keep = |places: &mut [u8; 2]| {
            if let Some(free) = places.iter_mut().find(|place| **place == 0) {
                *free = signal.index() | mark;
            }
        };
        keep(&mut self.any);
        if !signal.is_cancel() {
            keep(&mut self.system);
        }
        self
    }

    /// Without the cancels: the signals of the system alone.
    const fn without_cancels(self) -> Self {
        Self {
            any: self.system,
            ..self
        }
    }

    /// The first signal, or the `second`.
    const fn signal(self, second: bool) -> Option<StopSignal> {
        StopSignal::of_index(self.any[second as usize] & !SENT_ON)
    }

    /// The first signal, where its handler did not send it on.
    #[cfg(any(unix, test))]
    const fn not_sent_on(self) -> Option<StopSignal> {
        StopSignal::of_index(self.any[0])
    }

    /// The same signals, with none sent on.
    #[cfg(any(unix, test))]
    fn for_a_new_command(self) -> Self {
        let unmarked = |places: [u8; 2]| places.map(|place| place & !SENT_ON);
        Self {
            any: unmarked(self.any),
            system: unmarked(self.system),
        }
    }
}

/// Records `signal` after those that came before, and whether its handler has `sent_on` to do: the
/// command that takes the signals now gets it so. Atomics only, for a handler.
pub(crate) fn record(signal: StopSignal, sent_on: bool) {
    PENDING.update(Ordering::SeqCst, Ordering::SeqCst, |word| {
        Pending::of(word).and(signal, sent_on).word()
    });
}

/// Begins the start of a command: no signal recorded by now is on its way to it. Called while no
/// command takes the signals.
#[cfg(unix)]
pub(crate) fn none_sent_on() {
    PENDING.update(Ordering::SeqCst, Ordering::SeqCst, |word| {
        Pending::of(word).for_a_new_command().word()
    });
}

/// What [`stop_signal`] names, where the command that takes the signals now does not get it from
/// its handler: it came before the command took them.
#[cfg(unix)]
pub(crate) fn stop_signal_not_sent_on() -> Option<StopSignal> {
    Pending::of(PENDING.load(Ordering::SeqCst)).not_sent_on()
}

#[cfg(unix)]
pub(crate) fn request_suspend() {
    SUSPENDS.fetch_add(1, Ordering::SeqCst);
    SUSPEND.store(true, Ordering::SeqCst);
}

/// Whether Ctrl+Z asks the program to stop and a request came since `told`, the count of them when
/// a wait last ended for one, which it then becomes: the requests that came since end one wait
/// together, whenever they came, and a program that takes no notice of them reads on.
#[cfg(unix)]
pub(crate) fn untold_suspend(told: &mut Option<usize>) -> bool {
    if !suspend_requested() {
        return false;
    }
    let asked = Some(SUSPENDS.load(Ordering::SeqCst));
    std::mem::replace(told, asked) != asked
}

/// Forgets the requests to stop that came by now, as the program stops for them.
#[cfg(unix)]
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
    Pending::of(PENDING.load(Ordering::SeqCst)).signal(false)
}

/// The signal that came next after [`stop_signal`], also the same one again: for a program whose
/// first Ctrl+C asks it to finish what it is at and whose second ends the wait
/// ([`crate::Worker::call_cancellable_by_repeat`]). A closing terminal may send SIGHUP twice by
/// itself, once from the system and once from the shell. On Unix a command that
/// `run_passing_stop_signals` runs can get the signal of one key twice as well, from the terminal
/// and passed on by the program: there the first Ctrl+C can already count as the repeated one.
/// `None` for none.
pub fn repeated_stop_signal() -> Option<StopSignal> {
    Pending::of(PENDING.load(Ordering::SeqCst)).signal(true)
}

/// Records a Ctrl+C that a reading took as a key (`CtrlC::Key`), as the signal would be.
pub fn record_cancel() {
    record(StopSignal::Interrupt, false);
}

/// Forgets a Ctrl+C or Ctrl+\ that was meant for a step that has ended, such as a command of a
/// menu, and one that repeated it or a signal of the system: it cancels nothing after. The
/// signals of the system stay, those that came while a cancel was recorded too.
pub fn forget_cancel() {
    // The cancels give way to the signals of the system, or to none, in one step.
    PENDING.update(Ordering::SeqCst, Ordering::SeqCst, |word| {
        Pending::of(word).without_cancels().word()
    });
}

/// Whether Ctrl+Z asked the program to stop ([`Suspend::Request`], [`Suspend::RequestWhileHidden`])
/// and it has not stopped since: it puts its terminal back first, then calls [`suspend_now`]. A
/// stop with a command it waits for (`run_passing_stop_signals`) answers the request too.
pub fn suspend_requested() -> bool {
    SUSPEND.load(Ordering::SeqCst)
}

/// Stops the program's whole job, as Ctrl+Z would by default, so that the shell takes the
/// terminal back, and returns once it is continued, SIGTSTP doing again what it did. A program that
/// isolated itself stops alone: Linux from 6.12 ([`crate::Protection::SignalsWithinLayer`]) and
/// macOS's sandbox then keep its signal from the other programs of the job, such as those of a
/// pipeline, which go on; the shell sees the job stopped once they have ended. One stop
/// answers every request that came before it, however many; one that comes once the program goes on
/// is a new one. Calls from other threads, and installs, wait their turn meanwhile, as each sets
/// what SIGTSTP does for the whole process. A program that another thread starts just as the call
/// begins may ignore Ctrl+Z from then on: start programs on the thread that makes the call, or wait
/// for those starts first. Nothing on Windows.
pub fn suspend_now() {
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

    /// The first signal and the next are kept, whichever they are, and a third changes nothing;
    /// without the cancels the signals of the system stay in their order.
    #[test]
    fn the_first_two_signals_are_kept_and_a_cancel_can_go() {
        use StopSignal::{Hangup, Interrupt, Quit, Terminate};
        let after = |signals: &[StopSignal]| {
            (signals.iter()).fold(Pending::default(), |state, &signal| {
                assert_eq!(Pending::of(state.word()), state);
                state.and(signal, false)
            })
        };
        let both = |state: Pending| [state.signal(false), state.signal(true)];
        let cases: [(&[StopSignal], [_; 2], [_; 2]); 8] = [
            (&[], [None, None], [None, None]),
            (&[Interrupt], [Some(Interrupt), None], [None, None]),
            (
                &[Interrupt, Interrupt, Quit],
                [Some(Interrupt), Some(Interrupt)],
                [None, None],
            ),
            (
                &[Interrupt, Terminate],
                [Some(Interrupt), Some(Terminate)],
                [Some(Terminate), None],
            ),
            (
                &[Interrupt, Quit, Terminate, Interrupt, Hangup, Terminate],
                [Some(Interrupt), Some(Quit)],
                [Some(Terminate), Some(Hangup)],
            ),
            (
                &[Terminate, Interrupt],
                [Some(Terminate), Some(Interrupt)],
                [Some(Terminate), None],
            ),
            (
                &[Hangup, Hangup],
                [Some(Hangup), Some(Hangup)],
                [Some(Hangup), Some(Hangup)],
            ),
            (&[Quit], [Some(Quit), None], [None, None]),
        ];
        for (signals, kept, forgotten) in cases {
            let state = after(signals);
            assert_eq!(both(state), kept, "{signals:?}");
            assert_eq!(both(state.without_cancels()), forgotten, "{signals:?}");
        }
        // A signal after a cancel forgotten is the first again.
        let next = after(&[Interrupt, Interrupt])
            .without_cancels()
            .and(Quit, false);
        assert_eq!(both(next), [Some(Quit), None]);
    }

    /// A signal that its handler sent on is told apart until the next command, whichever place it
    /// has, also once a cancel before it was forgotten; the signals recorded are the same.
    #[test]
    fn a_signal_sent_on_is_told_apart_until_the_next_command() {
        use StopSignal::{Interrupt, Terminate};
        let of = |signals: &[(StopSignal, bool)]| {
            (signals.iter()).fold(Pending::default(), |state, &(signal, sent_on)| {
                let state = state.and(signal, sent_on);
                assert_eq!(Pending::of(state.word()), state);
                state
            })
        };
        assert_eq!(of(&[]).not_sent_on(), None);
        for (first, second) in [(false, false), (false, true), (true, false), (true, true)] {
            let state = of(&[(Interrupt, first), (Terminate, second)]);
            assert_eq!(state.signal(false), Some(Interrupt));
            assert_eq!(state.signal(true), Some(Terminate));
            assert_eq!(state.not_sent_on(), (!first).then_some(Interrupt));
            let forgotten = state.without_cancels();
            assert_eq!(forgotten.signal(false), Some(Terminate));
            assert_eq!(forgotten.not_sent_on(), (!second).then_some(Terminate));
            let next = state.for_a_new_command();
            assert_eq!(next, of(&[(Interrupt, false), (Terminate, false)]));
        }
    }
}
