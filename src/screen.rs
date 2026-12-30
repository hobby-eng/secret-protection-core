//! [`PrivateScreen`]: the terminal's alternate screen for showing a secret, cleared when it is
//! left, and [`restore_terminal_on_signal`], which a signal handler calls to put the keyboard back
//! and stop the screen's writes, leaving the clearing to the program's ordinary code.

use std::io;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

/// Switches to the alternate screen, clears it and moves to its top left.
const ENTER: &[u8] = b"\x1b[?1049h\x1b[2J\x1b[H";
/// Clears the screen and moves to its top left.
const CLEAR: &[u8] = b"\x1b[2J\x1b[H";
/// Clears the alternate screen, then returns to the main one; the clear comes first, so that what
/// was shown also goes where a terminal has no alternate screen, such as GNU screen without
/// `altscreen on`.
const LEAVE: &[u8] = b"\x1b[2J\x1b[H\x1b[?1049l";

/// The session up now and how far it went, in one word, so that a handler moves on only the
/// session it looked at: the phase in the low bits, the session number above it. Zero means idle.
static STATE: AtomicUsize = AtomicUsize::new(0);
const PHASE_BITS: u32 = 3;
const PHASE: usize = (1 << PHASE_BITS) - 1;
/// Reserved, with no output open yet.
const ENTERING: usize = 0;
/// Takes writes.
const UP: usize = 1;
/// A signal handler stopped its writes; its clearing has still to go out.
const STOPPED: usize = 2;
/// Its clearing went out whole, or nothing had that it would take back; the console's mode has still
/// to come back.
const CLEARED: usize = 3;
/// Interrupted before opening the output. There is nothing to clear.
const CANCELLED: usize = 4;

/// The numbers sessions get, each its own.
static NEXT: AtomicUsize = AtomicUsize::new(1);

/// The turn of leaving: an ordinary leave and the panic hook's take turns, so that the second
/// finds the clearing out and writes none.
static LEAVING: Mutex<()> = Mutex::new(());

/// The last session whose clearing went out whole, for the handler of SIGABRT, which may come
/// between the clearing and the session's end.
static LEFT: AtomicUsize = AtomicUsize::new(0);

/// Set in [`STATE`] once the panic hook of a build that aborts, or the handler of SIGABRT, begins,
/// and never cleared: in the word every entry and every write looks at, so that from then on no
/// session goes up, no write is taken but a clearing, and no screen is entered until the process
/// ends.
const SEALED: usize = 1 << (usize::BITS - 1);

/// The process that entered the private screen: a child of `fork` shares the terminal and copies
/// [`STATE`], and must not leave its parent's screen.
static ENTERED_BY: AtomicU32 = AtomicU32::new(0);

/// The word [`STATE`] holds for the session `id` in `phase`.
const fn state(id: usize, phase: usize) -> usize {
    id << PHASE_BITS | phase
}

/// The phase of the session `id` in the word `now`, where it is up and this process entered it,
/// sealed or not.
fn phase_in(now: usize, id: usize) -> Option<usize> {
    let session = now & !SEALED;
    (session != 0
        && session & !PHASE == state(id, 0)
        && ENTERED_BY.load(Ordering::SeqCst) == std::process::id())
    .then_some(session & PHASE)
}

/// The phase of the session `id`, as [`phase_in`] reads it now.
fn phase_of(id: usize) -> Option<usize> {
    phase_in(STATE.load(Ordering::SeqCst), id)
}

/// Whether the session `id` takes writes: up, this process's, no handler stopped it and
/// nothing sealed it; else why it does not.
fn takes_writes(id: usize) -> io::Result<()> {
    let now = STATE.load(Ordering::SeqCst);
    match phase_in(now, id).filter(|_| now & SEALED == 0) {
        Some(UP) => Ok(()),
        // By a handler: a leave, which stops them too, has the screen to itself.
        Some(STOPPED) => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "a signal handler asked for the terminal back: the private screen takes no more",
        )),
        _ => Err(left()),
    }
}

/// The refusal of a write to a session that is no more.
fn left() -> io::Error {
    io::Error::other("the private screen was left")
}

/// Whether the screen is sealed as the process ends, after which no hidden reading opens either.
pub(crate) fn sealed() -> bool {
    STATE.load(Ordering::SeqCst) & SEALED != 0
}

/// The refusal of whatever would switch the terminal once the screen is sealed.
pub(crate) fn ending() -> io::Error {
    io::Error::other("the process is ending: the terminal stays as it is")
}

/// Moves the session `id` from `from`, any phase where `None`, on to `phase`, where it is still
/// that session; the seal stays.
fn move_from(id: usize, from: Option<usize>, phase: usize) {
    let _ = STATE.try_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
        let session = now & !SEALED;
        (session & !PHASE == state(id, 0) && from.is_none_or(|from| session & PHASE == from))
            .then_some(now & SEALED | state(id, phase))
    });
}

/// Moves the session `id` on to `phase`, where it is still that session.
fn move_on(id: usize, phase: usize) {
    move_from(id, None, phase);
}

/// Ends the session `id`, where it is still that session; the seal stays.
fn end(id: usize) {
    let _ = STATE.try_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
        (now & !SEALED & !PHASE == state(id, 0)).then_some(now & SEALED)
    });
}

/// The alternate screen of standard error's terminal, as `less` shows a file, which leaving clears
/// first. It asks the terminal for that screen and cannot tell whether it has one: GNU Screen
/// without `altscreen on`, or a serial console, shows what is drawn on its main screen and keeps
/// it in scrollback. Nor can it tell that another program took the terminal back to its main
/// screen: a worker's writes go through [`crate::TerminalFilter::without_private_screen`] while
/// this one is up. Each session writes to the terminal it was entered on, and only while it is up.
pub struct PrivateScreen {
    id: usize,
    left: bool,
}

impl PrivateScreen {
    /// Opens standard error's terminal again, without waiting, for the screens entered later, as
    /// after isolation, which refuses the open; Unix only, `None` elsewhere. Call it before
    /// isolation and name the descriptor among the program's open channels; a screen that is up has
    /// one more, [`PrivateScreen::channel`]. Refused where standard error is no terminal, or one
    /// that opens neither by a name of its own nor, as the controlling terminal, through
    /// `/dev/tty`. Only the thread that prepared it uses it: a second call there returns it,
    /// elsewhere it is refused.
    pub fn prepare() -> io::Result<Option<i32>> {
        crate::os::screen_prepare()
    }

    /// The number under which [`crate::open_channels`] lists what this screen writes through, for a
    /// program that checks its channels while the screen is up ([`crate::OpenChannels::only`], on
    /// Windows [`crate::OpenChannels::only_since`]): a
    /// descriptor, or on Windows a handle, of the screen's own, beside the one
    /// [`PrivateScreen::prepare`] opened. It stays the same through isolation. `None` once the
    /// screen is no longer up.
    pub fn channel(&self) -> Option<i32> {
        crate::os::screen_channel(self.id)
    }

    /// Enters the private screen. Refuses where standard error is no terminal, on Unix where
    /// `TERM` is `dumb` or where the terminal is neither prepared nor can be opened again, as after
    /// isolation without [`PrivateScreen::prepare`], on Windows where the console does not read
    /// back as carrying out control sequences, and while one is up already. `Interrupted` where a
    /// signal handler asked for the terminal back before anything showed. In a build that aborts
    /// on a panic, the first call installs a panic hook that leaves the screen: set the program's
    /// own hook before it, as one set later replaces it.
    pub fn enter() -> io::Result<Self> {
        restore_on_abort();
        #[cfg(unix)]
        if std::env::var_os("TERM").is_some_and(|term| term == "dumb") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the terminal is dumb: it has no alternate screen to switch to",
            ));
        }
        // Never 0, below the seal once shifted, and never again: refused once they run out, as
        // a 32-bit system's do after about 2^28 screens.
        let Ok(id) = NEXT.try_update(Ordering::SeqCst, Ordering::SeqCst, |next| {
            (next < SEALED >> PHASE_BITS).then_some(next + 1)
        }) else {
            return Err(io::Error::other(
                "no private screen numbers are left in this process",
            ));
        };
        match STATE.compare_exchange(0, state(id, ENTERING), Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => {}
            Err(now) if now & SEALED != 0 => return Err(ending()),
            Err(_) => return Err(io::Error::other("a private screen is up already")),
        }
        // The owner before the session is up: a handler that finds it up finds it this process's.
        ENTERED_BY.store(std::process::id(), Ordering::SeqCst);
        #[cfg(unix)]
        crate::os::screen_begins();
        #[cfg(test)]
        hold_for_test(&HOLD_ENTERING);
        // The handler can cancel the reservation before there is an output to leave.
        if let Err(now) = STATE.compare_exchange(
            state(id, ENTERING),
            state(id, UP),
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            end(id);
            return Err(if now & SEALED != 0 {
                ending()
            } else {
                io::ErrorKind::Interrupted.into()
            });
        }
        #[cfg(test)]
        hold_for_test(&HOLD_UP);
        if let Err(error) = crate::os::screen_open(id) {
            end(id);
            return Err(error);
        }
        #[cfg(test)]
        hold_for_test(&HOLD_OPENED);
        let mut screen = Self { id, left: false };
        if let Err(error) = screen.send(ENTER) {
            // Entered or not, it is left before the error goes back; where that cannot be written,
            // the screen is let go, so that a later one can be entered.
            screen.left = true;
            if leave(id, None).is_err() {
                crate::os::screen_close(id);
                end(id);
            }
            return Err(error);
        }
        Ok(screen)
    }

    /// Whether a private screen is up in this process. A child of `fork` copies the answer of
    /// its parent's screen, which only the parent leaves.
    pub fn is_up() -> bool {
        STATE.load(Ordering::SeqCst) & !SEALED != 0
    }

    /// Whether standard output and standard error, as they are at the call, are one terminal: the
    /// same device node on Unix, the same console screen buffer on Windows. Where that cannot be
    /// told it is false. It asks nothing about a screen that is up, which keeps the terminal
    /// standard error was at its entry.
    pub fn shows_output() -> bool {
        crate::os::output_on_screen()
    }

    /// Writes `text` whole to the private screen, on the terminal it was entered on; on Windows
    /// as UTF-16, a part at a time, through a buffer on the calling thread's stack that is wiped
    /// after, the protected one in [`crate::strict`] work. `Interrupted` once a handler stopped the
    /// screen's writes ([`restore_terminal_on_signal`]): there is nothing to try again then, but to
    /// leave it.
    pub fn write(&self, text: &str) -> io::Result<()> {
        let id = self.id;
        crate::os::screen_text(text, move || takes_writes(id))
    }

    /// Clears the screen and moves to its top left, for what comes next in its place.
    /// `Interrupted` as [`PrivateScreen::write`].
    pub fn clear(&self) -> io::Result<()> {
        self.send(CLEAR)
    }

    /// Clears the screen and returns to the main one, waiting for the terminal to take the
    /// clearing; after a handler stopped the screen's writes too. When the clearing cannot be
    /// written, the screen stays up, and the drop tries again, then lets it go.
    pub fn leave(mut self) -> io::Result<()> {
        match leave(self.id, None) {
            Ok(()) => {
                self.left = true;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Writes `bytes` to the terminal entered on, while this session takes writes.
    fn send(&self, bytes: &'static [u8]) -> io::Result<()> {
        let id = self.id;
        crate::os::screen_write(bytes, move || takes_writes(id), None, None)
    }
}

impl Drop for PrivateScreen {
    fn drop(&mut self) {
        // The last way out: where even this clearing fails, as on a terminal that is gone, the
        // session is let go, so that later screens can be entered.
        if !std::mem::replace(&mut self.left, true) && leave(self.id, None).is_err() {
            crate::os::screen_close(self.id);
            end(self.id);
        }
    }
}

impl std::fmt::Debug for PrivateScreen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateScreen")
    }
}

/// Leaves the session `id`: writes the clearing, unless it went out whole already or nothing was
/// shown yet, puts the terminal's mode back, lets its output go, and only then counts it left. By
/// `deadline` where one is given, as the panic hook's, which leaves the output and the session to
/// the process's end. Nothing of a session that is no more, but its output, where it still holds
/// one.
fn leave(id: usize, deadline: Option<Instant>) -> io::Result<()> {
    // A child of `fork` leaves its copy of the handle to `exec` or its end, and takes no lock a
    // thread it does not have may hold.
    if ENTERED_BY.load(Ordering::SeqCst) != std::process::id() {
        return Ok(());
    }
    // Writes stop first, as a handler stops them: one that waits for room gives up within its
    // slice, and the clearing comes next.
    move_from(id, Some(UP), STOPPED);
    let turn = leaving_turn(deadline).ok_or(io::ErrorKind::TimedOut)?;
    // The panic hook, the only caller with a deadline, leaves the handle and the session to the
    // end of the process that comes next: a close waits for the turns without a bound, and a
    // session ended would let another screen be entered meanwhile.
    let close = || {
        if deadline.is_none() {
            crate::os::screen_close(id);
        }
    };
    let Some(phase) = phase_of(id) else {
        close();
        return Ok(());
    };
    if phase != CLEARED {
        // In the turn of the writes: the session still up and not cleared, and once the clearing
        // is out, marked cleared there, so that a refused mode below, or a leave whose wait timed
        // out after its write, never writes it again.
        let uncleared = move || match phase_of(id) {
            None | Some(CLEARED) => Err(left()),
            Some(_) => Ok(()),
        };
        let cleared = move || {
            LEFT.store(id, Ordering::SeqCst);
            move_on(id, CLEARED);
        };
        let wrote = crate::os::screen_write(LEAVE, uncleared, Some(Box::new(cleared)), deadline);
        // A clearing another leave wrote meanwhile, as a hook's whose wait timed out, counts.
        if wrote.is_err() && phase_of(id) != Some(CLEARED) {
            return wrote;
        }
    }
    if !crate::os::screen_mode_back(id, deadline) {
        return Err(io::Error::other(
            "the console did not take back its output mode",
        ));
    }
    close();
    // A child forked once the session ended must not find the turn taken by a thread it lacks.
    drop(turn);
    if deadline.is_none() {
        end(id);
    }
    Ok(())
}

/// The turn of leaving, by `deadline` where one is given: `None` past it.
fn leaving_turn(deadline: Option<Instant>) -> Option<MutexGuard<'static, ()>> {
    let Some(deadline) = deadline else {
        return Some(LEAVING.lock().unwrap_or_else(PoisonError::into_inner));
    };
    while Instant::now() < deadline {
        let turn = match LEAVING.try_lock() {
            Ok(turn) => turn,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
        };
        // A turn taken just as the deadline passed lets no late work begin.
        return (Instant::now() < deadline).then_some(turn);
    }
    None
}

/// The columns and rows of the terminal on standard error, else standard output, else, on Unix,
/// standard input; on Windows those of the console's window. `None` where none is a terminal or
/// it gives no size, so that a program lays a secret out for the screen it is shown on.
pub fn terminal_size() -> Option<(u16, u16)> {
    crate::os::terminal_size()
}

/// Whether the terminal on standard error carries out control sequences, such as colours, cursor
/// moves and a private screen's switch: on Unix a terminal whose `TERM` is set, not empty and not
/// `dumb`, which the controller of a pseudo-terminal is not; on Windows a console that reads back
/// as carrying them out once asked to, which it then keeps doing, after the program has ended too,
/// and after a private screen, a [`ControlSequences`] or a [`crate::HiddenEcho`] that is there at the
/// call, until a [`crate::TerminalState`] puts back an earlier mode: [`ControlSequences`], asked
/// instead of this, puts the mode back. A program that cannot redraw a
/// typed line without them can show it otherwise.
pub fn terminal_acts_on_sequences() -> bool {
    #[cfg(unix)]
    let acts = acts_on(io::stderr(), std::env::var_os("TERM").as_deref());
    #[cfg(windows)]
    let acts = crate::os::console_acts_on_sequences();
    acts
}

/// Whether `stream` is a terminal that, with this `TERM`, carries out control sequences.
#[cfg(unix)]
fn acts_on(stream: impl std::os::fd::AsFd, term: Option<&std::ffi::OsStr>) -> bool {
    crate::os::on_terminal(stream.as_fd())
        && term.is_some_and(|term| !term.is_empty() && term != "dumb")
}

/// Puts back the terminal that a [`crate::HiddenInput`] or [`crate::read_hidden_line`] switched,
/// and stops a private screen's writes. On Unix, from a signal handler: only the calls that one may
/// make, no lock, no allocation, and a wait of about 100 ms at most where another thread is at a call
/// that switches the terminal or reads from it. On Windows, from a console control handler: it waits up to
/// 50 ms for the console's turn and leaves the mode as it is past that. It writes nothing to the
/// screen; only the process that entered or switched acts (docs/API.md).
pub fn restore_terminal_on_signal() {
    crate::os::keeping_errno(|| {
        // The screen's writes stop first, so that none goes out over the terminal put back.
        let now = STATE.load(Ordering::SeqCst);
        let session = now & !PHASE;
        // If entry won the race, stop that same session in UP. Never retry on a new one.
        let up = session | UP;
        let writing = now == up
            || (session != 0
                && now == session
                && now & SEALED == 0
                && STATE.compare_exchange(
                    now,
                    session | CANCELLED,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) == Err(up));
        if writing && ENTERED_BY.load(Ordering::SeqCst) == std::process::id() {
            let _ =
                STATE.compare_exchange(up, session | STOPPED, Ordering::SeqCst, Ordering::SeqCst);
        }
        crate::os::restore_input_on_signal();
    });
}

/// Puts back everything this crate switched on the terminal, for a thread that ends the process
/// next, as with [`std::process::exit`], while others may be at a reading or a private screen: no
/// drop of theirs runs then. From this call on no hidden reading, hidden echo or private screen
/// opens (they answer an error), and none switches the terminal again. It puts back the settings a
/// [`crate::HiddenInput`], [`crate::read_hidden_line`] or [`crate::HiddenEcho`] switched and the
/// console modes of [`ControlSequences`], and leaves a private screen that is up, within about a second
/// in all, whichever thread calls it, one that panicked in the middle of a reading too. A command
/// that still runs keeps the terminal and may switch it after: end it first. An error where the
/// screen's clearing, the settings or a mode did not take, as from a thread that has a descriptor
/// table of its own (Linux's `CLONE_FILES`), where the terminal's number names another file. Not
/// for a signal handler: [`restore_terminal_on_signal`].
pub fn restore_terminal_before_exit() -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(1);
    let left = abort_cleanup(deadline);
    let back = finish_cleanup(deadline);
    left.and(if back {
        Ok(())
    } else {
        Err(io::Error::other(
            "the terminal did not take its settings back",
        ))
    })
}

/// What is left once the private screen is gone: the settings of a claim still held, a hidden
/// echo's too, and on Windows the modes of [`ControlSequences`]; whether all read back.
fn finish_cleanup(deadline: Instant) -> bool {
    crate::os::handlers_done(deadline);
    let back = crate::os::restore_input_finally();
    #[cfg(windows)]
    let back = crate::os::sequences_back(Some(deadline)) && back;
    back
}

/// Control sequences, such as colours and cursor moves, carried out by the terminals on standard
/// output and standard error while this lives. A Windows console does so only once asked: it is
/// asked, the answer read back, and the mode it had put back by [`ControlSequences::restore`], the
/// drop, [`restore_terminal_before_exit`], or the panic hook of a build that aborts; an abort
/// without a panic leaves the mode, as Windows runs no handler for it. Where
/// [`terminal_acts_on_sequences`] is called meanwhile the console goes on carrying them out, and
/// where a [`crate::TerminalState`] is put back, its mode comes. On Unix nothing is switched:
/// a terminal whose `TERM` is set, not empty and not `dumb` carries them out, as
/// [`terminal_acts_on_sequences`] says of standard error.
pub struct ControlSequences {
    #[cfg(unix)]
    acts: [bool; 2],
    #[cfg(windows)]
    modes: crate::os::ConsoleModes,
}

impl ControlSequences {
    /// Asks both streams; one that is a file or a pipe, or a console too old, does not carry them
    /// out ([`ControlSequences::on_stdout`], [`ControlSequences::on_stderr`]). `ResourceBusy` on
    /// Windows while another value of this process lives. In a build that aborts on a panic, the
    /// first call installs a panic hook that puts the mode back: set the program's own hook before
    /// it, as one set later replaces it.
    pub fn enable() -> io::Result<Self> {
        restore_on_abort();
        #[cfg(unix)]
        {
            let term = std::env::var_os("TERM");
            Ok(Self {
                acts: [
                    acts_on(io::stdout(), term.as_deref()),
                    acts_on(io::stderr(), term.as_deref()),
                ],
            })
        }
        #[cfg(windows)]
        {
            crate::os::ConsoleModes::ask().map(|modes| Self { modes })
        }
    }

    /// Whether standard output's terminal carries them out.
    pub const fn on_stdout(&self) -> bool {
        #[cfg(unix)]
        return self.acts[0];
        #[cfg(windows)]
        self.modes.stdout
    }

    /// Whether standard error's terminal carries them out.
    pub const fn on_stderr(&self) -> bool {
        #[cfg(unix)]
        return self.acts[1];
        #[cfg(windows)]
        self.modes.stderr
    }

    /// Puts the modes back and reads them back; a private screen still up puts its console's back
    /// when it is left.
    pub fn restore(self) -> io::Result<()> {
        #[cfg(unix)]
        return Ok(());
        #[cfg(windows)]
        {
            let mut modes = self.modes;
            modes.restore()
        }
    }
}

impl std::fmt::Debug for ControlSequences {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlSequences")
            .field("on_stdout", &self.on_stdout())
            .field("on_stderr", &self.on_stderr())
            .finish()
    }
}

/// In a build that aborts on a panic, where no drop runs, a panic hook put ahead of the program's
/// own puts the terminal back and leaves the private screen, giving up after a second: a clearing
/// not taken by then was tried, not confirmed. The first private screen, hidden reading, hidden
/// echo or `ControlSequences` installs it, once: a hook the program sets later replaces it. A build
/// that unwinds needs none: the drops do it, and a hook would act on a panic another thread
/// survives.
pub(crate) fn restore_on_abort() {
    // A condition rather than a cfg attribute, so that every build type-checks the hook.
    if !cfg!(panic = "abort") {
        return;
    }
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = abort_cleanup(Instant::now() + Duration::from_secs(1));
            previous(info);
            // Once a handler at work is done, the settings once more, for a reading that switched
            // while the program's own hook ran: a best effort.
            finish_cleanup(Instant::now() + Duration::from_millis(500));
        }));
    });
}

/// What the handler of SIGABRT does before the process ends, as no drop runs after it: the screen
/// sealed, the terminal put back, the screen's writes stopped, then the screen left, within a
/// second; a clearing the terminal did not take by then is not tried again. A child of `fork`
/// leaves its parent's screen up. No lock and no allocation.
#[cfg(unix)]
pub(crate) fn leave_on_abort() {
    let session = STATE.fetch_or(SEALED, Ordering::SeqCst) & !SEALED;
    restore_terminal_on_signal();
    // None, or one still being entered, which can no longer go up: nothing written to leave.
    if session == 0
        || matches!(session & PHASE, ENTERING | CANCELLED)
        || ENTERED_BY.load(Ordering::SeqCst) != std::process::id()
    {
        return;
    }
    let id = session >> PHASE_BITS;
    if crate::os::screen_abort(id, LEAVE, || LEFT.load(Ordering::SeqCst) == id) {
        move_on(id, CLEARED);
    }
}

/// What the panic hook of a build that aborts does: the screen sealed, the terminal put back, the
/// screen's writes stopped, then the screen left by `deadline`.
fn abort_cleanup(deadline: Instant) -> io::Result<()> {
    // Sealed first, in the one word every entry and write looks at.
    let session = STATE.fetch_or(SEALED, Ordering::SeqCst) & !SEALED;
    #[cfg(test)]
    hold_for_test(&HOLD_SEALED);
    restore_terminal_on_signal();
    // A handler of another thread that took the restore up first ends it, by the deadline.
    crate::os::handlers_done(deadline);
    // None, or one still being entered, which can no longer go up: nothing written to leave.
    if session == 0 || matches!(session & PHASE, ENTERING | CANCELLED) {
        return Ok(());
    }
    leave(session >> PHASE_BITS, Some(deadline))
}

/// Where a test set them, hold `enter` between taking its session and putting it up, between
/// putting it up and opening its output, or between that and the switch, until the test lets it go:
/// 1 asked, 2 held, anything else let go.
#[cfg(test)]
static HOLD_ENTERING: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
#[cfg(test)]
static HOLD_UP: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
#[cfg(test)]
static HOLD_OPENED: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// Holds the panic hook just after its seal, before it stops a session.
#[cfg(test)]
static HOLD_SEALED: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(test)]
fn hold_for_test(hold: &std::sync::atomic::AtomicU8) {
    if hold
        .compare_exchange(1, 2, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        while hold.load(Ordering::SeqCst) == 2 {
            std::thread::yield_now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::os::shown;
    #[cfg(unix)]
    use crate::screens::one_screen;

    /// What a write to a screen that was left answers.
    #[cfg(unix)]
    const LEFT: &str = "the private screen was left";

    /// Waits until `step` has come. Where it does not within [`COMING`](crate::patience::COMING),
    /// whatever a check holds is let go, and a write that waits at the stopped terminal, which is
    /// standard error, so that the threads of the check end, and the check fails.
    #[cfg(unix)]
    fn until(step: &str, has_come: impl Fn() -> bool) {
        let late = Instant::now() + crate::patience::COMING;
        while !has_come() {
            if Instant::now() >= late {
                let holds = [&HOLD_ENTERING, &HOLD_UP, &HOLD_OPENED, &HOLD_SEALED];
                for held in holds.into_iter().chain([&crate::os::PAUSE]) {
                    held.store(3, Ordering::SeqCst);
                }
                #[cfg(target_os = "linux")]
                crate::os::stop_output_for_test(&std::io::stderr(), false);
                panic!("not within {:?}: {step}", crate::patience::COMING);
            }
            std::thread::yield_now();
        }
    }

    /// Waits until the session's thread is held just before a write, as `PAUSE` asked.
    #[cfg(unix)]
    fn until_a_write_is_held() {
        until("a write that is held", || {
            crate::os::PAUSE.load(Ordering::SeqCst) == 2
        });
    }

    /// What an entry answers where it is refused; `None` where a screen was entered.
    #[cfg(unix)]
    fn refused_entry() -> Option<String> {
        (PrivateScreen::enter().err()).map(|error| error.to_string())
    }

    /// Lets the write that is held go once the end of the process that the thread `ending` runs has
    /// begun and waits for that write; whether it was seen to wait.
    #[cfg(unix)]
    fn let_the_write_go_behind(ending: &crate::os::Waiter) -> bool {
        until("the beginning of the end", sealed);
        let waits = ending.waits();
        crate::os::PAUSE.store(3, Ordering::SeqCst);
        waits
    }

    /// Runs `writes` on another thread of `scope` and returns once a write of it is at the
    /// terminal, whose output is stopped: whatever is asked of the session's thread next comes
    /// behind that write.
    #[cfg(target_os = "linux")]
    fn waiting_at_the_terminal<'scope, T: Send + 'scope>(
        scope: &'scope std::thread::Scope<'scope, '_>,
        writes: impl FnOnce() -> T + Send + 'scope,
    ) -> std::thread::ScopedJoinHandle<'scope, T> {
        crate::os::PAUSE.store(1, Ordering::SeqCst);
        let writer = scope.spawn(writes);
        until_a_write_is_held();
        crate::os::PAUSE.store(3, Ordering::SeqCst);
        writer
    }

    /// A write the session's thread took before the panic hook's leave goes out before its
    /// clearing, and none after: the clearing waits in the queue behind the paused write; no
    /// screen is entered after the hook began. Run in a process of its own, standard error a
    /// terminal.
    #[cfg(unix)]
    #[test]
    fn the_hooks_clearing_comes_after_an_admitted_write() {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::Ordering::SeqCst;
        if !alone("screen::tests::the_hooks_clearing_comes_after_an_admitted_write") {
            return;
        }
        let (controller, terminal) = crate::os::pseudo_terminal();
        let error = crate::os::ErrorTo::new(terminal.as_raw_fd());
        let screen = PrivateScreen::enter().unwrap();
        crate::os::PAUSE.store(1, SeqCst);
        let (admitted, cleaned, after) = std::thread::scope(|scope| {
            let writer = scope.spawn(|| screen.write("admitted words"));
            until_a_write_is_held();
            let (known, hook) = crate::os::waiting_thread(scope, || {
                abort_cleanup(Instant::now() + crate::patience::COMING)
            });
            let waited = let_the_write_go_behind(&known);
            let admitted = writer.join().unwrap();
            let cleaned = hook.join().unwrap();
            assert!(waited, "the hook came to no wait for the write");
            (admitted, cleaned, screen.write("late words"))
        });
        // The hook's own clearing is out by now.
        let shown_by_the_hook = shown(&controller);
        // The guard's own leave ends the session, writing nothing more; no screen is entered
        // after the hook began.
        drop(screen);
        let refused_after = refused_entry();
        drop(error);
        let shown = shown(&controller);
        assert!(admitted.is_ok() && cleaned.is_ok(), "{shown_by_the_hook:?}");
        assert_eq!(after.unwrap_err().to_string(), LEFT);
        assert_eq!(refused_after, Some(ending().to_string()), "{shown:?}");
        assert!(one_screen(&shown_by_the_hook).contains("admitted words"));
        assert!(shown.is_empty(), "{shown:?}");
    }

    /// The handler of SIGABRT waits for a write that already looked at its session, whose text
    /// would otherwise show on the main screen: the clearing comes after it, and nothing after the
    /// clearing, the guard's own leave included. Run in a process of its own, standard error a
    /// terminal.
    #[cfg(unix)]
    #[test]
    fn an_aborts_clearing_comes_after_an_admitted_write() {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::Ordering::SeqCst;
        if !alone("screen::tests::an_aborts_clearing_comes_after_an_admitted_write") {
            return;
        }
        let (controller, terminal) = crate::os::pseudo_terminal();
        let error = crate::os::ErrorTo::new(terminal.as_raw_fd());
        let screen = PrivateScreen::enter().unwrap();
        crate::os::PAUSE.store(1, SeqCst);
        let (admitted, after) = std::thread::scope(|scope| {
            let writer = scope.spawn(|| screen.write("admitted words"));
            until_a_write_is_held();
            let (known, handler) = crate::os::waiting_thread(scope, leave_on_abort);
            let waited = let_the_write_go_behind(&known);
            let admitted = writer.join().unwrap();
            handler.join().unwrap();
            assert!(waited, "the handler came to no wait for the write");
            (admitted, screen.write("late words"))
        });
        let shown_by_the_handler = shown(&controller);
        drop(screen);
        let refused_after = refused_entry();
        drop(error);
        let shown = shown(&controller);
        assert!(admitted.is_ok(), "{shown_by_the_handler:?}");
        assert_eq!(refused_after, Some(ending().to_string()), "{shown:?}");
        assert_eq!(after.unwrap_err().to_string(), LEFT);
        assert!(one_screen(&shown_by_the_handler).ends_with("admitted words"));
        assert!(shown.is_empty(), "{shown:?}");
    }

    /// The handler of SIGABRT beside a leave whose clearing is going out writes no second one,
    /// which would clear the main screen, also where the session has ended by the time it looks.
    /// Run in a process of its own, standard error a terminal.
    #[cfg(unix)]
    #[test]
    fn an_abort_beside_a_leave_clears_once() {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::Ordering::SeqCst;
        if !alone("screen::tests::an_abort_beside_a_leave_clears_once") {
            return;
        }
        let (controller, terminal) = crate::os::pseudo_terminal();
        let error = crate::os::ErrorTo::new(terminal.as_raw_fd());
        let screen = PrivateScreen::enter().unwrap();
        crate::os::PAUSE.store(1, SeqCst);
        let left = std::thread::scope(|scope| {
            let leaving = scope.spawn(move || screen.leave());
            until_a_write_is_held();
            let (known, handler) = crate::os::waiting_thread(scope, leave_on_abort);
            let waited = let_the_write_go_behind(&known);
            handler.join().unwrap();
            assert!(waited, "the handler came to no wait for the leave");
            leaving.join().unwrap()
        });
        drop(error);
        let shown = shown(&controller);
        assert!(left.is_ok(), "{shown:?}");
        one_screen(&shown);
    }

    /// A screen held between taking its session and putting it up when the panic hook begins can
    /// no longer go up: refused, nothing written. Run in a process of its own.
    #[cfg(unix)]
    #[test]
    fn the_hook_shuts_out_a_screen_still_entering() {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::Ordering::SeqCst;
        if !alone("screen::tests::the_hook_shuts_out_a_screen_still_entering") {
            return;
        }
        let (controller, terminal) = crate::os::pseudo_terminal();
        let error = crate::os::ErrorTo::new(terminal.as_raw_fd());
        HOLD_ENTERING.store(1, SeqCst);
        let (entered, cleaned) = std::thread::scope(|scope| {
            let entering = scope.spawn(PrivateScreen::enter);
            until("an entry that is held", || HOLD_ENTERING.load(SeqCst) == 2);
            let cleaned = abort_cleanup(Instant::now() + crate::patience::COMING);
            HOLD_ENTERING.store(3, SeqCst);
            (entering.join().unwrap().map(drop), cleaned)
        });
        drop(error);
        let shown = shown(&controller);
        assert!(cleaned.is_ok(), "{shown:?}");
        assert_eq!(entered.unwrap_err().to_string(), ending().to_string());
        assert!(shown.is_empty(), "{shown:?}");
        assert!(!PrivateScreen::is_up());
    }

    /// A handler that asks for the terminal while a screen is entered, where a write from behind
    /// would stop the program: nothing is shown nor cleared until the switch went out, and the
    /// entry says so, as whatever is written next would else go to the main screen. Run in a
    /// process of its own; the terminal is not its session's, so that nothing says it is in front.
    #[cfg(unix)]
    #[test]
    fn a_screen_whose_terminal_is_asked_back_meanwhile_is_not_entered() {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::Ordering::SeqCst;
        if !alone("screen::tests::a_screen_whose_terminal_is_asked_back_meanwhile_is_not_entered") {
            return;
        }
        let holds = [&HOLD_ENTERING, &HOLD_UP, &HOLD_OPENED];
        for (hold, stop_behind) in holds.map(|hold| [(hold, true), (hold, false)]).concat() {
            let (controller, terminal) = crate::os::pseudo_terminal();
            if stop_behind {
                crate::os::stop_writes_from_behind(&terminal);
            }
            let error = crate::os::ErrorTo::new(terminal.as_raw_fd());
            hold.store(1, SeqCst);
            let entered = std::thread::scope(|scope| {
                let entering = scope.spawn(PrivateScreen::enter);
                until("an entry that is held", || hold.load(SeqCst) == 2);
                restore_terminal_on_signal();
                hold.store(3, SeqCst);
                entering.join().unwrap().map(drop)
            });
            drop(error);
            assert_eq!(
                entered.map_err(|error| error.kind()),
                Err(io::ErrorKind::Interrupted)
            );
            assert_eq!(shown(&controller), "");
            assert!(!PrivateScreen::is_up());
        }
    }

    /// A screen's entry held before its switch, at a terminal that takes nothing where `stopped`,
    /// while `end` puts the terminal back: nothing is cleared, as the main screen is all there is,
    /// and the entry answers with an error of the kind `told`. Run in a process of its own, the test `name`.
    #[cfg(unix)]
    fn clears_nothing_before_the_switch(name: &str, stopped: bool, end: fn(), told: io::ErrorKind) {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::Ordering::SeqCst;
        if !alone(&format!("screen::tests::{name}")) {
            return;
        }
        let hold = if stopped {
            &crate::os::PAUSE
        } else {
            &HOLD_OPENED
        };
        let (controller, terminal) = crate::os::pseudo_terminal();
        let error = crate::os::ErrorTo::new(terminal.as_raw_fd());
        #[cfg(target_os = "linux")]
        crate::os::stop_output_for_test(&terminal, stopped);
        hold.store(1, SeqCst);
        let entered = std::thread::scope(|scope| {
            let entering = scope.spawn(PrivateScreen::enter);
            until("an entry that is held", || hold.load(SeqCst) == 2);
            if stopped {
                hold.store(3, SeqCst);
            }
            let ending = scope.spawn(end);
            // Time for a clearing to come to the terminal that takes nothing.
            std::thread::sleep(Duration::from_millis(150));
            #[cfg(target_os = "linux")]
            crate::os::stop_output_for_test(&terminal, false);
            ending.join().unwrap();
            hold.store(3, SeqCst);
            entering.join().unwrap().map(drop)
        });
        drop(error);
        assert_eq!(shown(&controller), "");
        assert_eq!(entered.map_err(|error| error.kind()), Err(told));
        assert!(!PrivateScreen::is_up());
    }

    /// What the hook does, by a deadline it does not come to.
    #[cfg(unix)]
    fn as_the_hook() {
        abort_cleanup(Instant::now() + crate::patience::COMING).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_hook_before_the_switch_clears_nothing() {
        let name = "the_hook_before_the_switch_clears_nothing";
        clears_nothing_before_the_switch(name, false, as_the_hook, ending().kind());
    }

    #[cfg(unix)]
    #[test]
    fn an_abort_before_the_switch_clears_nothing() {
        let name = "an_abort_before_the_switch_clears_nothing";
        clears_nothing_before_the_switch(name, false, leave_on_abort, ending().kind());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_signal_while_the_switch_waits_clears_nothing() {
        let name = "a_signal_while_the_switch_waits_clears_nothing";
        clears_nothing_before_the_switch(
            name,
            true,
            restore_terminal_on_signal,
            io::ErrorKind::Interrupted,
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_hook_while_the_switch_waits_clears_nothing() {
        let name = "the_hook_while_the_switch_waits_clears_nothing";
        clears_nothing_before_the_switch(name, true, as_the_hook, ending().kind());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_abort_while_the_switch_waits_clears_nothing() {
        let name = "an_abort_while_the_switch_waits_clears_nothing";
        clears_nothing_before_the_switch(name, true, leave_on_abort, ending().kind());
    }

    /// An ordinary leave waiting on a stopped terminal, and the panic hook beside it: the hook
    /// gives up by its deadline, and neither meanwhile nor once the leave ends is a screen entered.
    /// Run in a process of its own, on Linux, where a stopped pseudo-terminal takes no more output.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_hook_keeps_its_deadline_beside_a_waiting_leave() {
        use std::os::fd::AsRawFd;
        if !alone("screen::tests::the_hook_keeps_its_deadline_beside_a_waiting_leave") {
            return;
        }
        let (controller, terminal) = crate::os::pseudo_terminal();
        let error = crate::os::ErrorTo::new(terminal.as_raw_fd());
        let screen = PrivateScreen::enter().unwrap();
        screen.write("first words").unwrap();
        crate::os::stop_output_for_test(&terminal, true);
        let (took, cleaned, refused_meanwhile, left) = std::thread::scope(|scope| {
            let leaving = waiting_at_the_terminal(scope, move || screen.leave());
            let (cleaned, took) = crate::patience::unpaused(|_| {
                abort_cleanup(Instant::now() + Duration::from_millis(300))
            });
            let refused = refused_entry();
            crate::os::stop_output_for_test(&terminal, false);
            (took, cleaned, refused, leaving.join().unwrap())
        });
        let refused_after = refused_entry();
        drop(error);
        let shown = shown(&controller);
        assert!(took < Duration::from_millis(600), "{took:?}");
        assert!(left.is_ok(), "{shown:?}");
        assert_eq!(cleaned.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let refused = Some(ending().to_string());
        assert_eq!((&refused_meanwhile, &refused_after), (&refused, &refused));
        assert!(one_screen(&shown).contains("first words"));
    }

    /// While isolation is entered the session's thread gives way: the writes go out from their
    /// callers, this thread and another, and the guard's drop starts a new thread, which writes
    /// after them. Asked from a thread that did not start the session, or behind a write that
    /// waits on a stopped terminal, the thread stays and goes on. Run in a process of its own.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_held_session_writes_from_its_callers_until_a_new_thread_takes_it() {
        use std::os::fd::AsRawFd;
        if !alone(
            "screen::tests::a_held_session_writes_from_its_callers_until_a_new_thread_takes_it",
        ) {
            return;
        }
        let screen_threads = || crate::os::threads_named("private-screen").len();
        let (controller, terminal) = crate::os::pseudo_terminal();
        let error = crate::os::ErrorTo::new(terminal.as_raw_fd());
        let screen = PrivateScreen::enter().unwrap();
        let elsewhere = std::thread::scope(|scope| {
            scope
                .spawn(|| crate::os::screen_pause().is_some())
                .join()
                .unwrap()
        });
        let paused = crate::os::screen_pause();
        let held = (paused.is_some(), screen_threads());
        let own = screen.write("held words");
        let other =
            std::thread::scope(|scope| scope.spawn(|| screen.write("other words")).join().unwrap());
        drop(paused);
        // The new thread names itself once it runs.
        let named = Instant::now() + crate::patience::COMING;
        while screen_threads() == 0 && Instant::now() < named {
            std::thread::sleep(Duration::from_millis(10));
        }
        let resumed = screen_threads();
        let after = screen.write("resumed words");
        crate::os::stop_output_for_test(&terminal, true);
        let (stayed, waited, threads, waiting) = std::thread::scope(|scope| {
            let writer = waiting_at_the_terminal(scope, || screen.write("waiting words"));
            let start = Instant::now();
            let (stayed, unpaused) =
                crate::patience::unpaused(|_| crate::os::screen_pause().is_none());
            let waited = (start.elapsed(), unpaused);
            let threads = screen_threads();
            crate::os::stop_output_for_test(&terminal, false);
            (stayed, waited, threads, writer.join().unwrap())
        });
        let last = screen.write("last words");
        let left = screen.leave();
        let gone = screen_threads();
        drop(error);
        let shown = shown(&controller);
        assert!(!elsewhere);
        assert_eq!(held, (true, 0), "{shown:?}");
        assert!(own.is_ok() && other.is_ok() && after.is_ok(), "{shown:?}");
        assert_eq!(resumed, 1);
        assert!(stayed && threads == 1, "{waited:?}");
        assert!(waited.0 >= Duration::from_millis(900), "{waited:?}");
        assert!(waited.1 < Duration::from_secs(3), "{waited:?}");
        assert!(waiting.is_ok() && last.is_ok() && left.is_ok(), "{shown:?}");
        assert_eq!(gone, 0);
        let order = [
            "held words",
            "other words",
            "resumed words",
            "waiting words",
            "last words",
        ]
        .map(|words| shown.find(words));
        assert!(order.iter().all(Option::is_some), "{shown:?}");
        assert!(order.is_sorted(), "{shown:?}");
        one_screen(&shown);
    }

    /// A screen already up, its output not yet open, when the panic hook seals, the hook held
    /// before it stops the session: its switch never goes out, as the seal alone refuses the
    /// write, the entry is refused, and nothing but a clearing follows. Run in a process of its own.
    #[cfg(unix)]
    #[test]
    fn the_hook_seals_a_screen_just_put_up() {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::Ordering::SeqCst;
        if !alone("screen::tests::the_hook_seals_a_screen_just_put_up") {
            return;
        }
        let (controller, terminal) = crate::os::pseudo_terminal();
        let error = crate::os::ErrorTo::new(terminal.as_raw_fd());
        HOLD_UP.store(1, SeqCst);
        HOLD_SEALED.store(1, SeqCst);
        let entered = std::thread::scope(|scope| {
            let entering = scope.spawn(PrivateScreen::enter);
            until("a screen just up", || HOLD_UP.load(SeqCst) == 2);
            let hook = scope.spawn(|| abort_cleanup(Instant::now() + crate::patience::COMING));
            until("the hook's seal", || HOLD_SEALED.load(SeqCst) == 2);
            // The session up and sealed, not stopped: the entry goes on and writes its switch.
            HOLD_UP.store(3, SeqCst);
            let entered = entering.join().unwrap().map(drop);
            HOLD_SEALED.store(3, SeqCst);
            let _ = hook.join().unwrap();
            entered
        });
        let entered_after = PrivateScreen::enter().map(drop);
        // No hidden reading opens either, whatever the terminal, and the switch itself refuses
        // once its claim is up.
        let reading = crate::HiddenInput::open(crate::CtrlC::Key).map(drop);
        let switch = crate::os::HiddenTerminal::on(
            terminal.as_raw_fd(),
            Some(terminal.as_raw_fd()),
            crate::CtrlC::Key,
        )
        .map(drop)
        .map_err(|error| error.to_string());
        let mut line = crate::SecretLine::with_capacity(8);
        let line_read = crate::read_hidden_line("", &mut line).map_err(|error| error.to_string());
        drop(error);
        let shown = shown(&controller);
        let refused = entered_after.map_err(|error| error.to_string());
        assert_eq!(refused, Err(ending().to_string()), "{shown:?}");
        assert_eq!(entered.unwrap_err().to_string(), LEFT);
        assert!(
            shown.is_empty() || shown == "\x1b[2J\x1b[H\x1b[?1049l",
            "{shown:?}"
        );
        let refused = reading.err().map(|error| error.to_string());
        assert!(
            refused
                .as_deref()
                .is_some_and(|why| why.contains("the process is ending")),
            "{refused:?}"
        );
        assert!(
            switch
                .as_ref()
                .is_err_and(|why| why.contains("the process is ending")),
            "{switch:?}"
        );
        assert!(
            line_read
                .as_ref()
                .is_err_and(|why| why.contains("the process is ending")),
            "{line_read:?}"
        );
    }

    /// An ordinary leave that comes between the panic hook's seal and its own leave clears the
    /// screen it showed itself, so that what was shown goes though the hook then finds no session.
    /// Run in a process of its own.
    #[cfg(unix)]
    #[test]
    fn an_ordinary_leave_after_the_seal_clears_what_it_showed() {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::Ordering::SeqCst;
        if !alone("screen::tests::an_ordinary_leave_after_the_seal_clears_what_it_showed") {
            return;
        }
        let (controller, terminal) = crate::os::pseudo_terminal();
        let error = crate::os::ErrorTo::new(terminal.as_raw_fd());
        let screen = PrivateScreen::enter().unwrap();
        screen.write("shown words").unwrap();
        HOLD_SEALED.store(1, SeqCst);
        let (left, cleaned) = std::thread::scope(|scope| {
            let hook = scope.spawn(|| abort_cleanup(Instant::now() + crate::patience::COMING));
            until("the hook's seal", || HOLD_SEALED.load(SeqCst) == 2);
            let left = screen.leave();
            HOLD_SEALED.store(3, SeqCst);
            (left, hook.join().unwrap())
        });
        drop(error);
        let shown = shown(&controller);
        assert!(left.is_ok() && cleaned.is_ok(), "{shown:?}");
        assert!(one_screen(&shown).contains("shown words"));
    }

    /// Whether this is the test's own process, standard error to be set by the test; else runs
    /// the test `name` alone in a new process, as the panic hook's mark stays for the process,
    /// asserts it passed and passes on what it says it left out.
    #[cfg(unix)]
    pub(super) fn alone(name: &str) -> bool {
        const ALONE: &str = "SPC_SCREEN_TEST_ALONE";
        if std::env::var_os(ALONE).is_some() {
            return true;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--test-threads=1", "--show-output"])
            .env(ALONE, "1")
            .env("TERM", "xterm")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && said.contains("1 passed"),
            "{said}{errors}"
        );
        crate::os::pass_on_what_was_left_out(&said);
        crate::os::pass_on_what_was_left_out(&errors);
        false
    }

    /// The turn of leaving held elsewhere: a leave with a deadline gives up by it, one past it at
    /// once, and the turn comes once it is free.
    #[test]
    fn a_leave_with_a_deadline_waits_for_its_turn_no_longer() {
        let held = leaving_turn(None).unwrap();
        let (given_up, took) = crate::patience::unpaused(|_| {
            std::thread::scope(|scope| {
                let other = scope.spawn(|| {
                    let late = leaving_turn(Some(Instant::now())).is_none();
                    late && leaving_turn(Some(Instant::now() + Duration::from_millis(50))).is_none()
                });
                other.join().unwrap()
            })
        });
        assert!(given_up);
        assert!(took < Duration::from_secs(1), "{took:?}");
        drop(held);
        assert!(leaving_turn(Some(Instant::now() + crate::patience::COMING)).is_some());
    }
}

#[cfg(all(test, unix))]
mod sequences {
    use std::ffi::OsStr;

    /// Only a terminal whose `TERM` is set, not empty and not `dumb` carries out control sequences,
    /// on whichever stream it is asked for: not the controller of one, which gives what is written
    /// there to the terminal as keys, nor a pipe.
    #[test]
    fn only_a_terminal_with_a_term_other_than_dumb_acts_on_sequences() {
        let (controller, terminal) = crate::os::pseudo_terminal();
        let (_read, pipe) = std::io::pipe().unwrap();
        let xterm = Some(OsStr::new("xterm-256color"));
        assert!(super::acts_on(&terminal, xterm));
        for term in [Some(OsStr::new("dumb")), Some(OsStr::new("")), None] {
            assert!(!super::acts_on(&terminal, term), "{term:?}");
        }
        assert!(!super::acts_on(&controller, xterm));
        assert!(!super::acts_on(&pipe, xterm));
    }

    /// Both calls that ask whether a stream carries out control sequences say the same of standard
    /// error, on a terminal and on the controller of one. Run in a process of its own.
    #[test]
    fn both_answers_about_control_sequences_agree() {
        use std::os::fd::AsRawFd;
        if !super::tests::alone("screen::sequences::both_answers_about_control_sequences_agree") {
            return;
        }
        let (controller, terminal) = crate::os::pseudo_terminal();
        for (end, acts) in [(&terminal, true), (&controller, false)] {
            let error = crate::os::ErrorTo::new(end.as_raw_fd());
            let answers = [
                super::terminal_acts_on_sequences(),
                super::ControlSequences::enable().unwrap().on_stderr(),
            ];
            drop(error);
            assert_eq!(answers, [acts; 2]);
        }
    }
}
