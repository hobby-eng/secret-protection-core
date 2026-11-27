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
/// session it looked at: the session's number times 4, plus its phase; 0 for none.
static STATE: AtomicUsize = AtomicUsize::new(0);
/// Taken, while its owner is recorded; a handler leaves it alone.
const ENTERING: usize = 0;
/// Takes writes.
const UP: usize = 1;
/// A signal handler stopped its writes; its clearing has still to go out.
const STOPPED: usize = 2;
/// Its clearing went out whole; the console's mode has still to come back.
const CLEARED: usize = 3;

/// The numbers sessions get, each its own.
static NEXT: AtomicUsize = AtomicUsize::new(1);

/// The turn of leaving: an ordinary leave and the panic hook's take turns, so that the second
/// finds the clearing out and writes none.
static LEAVING: Mutex<()> = Mutex::new(());

/// The process that entered the private screen: a child of `fork` shares the terminal and copies
/// [`STATE`], and must not leave its parent's screen.
static ENTERED_BY: AtomicU32 = AtomicU32::new(0);

/// The word [`STATE`] holds for the session `id` in `phase`.
const fn state(id: usize, phase: usize) -> usize {
    id << 2 | phase
}

/// The phase of the session `id`, where it is up and this process entered it.
fn phase_of(id: usize) -> Option<usize> {
    let now = STATE.load(Ordering::SeqCst);
    (now != 0
        && now & !3 == state(id, 0)
        && ENTERED_BY.load(Ordering::SeqCst) == std::process::id())
    .then_some(now & 3)
}

/// Whether the session `id` takes writes: up, this process's, and no handler stopped it.
fn takes_writes(id: usize) -> bool {
    phase_of(id) == Some(UP)
}

/// Moves the session `id` on to `phase`, where it is still that session.
fn move_on(id: usize, phase: usize) {
    let _ = STATE.try_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
        (now & !3 == state(id, 0)).then_some(state(id, phase))
    });
}

/// Ends the session `id`, where it is still that session.
fn end(id: usize) {
    let _ = STATE.try_update(Ordering::SeqCst, Ordering::SeqCst, |now| {
        (now & !3 == state(id, 0)).then_some(0)
    });
}

/// The alternate screen of standard error's terminal, as `less` shows a file, which leaving clears
/// first. It asks the terminal for that screen and cannot tell whether it has one: GNU Screen
/// without `altscreen on`, or a serial console, shows what is drawn on its main screen and keeps
/// it in scrollback. Each session writes to the terminal it was entered on, and only while it is up.
pub struct PrivateScreen {
    id: usize,
    left: bool,
}

impl PrivateScreen {
    /// Opens standard error's terminal again, without waiting, for the private screens entered
    /// later, as after isolation, which refuses the open; Unix only, `None` elsewhere. Call it
    /// before isolation and name the descriptor it returns among the program's open channels.
    /// Refuses where standard error is no terminal or only a name that stands for several
    /// terminals, such as `/dev/tty`, leads to it. A second call returns the same descriptor.
    pub fn prepare() -> io::Result<Option<i32>> {
        crate::os::screen_prepare()
    }

    /// Enters the private screen. Refuses where standard error is no terminal, on Unix where
    /// `TERM` is `dumb` or where the terminal is neither prepared nor can be opened again, as after
    /// isolation without [`PrivateScreen::prepare`], on Windows where the console does not read
    /// back as carrying out control sequences, and while one is up already. In a build that aborts
    /// on a panic, the first call installs a panic hook that leaves the screen.
    pub fn enter() -> io::Result<Self> {
        restore_on_abort();
        #[cfg(unix)]
        if std::env::var_os("TERM").is_some_and(|term| term == "dumb") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the terminal is dumb: it has no alternate screen to switch to",
            ));
        }
        let id = NEXT.fetch_add(1, Ordering::SeqCst);
        if STATE
            .compare_exchange(0, state(id, ENTERING), Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(io::Error::other("a private screen is up already"));
        }
        // The owner before the session is up: a handler that finds it up finds it this process's.
        ENTERED_BY.store(std::process::id(), Ordering::SeqCst);
        STATE.store(state(id, UP), Ordering::SeqCst);
        if let Err(error) = crate::os::screen_open(id) {
            end(id);
            return Err(error);
        }
        let mut screen = Self { id, left: false };
        if let Err(error) = screen.send(ENTER) {
            // Entered or not, it is cleared and left before the error goes back; where even that
            // cannot be written, the screen is let go, so that a later one can be entered.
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
        STATE.load(Ordering::SeqCst) != 0
    }

    /// Whether standard output is the very terminal of standard error: the same device node on
    /// Unix, the same console handle on Windows. Where that cannot be told it is false.
    pub fn shows_output() -> bool {
        crate::os::output_on_screen()
    }

    /// Writes `text` whole to the private screen, on the terminal it was entered on; on Windows
    /// as UTF-16 in a buffer that is wiped. An error once a handler stopped the screen's writes.
    pub fn write(&self, text: &str) -> io::Result<()> {
        let id = self.id;
        crate::os::screen_text(text, move || takes_writes(id))
    }

    /// Clears the screen and moves to its top left, for what comes next in its place.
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
        crate::os::screen_write(bytes, move || takes_writes(id), || {}, None)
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

/// Leaves the session `id`: writes the clearing, unless it went out whole already, puts the
/// terminal's mode back, lets its output go, and only then counts it left. By `deadline` where one
/// is given, as the panic hook's, which leaves the output and the session to the process's end.
/// Nothing of a session that is no more, but its output, where it still holds one.
fn leave(id: usize, deadline: Option<Instant>) -> io::Result<()> {
    // A child of `fork` leaves its copy of the handle to `exec` or its end, and takes no lock a
    // thread it does not have may hold.
    if ENTERED_BY.load(Ordering::SeqCst) != std::process::id() {
        return Ok(());
    }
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
        let uncleared = move || phase_of(id).is_some_and(|phase| phase != CLEARED);
        let wrote =
            crate::os::screen_write(LEAVE, uncleared, move || move_on(id, CLEARED), deadline);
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
        match LEAVING.try_lock() {
            Ok(turn) => return Some(turn),
            Err(TryLockError::Poisoned(poisoned)) => return Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    None
}

/// Puts back the terminal that a [`crate::HiddenInput`] or [`crate::read_hidden_line`] switched,
/// and stops a private screen's writes. On Unix, from a signal handler: atomics and the terminal's
/// settings only, no lock, no allocation, no wait. On Windows, from a console control handler: it
/// waits up to 50 ms for the console's turn and leaves the mode as it is past that. It writes
/// nothing to the screen; only the process that entered or switched acts (docs/API.md).
pub fn restore_terminal_on_signal() {
    crate::os::keeping_errno(|| {
        // The screen's writes stop first, so that none goes out over the terminal put back.
        let now = STATE.load(Ordering::SeqCst);
        if now & 3 == UP && ENTERED_BY.load(Ordering::SeqCst) == std::process::id() {
            // Only the session looked at moves on, and only from taking writes.
            let _ =
                STATE.compare_exchange(now, now & !3 | STOPPED, Ordering::SeqCst, Ordering::SeqCst);
        }
        crate::os::restore_input_on_signal();
    });
}

/// In a build that aborts on a panic, where no drop runs, a panic hook put ahead of the program's
/// own puts the terminal back and leaves the private screen, giving up after a second: a clearing
/// not taken by then was tried, not confirmed. The first private screen or hidden reading installs
/// it, once. A build that unwinds needs none: the drops do it, and a hook would act on a panic
/// another thread survives.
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
        }));
    });
}

/// What the panic hook of a build that aborts does: the terminal put back, the screen's writes
/// stopped, then the screen left by `deadline`.
fn abort_cleanup(deadline: Instant) -> io::Result<()> {
    restore_terminal_on_signal();
    let now = STATE.load(Ordering::SeqCst);
    if now == 0 {
        return Ok(());
    }
    leave(now >> 2, Some(deadline))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer admitted to the screen before the panic hook's leave writes before its clearing,
    /// and none after: the hook waits for the writer's turn, as a paused writer holds it. Run in a
    /// process of its own, whose standard error a pseudo-terminal becomes.
    #[cfg(unix)]
    #[test]
    fn the_hooks_clearing_comes_after_an_admitted_write() {
        use std::os::fd::AsRawFd;
        use std::sync::atomic::Ordering::SeqCst;
        const ALONE: &str = "SPC_HOOK_ORDER_ALONE";
        if std::env::var_os(ALONE).is_none() {
            let name = "screen::tests::the_hooks_clearing_comes_after_an_admitted_write";
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--test-threads=1"])
                .env(ALONE, "1")
                .env("TERM", "xterm")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && said.contains("1 passed"),
                "{said}"
            );
            return;
        }
        let (controller, terminal) = crate::os::pseudo_terminal();
        let error = crate::os::ErrorTo::new(terminal.as_raw_fd());
        let screen = PrivateScreen::enter().unwrap();
        crate::os::PAUSE.store(1, SeqCst);
        let (admitted, cleaned, after) = std::thread::scope(|scope| {
            let writer = scope.spawn(|| screen.write("admitted words"));
            while crate::os::PAUSE.load(SeqCst) != 2 {
                std::thread::yield_now();
            }
            let hook = scope.spawn(|| abort_cleanup(Instant::now() + Duration::from_secs(5)));
            std::thread::sleep(Duration::from_millis(200));
            crate::os::PAUSE.store(3, SeqCst);
            let admitted = writer.join().unwrap();
            let cleaned = hook.join().unwrap();
            (admitted, cleaned, screen.write("late words"))
        });
        drop(screen);
        drop(error);
        let shown = shown(&controller);
        assert!(
            admitted.is_ok() && cleaned.is_ok() && after.is_err(),
            "{shown:?}"
        );
        let words = shown.find("admitted words").unwrap();
        assert!(words < shown.rfind("\x1b[?1049l").unwrap(), "{shown:?}");
        assert!(shown.ends_with("\x1b[2J\x1b[H\x1b[?1049l"), "{shown:?}");
        assert!(!shown.contains("late words"), "{shown:?}");
    }

    /// What the terminal showed: all the controller can read now.
    #[cfg(unix)]
    fn shown(controller: &std::os::fd::OwnedFd) -> String {
        use std::io::Read;
        let mut file = std::fs::File::from(controller.try_clone().unwrap());
        crate::os::set_nonblocking_for_test(&file);
        let mut shown = Vec::new();
        let _ = file.read_to_end(&mut shown);
        String::from_utf8_lossy(&shown).into_owned()
    }

    /// The turn of leaving held elsewhere: a leave with a deadline gives up by it, one past it at
    /// once, and the turn comes once it is free.
    #[test]
    fn a_leave_with_a_deadline_waits_for_its_turn_no_longer() {
        let held = leaving_turn(None).unwrap();
        let start = Instant::now();
        let given_up = std::thread::scope(|scope| {
            let other = scope.spawn(|| {
                let late = leaving_turn(Some(Instant::now())).is_none();
                late && leaving_turn(Some(Instant::now() + Duration::from_millis(50))).is_none()
            });
            other.join().unwrap()
        });
        assert!(given_up);
        assert!(start.elapsed() < Duration::from_secs(1));
        drop(held);
        assert!(leaving_turn(Some(Instant::now() + Duration::from_secs(1))).is_some());
    }
}
