//! [`PrivateScreen`]: the terminal's alternate screen for showing a secret, cleared on every way
//! out, and [`restore_terminal_on_signal`], the way out of a signal handler.

use std::io;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// Switches to the alternate screen, clears it and moves to its top left.
const ENTER: &[u8] = b"\x1b[?1049h\x1b[2J\x1b[H";
/// Clears the screen and moves to its top left.
const CLEAR: &[u8] = b"\x1b[2J\x1b[H";
/// Clears the alternate screen, then returns to the main one; the clear comes first, so that what
/// was shown also goes where a terminal has no alternate screen, such as GNU screen without
/// `altscreen on`.
const LEAVE: &[u8] = b"\x1b[2J\x1b[H\x1b[?1049l";

/// The session up now, by the number its guard holds; 0 for none. Set before the switch is
/// written, and cleared only once the clearing that leaves it was written whole and the
/// terminal's mode came back. A signal handler takes no lock to clear it.
static SESSION: AtomicUsize = AtomicUsize::new(0);

/// The session a signal handler began to leave: from then on its writes are refused, and only a
/// clearing still goes out for it.
static LEAVING: AtomicUsize = AtomicUsize::new(0);

/// The numbers sessions get, each its own: odd ones, so that none comes round to 0, which stands
/// for none, where the count wraps, as it can on 32 bits.
static NEXT: AtomicUsize = AtomicUsize::new(1);

/// The process that entered the private screen: a child of `fork` shares the terminal and copies
/// [`SESSION`], and must not leave its parent's screen.
static ENTERED_BY: AtomicU32 = AtomicU32::new(0);

/// Whether the session `id` is up and this process entered it, a handler leaving it or not.
fn ours(id: usize) -> bool {
    SESSION.load(Ordering::SeqCst) == id && ENTERED_BY.load(Ordering::SeqCst) == std::process::id()
}

/// Whether the session `id` takes writes: it is ours, and no handler began to leave it.
fn session_is(id: usize) -> bool {
    ours(id) && LEAVING.load(Ordering::SeqCst) != id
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
    /// Enters the private screen. Refuses where standard error is no terminal, on Unix where
    /// `TERM` is `dumb`, on Windows where the console does not read back as carrying out control
    /// sequences, and while one is up already. In a build that aborts on a panic, the first call
    /// installs a panic hook that leaves the screen before the program ends.
    pub fn enter() -> io::Result<Self> {
        restore_on_abort();
        #[cfg(unix)]
        if std::env::var_os("TERM").is_some_and(|term| term == "dumb") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the terminal is dumb: it has no alternate screen to switch to",
            ));
        }
        let id = NEXT.fetch_add(2, Ordering::SeqCst);
        if SESSION
            .compare_exchange(0, id, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(io::Error::other("a private screen is up already"));
        }
        ENTERED_BY.store(std::process::id(), Ordering::SeqCst);
        if let Err(error) = crate::os::screen_open(id) {
            let _ = SESSION.compare_exchange(id, 0, Ordering::SeqCst, Ordering::SeqCst);
            return Err(error);
        }
        let mut screen = Self { id, left: false };
        if let Err(error) = screen.send(ENTER) {
            // Entered or not, it is cleared and left before the error goes back.
            screen.left = true;
            let _ = leave(id);
            return Err(error);
        }
        Ok(screen)
    }

    /// Whether a private screen is up in this process. A child of `fork` copies the answer of
    /// its parent's screen, which only the parent leaves.
    pub fn is_up() -> bool {
        SESSION.load(Ordering::SeqCst) != 0
    }

    /// Whether standard output is the very terminal of standard error: the same device node on
    /// Unix, the same console handle on Windows. Where that cannot be told it is false.
    pub fn shows_output() -> bool {
        crate::os::output_on_screen()
    }

    /// Writes `text` whole to the private screen, on the terminal it was entered on; on Windows
    /// as UTF-16 in a buffer that is wiped. An error once the screen was left, as by a handler.
    pub fn write(&self, text: &str) -> io::Result<()> {
        let id = self.id;
        crate::os::screen_text(text, || session_is(id))
    }

    /// Clears the screen and moves to its top left, for what comes next in its place.
    pub fn clear(&self) -> io::Result<()> {
        self.send(CLEAR)
    }

    /// Clears the screen and returns to the main one. When the clearing cannot be written, the
    /// screen counts as up still: a signal handler that [`restore_terminal_on_signal`] runs in
    /// tries again.
    pub fn leave(mut self) -> io::Result<()> {
        self.left = true;
        leave(self.id)
    }

    /// Writes `bytes` to the terminal entered on, while this session is up.
    fn send(&self, bytes: &[u8]) -> io::Result<()> {
        let id = self.id;
        crate::os::screen_write(bytes, || session_is(id))
    }
}

impl Drop for PrivateScreen {
    fn drop(&mut self) {
        if !std::mem::replace(&mut self.left, true) {
            let _ = leave(self.id);
        }
    }
}

impl std::fmt::Debug for PrivateScreen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateScreen")
    }
}

/// Leaves the session `id`: writes the clearing, puts the terminal's mode back, lets its output go,
/// and only then counts it left. Where a handler left it already, even while this clearing waited,
/// only the output it held goes; that of a later session stays.
fn leave(id: usize) -> io::Result<()> {
    // A child of `fork` leaves its copy of the handle to `exec` or its end, and takes no lock a
    // thread it does not have may hold.
    if ENTERED_BY.load(Ordering::SeqCst) != std::process::id() {
        return Ok(());
    }
    let mut left_here = false;
    if ours(id) {
        match crate::os::screen_write(LEAVE, || ours(id)) {
            Err(_) if !ours(id) => {}
            Err(error) => return Err(error),
            Ok(()) if !crate::os::screen_mode_back(id) => {
                return Err(io::Error::other(
                    "the console did not take back its output mode",
                ));
            }
            Ok(()) => left_here = true,
        }
    } else {
        // A mode this session still holds goes back, whoever left the screen.
        let _ = crate::os::screen_mode_back(id);
    }
    crate::os::screen_close(id);
    if left_here {
        let _ = SESSION.compare_exchange(id, 0, Ordering::SeqCst, Ordering::SeqCst);
    }
    Ok(())
}

/// Puts back the terminal that a [`crate::HiddenInput`] or [`crate::read_hidden_line`] switched,
/// then leaves a private screen that is up, clearing it where the terminal takes the clearing now,
/// with only the calls a signal handler may make: no lock, no allocation; on Windows from a
/// console control handler. Only the process that entered the screen or switched the terminal
/// acts: a child of `fork` leaves its parent's alone.
pub fn restore_terminal_on_signal() {
    crate::os::keeping_errno(|| {
        // The input first: a terminal whose output is stopped takes no clearing until it resumes.
        crate::os::restore_input_on_signal();
        let id = SESSION.load(Ordering::SeqCst);
        if id != 0 && ours(id) {
            // Its writes are refused before the clearing goes out, so none comes after it.
            LEAVING.store(id, Ordering::SeqCst);
            if crate::os::screen_leave_now(LEAVE, id, || ours(id)) {
                let _ = SESSION.compare_exchange(id, 0, Ordering::SeqCst, Ordering::SeqCst);
            }
        }
    });
}

/// In a build that aborts on a panic, where no drop runs, a panic hook put ahead of the program's
/// own leaves the private screen and puts the terminal back before the program ends; the first
/// private screen or hidden reading installs it, once. A build that unwinds needs none: the drops
/// do it, and a hook would act on a panic another thread survives.
pub(crate) fn restore_on_abort() {
    // A condition rather than a cfg attribute, so that every build type-checks the hook.
    if !cfg!(panic = "abort") {
        return;
    }
    static INSTALLED: std::sync::Once = std::sync::Once::new();
    INSTALLED.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal_on_signal();
            previous(info);
        }));
    });
}
