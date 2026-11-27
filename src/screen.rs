//! [`PrivateScreen`]: the terminal's alternate screen for showing a secret, cleared on every way
//! out, and [`restore_terminal_on_signal`], the way out of a signal handler.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Switches to the alternate screen, clears it and moves to its top left.
const ENTER: &[u8] = b"\x1b[?1049h\x1b[2J\x1b[H";
/// Clears the screen and moves to its top left.
const CLEAR: &[u8] = b"\x1b[2J\x1b[H";
/// Clears the alternate screen, then returns to the main one; the clear comes first, so that what
/// was shown also goes where a terminal has no alternate screen, such as GNU screen without
/// `altscreen on`.
const LEAVE: &[u8] = b"\x1b[2J\x1b[H\x1b[?1049l";

/// Whether a private screen may be up: set before it is entered, and cleared only once the
/// clearing that leaves it was written whole. A signal handler writes the clearing in every other
/// state, and takes no lock to do so.
static UP: AtomicBool = AtomicBool::new(false);

/// The process that entered the private screen: a child of `fork` shares the terminal and copies
/// [`UP`], and must not leave its parent's screen.
static ENTERED_BY: AtomicU32 = AtomicU32::new(0);

/// Whether a private screen is up that this process entered.
fn up_here() -> bool {
    UP.load(Ordering::SeqCst) && ENTERED_BY.load(Ordering::SeqCst) == std::process::id()
}

/// The alternate screen of standard error's terminal, as `less` shows a file, which leaving clears
/// first. It asks the terminal for that screen and cannot tell whether it has one: GNU Screen
/// without `altscreen on`, or a serial console, shows what is drawn on its main screen and keeps
/// it in scrollback. A secret goes through [`PrivateScreen::write`], to the terminal entered on.
pub struct PrivateScreen {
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
        if UP.swap(true, Ordering::SeqCst) {
            return Err(io::Error::other("a private screen is up already"));
        }
        ENTERED_BY.store(std::process::id(), Ordering::SeqCst);
        if let Err(error) = crate::os::screen_possible() {
            UP.store(false, Ordering::SeqCst);
            return Err(error);
        }
        if let Err(error) = crate::os::write_screen(ENTER) {
            // Entered or not, it is cleared and left before the error goes back.
            if crate::os::write_screen(LEAVE).is_ok() {
                crate::os::screen_left();
                UP.store(false, Ordering::SeqCst);
            }
            return Err(error);
        }
        Ok(Self { left: false })
    }

    /// Whether a private screen is up in this process. A child of `fork` copies the answer of
    /// its parent's screen, which only the parent leaves.
    pub fn is_up() -> bool {
        UP.load(Ordering::SeqCst)
    }

    /// Whether standard output is the very terminal of standard error: the same device node on
    /// Unix, the same console handle on Windows. Where that cannot be told it is false.
    pub fn shows_output() -> bool {
        crate::os::output_on_screen()
    }

    /// Writes `text` whole to the private screen, on the terminal it was entered on, standard
    /// error; on Windows as UTF-16 in a buffer that is wiped.
    pub fn write(&self, text: &str) -> io::Result<()> {
        crate::os::write_text(text)
    }

    /// Clears the screen and moves to its top left, for what comes next in its place.
    pub fn clear(&self) -> io::Result<()> {
        crate::os::write_screen(CLEAR)
    }

    /// Clears the screen and returns to the main one. When the clearing cannot be written, the
    /// screen counts as up still: a signal handler that [`restore_terminal_on_signal`] runs in
    /// tries again.
    pub fn leave(mut self) -> io::Result<()> {
        self.left = true;
        leave_now()
    }
}

impl Drop for PrivateScreen {
    fn drop(&mut self) {
        if !std::mem::replace(&mut self.left, true) {
            let _ = leave_now();
        }
    }
}

impl std::fmt::Debug for PrivateScreen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateScreen")
    }
}

/// Writes the clearing that leaves the screen, and only then counts it left; nothing where a
/// signal handler left it already, as one screen at a time is up.
fn leave_now() -> io::Result<()> {
    if !up_here() {
        return Ok(());
    }
    crate::os::write_screen(LEAVE)?;
    // Up until its mode came back too, which a new screen would otherwise race.
    crate::os::screen_left();
    UP.store(false, Ordering::SeqCst);
    Ok(())
}

/// Puts back the terminal that a [`crate::HiddenInput`] or [`crate::read_hidden_line`] switched,
/// then leaves a private screen that is up, clearing it where the terminal takes output now, with
/// only the calls a signal handler may make: no lock, no allocation; on Windows from a console
/// control handler. Only the process that entered the screen or switched the terminal acts: a
/// child of `fork` leaves its parent's alone.
pub fn restore_terminal_on_signal() {
    crate::os::keeping_errno(|| {
        // The input first: a terminal whose output is stopped takes no clearing until it resumes.
        crate::os::restore_input_on_signal();
        if up_here() && crate::os::write_screen_now(LEAVE).is_ok() {
            crate::os::screen_left();
            UP.store(false, Ordering::SeqCst);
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
