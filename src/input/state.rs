//! [`TerminalState`]: the settings of the terminal kept around a step that may end with them
//! switched, such as a command a program starts from its menu, and [`HiddenEcho`]: the same with
//! the echo off meanwhile.

use std::io;

/// The settings of the terminal a hidden reading takes, standard input's, on Unix else standard
/// error's, kept with a copy of its descriptor, so that a program that starts a command from its
/// menu can put them back where the command ended without doing so: killed while it read a
/// password, for one. `restore` drops what was typed and not read, such as the rest of a paste,
/// which must not reach the next answer, then sets the settings at once rather than after the
/// output drains, which a stopped terminal never does, and reads them back. On Windows the
/// console's input mode, and the output mode of standard error's, else standard output's, screen
/// buffer. On Unix the copy is used by its number: restore it on a thread that shares the
/// descriptor table of the one that saved it, as every thread does but one that took a table of
/// its own (`unshare(CLONE_FILES)` on Linux).
pub struct TerminalState(crate::os::SavedTerminal);

impl TerminalState {
    /// The terminal's own settings as they are now, never those that this crate has set for a while:
    /// `ResourceBusy` while a hidden reading or a [`HiddenEcho`] of this process has the terminal,
    /// or a restore is under way, and on Windows the output mode without the control sequences that
    /// a private screen or a [`crate::ControlSequences`] has asked for. `NotFound` where neither
    /// stream is a terminal.
    pub fn save() -> io::Result<Self> {
        crate::os::SavedTerminal::save().map(Self)
    }

    /// Drops the input waiting unread, puts the settings back and reads them back. `ResourceBusy`
    /// while a hidden reading of this process has the terminal switched, whose own restore comes
    /// first; it holds that claim itself until the settings read back, so that a hidden reading
    /// that starts meanwhile is refused and no restore turns the echo back on under it. On Windows
    /// also `ResourceBusy` while a private screen of this process is up, until it is left; control
    /// sequences that a living [`crate::ControlSequences`] asked for stay on, and the saved mode
    /// holds once it is let go; of several put back meanwhile, the last.
    pub fn restore(&self) -> io::Result<()> {
        self.0.restore()
    }
}

/// The terminal with what is typed not shown, for the time a command runs: until the command
/// hides the echo itself, as for a password, the terminal would show the keys, and the first of
/// them may be the password's. The settings are kept as [`TerminalState`] keeps them and come
/// back, whatever the command left, with [`HiddenEcho::restore`] or the drop, what was typed and
/// not read dropped. Ctrl+C and the terminal's own line editing go on meanwhile, and every hidden
/// reading of this process is refused. Install [`crate::StopHandling`], or a handler of the
/// program's own, first: a Ctrl+C that ends the program by itself leaves the echo off on Unix, and
/// so does a Ctrl+Z that stops it. Where a Ctrl+Z stops the command,
/// [`crate::run_passing_stop_signals`] stops the program too, with the terminal as the command left
/// it: the common shells then set their own modes, and one that does not shows no typing until the
/// program goes on or `stty sane`.
///
/// A stop signal's handler and [`crate::restore_terminal_on_signal`] leave the echo off, as the
/// command may be at a hidden reading of its own. It comes back without a drop where a build that
/// aborts on a panic panics, after an abort, once [`crate::StopHandling`] is installed and the
/// command it hangs up has ended or a second has passed, and with
/// [`crate::restore_terminal_before_exit`]. On Windows a console shows keys only as a program reads
/// them, so nothing is switched: the modes are kept and put back alone, by the restore or the drop.
pub struct HiddenEcho(crate::os::QuietTerminal);

impl HiddenEcho {
    /// Turns the echo off and reads it back. `NotFound` where no stream is a terminal, as
    /// [`TerminalState::save`]; `ResourceBusy` while a hidden reading or another hidden echo of
    /// this process has it. In a build that aborts on a panic, the first call installs a panic hook
    /// that puts the terminal back: set the program's own hook before it, as one set later replaces
    /// it.
    pub fn hide() -> io::Result<Self> {
        crate::screen::restore_on_abort();
        crate::os::QuietTerminal::hide().map(Self)
    }

    /// Drops the input waiting unread, puts the settings back and reads them back; on Windows
    /// `ResourceBusy`, and nothing put back, while a private screen of this process is up.
    pub fn restore(mut self) -> io::Result<()> {
        self.0.restore()
    }
}

impl std::fmt::Debug for HiddenEcho {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HiddenEcho")
    }
}

impl std::fmt::Debug for TerminalState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TerminalState")
    }
}
