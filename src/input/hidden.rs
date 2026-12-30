//! [`HiddenInput`]: the terminal switched as [`crate::read_hidden_line`] switches it, for a program
//! that edits its line itself, such as one that completes words or reads the keys of a menu.

use std::io;
use std::time::Duration;

/// What Ctrl+C does while a [`HiddenInput`] has the terminal.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CtrlC {
    /// It comes as a key, U+0003, and so do Ctrl+Z and Ctrl+\: no signal ends the program
    /// meanwhile, and the program restores the terminal on its way out.
    Key,
    /// It stays a signal, SIGINT or the Windows console's Ctrl+C event, for a handler that puts
    /// the terminal back with [`crate::restore_terminal_on_signal`]; Ctrl+Z and Ctrl+\ come as keys.
    /// On Unix a handler on the reading thread ends the reading at once, one on another thread
    /// within about 100 ms, and what is typed after the restore stays for the next reader; on
    /// Windows `key_within` ends within about 100 ms, a wait for a character at the next key, which
    /// is taken and reaches no later reader, and a restore just between a look and its read leaves
    /// that read waiting for Enter, to take the first of what was typed.
    Signal,
}

/// The terminal switched so that it shows nothing typed and hands each key over at once: its
/// echo and its own line editing off, Ctrl+S and Ctrl+Q no flow control, and the signal keys as
/// [`CtrlC`] says, as the terminal reads back before anything is read. The keys waiting when it
/// opens are dropped, but for a Ctrl+C found among them, typed once the switch had made it a key,
/// which comes first. On Windows it looks through at most 65,536 waiting records before they are
/// dropped, so a Ctrl+C past them, or one typed between that look and the drop, or any where the
/// look fails, goes with the rest. [`HiddenInput::restore`], or the drop, puts the settings back
/// and drops the keys typed and not read, but for those typed after a signal handler's restore.
///
/// It belongs to the thread that opened it, as a [`crate::Worker`] does, and is neither `Send`
/// nor `Sync`; another thread puts the terminal back with [`crate::restore_terminal_on_signal`].
///
/// ```compile_fail
/// fn sent<T: Send>() {}
/// sent::<secret_protection_core::HiddenInput>();
/// ```
///
/// ```compile_fail
/// fn shared<T: Sync>() {}
/// shared::<secret_protection_core::HiddenInput>();
/// ```
pub struct HiddenInput(
    crate::os::HiddenTerminal,
    std::marker::PhantomData<*const ()>,
);

impl HiddenInput {
    /// Switches the terminal of standard input, on Unix else of standard error, and refuses
    /// unless the switch reads back: `ResourceBusy` while another hidden reading of the process is
    /// open or a [`crate::TerminalState`] goes back, an error on Unix for an input set not to wait,
    /// `Interrupted` where a signal handler puts it back meanwhile. While it is open a signal
    /// handler can put it back. In a build that aborts on a panic, the first call installs a panic
    /// hook that puts the terminal back: set the program's own hook before it, as one set later
    /// replaces it. The short form of [`HiddenInput::open_with`] with the least sizes.
    pub fn open(ctrl_c: CtrlC) -> io::Result<Self> {
        Self::open_with(ctrl_c, crate::Reading::new())
    }

    /// [`HiddenInput::open`], dropping at most `reading`'s [`crate::Reading::dropped`] bytes of the
    /// keys waiting when it opens and when it is put back, on Unix. Where more wait, the opening is
    /// refused; the restore puts the settings back all the same, leaves the rest to the next reader
    /// and returns an error. Its stack is the program's to clear.
    pub fn open_with(ctrl_c: CtrlC, reading: crate::Reading) -> io::Result<Self> {
        crate::screen::restore_on_abort();
        if crate::screen::sealed() {
            return Err(crate::screen::ending());
        }
        crate::os::HiddenTerminal::open(ctrl_c, reading.dropped_bytes())
            .map(|terminal| Self(terminal, std::marker::PhantomData))
    }

    /// The next character typed, `None` at the end of the input: Enter as `'\r'` or `'\n'`, an
    /// arrow or a function key as its escape sequence, a character at a time, through a buffer
    /// that is wiped, and so any key that the terminal sends as one, such as those of a keypad in
    /// its application mode. Invalid UTF-8 is an error. Where the program was stopped on Unix and
    /// another one set the terminal meanwhile, it is hidden again before a key is taken. While the
    /// program lies in the background this waits, and takes none of another program's keys; where
    /// nothing tells whether that one has the terminal still, it is an error. On Unix a signal
    /// handled on this thread while waiting for the first byte gives `Interrupted` even with `SA_RESTART` set, and so does
    /// a request to stop ([`crate::suspend_requested`]) that came just before or on another
    /// thread, once for all that came since the last wait of this reader that ended so, and once
    /// for a request that stood when it was opened: a key that came meanwhile stays for the next
    /// call. A Ctrl+C retained at open is returned before checking for a pending suspend.
    /// On Windows Ctrl+Break can interrupt the wait for the first UTF-16 unit.
    /// After that the read finishes the character unless a handler restores the terminal,
    /// which interrupts every reading as [`CtrlC::Signal`] describes.
    pub fn next_char(&mut self) -> io::Result<Option<char>> {
        self.0.next_char(true)
    }

    /// Whether a key waits, or comes within `wait`, without reading it: what tells the Escape key
    /// from the start of an escape sequence, whose bytes come at once. A key that came in time is
    /// found also where the thread was held up meanwhile. `wait` bounds the waiting and does not
    /// date the key: one that came after the time was over, while the thread was held up, may count
    /// too. A key typed before the call is found with no time to wait too: on
    /// Windows every input record waiting at the call is looked at first, and with no time none
    /// that comes after. Ctrl+Space and Ctrl+@, U+0000, are found there where the keyboard's
    /// layout types it with Ctrl and Shift, as the US one does. A signal or a request to stop on
    /// Unix, as for [`HiddenInput::next_char`], and a restore by a signal handler end the wait with
    /// `Interrupted`. A Ctrl+C retained at open makes this return `true` before any wait or
    /// suspend check. On Unix the end of the input counts as a key that waits, as where the
    /// terminal was closed: the next [`HiddenInput::next_char`] then gives `None`, or the system's
    /// error, as in the background once the shell that would bring it back is gone. It hides the
    /// terminal again as that does, and in the background another program's keys count as none.
    pub fn key_within(&mut self, wait: Duration) -> io::Result<bool> {
        self.0.key_within(wait)
    }

    /// Writes `text` where the prompt of [`crate::read_hidden_line`] goes; nowhere when no
    /// terminal is open for writing.
    pub fn write(&mut self, text: &str) -> io::Result<()> {
        self.0.write(text)
    }

    /// Puts the settings back once the keys typed and not read are dropped; an error when the
    /// terminal did not take them back or the keys could not be dropped. After a signal handler
    /// put the terminal back, the keys typed since, which it showed, stay for the next reader.
    /// Where a reading ended because another program set the terminal and may have it still, that
    /// one's settings stay, and this is an error.
    pub fn restore(mut self) -> io::Result<()> {
        self.0.restore()
    }
}

impl std::fmt::Debug for HiddenInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HiddenInput")
    }
}
