// long: the hidden terminal, its signal handler's slot and the waits they share, which read best
// together.
//! The terminal of a hidden line on Unix: its echo, its own line editing and its signal keys off,
//! checked by reading the settings back, and the settings it had restored after. Only descriptors
//! the process holds are used, as a worker isolated from opening files has them. A signal handler
//! can put the settings back too ([`restore_on_signal`]).
#![allow(
    unsafe_code,
    reason = "isatty, fcntl, fstat, tcgetattr, tcsetattr, tcflush, read, write, poll, pselect, \
              close and pthread_sigmask are foreign functions"
)]

use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicU32, AtomicUsize, Ordering, fence};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::front::{
    Place, asked, come_to_front, has_in_front, number_in_front, place, unless_behind,
    wait_no_longer,
};
use super::screen::{Node, terminal_node};
use super::signals::pause;
use crate::input::CtrlC;
use crate::os::claim::Claim;

/// What a hidden line switches off in the local modes: echo, the terminal's own line editing, and
/// Ctrl+C, Ctrl+Z and Ctrl+\ as signals, so that every way out of the reading restores it. A
/// reading that leaves Ctrl+C a signal turns ISIG on again and makes the others keys.
const LOCAL_OFF: libc::tcflag_t =
    libc::ECHO | libc::ECHONL | libc::ICANON | libc::IEXTEN | libc::ISIG;

/// The control keys a hidden reading may change: how a read waits, and the quit and suspend keys
/// (macOS's delayed suspend too), which a reading that leaves Ctrl+C a signal makes keys.
#[cfg(target_vendor = "apple")]
const CHANGED_KEYS: [usize; 6] = [
    libc::VMIN,
    libc::VTIME,
    libc::VINTR,
    libc::VQUIT,
    libc::VSUSP,
    libc::VDSUSP,
];
#[cfg(not(target_vendor = "apple"))]
const CHANGED_KEYS: [usize; 5] = [
    libc::VMIN,
    libc::VTIME,
    libc::VINTR,
    libc::VQUIT,
    libc::VSUSP,
];

/// The keys of [`CHANGED_KEYS`] after the wait settings and interrupt key.
const SIGNAL_KEYS: usize = 3;

/// What it switches off in the input modes: Ctrl+C on a break, and what would change or lose a
/// typed key: Ctrl+S and Ctrl+Q as flow control, a dropped carriage return (Enter), and the
/// eighth bit of a byte, which UTF-8 needs.
const INPUT_OFF: libc::tcflag_t = libc::BRKINT | libc::IXON | libc::IGNCR | libc::ISTRIP;

/// Ctrl+C as a key, as the terminal hands it over once its signal keys are off.
const CTRL_C: u8 = 0x03;

/// Local-mode bits the terminal changes by itself, which are no settings to put back: PENDIN,
/// which macOS sets when line editing comes back on, and FLUSHO, which Ctrl+O switches there and
/// which drops all output while it is on.
const LOCAL_STATE: libc::tcflag_t = libc::PENDIN | libc::FLUSHO;

/// A terminal that shows nothing typed on it until [`HiddenTerminal::restore`] or the drop.
pub(crate) struct HiddenTerminal {
    /// Where the keys are read.
    input: RawFd,
    /// Where the prompt goes, when a terminal is open for writing.
    output: Option<RawFd>,
    original: libc::termios,
    /// The group in front when it was switched ([`number_in_front`]).
    front: libc::pid_t,
    /// The hidden settings with reads that do not wait, once they read back: a drain needs them,
    /// as a read in line-editing mode waits for a whole line, and a reading is hidden while the
    /// terminal has them, but for that wait.
    draining: Option<libc::termios>,
    /// The most bytes a drain reads and drops: the input left before and after a reading, such as
    /// the rest of a pasted text ([`crate::Reading::dropped`]).
    dropped: usize,
    /// A Ctrl+C that the opening's drain found among the keys it dropped, typed once the switch
    /// had made it a key: it comes first, as the person meant to cancel.
    ctrl_c_kept: bool,
    /// Whether the switch was done: before, a handler's restore can be followed by the switch's
    /// next step, which hides the terminal again.
    opened: bool,
    restored: bool,
    /// Whether another program has set the terminal since, and may have it still: nothing more is
    /// read, and what that one set stays.
    left: bool,
    /// The generation of its claim of the slot a signal handler restores from, where it holds it.
    lease: Option<usize>,
    /// The process that switched it: a child of `fork` that drops a copy leaves the terminal alone.
    switched_by: u32,
    /// The request to stop that a wait for a key ended for last ([`crate::signals`]).
    suspend_told: Option<usize>,
    /// Its own copies of the descriptors it uses, closed once the restore and any handler at work
    /// on it are done.
    copies: Vec<std::os::fd::OwnedFd>,
}

/// Whether a hidden reading has a terminal switched now; one at a time in the process. Two names
/// of one terminal, such as `/dev/tty` and its own node, have different device numbers, and a
/// second switch would take the first's hidden settings for those to restore.
static CLAIM: Claim = Claim::new();

/// Whether that claim is held now.
pub(super) fn claimed_now() -> bool {
    CLAIM.is_held()
}

/// Gives the claim up, the settings being back, and with it SIGTSTP where it was taken for the
/// claim ([`super::signals::terminal_back`]).
fn unclaim() {
    CLAIM.give_up();
    super::signals::terminal_back();
}

impl HiddenTerminal {
    /// The terminal of standard input, else of standard error, where a worker on the terminal has
    /// it, as far as it is open for reading; the prompt goes to the first of it, standard error
    /// and standard output that is the same terminal open for writing, else to any of them that
    /// is a terminal open for writing. A drain drops at most `dropped` bytes.
    pub(crate) fn open(ctrl_c: CtrlC, dropped: usize) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        // Each stream is copied first and the copy checked: another thread that points a standard
        // stream elsewhere meanwhile moves neither the reading, nor its restore, nor a handler's.
        // A stream to read whose copy fails cannot be judged, and refuses the reading.
        let streams = [libc::STDIN_FILENO, libc::STDERR_FILENO, libc::STDOUT_FILENO];
        let mut copies: [Option<std::os::fd::OwnedFd>; 3] = [None, None, None];
        let raw = |copy: &Option<std::os::fd::OwnedFd>| copy.as_ref().map(AsRawFd::as_raw_fd);
        let mut reading = None;
        for index in [0, 1] {
            copies[index] = copy_of(streams[index])?;
            if raw(&copies[index]).is_some_and(|copy| terminal_for(copy, libc::O_RDONLY)) {
                reading = Some(index);
                break;
            }
        }
        let reading = reading.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "neither standard input nor standard error is a terminal to read",
            )
        })?;
        let input = raw(&copies[reading]).unwrap_or(-1);
        within_reach(input)?;
        // The prompt: the same terminal first, `/dev/tty`, as `< /dev/tty` gives it, being a
        // device of its own; a stream whose copy fails gets none.
        for index in [1, 2] {
            if copies[index].is_none() {
                copies[index] = copy_of(streams[index]).ok().flatten();
            }
        }
        let writable =
            |index: usize| raw(&copies[index]).filter(|&copy| terminal_for(copy, libc::O_WRONLY));
        // The whole node: two terminals of separate devpts mounts can share a device number.
        let same =
            |copy: RawFd| terminal_node(copy).is_some_and(|own| Some(own) == terminal_node(input));
        let chosen = [reading, 1, 2]
            .into_iter()
            .find(|&index| writable(index).is_some_and(same))
            .or_else(|| {
                [reading, 1, 2]
                    .into_iter()
                    .find(|&index| writable(index).is_some())
            });
        let output = chosen.and_then(writable);
        let mut terminal = Self::on_dropping(input, output, ctrl_c, dropped)?;
        // Only the copies in use stay, closed after the restore.
        for (index, copy) in copies.into_iter().enumerate() {
            if index == reading || Some(index) == chosen {
                terminal.copies.extend(copy);
            }
        }
        Ok(terminal)
    }

    /// [`HiddenTerminal::on_dropping`] with the least bound on what a drain drops, for the tests.
    #[cfg(test)]
    pub(crate) fn on(input: RawFd, output: Option<RawFd>, ctrl_c: CtrlC) -> io::Result<Self> {
        Self::on_dropping(input, output, ctrl_c, crate::Reading::LEAST_DROPPED_BYTES)
    }

    /// Switches the terminal on `input`, and refuses before reading anything unless the switch
    /// reads back; a drain drops at most `dropped` bytes. Break conditions on a serial line stop
    /// raising Ctrl+C too.
    fn on_dropping(
        input: RawFd,
        output: Option<RawFd>,
        ctrl_c: CtrlC,
        dropped: usize,
    ) -> io::Result<Self> {
        // A read that does not wait ends the line at once, and a drain cannot tell an empty queue
        // from a refusal: such an input is refused before anything changes.
        // SAFETY: fcntl with F_GETFL takes integers and only asks.
        let flags = unsafe { libc::fcntl(input, libc::F_GETFL) };
        if flags == -1 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_NONBLOCK != 0 {
            return Err(io::Error::other(
                "the terminal input is set not to wait for keys (O_NONBLOCK); nothing was read",
            ));
        }
        let node = terminal_node(input).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "the input is no terminal; nothing was read",
            )
        })?;
        if output.is_some_and(|output| terminal_node(output).is_none()) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the prompt's output is no terminal; nothing was read",
            ));
        }
        // The terminal is claimed before its settings are read: another reading's hidden ones are
        // no settings to put back.
        if !CLAIM.take() {
            return Err(reading_busy());
        }
        let (mut original, front) = match found_in_front(input, asked()) {
            Ok(found) => found,
            Err(error) => {
                unclaim();
                return Err(error);
            }
        };
        // Neither the hidden settings nor the restore sets the terminal's own bits again: FLUSHO
        // left on by a Ctrl+O would drop the prompt and all output after the reading.
        original.c_lflag &= !LOCAL_STATE;
        // From here on every way out restores the settings, whatever went through. A signal
        // handler can restore them too, from the moment before they change.
        let mut terminal = Self {
            input,
            output,
            original,
            draining: None,
            dropped,
            ctrl_c_kept: false,
            opened: false,
            restored: false,
            left: false,
            front,
            lease: HANDLER.claim(input, &original, front, node, false),
            switched_by: std::process::id(),
            suspend_told: None,
            copies: Vec::new(),
        };
        // Looked at once the claim is up, which a panic hook that seals later finds and puts back.
        if crate::screen::sealed() {
            return Err(crate::screen::ending());
        }
        // A stop from here on would leave the terminal hidden for the shell.
        super::signals::terminal_switching()?;
        terminal.hide(hidden_from(&original, ctrl_c))?;
        terminal.opened = true;
        Ok(terminal)
    }

    /// Switches the terminal to the settings `hidden`, whose reads do not wait, drops what waits
    /// there, and has reads wait from then on.
    fn hide(&mut self, mut hidden: libc::termios) -> io::Result<()> {
        self.draining = None;
        self.switch(&hidden)?;
        // tcsetattr succeeds when any one of the changes was made: what reads back decides.
        self.unless_cancelled(switched(self.input, &hidden))?;
        // A handler that put the settings back meanwhile left a terminal the drain would wait on.
        if self.cancelled_by_signal() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        // Keys waiting now, which the terminal may have shown or another program put in, are no
        // part of the line: read and dropped without waiting, those still on their way included.
        // A failed drain is not tried again on the way out, which would drop more than allowed.
        let Some(ctrl_c) = self.drain() else {
            // A handler's restore stops the drain.
            if self.cancelled_by_signal() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            return Err(io::Error::other(
                "the input waiting before the reading could not be dropped whole: some of it may \
                 be gone, and no line was read",
            ));
        };
        self.ctrl_c_kept |= ctrl_c;
        self.draining = Some(hidden);
        hidden.c_cc[libc::VMIN] = 1;
        self.switch(&hidden)?;
        self.unless_cancelled(switched(self.input, &hidden))?;
        if self.cancelled_by_signal() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }

    /// Whether the terminal has other settings by now than a hidden reading's, and would show what
    /// is typed or keep it from the reading: a shell sets its own while this program is stopped,
    /// and those it found first as it brings the program back. A terminal that does not answer is
    /// left to the read, which tells the end.
    fn is_shown(&self) -> bool {
        self.draining.is_some_and(|mut hidden| {
            hidden.c_cc[libc::VMIN] = 1;
            settings(self.input).is_ok_and(|now| !has_taken(&now, &hidden))
        })
    }

    /// Hides the terminal again where it [`HiddenTerminal::is_shown`], and drops what was typed
    /// meanwhile, once this program has it in front; until then another one has it, and keeps what
    /// it set. An error where nothing tells which of the two it is, as in a worker, and from then
    /// on, as from the first time on that it could not be hidden again.
    fn hide_again(&mut self) -> io::Result<()> {
        if self.left {
            return Err(set_by_another());
        }
        if self.opened && self.draining.is_none() {
            return Err(io::Error::other(
                "the terminal could not be hidden again after another program set it: nothing \
                 more is read",
            ));
        }
        let Some(hidden) = self.draining.filter(|_| self.is_shown()) else {
            return Ok(());
        };
        if self.cancelled_by_signal() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match has_in_front(self.input) {
            Some(true) => self.hide(hidden),
            Some(false) => Ok(()),
            None => {
                self.left = true;
                // A signal handler leaves that program its settings too.
                self.give_up_slot();
                Err(set_by_another())
            }
        }
    }

    /// Gives up the slot a signal handler restores from, where it holds it.
    fn give_up_slot(&mut self) {
        if self.lease.take().is_some() {
            HANDLER.release();
        }
    }

    /// Sets hidden settings, only while no handler took the restore up, which waits for this call:
    /// none hides the terminal again after a handler's restore.
    fn switch(&self, hidden: &libc::termios) -> io::Result<()> {
        let _turn = SwitchTurn::take(self.lease).ok_or(io::ErrorKind::Interrupted)?;
        set(self.input, hidden)
    }

    /// Whether a signal handler took up putting back the settings this terminal holds the slot
    /// for, whether or not its calls went through.
    fn cancelled_by_signal(&self) -> bool {
        cancelled_in(self.lease)
    }

    /// Recheck after asking who is in front. A handler can run during that lookup.
    /// A request to suspend interrupts only a wait for a character's first byte.
    fn interrupted(&mut self, takes_suspend: bool) -> bool {
        let asked = takes_suspend && crate::signals::untold_suspend(&mut self.suspend_told);
        asked || self.cancelled_by_signal()
    }

    /// `result`, or `Interrupted` where a signal handler has put the settings back meanwhile,
    /// which a read-back then finds.
    fn unless_cancelled(&self, result: io::Result<()>) -> io::Result<()> {
        match result {
            Err(_) if self.cancelled_by_signal() => Err(io::ErrorKind::Interrupted.into()),
            other => other,
        }
    }

    /// Writes `text` where the prompt goes, if anywhere.
    pub(crate) fn write(&mut self, text: &str) -> io::Result<()> {
        let Some(output) = self.output else {
            return Ok(());
        };
        let mut rest = text.as_bytes();
        while !rest.is_empty() {
            // SAFETY: write reads at most `rest.len()` bytes of `rest`, which lives for the call.
            let written = unsafe { libc::write(output, rest.as_ptr().cast(), rest.len()) };
            match usize::try_from(written) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => rest = rest.get(written..).unwrap_or_default(),
                Err(_) if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(io::Error::last_os_error()),
            }
        }
        Ok(())
    }

    /// The next character typed, or `None` at the end of the input. Its bytes come one at a time
    /// into a buffer that is wiped when the character is whole. A signal that cuts the wait for a
    /// character short is `Interrupted` where `interruptible`, and so are the requests to stop that
    /// came before the wait or on another thread, once for all of them and before a key that came
    /// meanwhile; within a character the read goes on.
    /// Once a signal handler has put the settings back, every reading is `Interrupted`. A handler
    /// of this thread runs only while the reading waits, never between a look at its mark and a
    /// read. Before each wait, and before the read of a character's first byte, the terminal is
    /// looked at, and hidden again where something else set it meanwhile. While another program is
    /// in front, the reading waits and takes no key; once nobody is left who brings this one there,
    /// it ends with the error that the system gives a read there, whether or not a key comes.
    pub(crate) fn next_char(&mut self, interruptible: bool) -> io::Result<Option<char>> {
        let (input, lease) = (self.input, self.lease);
        let cancelled = move || cancelled_in(lease);
        let mut first = true;
        // Whether the system refused the last read because another program is in front, and
        // whether it refused one, with this program in front by the time that was asked.
        let (mut behind, mut refused) = (false, false);
        crate::input::utf8_char(|byte| {
            loop {
                if first && !cancelled() {
                    self.hide_again()?;
                    if std::mem::take(&mut self.ctrl_c_kept) {
                        *byte = CTRL_C;
                        return Ok(true);
                    }
                }
                let blocked = SignalsBlocked::new()?;
                // The handler of Ctrl+Z only records it: one that ran before the signals were
                // blocked, or on another thread, cuts no wait of this one short.
                if self.interrupted(first && interruptible) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                // Waits of 100 ms, so that a handler on another thread ends the reading soon. From
                // behind, the keys that wait are another program's: the time alone passes.
                let watched = (!std::mem::take(&mut behind)).then_some(input);
                match wait_for(watched, Some(Duration::from_millis(100)), Some(&blocked))? {
                    // Put back or asked on another thread meanwhile: the key stays for the next
                    // reader, or for the next reading.
                    Waited::Key if self.interrupted(first && interruptible) => {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    Waited::Key if first => match self.key_waiting() {
                        Key::Another => {
                            behind = true;
                            continue;
                        }
                        Key::Shown => continue,
                        Key::Readings => {}
                    },
                    Waited::Key => {}
                    Waited::Signal if cancelled() || (first && interruptible) => {
                        crate::signals::untold_suspend(&mut self.suspend_told);
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    // A handler of another thread may come while that is asked.
                    Waited::Time if self.is_left() => {
                        return Err(if self.interrupted(first && interruptible) {
                            io::ErrorKind::Interrupted.into()
                        } else {
                            io::Error::from_raw_os_error(libc::EIO)
                        });
                    }
                    Waited::Signal | Waited::Time => {
                        refused = false;
                        continue;
                    }
                }
                #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
                tests::around_a_read(tests::Read::Next);
                let read = read_unless(input, cancelled, std::slice::from_mut(byte));
                drop(blocked);
                let read = match read {
                    Some(read) if !cancelled() => read,
                    // A key that came after another thread's handler put the settings back.
                    _ => return Err(io::ErrorKind::Interrupted.into()),
                };
                match read {
                    Ok(0) => return Ok(false),
                    Ok(_) => {
                        first = false;
                        return Ok(true);
                    }
                    Err(error)
                        if error.kind() == io::ErrorKind::Interrupted
                            && !(first && interruptible) => {}
                    Err(error) if first && error.raw_os_error() == Some(libc::EIO) => {
                        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
                        tests::around_a_read(tests::Read::Refused);
                        match place(input) {
                            _ if self.interrupted(interruptible) => {
                                return Err(io::ErrorKind::Interrupted.into());
                            }
                            // Another program came to the front just before the read.
                            Place::Behind => (behind, refused) = (true, false),
                            // And this one was brought back since. Refused in front too, the
                            // terminal is gone.
                            Place::Front if !refused => refused = true,
                            Place::Front | Place::Left | Place::Untold => return Err(error),
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
        })
    }

    /// Whether this program lies behind another one for good, where the system refuses every read.
    fn is_left(&self) -> bool {
        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
        tests::around_a_read(tests::Read::Over);
        matches!(place(self.input), Place::Left)
    }

    /// Whose a key is that waits at the terminal before a character's first byte. Who is in front is
    /// asked first: a shell sets the terminal before it brings a program there.
    fn key_waiting(&self) -> Key {
        match place(self.input) {
            Place::Behind => Key::Another,
            // The read is refused, which tells the caller.
            Place::Left => Key::Readings,
            Place::Front | Place::Untold if self.is_shown() => Key::Shown,
            Place::Front | Place::Untold => Key::Readings,
        }
    }

    /// Whether a key waits, or comes within `wait`, in waits of 100 ms. A signal cuts the wait
    /// short as `Interrupted`; after a restore by a signal handler, and for a request to stop, it
    /// ends `Interrupted` too, at once on the handler's thread, else within 100 ms, also where a key
    /// came or the time ran out meanwhile. The end of the input waits as a key does, so that a
    /// caller that looks until a key comes goes on to the read, which tells the end; so does the
    /// error of a read where nobody is left who brings the program to the front. The terminal is
    /// looked at as before a read ([`HiddenTerminal::next_char`]), and another program's keys are
    /// none here either.
    pub(crate) fn key_within(&mut self, wait: Duration) -> io::Result<bool> {
        looks_within(Instant::now, wait, |left| {
            if !self.cancelled_by_signal() {
                self.hide_again()?;
                if self.ctrl_c_kept {
                    return Ok(true);
                }
            }
            let blocked = SignalsBlocked::new()?;
            if self.interrupted(true) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let began = Instant::now();
            let mut waited = wait_for(Some(self.input), Some(left), Some(&blocked))?;
            let key = matches!(waited, Waited::Key).then(|| self.key_waiting());
            if matches!(key, Some(Key::Another)) {
                let left = left.saturating_sub(began.elapsed());
                waited = wait_for(None, Some(left), Some(&blocked))?;
            }
            drop(blocked);
            // Checking the foreground group can itself take time. Give a handler that ran
            // during that check the same precedence as one that ran during the wait.
            let ready = match waited {
                Waited::Signal => false,
                Waited::Time => self.is_left(),
                Waited::Key => matches!(key, Some(Key::Readings)),
            };
            if self.interrupted(true) || matches!(waited, Waited::Signal) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(ready)
        })
    }

    /// Puts back the settings it found, once, and gives up the slot a signal handler restores
    /// from. What is left after Enter, such as the rest of a pasted text, is dropped first, read
    /// under hidden settings read back as not waiting, so that the next reader, often the shell,
    /// does not take it. A failed drain or restore is an error, after the settings were put back
    /// as far as the terminal took them. So is a terminal that has the settings of the program for
    /// which the reading ended, which stay; where it has the reading's own again, it is put back.
    pub(crate) fn restore(&mut self) -> io::Result<()> {
        if std::mem::replace(&mut self.restored, true) {
            return Ok(());
        }
        // A child of `fork` shares the terminal with the reading its parent may still be doing.
        let own = self.switched_by == std::process::id();
        let restored = if !own {
            Ok(())
        } else if self.left && self.is_shown() {
            Err(set_by_another())
        } else {
            self.put_back()
        };
        // The slot goes last: until the settings are back, a handler finds them there, as one
        // whose thread ends the process next.
        self.give_up_slot();
        if own {
            unclaim();
        } else {
            // Another thread of the parent may have held the turn at SIGTSTP at the fork.
            CLAIM.give_up();
        }
        restored
    }

    fn put_back(&mut self) -> io::Result<()> {
        // A handler that asks for the terminal ends the wait and has cancelled the claim by then.
        let before = asked();
        if !self.cancelled_by_signal() && come_to_front(self.input, before).is_err() {
            return self.put_back_after_handler();
        }
        let drained = self.draining.is_none_or(|draining| {
            self.switch(&draining).is_ok()
                && switched(self.input, &draining).is_ok()
                && self.drain().is_some()
        });
        // A handler that came before stopped the drain; one that comes now waits for the turn,
        // and leaves the settings this puts back, and the keys typed after them, alone.
        let Some(turn) = SwitchTurn::take(self.lease) else {
            return self.put_back_after_handler();
        };
        // After a reading that ended as it should, what arrived since the drain goes too, just
        // before the settings come back. TCSAFLUSH would do both at once, but it first waits
        // until all output is sent, which a terminal whose output is stopped never does; a key
        // typed between the two calls goes to the next reader.
        #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
        tests::after_the_drain();
        let flushed = self.draining.is_none() || !drained || flush_input(self.input).is_ok();
        let back = self.set_original();
        if back.is_ok()
            && let Some(lease) = self.lease
        {
            HANDLER.back.store(lease, Ordering::SeqCst);
        }
        drop(turn);
        back?;
        if !drained || !flushed {
            return Err(io::Error::other(
                "the input left after the reading could not be dropped",
            ));
        }
        Ok(())
    }

    /// After a signal handler took up the restore: what it did not confirm is done here, the
    /// flush of the input that waited and the settings. Keys typed after its restore showed, and
    /// stay for the next reader where its flush went through. A terminal that another program has
    /// in front by then keeps what that one set.
    fn put_back_after_handler(&mut self) -> io::Result<()> {
        // Its restore is seen whole before the flush is decided.
        while HANDLER.acting.busy() {
            std::thread::yield_now();
        }
        unless_behind(self.input, self.front, || self.finish_after_handler())
            .unwrap_or_else(left_behind)
    }

    fn finish_after_handler(&mut self) -> io::Result<()> {
        // The handler's flush stands only once the switch was done; before, keys may have come
        // under hidden settings set again after it.
        let flushed = self.opened
            && self
                .lease
                .is_some_and(|lease| HANDLER.flushed.load(Ordering::Acquire) == lease)
            || flush_input(self.input).is_ok();
        self.set_original()?;
        if !flushed {
            return Err(io::Error::other(
                "the input waiting at the signal could not be dropped",
            ));
        }
        Ok(())
    }

    /// Puts the settings found back and reads them back.
    fn set_original(&mut self) -> io::Result<()> {
        set(self.input, &self.original)?;
        if !same(&settings(self.input)?, &self.original) {
            return Err(io::Error::other(
                "the terminal did not take back its settings",
            ));
        }
        Ok(())
    }

    /// Reads and drops up to its `dropped` bytes, with reads that do not wait (VMIN 0), and says
    /// whether it reached the end of what was waiting. On Linux such a read first takes in the
    /// input still on its way to the terminal.
    fn drain(&mut self) -> Option<bool> {
        let lease = self.lease;
        drop_waiting(self.input, self.dropped, move || cancelled_in(lease))
    }
}

/// Every signal blocked on this thread while it lives, and the mask it found put back after: a
/// handler of this thread then runs only where [`wait_readable`] unblocks them for its wait.
pub(super) struct SignalsBlocked {
    pub(super) before: libc::sigset_t,
}

impl SignalsBlocked {
    pub(super) fn new() -> io::Result<Self> {
        Self::all_but(None)
    }

    /// Every signal but SIGTTOU, for a write to a terminal: a background job that writes where
    /// `stty tostop` is set is still stopped.
    pub(super) fn for_output() -> io::Result<Self> {
        Self::all_but(Some(libc::SIGTTOU))
    }

    /// SIGTTOU alone, for a change of a terminal, or a write to it, that stops no program behind
    /// another one. Safe in a handler.
    pub(super) fn output_stop() -> io::Result<Self> {
        Self::one(libc::SIGTTOU)
    }

    /// SIGTTIN alone, for a read that stops no program behind another one.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn input_stop() -> io::Result<Self> {
        Self::one(libc::SIGTTIN)
    }

    fn one(signal: libc::c_int) -> io::Result<Self> {
        // SAFETY: an all-zero set is valid; sigemptyset and sigaddset write it.
        let one = unsafe {
            let mut one: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut one);
            libc::sigaddset(&raw mut one, signal);
            one
        };
        Self::of(&one)
    }

    fn all_but(kept: Option<libc::c_int>) -> io::Result<Self> {
        // SAFETY: an all-zero set is valid; sigfillset fills it and sigdelset takes one signal out.
        let all = unsafe {
            let mut all: libc::sigset_t = std::mem::zeroed();
            libc::sigfillset(&raw mut all);
            if let Some(signal) = kept {
                libc::sigdelset(&raw mut all, signal);
            }
            all
        };
        Self::of(&all)
    }

    fn of(signals: &libc::sigset_t) -> io::Result<Self> {
        // SAFETY: an all-zero set is valid; pthread_sigmask reads the one and writes the mask it
        // replaces into the other, both living for the call.
        unsafe {
            let mut before: libc::sigset_t = std::mem::zeroed();
            match libc::pthread_sigmask(libc::SIG_BLOCK, signals, &raw mut before) {
                0 => Ok(Self { before }),
                error => Err(io::Error::from_raw_os_error(error)),
            }
        }
    }
}

impl Drop for SignalsBlocked {
    fn drop(&mut self) {
        // SAFETY: puts back the mask this guard found, which lives for the call.
        unsafe {
            libc::pthread_sigmask(
                libc::SIG_SETMASK,
                &raw const self.before,
                std::ptr::null_mut(),
            )
        };
    }
}

/// The threads of this process at a step that must end before a terminal's claim or a descriptor
/// changes hands, counted with the process's id: a child of `fork` inherits a count of threads it
/// does not have, and leaves it aside. Atomics alone, so signal handlers count themselves too.
pub(super) struct Busy(AtomicUsize);

/// The low bits count, the others hold the process id; Linux's ids stay below 2^22. A descendant
/// whose id comes round to that of the ancestor that left a count behind takes it for its own.
const COUNT_BITS: u32 = if usize::BITS == 64 { 16 } else { 10 };
const COUNT: usize = (1 << COUNT_BITS) - 1;

impl Busy {
    pub(super) const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    fn stamp() -> usize {
        // getpid may be called in a handler.
        usize::try_from(std::process::id()).unwrap_or(0) << COUNT_BITS
    }

    /// Counts the caller in, and whether it was: a full count takes no more, and a caller not
    /// counted does not take the step, as nothing would wait for it.
    #[must_use]
    pub(super) fn enter(&self) -> bool {
        self.enter_as(Self::stamp())
    }

    /// As [`Busy::enter`], for the process `stamp` names.
    fn enter_as(&self, stamp: usize) -> bool {
        self.0
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |word| {
                if word & !COUNT != stamp {
                    Some(stamp | 1)
                } else {
                    (word & COUNT < COUNT).then(|| word + 1)
                }
            })
            .is_ok()
    }

    pub(super) fn leave(&self) {
        let stamp = Self::stamp();
        let _ = self
            .0
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |word| {
                (word & !COUNT == stamp && word & COUNT != 0).then(|| word - 1)
            });
    }

    /// Whether a thread of this process is at that step now.
    pub(super) fn busy(&self) -> bool {
        let word = self.0.load(Ordering::SeqCst);
        word & COUNT != 0 && word & !COUNT == Self::stamp()
    }
}

/// Whose a key is that waits at a hidden reading's terminal.
#[derive(Clone, Copy, Debug)]
enum Key {
    /// The reading's own, or the read tells why there is none.
    Readings,
    /// Typed while the terminal showed it, and dropped as the terminal is hidden again.
    Shown,
    /// The program's in front, behind which this one waits.
    Another,
}

/// What a wait for a key ended with.
pub(super) enum Waited {
    /// A read would not wait: a key has come, or the input is at its end, as where its terminal was
    /// closed, which only the read tells.
    Key,
    Signal,
    Time,
}

/// Whether `look` finds a key within `wait`: it looks again and again, each time told how long it
/// may wait for one, 100 ms at most. The last look comes once the time is up and waits no more: a
/// key that came in time is found by it, also where this thread was held up after the look before.
/// The time is the clock's, `now`, which a test gives itself.
fn looks_within(
    mut now: impl FnMut() -> Instant,
    wait: Duration,
    mut look: impl FnMut(Duration) -> io::Result<bool>,
) -> io::Result<bool> {
    let deadline = now().checked_add(wait);
    loop {
        let left = deadline.map_or(wait, |end| end.saturating_duration_since(now()));
        if look(left.min(Duration::from_millis(100)))? {
            return Ok(true);
        }
        if left.is_zero() {
            return Ok(false);
        }
    }
}

/// The error of a reading, and of its restore, whose terminal another program set.
fn set_by_another() -> io::Error {
    io::Error::other(
        "another program set the terminal during the reading, and may have it still: nothing more \
         is read, and the terminal stays as it is",
    )
}

/// Waits until `input` has a key to read, or `left` runs out where there is one, as [`wait_for`].
pub(super) fn wait_readable(
    input: RawFd,
    left: Option<Duration>,
    blocked: Option<&SignalsBlocked>,
) -> io::Result<Waited> {
    wait_for(Some(input), left, blocked)
}

/// Waits until `input`, where one is given, has a key to read, or `left` runs out where there is
/// one, with the signals that `blocked` found unblocked for the wait alone, as pselect does it at
/// once; without it the thread's signals are as they are.
fn wait_for(
    input: Option<RawFd>,
    left: Option<Duration>,
    blocked: Option<&SignalsBlocked>,
) -> io::Result<Waited> {
    if input.is_some_and(|input| {
        input < 0 || usize::try_from(input).is_ok_and(|index| index >= libc::FD_SETSIZE)
    }) {
        return Err(io::Error::other("the descriptor is beyond pselect's reach"));
    }
    #[allow(
        clippy::unnecessary_fallible_conversions,
        reason = "c_long is 64 bits on 64-bit targets but 32 on 32-bit ones, where this can fail"
    )]
    let timeout = left.map(|left| libc::timespec {
        tv_sec: libc::time_t::try_from(left.as_secs()).unwrap_or(libc::time_t::MAX),
        tv_nsec: libc::c_long::try_from(left.subsec_nanos()).unwrap_or(0),
    });
    let timeout = timeout
        .as_ref()
        .map_or(std::ptr::null(), std::ptr::from_ref);
    let mask = blocked.map_or(std::ptr::null(), |blocked| &raw const blocked.before);
    // SAFETY: an all-zero fd_set is valid and FD_ZERO clears it again; the descriptor is below
    // FD_SETSIZE (above); pselect reads and writes the set and reads the timeout and the mask,
    // which live for the call.
    let ready = unsafe {
        let mut readable: libc::fd_set = std::mem::zeroed();
        libc::FD_ZERO(&mut readable);
        if let Some(input) = input {
            libc::FD_SET(input, &mut readable);
        }
        libc::pselect(
            input.map_or(0, |input| input + 1),
            &mut readable,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            timeout,
            mask,
        )
    };
    match ready {
        -1 if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => Ok(Waited::Signal),
        -1 => Err(io::Error::last_os_error()),
        0 => Ok(Waited::Time),
        _ => Ok(Waited::Key),
    }
}

/// Reads and drops what waits on `input`, never more than `budget` bytes, and says whether a
/// Ctrl+C was among them, `None` where that was not all of it: with the budget spent, input still
/// waiting, which `poll` sees without reading it, makes the answer `None`. So does `stop`, asked
/// before each read: a signal handler that put the settings back has left a terminal whose reads
/// wait for a whole line.
fn drop_waiting(input: RawFd, budget: usize, stop: impl Fn() -> bool) -> Option<bool> {
    let mut sink = Zeroizing::new([0u8; 256]);
    let mut left = budget;
    let mut ctrl_c = false;
    loop {
        // From the look at the mark through the read every signal waits: a handler of this thread
        // runs between reads only, never puts the terminal back between the look and the read.
        let Ok(blocked) = SignalsBlocked::new() else {
            return None;
        };
        if left == 0 {
            return (!stop() && !waiting(input)).then_some(ctrl_c);
        }
        let most = sink.len().min(left);
        let read = read_unless(input, &stop, sink.get_mut(..most).unwrap_or_default())?;
        drop(blocked);
        match read {
            Ok(0) => return Some(ctrl_c),
            Ok(read) => {
                // Every byte looked at, without stopping at the first: the others may be a
                // secret typed ahead.
                let bytes = sink.get(..read).unwrap_or_default();
                ctrl_c |= bytes
                    .iter()
                    .fold(false, |seen, &byte| seen | (byte == CTRL_C));
                left = left.saturating_sub(read);
            }
            Err(error) => match error.kind() {
                io::ErrorKind::Interrupted => {}
                // Nothing waiting, where another program set the input not to wait.
                io::ErrorKind::WouldBlock => return Some(ctrl_c),
                _ => return None,
            },
        }
    }
}

/// Reads what waits on `input` into `into`, for a caller that has blocked this thread's signals;
/// `None`, and nothing read, where `stop` says so. A handler on another thread waits for it, as
/// for a switch: one that put the terminal back between the look and the read would leave the read
/// waiting for a whole line.
fn read_unless(
    input: RawFd,
    stop: impl Fn() -> bool,
    into: &mut [u8],
) -> Option<io::Result<usize>> {
    let _counted = Counted::enter()?;
    if stop() {
        return None;
    }
    // SAFETY: read writes at most as many bytes as `into` has, which lives for the call.
    let read = unsafe { libc::read(input, into.as_mut_ptr().cast(), into.len()) };
    Some(usize::try_from(read).map_err(|_| io::Error::last_os_error()))
}

/// Whether input waits on `input`, asked of `poll` without waiting; a failed poll counts as yes.
fn waiting(input: RawFd) -> bool {
    loop {
        let mut entry = libc::pollfd {
            fd: input,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polls one descriptor through an entry that lives for the call.
        match unsafe { libc::poll(&mut entry, 1, 0) } {
            0 => return false,
            polled if polled > 0 => {
                return entry.revents & (libc::POLLIN | libc::POLLERR | libc::POLLNVAL) != 0;
            }
            _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            _ => return true,
        }
    }
}

impl Drop for HiddenTerminal {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// The settings of a hidden reading made from `original`, its reads not waiting: those of a
/// hidden line, or with Ctrl+C left a signal and the quit and suspend keys made keys.
fn hidden_from(original: &libc::termios, ctrl_c: CtrlC) -> libc::termios {
    let mut hidden = *original;
    hidden.c_lflag &= !LOCAL_OFF;
    hidden.c_iflag &= !INPUT_OFF;
    if ctrl_c == CtrlC::Signal {
        // NOFLSH: the terminal drops no output on Ctrl+C, such as the clearing of a private
        // screen that a write just handed over, so a leave counted done stays done.
        hidden.c_lflag |= libc::ISIG | libc::NOFLSH;
        hidden.c_cc[libc::VINTR] = CTRL_C;
        for &key in CHANGED_KEYS.get(SIGNAL_KEYS..).unwrap_or_default() {
            hidden.c_cc[key] = libc::_POSIX_VDISABLE;
        }
    }
    hidden.c_cc[libc::VMIN] = 0;
    hidden.c_cc[libc::VTIME] = 0;
    hidden
}

/// Refuses unless the terminal on `descriptor` reads back with what `hidden` switches.
fn switched(descriptor: RawFd, hidden: &libc::termios) -> io::Result<()> {
    if has_taken(&settings(descriptor)?, hidden) {
        return Ok(());
    }
    Err(io::Error::other(
        "the terminal did not take the hidden settings; nothing was read",
    ))
}

/// Whether the settings `now` have what `hidden` switches: echo, line editing and the signal keys
/// as there, the input modes off, and the changed keys.
fn has_taken(now: &libc::termios, hidden: &libc::termios) -> bool {
    let keys = |settings: &libc::termios| CHANGED_KEYS.map(|key| settings.c_cc[key]);
    let local = LOCAL_OFF | libc::NOFLSH;
    now.c_lflag & local == hidden.c_lflag & local
        && now.c_iflag & INPUT_OFF == 0
        && keys(now) == keys(hidden)
}

/// What a signal handler puts back ([`restore_on_signal`]): the settings a hidden terminal
/// changes, of the one reading a process has open, written before it switches. A generation
/// count, odd while they are written, tells the handler a torn read; atomics alone, no lock.
struct HandlerSlot {
    claimed: AtomicBool,
    /// The process that claimed it: a child of `fork` inherits the slot, and its handler leaves
    /// the parent's terminal alone.
    claimed_by: AtomicU32,
    /// The generation of the claim a handler took up the restore of, at which every reading of that
    /// claim ends, and of the claim whose flush went through: a late handler's never matches a
    /// newer claim's.
    cancelled: AtomicUsize,
    flushed: AtomicUsize,
    /// The generation of the claim one handler is putting back, or put back: another that comes
    /// meanwhile drops no input, and one that comes after leaves at once.
    taken: AtomicUsize,
    /// The generation of the claim whose reading put the settings back itself: a handler that
    /// comes before the slot is given up has nothing left to do.
    back: AtomicUsize,
    /// Handlers of this process at work on a restore now, whom a new claim waits for.
    acting: Busy,
    generation: AtomicUsize,
    /// Whether the claim hides the echo alone, for a command ([`QuietTerminal`]): the command may
    /// be reading hidden keys itself, so a stop signal's handler leaves such a claim as it is.
    echo: AtomicBool,
    input: AtomicI32,
    /// The group in front on `input` at the claim ([`number_in_front`]): another one there later has
    /// settings of its own.
    front: AtomicI32,
    /// The node of the terminal on `input`, which a handler checks before it acts there.
    node: NodeCells,
    input_modes: AtomicUsize,
    local_modes: AtomicUsize,
    keys: [AtomicU8; CHANGED_KEYS.len()],
}

static HANDLER: HandlerSlot = HandlerSlot {
    claimed: AtomicBool::new(false),
    claimed_by: AtomicU32::new(0),
    cancelled: AtomicUsize::new(0),
    flushed: AtomicUsize::new(0),
    taken: AtomicUsize::new(0),
    back: AtomicUsize::new(0),
    acting: Busy::new(),
    generation: AtomicUsize::new(0),
    echo: AtomicBool::new(false),
    input: AtomicI32::new(-1),
    front: AtomicI32::new(0),
    node: NodeCells::new(),
    input_modes: AtomicUsize::new(0),
    local_modes: AtomicUsize::new(0),
    keys: [const { AtomicU8::new(0) }; CHANGED_KEYS.len()],
};

impl HandlerSlot {
    /// Takes the slot for `original`, the settings of `input`, and returns the claim's generation;
    /// `None` where it is held, as by a reading a parent had open when it forked this process. A
    /// handler of this process still at work on an earlier claim is waited for, however long, as
    /// it would put that claim's settings back over this one; a count a `fork` left behind, of a
    /// thread the child does not have, is not.
    fn claim(
        &self,
        input: RawFd,
        original: &libc::termios,
        front: libc::pid_t,
        node: Node,
        echo: bool,
    ) -> Option<usize> {
        let (Ok(input_modes), Ok(local_modes)) = (
            usize::try_from(original.c_iflag),
            usize::try_from(original.c_lflag),
        ) else {
            return None;
        };
        let free =
            (self.claimed).compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed);
        if free.is_err() {
            return None;
        }
        while self.acting.busy() {
            std::thread::yield_now();
        }
        self.claimed_by.store(std::process::id(), Ordering::Release);
        let generation = self.generation.load(Ordering::Relaxed);
        self.generation
            .store(generation.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        self.input_modes.store(input_modes, Ordering::Relaxed);
        self.local_modes.store(local_modes, Ordering::Relaxed);
        for (slot, &key) in self.keys.iter().zip(&CHANGED_KEYS) {
            slot.store(original.c_cc[key], Ordering::Relaxed);
        }
        self.input.store(input, Ordering::Relaxed);
        self.front.store(front, Ordering::Relaxed);
        self.echo.store(echo, Ordering::Relaxed);
        self.node.store(node);
        let lease = generation.wrapping_add(2);
        self.generation.store(lease, Ordering::Release);
        Some(lease)
    }

    /// Gives the slot up, once the settings are back, and once a handler of this process still at
    /// work on the claim has ended its calls: none acts on the terminal after the reading returns.
    fn release(&self) {
        self.input.store(-1, Ordering::SeqCst);
        while self.acting.busy() {
            std::thread::yield_now();
        }
        self.claimed.store(false, Ordering::Release);
    }
}

/// The calls of a hidden reading that set its terminal or read from it, from their look at the
/// claim's mark to their end: a handler marks the claim, then waits for the one at work.
static SWITCHES: Busy = Busy::new();

/// One such call, counted while this lives.
struct Counted;

impl Counted {
    fn enter() -> Option<Self> {
        SWITCHES.enter().then_some(Self)
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        SWITCHES.leave();
    }
}

/// How many steps of 10 ms a handler waits for such a call, which takes far less: 100 ms in all.
const SWITCH_STEPS: u32 = 10;

/// The turn of a call that sets the terminal. A handler of its own thread, which could not wait
/// for it, runs before or after: every signal is blocked meanwhile but SIGTTOU, which still stops
/// a job put into the background since [`come_to_front`].
struct SwitchTurn {
    // Dropped first: a handler that runs once the signals are open waits for nothing.
    _counted: Counted,
    _blocked: Option<SignalsBlocked>,
}

impl SwitchTurn {
    /// `None` once a handler took the restore of the claim `lease` up.
    fn take(lease: Option<usize>) -> Option<Self> {
        let blocked = SignalsBlocked::for_output().ok();
        let turn = Self {
            _counted: Counted::enter()?,
            _blocked: blocked,
        };
        // Counted first: a handler that finds no call counted has shut this one out.
        (!cancelled_in(lease)).then_some(turn)
    }
}

/// The columns and rows of the terminal on standard error, else standard output, else standard
/// input ([`crate::terminal_size`]).
pub(crate) fn terminal_size() -> Option<(u16, u16)> {
    [libc::STDERR_FILENO, libc::STDOUT_FILENO, libc::STDIN_FILENO]
        .into_iter()
        .find_map(size_of)
}

/// The columns and rows the terminal of `descriptor` gives; `None` for no terminal, or a size of
/// nothing, as a serial line may have.
fn size_of(descriptor: std::os::fd::RawFd) -> Option<(u16, u16)> {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ writes the struct, which lives for the call, and fails for a descriptor
    // of no terminal.
    let read = unsafe { libc::ioctl(descriptor, libc::TIOCGWINSZ, &raw mut size) } == 0;
    (read && size.ws_col > 0 && size.ws_row > 0).then_some((size.ws_col, size.ws_row))
}

/// Puts back the settings that a hidden terminal changed, if one has them changed, from a signal
/// handler: atomics, getpid, getpgrp, tcgetpgrp, pthread_sigmask, fcntl, fstat, tcflush,
/// tcgetattr, tcsetattr, poll, open, read and close only, which a handler may call; no lock and no
/// allocation, and a wait of [`SWITCH_STEPS`] at most, for a call of the reading's own at work on
/// the terminal. The keys waiting to be read are dropped first, as at the end of a reading.
pub(crate) fn restore_on_signal() {
    // getpid may be called in a handler. Not counted, it does not act: a new claim or a release
    // would not wait for it.
    if HANDLER.claimed_by.load(Ordering::Acquire) == std::process::id() && HANDLER.acting.enter() {
        restore_claim(false);
        HANDLER.acting.leave();
    }
    // Once the claim is cancelled, so that a reading that takes the count and then finds it not
    // cancelled yet ends its wait by this.
    wait_no_longer();
}

/// The last pass before the process ends, as the panic hook's once the program's own hook has run:
/// the settings of a claim still held, a command's without echo too, put back once more, whatever
/// handler did before, the keys typed meanwhile dropped where they were hidden again, kept where
/// they were back. A reading that opens after it hides the terminal again: a best effort, no
/// promise. Whether the settings read back, or none were switched.
pub(crate) fn restore_input_finally() -> bool {
    if HANDLER.claimed_by.load(Ordering::Acquire) != std::process::id() {
        return true;
    }
    if !HANDLER.acting.enter() {
        return false;
    }
    let back = restore_claim(true);
    HANDLER.acting.leave();
    back
}

/// Waits, by `deadline`, until no handler of this process is at work on a restore, as the panic
/// hook does before the abort: one that came while the first was at it put the settings back
/// alone, and left the flush to that one.
pub(crate) fn handlers_done(deadline: std::time::Instant) {
    while HANDLER.acting.busy() && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
}

/// Opens SIGTTOU on the calling thread, which keeps it, for a thread that writes to a terminal:
/// as a background job that writes where `stty tostop` is set, it is stopped.
pub(super) fn open_output_stop() -> io::Result<()> {
    // SAFETY: an all-zero set is valid; sigemptyset and sigaddset write it, and pthread_sigmask
    // reads it, which lives for the calls.
    unsafe {
        let mut stop: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut stop);
        libc::sigaddset(&raw mut stop, libc::SIGTTOU);
        match libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const stop, std::ptr::null_mut()) {
            0 => Ok(()),
            error => Err(io::Error::from_raw_os_error(error)),
        }
    }
}

/// Takes the restore of the claim `generation` up, without a wait: false where another handler
/// has it, or has put it back.
fn take_up(generation: usize) -> bool {
    let taken = HANDLER.taken.load(Ordering::Acquire);
    taken != generation
        && HANDLER
            .taken
            .compare_exchange(taken, generation, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
}

/// The restore of the claim the slot holds, its marks scoped to that claim's generation; where it
/// is the `last` pass, without a mark or a turn, and a terminal already back left as it is.
/// Whether the terminal is back, or was not switched.
fn restore_claim(last: bool) -> bool {
    // A few tries: a torn read means a terminal was being claimed meanwhile.
    for _ in 0..4 {
        let before = HANDLER.generation.load(Ordering::Acquire);
        if before % 2 == 1 {
            // Being written: the terminal is not switched yet.
            return true;
        }
        // As a release stores -1 and then looks for counted handlers.
        let input = HANDLER.input.load(Ordering::SeqCst);
        let node = HANDLER.node.load();
        let front = HANDLER.front.load(Ordering::Relaxed);
        let echo = HANDLER.echo.load(Ordering::Relaxed);
        let input_modes = HANDLER.input_modes.load(Ordering::Relaxed);
        let local_modes = HANDLER.local_modes.load(Ordering::Relaxed);
        let keys = HANDLER
            .keys
            .each_ref()
            .map(|key| key.load(Ordering::Relaxed));
        fence(Ordering::Acquire);
        if HANDLER.generation.load(Ordering::Relaxed) != before {
            continue;
        }
        if input >= 0 && (last || !echo) {
            // Readings of this claim end from here on, whatever the calls below achieve, and none
            // switches the terminal again once the call at work has ended.
            HANDLER.cancelled.store(before, Ordering::SeqCst);
            for _ in 0..SWITCH_STEPS {
                if !SWITCHES.busy() {
                    break;
                }
                pause();
            }
            // The reading put the settings back itself: keys typed since are the next reader's.
            if HANDLER.back.load(Ordering::SeqCst) == before {
                return true;
            }
            // One handler a claim flushes and puts back, taken without a wait. One that comes
            // meanwhile sets the settings alone, as its thread may end the process before the
            // first is done; one that comes after leaves at once: no late flush drops the keys
            // typed since.
            let first = last || take_up(before);
            if !first && HANDLER.flushed.load(Ordering::Acquire) == before {
                return true;
            }
            // The calls go through a copy held for the whole restore, checked to be that terminal:
            // a thread whose table names another file by the number, or that changes meanwhile, has
            // no say.
            // The number is looked at before it is copied, the copy after: closing a copy of
            // another file, as a thread with a table of its own names one, would drop its locks.
            let here = |descriptor| stat_node(descriptor).map(NodeCells::halves) == Some(node);
            let mut back = false;
            if here(input) {
                // SAFETY: fcntl with F_DUPFD_CLOEXEC takes integers; the copy is this call's alone.
                let pinned = unsafe { libc::fcntl(input, libc::F_DUPFD_CLOEXEC, 3) };
                if pinned >= 0 {
                    // The last pass leaves a terminal already back, and its queue, as they are;
                    // one hidden again loses the keys typed meanwhile, as a reading's end would.
                    // One that another program has in front keeps what that one set.
                    let put_back =
                        || put_back_from_handler(pinned, first, input_modes, local_modes, keys);
                    back = here(pinned)
                        && (last && reads_back(pinned, input_modes, local_modes, keys)
                            || unless_behind(pinned, front, put_back) == Some(true));
                    // SAFETY: the copy made above, which nothing else holds.
                    unsafe { libc::close(pinned) };
                }
            }
            if last || !first {
                return back;
            }
            if back {
                HANDLER.flushed.store(before, Ordering::Release);
            } else {
                // Not put back: a later handler may try, as one in the owner's table.
                let _ =
                    HANDLER
                        .taken
                        .compare_exchange(before, 0, Ordering::AcqRel, Ordering::Relaxed);
            }
            return back;
        }
        return true;
    }
    false
}

/// A terminal's node in atomics of 32 bits, which every system has, written and read under the
/// slot's generation count.
pub(super) struct NodeCells([AtomicU32; 6]);

impl NodeCells {
    pub(super) const fn new() -> Self {
        Self([const { AtomicU32::new(0) }; 6])
    }

    /// The node as six halves of its three numbers.
    pub(super) fn halves(node: Node) -> [u32; 6] {
        let wide = |number: u64| {
            let [a, b, c, d, e, f, g, h] = number.to_be_bytes();
            [
                u32::from_be_bytes([a, b, c, d]),
                u32::from_be_bytes([e, f, g, h]),
            ]
        };
        let [a, b] = wide(node.0.wide());
        let [c, d] = wide(node.1.wide());
        let [e, f] = wide(node.2.wide());
        [a, b, c, d, e, f]
    }

    pub(super) fn store(&self, node: Node) {
        for (cell, half) in self.0.iter().zip(Self::halves(node)) {
            cell.store(half, Ordering::Relaxed);
        }
    }

    pub(super) fn load(&self) -> [u32; 6] {
        self.0.each_ref().map(|cell| cell.load(Ordering::Relaxed))
    }
}

/// A number of a node as its 64 bits, whatever width and sign the system gives it.
trait Wide {
    fn wide(self) -> u64;
}

impl Wide for u32 {
    fn wide(self) -> u64 {
        u64::from(self)
    }
}

impl Wide for u64 {
    fn wide(self) -> u64 {
        self
    }
}

impl Wide for i32 {
    fn wide(self) -> u64 {
        u64::from(self.cast_unsigned())
    }
}

impl Wide for i64 {
    fn wide(self) -> u64 {
        self.cast_unsigned()
    }
}

/// Whether a signal handler took up the restore of the claim `lease`, where there is one.
fn cancelled_in(lease: Option<usize>) -> bool {
    lease.is_some_and(|lease| HANDLER.cancelled.load(Ordering::SeqCst) == lease)
}

/// The modes and keys a hidden terminal changed, put back on the terminal on `input`, after a
/// flush of the keys waiting where it is to `flush`; each call again when a signal cut it short,
/// a few times at most. Whether the flush went through and the settings read back as put back.
fn put_back_from_handler(
    input: RawFd,
    flush: bool,
    input_modes: usize,
    local_modes: usize,
    keys: [libc::cc_t; CHANGED_KEYS.len()],
) -> bool {
    let (Ok(input_modes), Ok(local_modes)) = (
        libc::tcflag_t::try_from(input_modes),
        libc::tcflag_t::try_from(local_modes),
    ) else {
        return false;
    };
    let interrupted = || io::Error::last_os_error().kind() == io::ErrorKind::Interrupted;
    let mut flushed = !flush;
    for _ in 0..4 {
        if flushed {
            break;
        }
        // SAFETY: tcflush takes a descriptor and a constant, and touches no memory of this
        // process.
        flushed = unsafe { libc::tcflush(input, libc::TCIFLUSH) } == 0;
        if !flushed && !interrupted() {
            break;
        }
    }
    // SAFETY: an all-zero termios is valid, and tcgetattr fills it or fails.
    let mut now: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: as above; tcgetattr touches nothing else.
    if unsafe { libc::tcgetattr(input, &mut now) } != 0 {
        return false;
    }
    now.c_iflag = input_modes;
    now.c_lflag = local_modes;
    for (&key, value) in CHANGED_KEYS.iter().zip(keys) {
        now.c_cc[key] = value;
    }
    for _ in 0..4 {
        // SAFETY: a termios that lives for the call, for the terminal on `input`.
        if unsafe { libc::tcsetattr(input, libc::TCSANOW, &now) } == 0 || !interrupted() {
            break;
        }
    }
    // Counted only once the settings read back: a terminal left hidden keeps taking keys that
    // the reading's own restore must then drop.
    flushed && reads_back(input, usize_of(input_modes), usize_of(local_modes), keys)
}

/// A mode word as the slot keeps it.
fn usize_of(modes: libc::tcflag_t) -> usize {
    usize::try_from(modes).unwrap_or(usize::MAX)
}

/// Whether the terminal on `input` has the modes and keys a hidden terminal changed as they were,
/// `PENDIN` and `FLUSHO` aside, which macOS sets by itself when line editing comes back.
fn reads_back(
    input: RawFd,
    input_modes: usize,
    local_modes: usize,
    keys: [libc::cc_t; CHANGED_KEYS.len()],
) -> bool {
    let (Ok(input_modes), Ok(local_modes)) = (
        libc::tcflag_t::try_from(input_modes),
        libc::tcflag_t::try_from(local_modes),
    ) else {
        return false;
    };
    // SAFETY: an all-zero termios is valid, and tcgetattr fills it or fails.
    let mut now: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: as above; tcgetattr touches nothing else.
    let read = unsafe { libc::tcgetattr(input, &mut now) } == 0;
    read && now.c_iflag == input_modes
        && now.c_lflag & !LOCAL_STATE == local_modes & !LOCAL_STATE
        && CHANGED_KEYS
            .iter()
            .zip(keys)
            .all(|(&key, value)| now.c_cc[key] == value)
}

/// The settings of a terminal, with a copy of its descriptor, kept for [`crate::TerminalState`].
pub(crate) struct SavedTerminal {
    terminal: std::os::fd::OwnedFd,
    settings: libc::termios,
    /// How often a handler had asked for the terminal when the settings were read: once one asked
    /// since, the restore no longer waits for the front.
    asked_before: usize,
}

impl SavedTerminal {
    /// The terminal of standard input, else of standard error, as a hidden reading takes it.
    pub(crate) fn save() -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        for stream in [libc::STDIN_FILENO, libc::STDERR_FILENO] {
            if let Some(copy) = copy_of(stream)?
                && terminal_for(copy.as_raw_fd(), libc::O_RDONLY)
            {
                return Self::of(copy);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "neither standard input nor standard error is a terminal to read",
        ))
    }

    /// The settings of `terminal` as they are while nothing of this process has it switched
    /// ([`Claim::unswitched`]), and refused while something has.
    pub(crate) fn of(terminal: std::os::fd::OwnedFd) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        let read = CLAIM.unswitched(|| Ok((asked(), settings(terminal.as_raw_fd())?)));
        let (asked_before, settings) = read?.ok_or_else(reading_busy)?;
        Ok(Self {
            terminal,
            settings,
            asked_before,
        })
    }

    /// Drops the input waiting unread, then sets the settings at once, without waiting for the
    /// output to drain, which a stopped terminal never does, and reads them back. It holds the
    /// claim a hidden reading takes meanwhile: refused while one has the terminal switched, and
    /// no reading switches it before the settings are read back.
    pub(crate) fn restore(&self) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        claimed(|| {
            let terminal = self.terminal.as_raw_fd();
            if come_to_front(terminal, self.asked_before).is_err() {
                // Whoever is in front may have changed it since the settings were saved.
                return unless_behind(terminal, 0, || self.put_back()).unwrap_or_else(left_behind);
            }
            self.put_back()
        })
    }

    /// [`SavedTerminal::restore`] for who holds the claim. The settings are set even where the
    /// input could not be dropped.
    fn put_back(&self) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let terminal = self.terminal.as_raw_fd();
        let flushed = flush_input(terminal);
        set(terminal, &self.settings)?;
        if !same(&settings(terminal)?, &self.settings) {
            return Err(io::Error::other(
                "the terminal did not take its settings back",
            ));
        }
        flushed
    }
}

/// The terminal with its echo off and nothing else changed, for the time a command runs
/// ([`crate::HiddenEcho`]). It holds the claim and the slot a hidden reading takes, so that the
/// last pass before the process ends finds the settings.
pub(crate) struct QuietTerminal {
    saved: SavedTerminal,
    /// The group in front when it was switched ([`number_in_front`]).
    front: libc::pid_t,
    lease: Option<usize>,
    /// The process that switched it, as [`HiddenTerminal`] keeps it.
    switched_by: u32,
    restored: bool,
}

impl QuietTerminal {
    pub(crate) fn hide() -> io::Result<Self> {
        Self::of(SavedTerminal::save()?)
    }

    fn of(mut saved: SavedTerminal) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        let input = saved.terminal.as_raw_fd();
        let node = terminal_node(input).ok_or(io::ErrorKind::NotFound)?;
        if !CLAIM.take() {
            return Err(reading_busy());
        }
        // Read again under the claim: a hidden reading's settings are none to put back.
        saved.asked_before = asked();
        let front;
        (saved.settings, front) = match found_in_front(input, saved.asked_before) {
            Ok(found) => found,
            Err(error) => {
                unclaim();
                return Err(error);
            }
        };
        saved.settings.c_lflag &= !LOCAL_STATE;
        // From here on every way out restores the settings.
        let lease = HANDLER.claim(input, &saved.settings, front, node, true);
        let quiet = Self {
            saved,
            front,
            lease,
            switched_by: std::process::id(),
            restored: false,
        };
        if crate::screen::sealed() {
            return Err(crate::screen::ending());
        }
        super::signals::terminal_switching()?;
        let mut hidden = quiet.saved.settings;
        hidden.c_lflag &= !(libc::ECHO | libc::ECHONL);
        {
            let _turn = SwitchTurn::take(lease).ok_or(io::ErrorKind::Interrupted)?;
            set(input, &hidden)?;
        }
        if !same(&settings(input)?, &hidden) {
            return Err(io::Error::other("the terminal did not turn its echo off"));
        }
        Ok(quiet)
    }

    /// Drops the input waiting unread and puts back the settings found, whatever the command left,
    /// once.
    pub(crate) fn restore(&mut self) -> io::Result<()> {
        if std::mem::replace(&mut self.restored, true) {
            return Ok(());
        }
        // A child of `fork` leaves its parent's terminal alone.
        let own = self.switched_by == std::process::id();
        let restored = if own { self.put_back() } else { Ok(()) };
        if self.lease.take().is_some() {
            HANDLER.release();
        }
        if own {
            unclaim();
        } else {
            // Another thread of the parent may have held the turn at SIGTSTP at the fork.
            CLAIM.give_up();
        }
        restored
    }

    fn put_back(&self) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let input = self.saved.terminal.as_raw_fd();
        if come_to_front(input, self.saved.asked_before).is_err() {
            return unless_behind(input, self.front, || self.put_back_now())
                .unwrap_or_else(left_behind);
        }
        self.put_back_now()
    }

    fn put_back_now(&self) -> io::Result<()> {
        let turn = SwitchTurn::take(self.lease);
        let back = self.saved.put_back();
        if let (Some(_), Ok(()), Some(lease)) = (&turn, &back, self.lease) {
            HANDLER.back.store(lease, Ordering::SeqCst);
        }
        back
    }
}

impl Drop for QuietTerminal {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// What a restore answers that a handler ended while another program had the terminal in front.
fn left_behind() -> io::Result<()> {
    Err(io::Error::other(
        "another program has the terminal in front; its settings were left as they are",
    ))
}

/// The settings of `input` that a hidden reading or a hidden echo is to put back, and the group in
/// front with them: those it has once this program is in front, as another program there may have
/// set its own. The wait for that ends once a handler asked for the terminal since the count
/// `before`. Refused once the process is ending, before a wait could hold that up.
fn found_in_front(input: RawFd, before: usize) -> io::Result<(libc::termios, libc::pid_t)> {
    if crate::screen::sealed() {
        return Err(crate::screen::ending());
    }
    come_to_front(input, before)?;
    let front = number_in_front(input);
    #[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
    tests::unread_for_test()?;
    Ok((settings(input)?, front))
}

/// The refusal of a second hidden reading, restore or hidden echo at once.
fn reading_busy() -> io::Error {
    io::Error::new(
        io::ErrorKind::ResourceBusy,
        "a hidden reading, a hidden echo or another restore of this process has the terminal",
    )
}

/// Runs `work` with the claim a hidden reading takes, given back on every way out; refused while
/// a hidden reading or another restore holds it.
fn claimed<R>(work: impl FnOnce() -> io::Result<R>) -> io::Result<R> {
    struct Taken;
    impl Drop for Taken {
        fn drop(&mut self) {
            unclaim();
        }
    }
    if !CLAIM.take() {
        return Err(reading_busy());
    }
    let _taken = Taken;
    work()
}

/// A copy of `descriptor` that the caller owns; `None` where the stream is closed.
fn copy_of(descriptor: RawFd) -> io::Result<Option<std::os::fd::OwnedFd>> {
    // SAFETY: F_DUPFD_CLOEXEC takes a descriptor and a number and makes a new descriptor.
    let copy = unsafe { libc::fcntl(descriptor, libc::F_DUPFD_CLOEXEC, 3) };
    if copy < 0 {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(libc::EBADF) {
            Ok(None)
        } else {
            Err(error)
        };
    }
    // SAFETY: the descriptor just made, which nothing else holds.
    Ok(Some(unsafe { std::os::fd::FromRawFd::from_raw_fd(copy) }))
}

/// Refuses a descriptor that `pselect` cannot wait on, beyond `FD_SETSIZE`.
pub(super) fn within_reach(descriptor: RawFd) -> io::Result<()> {
    if usize::try_from(descriptor).is_ok_and(|index| index < libc::FD_SETSIZE) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the descriptor is beyond pselect's reach (FD_SETSIZE); nothing was done",
        ))
    }
}

/// Whether `descriptor` is the controller of a pseudo-terminal, which a program holds to see what
/// the terminal shows: no terminal a person types on, and its name opens a new one. Where that
/// cannot be told it counts as one.
pub(super) fn multiplexer(descriptor: RawFd) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // By the device, which fstat gives under every filter of this crate: the multiplexer
        // (5, 2), whichever node opened it, and the old BSD controllers, major 2.
        stat_node(descriptor).is_none_or(|(_, _, device)| {
            let (major, minor) = (libc::major(device), libc::minor(device));
            (major, minor) == (5, 2) || major == 2
        })
    }
    #[cfg(target_vendor = "apple")]
    {
        let mut name = [0 as libc::c_char; 128];
        // SAFETY: TIOCPTYGNAME writes a name of at most 128 bytes into the buffer, which lives for
        // the call.
        let named = unsafe {
            libc::ioctl(
                descriptor,
                libc::c_ulong::from(libc::TIOCPTYGNAME),
                name.as_mut_ptr(),
            ) == 0
        };
        // A terminal end answers that it has no such name; another refusal tells nothing.
        let error = io::Error::last_os_error().raw_os_error();
        named || !matches!(error, Some(libc::ENOTTY | libc::EINVAL))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        let _ = descriptor;
        false
    }
}

/// Whether `descriptor` is a terminal open for `access`, `O_RDONLY` to read or `O_WRONLY` to
/// write, or open for both; Linux's mode 3, for ioctls alone, is neither. A controller is none.
fn terminal_for(descriptor: RawFd, access: libc::c_int) -> bool {
    // SAFETY: isatty and fcntl with F_GETFL take integers and only ask.
    let (terminal, flags) = unsafe {
        (
            libc::isatty(descriptor) == 1,
            libc::fcntl(descriptor, libc::F_GETFL),
        )
    };
    let mode = flags & libc::O_ACCMODE;
    terminal && flags != -1 && (mode == access || mode == libc::O_RDWR) && !multiplexer(descriptor)
}

/// Whether two settings agree in every field a terminal keeps: the modes, but for the bits it
/// changes by itself, the control keys and the speeds.
fn same(now: &libc::termios, then: &libc::termios) -> bool {
    // SAFETY: each call reads a speed out of a termios that lives for it.
    let kept = |settings: &libc::termios| unsafe {
        (
            (settings.c_iflag, settings.c_oflag, settings.c_cflag),
            settings.c_lflag & !LOCAL_STATE,
            settings.c_cc,
            (libc::cfgetispeed(settings), libc::cfgetospeed(settings)),
        )
    };
    kept(now) == kept(then)
}

/// The node `descriptor` names, by fstat alone, which a signal handler may call: equal to a
/// terminal's node, whose controller it never is, it is that terminal.
pub(super) fn stat_node(descriptor: RawFd) -> Option<Node> {
    let mut status = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat fills the stat when it succeeds.
    if unsafe { libc::fstat(descriptor, status.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: filled by the call that just succeeded.
    let status = unsafe { status.assume_init() };
    Some((status.st_dev, status.st_ino, status.st_rdev))
}

/// The settings of the terminal on `descriptor`.
fn settings(descriptor: RawFd) -> io::Result<libc::termios> {
    let mut settings = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: tcgetattr fills the termios when it succeeds.
    if unsafe { libc::tcgetattr(descriptor, settings.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: filled by the call that just succeeded.
    Ok(unsafe { settings.assume_init() })
}

/// Drops the input the terminal on `descriptor` holds unread.
fn flush_input(descriptor: RawFd) -> io::Result<()> {
    loop {
        // SAFETY: tcflush takes a descriptor and a constant, and touches no memory of this process.
        if unsafe { libc::tcflush(descriptor, libc::TCIFLUSH) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Sets `settings` at once, again when a signal cut the call short.
fn set(descriptor: RawFd, settings: &libc::termios) -> io::Result<()> {
    loop {
        // SAFETY: a termios that lives for the call, for the terminal on `descriptor`.
        if unsafe { libc::tcsetattr(descriptor, libc::TCSANOW, settings) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(super) mod tests {
    use super::*;
    use crate::input::{LineEnd, edit};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use crate::os::unix::{Waiter, pseudo_terminal, read_now, set_waiting, shown, waiting_thread};

    /// The turn of a test that opens hidden readings: one at a time in the process.
    fn one_reading() -> std::sync::MutexGuard<'static, ()> {
        static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        ONE.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A pseudo-terminal's controller is no terminal to read; its terminal end is one.
    #[test]
    fn a_controller_is_no_terminal() {
        let (controller, terminal) = pseudo_terminal();
        assert!(multiplexer(controller.as_raw_fd()));
        assert!(!multiplexer(terminal.as_raw_fd()));
        assert!(!terminal_for(controller.as_raw_fd(), libc::O_RDONLY));
        assert!(terminal_for(terminal.as_raw_fd(), libc::O_RDONLY));
    }

    /// Switches the terminal end, its prompt going to the same terminal.
    fn hidden(terminal: &OwnedFd) -> io::Result<HiddenTerminal> {
        HiddenTerminal::on(terminal.as_raw_fd(), Some(terminal.as_raw_fd()), CtrlC::Key)
    }

    /// Writes `bytes` to `descriptor`, as keys typed on the terminal.
    fn type_keys(descriptor: &OwnedFd, bytes: &[u8]) {
        // SAFETY: write reads the bytes, which live for the call.
        let written =
            unsafe { libc::write(descriptor.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
        assert_eq!(usize::try_from(written).ok(), Some(bytes.len()));
    }

    /// How many bytes the terminal holds to read.
    fn waiting(terminal: &OwnedFd) -> libc::c_int {
        let mut waiting: libc::c_int = -1;
        // SAFETY: FIONREAD writes the number of bytes waiting into an int that lives for the call.
        unsafe { libc::ioctl(terminal.as_raw_fd(), libc::FIONREAD, &raw mut waiting) };
        waiting
    }

    /// A saved terminal comes back as it was after a step left it switched: the settings read
    /// back and what was typed and not read is dropped; while a hidden reading of the process has
    /// the terminal, the restore is refused.
    #[test]
    fn a_saved_terminal_comes_back_and_drops_what_was_typed() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let before = settings(terminal.as_raw_fd())?;
        let saved = SavedTerminal::of(terminal.try_clone()?)?;
        let mut switched = before;
        switched.c_lflag &= !(libc::ECHO | libc::ICANON);
        set(terminal.as_raw_fd(), &switched)?;
        let paste = b"the rest of a paste";
        type_keys(&controller, paste);
        let deadline = Instant::now() + Duration::from_secs(5);
        while waiting(&terminal) < 19 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(usize::try_from(waiting(&terminal)), Ok(paste.len()));
        saved.restore()?;
        assert!(same(&settings(terminal.as_raw_fd())?, &before));
        assert_eq!(waiting(&terminal), 0);
        let mut hidden = hidden(&terminal)?;
        let refused = saved.restore().map_err(|error| error.kind());
        assert_eq!(refused, Err(io::ErrorKind::ResourceBusy));
        hidden.restore()?;
        saved.restore()
    }

    /// A restore holds the claim of a hidden reading from its check to the read-back: a reading
    /// that comes meanwhile is refused and leaves the terminal alone, and a second restore too;
    /// the claim is given back on an error as well.
    #[test]
    fn no_hidden_reading_starts_while_saved_settings_go_back() -> io::Result<()> {
        let _one = one_reading();
        let (_controller, terminal) = pseudo_terminal();
        let saved = SavedTerminal::of(terminal.try_clone()?)?;
        let before = settings(terminal.as_raw_fd())?;
        claimed(|| {
            let refused = hidden(&terminal).map(|_| ()).map_err(|error| error.kind());
            assert_eq!(refused, Err(io::ErrorKind::ResourceBusy));
            let again = saved.restore().map_err(|error| error.kind());
            assert_eq!(again, Err(io::ErrorKind::ResourceBusy));
            Ok(())
        })?;
        assert!(same(&settings(terminal.as_raw_fd())?, &before));
        let failed = claimed(|| Err::<(), _>(io::Error::other("a failed restore")));
        assert_eq!(failed.unwrap_err().to_string(), "a failed restore");
        hidden(&terminal)?.restore()?;
        saved.restore()
    }

    /// The settings a reading or a hidden echo of this process has switched are never saved as the
    /// terminal's own: refused while one is there, and where it came and went meanwhile, those from
    /// before it are the ones kept.
    #[test]
    fn hidden_settings_are_never_saved() -> io::Result<()> {
        let _one = one_reading();
        let (_controller, terminal) = pseudo_terminal();
        let before = settings(terminal.as_raw_fd())?;
        let save = || SavedTerminal::of(terminal.try_clone()?);
        let quiet = || QuietTerminal::of(save()?);
        let busy = || save().map(|_| ()).map_err(|error| error.kind());
        let mut reading = hidden(&terminal)?;
        assert_eq!(busy(), Err(io::ErrorKind::ResourceBusy));
        reading.restore()?;
        let mut echo = quiet()?;
        assert_eq!(busy(), Err(io::ErrorKind::ResourceBusy));
        echo.restore()?;
        assert!(same(&save()?.settings, &before));
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let saves = scope.spawn(|| {
                let (mut kept, mut refused) = (0, 0);
                while !done.load(Ordering::SeqCst) {
                    match save() {
                        Ok(saved) if same(&saved.settings, &before) => kept += 1,
                        Ok(_) => return Err("hidden settings were kept"),
                        Err(error) if error.kind() == io::ErrorKind::ResourceBusy => refused += 1,
                        Err(_) => return Err("another refusal"),
                    }
                }
                Ok((kept, refused))
            });
            let started = Instant::now();
            let switched = (0..).take_while(|_| started.elapsed() < Duration::from_millis(300));
            let switched = switched
                .map(|_| quiet()?.restore())
                .collect::<io::Result<Vec<_>>>();
            done.store(true, Ordering::SeqCst);
            let saves = saves.join().unwrap().unwrap();
            assert!(
                saves.0 > 0 && saves.1 > 0 && !switched?.is_empty(),
                "{saves:?}"
            );
            Ok(())
        })
    }

    /// A terminal that could not be hidden again, as more waited there than may be dropped, gives
    /// no key and says that none waits: it may show what is typed.
    #[test]
    fn a_terminal_not_hidden_again_gives_no_key() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let input = terminal.as_raw_fd();
        let mut hidden = HiddenTerminal::on_dropping(input, None, CtrlC::Key, 8)?;
        type_keys(&controller, &[b'x'; 64]);
        let deadline = Instant::now() + Duration::from_secs(5);
        while waiting(&terminal) < 64 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let settings = hidden.draining.expect("the terminal is hidden");
        assert!(hidden.hide(settings).is_err());
        assert!(waiting(&terminal) > 0);
        for _ in 0..2 {
            assert!(hidden.next_char(true).is_err());
            assert!(hidden.key_within(Duration::ZERO).is_err());
        }
        hidden.restore()
    }

    /// Settings that another program made during a reading end it where nothing tells which of the
    /// two has the terminal in front, as here, where it is not the session's own: before a wait,
    /// before a look and as a key comes. They stay, also at the restore, which says so, and what
    /// was typed under them is not read, by no later call either. Where the reading's own are back
    /// by the restore, the program would be left with a terminal that shows nothing: those it
    /// found come back.
    #[test]
    fn a_terminal_that_another_program_set_is_left_to_it() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let before = settings(terminal.as_raw_fd())?;
        let mut theirs = before;
        theirs.c_lflag ^= libc::ECHOK;
        let set_theirs = || {
            set(terminal.as_raw_fd(), &theirs)?;
            type_keys(&controller, b"theirs\n");
            Ok::<_, io::Error>(())
        };
        for round in 0..7 {
            let mut hidden = hidden(&terminal)?;
            let read = match round {
                0 => set_theirs().and_then(|()| hidden.next_char(true).map(|_| ())),
                1 => set_theirs().and_then(|()| hidden.key_within(Duration::ZERO).map(|_| ())),
                // While it waits.
                _ => std::thread::scope(|scope| {
                    let reading = scope.spawn(|| hidden.next_char(true).map(|_| ()));
                    std::thread::sleep(Duration::from_millis(30));
                    set_theirs()?;
                    reading.join().unwrap()
                }),
            };
            let refused = read.unwrap_err().to_string();
            assert!(refused.starts_with("another program set the terminal"));
            if round == 6 {
                let mut again = hidden.draining.unwrap();
                again.c_cc[libc::VMIN] = 1;
                set(terminal.as_raw_fd(), &again)?;
                assert_eq!(hidden.next_char(true).unwrap_err().to_string(), refused);
                let looked = hidden.key_within(Duration::ZERO);
                assert_eq!(looked.unwrap_err().to_string(), refused);
                hidden.restore()?;
                assert!(same(&settings(terminal.as_raw_fd())?, &before));
                continue;
            }
            let left = hidden.restore().unwrap_err().to_string();
            assert!(left.starts_with("another program set the terminal"));
            assert!(same(&settings(terminal.as_raw_fd())?, &theirs), "{round}");
            // The terminal takes in what was typed a moment later.
            let deadline = Instant::now() + Duration::from_secs(5);
            while waiting(&terminal) < 7 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(waiting(&terminal), 7, "{round}");
            flush_input(terminal.as_raw_fd())?;
            set(terminal.as_raw_fd(), &before)?;
        }
        Ok(())
    }

    /// The keys come back as the line they make, the terminal shows none of them, and its
    /// settings are as before.
    #[test]
    fn a_hidden_line_is_read_unseen_and_the_terminal_restored() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        // A break condition raises Ctrl+C before the reading, never during it, and output dropped
        // after a Ctrl+O (FLUSHO) shows again, the prompt first.
        let mut before = settings(terminal.as_raw_fd())?;
        before.c_iflag |= libc::BRKINT;
        before.c_lflag |= libc::FLUSHO;
        set(terminal.as_raw_fd(), &before)?;
        let mut hidden = hidden(&terminal)?;
        assert_eq!(settings(terminal.as_raw_fd())?.c_iflag & libc::BRKINT, 0);
        hidden.write("Password: ")?;
        // Backspace, a word, Ctrl+U, an arrow key, two-byte UTF-8, Enter.
        type_keys(&controller, "pass\x7fs w\x15\x1b[Asec\u{e9}t\r".as_bytes());
        let mut line = crate::SecretLine::with_capacity(64);
        assert_eq!(
            edit(&mut line, crate::ControlKeys::Refuse, || hidden
                .next_char(false))?,
            LineEnd::Entered
        );
        hidden.restore()?;
        assert_eq!(line.as_str(), "sec\u{e9}t");
        let after = settings(terminal.as_raw_fd())?;
        assert_eq!(
            (after.c_lflag & !LOCAL_STATE, after.c_iflag, after.c_cc),
            (before.c_lflag & !LOCAL_STATE, before.c_iflag, before.c_cc)
        );
        assert_eq!(after.c_lflag & libc::FLUSHO, 0);
        assert_eq!(shown(&controller), "Password: ");
        Ok(())
    }

    /// Typed keys arrive whole: flow control, a dropped carriage return and a stripped eighth bit
    /// are off while it reads. An input set not to wait is refused before anything changes.
    #[test]
    fn keys_arrive_whole_and_an_input_that_does_not_wait_is_refused() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let mut before = settings(terminal.as_raw_fd())?;
        before.c_iflag |= libc::IXON | libc::IGNCR | libc::ISTRIP;
        set(terminal.as_raw_fd(), &before)?;
        let mut hidden = hidden(&terminal)?;
        assert_eq!(settings(terminal.as_raw_fd())?.c_iflag & INPUT_OFF, 0);
        // Ctrl+S is a key, which the line keeps; é keeps its eighth bit; Enter ends the line.
        type_keys(&controller, "a\x13\u{e9}\r".as_bytes());
        let mut line = crate::SecretLine::with_capacity(16);
        assert_eq!(
            edit(&mut line, crate::ControlKeys::Keep, || hidden
                .next_char(false))?,
            LineEnd::Entered
        );
        hidden.restore()?;
        drop(hidden);
        assert_eq!(line.as_str(), "a\x13\u{e9}");
        assert_eq!(settings(terminal.as_raw_fd())?.c_iflag, before.c_iflag);
        set_waiting(terminal.as_raw_fd(), false);
        let refused = self::hidden(&terminal).map(drop).unwrap_err().to_string();
        assert!(refused.contains("(O_NONBLOCK)"), "{refused}");
        assert_eq!(settings(terminal.as_raw_fd())?.c_iflag, before.c_iflag);
        Ok(())
    }

    /// A descriptor in Linux's access mode 3, for ioctls alone, is a terminal to neither read
    /// nor write.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_descriptor_for_ioctls_alone_is_no_terminal_to_use() {
        let (_controller, terminal) = pseudo_terminal();
        let path =
            std::ffi::CString::new(format!("/proc/self/fd/{}", terminal.as_raw_fd())).unwrap();
        // SAFETY: open reads the NUL-terminated path, which lives for the call.
        let ioctls = unsafe { libc::open(path.as_ptr(), 3 | libc::O_NOCTTY) };
        assert!(ioctls >= 0, "{}", io::Error::last_os_error());
        // SAFETY: the descriptor was just opened, and nothing else owns it.
        let ioctls = unsafe { OwnedFd::from_raw_fd(ioctls) };
        assert!(!terminal_for(ioctls.as_raw_fd(), libc::O_RDONLY));
        assert!(!terminal_for(ioctls.as_raw_fd(), libc::O_WRONLY));
        assert!(terminal_for(terminal.as_raw_fd(), libc::O_RDONLY));
        assert!(terminal_for(terminal.as_raw_fd(), libc::O_WRONLY));
    }

    /// The size is the one the terminal holds; a pipe, or a terminal of no size, gives none.
    #[test]
    fn the_size_is_read_from_a_terminal_alone() {
        let (_controller, terminal) = pseudo_terminal();
        let set = |columns, rows| {
            let size = libc::winsize {
                ws_row: rows,
                ws_col: columns,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: TIOCSWINSZ reads the struct, which lives for the call.
            let done =
                unsafe { libc::ioctl(terminal.as_raw_fd(), libc::TIOCSWINSZ, &raw const size) };
            assert_eq!(done, 0, "{}", io::Error::last_os_error());
        };
        set(132, 43);
        assert_eq!(size_of(terminal.as_raw_fd()), Some((132, 43)));
        set(0, 0);
        assert_eq!(size_of(terminal.as_raw_fd()), None);
        let (reader, _writer) = std::io::pipe().unwrap();
        assert_eq!(size_of(reader.as_raw_fd()), None);
    }

    /// Ctrl+C cancels the line, and the drop restores the terminal all the same.
    #[test]
    fn a_cancelled_line_restores_the_terminal() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let before = settings(terminal.as_raw_fd())?;
        let mut hidden = hidden(&terminal)?;
        type_keys(&controller, b"ab\x03");
        let mut line = crate::SecretLine::with_capacity(64);
        let cancelled = edit(&mut line, crate::ControlKeys::Refuse, || {
            hidden.next_char(false)
        });
        drop(hidden);
        assert_eq!(cancelled?, LineEnd::Cancelled);
        assert_eq!(
            settings(terminal.as_raw_fd())?.c_lflag & !LOCAL_STATE,
            before.c_lflag & !LOCAL_STATE
        );
        Ok(())
    }

    /// The read-back after a restore passes over the bits the terminal changes by itself, such
    /// as the PENDIN macOS sets when line editing comes back on, and still sees echo left off.
    #[test]
    fn a_restore_reads_back_the_settings_but_not_the_terminal_state() -> io::Result<()> {
        let (_controller, terminal) = pseudo_terminal();
        let then = settings(terminal.as_raw_fd())?;
        let mut now = then;
        now.c_lflag |= LOCAL_STATE;
        assert!(same(&now, &then));
        now.c_lflag ^= libc::ECHO;
        assert!(!same(&now, &then));
        Ok(())
    }

    /// The keys waiting when the reading starts, and those left when it ends, are dropped, as
    /// soon as they were written: those still on their way included.
    #[test]
    fn keys_outside_the_reading_are_dropped() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        type_keys(&controller, b"typed ahead\r");
        let mut hidden = hidden(&terminal)?;
        type_keys(&controller, b"inside\rafter Enter\r");
        let mut line = crate::SecretLine::with_capacity(64);
        assert_eq!(
            edit(&mut line, crate::ControlKeys::Refuse, || hidden
                .next_char(false))?,
            LineEnd::Entered
        );
        hidden.restore()?;
        assert_eq!(line.as_str(), "inside");
        assert_eq!(waiting(&terminal), 0);
        Ok(())
    }

    /// The bound a hidden reading opens with is the drain's: more keys waiting than it refuses the
    /// opening, a higher one drops them all.
    #[test]
    fn the_bound_of_an_opening_is_its_drains() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let descriptor = terminal.as_raw_fd();
        type_keys(&controller, b"typed ahead\r");
        let refused = HiddenTerminal::on_dropping(descriptor, None, CtrlC::Key, 4).map(drop);
        assert_eq!(
            refused.map_err(|error| error.kind()),
            Err(io::ErrorKind::Other)
        );
        let (controller, terminal) = pseudo_terminal();
        let descriptor = terminal.as_raw_fd();
        type_keys(&controller, b"typed ahead\r");
        let mut hidden = HiddenTerminal::on_dropping(descriptor, None, CtrlC::Key, 64)?;
        assert_eq!(waiting(&terminal), 0);
        hidden.restore()
    }

    /// Bytes that make no UTF-8 are refused, not taken into the line.
    #[test]
    fn bytes_that_are_no_text_are_refused() -> io::Result<()> {
        let _one = one_reading();
        // A byte no UTF-8 starts with, characters cut short, and a surrogate's encoding.
        for bytes in [&b"\xff"[..], b"\xc3a", b"\xe2\x82a", b"\xed\xa0\x80"] {
            let (controller, terminal) = pseudo_terminal();
            let mut hidden = hidden(&terminal)?;
            type_keys(&controller, bytes);
            let refused = hidden.next_char(false).map_err(|error| error.kind());
            assert_eq!(refused, Err(io::ErrorKind::InvalidData), "{bytes:?}");
        }
        Ok(())
    }

    /// A Ctrl+C typed while the opening drops the keys waiting, once the switch has made it a key,
    /// comes first, so that the reading is cancelled as the person meant; the rest goes. Without
    /// one nothing comes.
    #[test]
    fn a_ctrl_c_among_the_keys_dropped_at_the_opening_comes_first() -> io::Result<()> {
        let _one = one_reading();
        for (typed, kept) in [(&b"ab\x03cd"[..], true), (&b"abcd"[..], false)] {
            let (controller, terminal) = pseudo_terminal();
            // The keys reach the queue as the switch leaves the terminal: as bytes, no signal.
            let mut keys = settings(terminal.as_raw_fd())?;
            keys.c_lflag &= !(libc::ISIG | libc::ICANON | libc::ECHO);
            set(terminal.as_raw_fd(), &keys)?;
            type_keys(&controller, typed);
            let deadline = Instant::now() + Duration::from_secs(5);
            while usize::try_from(waiting(&terminal)).unwrap_or(0) < typed.len() {
                assert!(Instant::now() < deadline, "the keys did not arrive");
                std::thread::sleep(Duration::from_millis(1));
            }
            let mut hidden = hidden(&terminal)?;
            assert_eq!(hidden.key_within(Duration::ZERO)?, kept, "{typed:?}");
            if kept {
                assert_eq!(hidden.next_char(false)?, Some('\u{3}'));
                assert!(!hidden.key_within(Duration::ZERO)?);
            }
            hidden.restore()?;
        }
        Ok(())
    }

    /// A drain drops input below its budget or just at it whole, and with more waiting it fails
    /// and leaves the rest unread: it never drops more than it may.
    #[test]
    fn a_drain_never_drops_more_than_its_budget() -> io::Result<()> {
        use std::io::Write;
        for (written, whole, left) in [(999, true, 0), (1000, true, 0), (1001, false, 1)] {
            let (reader, mut writer) = io::pipe()?;
            set_waiting(reader.as_raw_fd(), false);
            writer.write_all(&vec![b'x'; written])?;
            assert_eq!(
                drop_waiting(reader.as_raw_fd(), 1000, || false).is_some(),
                whole,
                "{written}"
            );
            let (rest, ended) = read_now(reader.as_raw_fd());
            let ended = ended.map(|error| error.kind());
            assert_eq!(
                (rest.len(), ended),
                (left, Some(io::ErrorKind::WouldBlock)),
                "{written}"
            );
        }
        Ok(())
    }

    #[test]
    fn signal_mode_sets_and_restores_the_interrupt_key() -> io::Result<()> {
        let _one = one_reading();
        let (_controller, terminal) = pseudo_terminal();
        let fd = terminal.as_raw_fd();
        for original in [libc::_POSIX_VDISABLE, 26, CTRL_C] {
            let mut before = settings(fd)?;
            before.c_cc[libc::VINTR] = original;
            set(fd, &before)?;
            let mut hidden = HiddenTerminal::on(fd, None, CtrlC::Signal)?;
            assert_eq!(settings(fd)?.c_cc[libc::VINTR], CTRL_C);
            hidden.restore()?;
            assert_eq!(settings(fd)?.c_cc[libc::VINTR], original);
        }
        Ok(())
    }

    /// With Ctrl+C left a signal, the quit and suspend keys come as keys and the rest is hidden
    /// as for a line; the restore puts every one back.
    #[test]
    fn ctrl_c_can_stay_a_signal_while_the_other_signal_keys_come_as_keys() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let before = settings(terminal.as_raw_fd())?;
        let descriptor = terminal.as_raw_fd();
        let mut hidden = HiddenTerminal::on(descriptor, Some(descriptor), CtrlC::Signal)?;
        let now = settings(descriptor)?;
        assert_ne!(now.c_lflag & libc::ISIG, 0);
        assert_eq!(now.c_lflag & (libc::ECHO | libc::ICANON | libc::IEXTEN), 0);
        assert_eq!(now.c_cc[libc::VQUIT], libc::_POSIX_VDISABLE);
        assert_eq!(now.c_cc[libc::VSUSP], libc::_POSIX_VDISABLE);
        assert_ne!(now.c_lflag & libc::NOFLSH, 0);
        type_keys(&controller, b"\x1c\x1a");
        assert_eq!(hidden.next_char(true)?, Some('\u{1c}'));
        assert_eq!(hidden.next_char(true)?, Some('\u{1a}'));
        hidden.restore()?;
        assert!(same(&settings(descriptor)?, &before));
        Ok(())
    }

    /// A key that waits is seen without being read, and none is seen when none comes.
    #[test]
    fn a_waiting_key_is_seen_before_it_is_read() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let mut hidden = hidden(&terminal)?;
        assert!(!hidden.key_within(Duration::from_millis(20))?);
        type_keys(&controller, b"x");
        assert!(hidden.key_within(Duration::from_secs(5))?);
        assert_eq!(hidden.next_char(false)?, Some('x'));
        Ok(())
    }

    #[test]
    fn a_closed_terminal_waits_as_a_key_and_reads_as_the_end_in_a_process_of_its_own() {
        crate::os::alone(
            module_path!(),
            "a_closed_terminal_waits_as_a_key_and_reads_as_the_end",
        );
    }

    /// A terminal that was closed waits as a key does, with no time to wait and with some, and the
    /// read then tells the end of the input. Apart from the check above, as a program that another
    /// test starts meanwhile would hold a copy of the controller, and the terminal stay open.
    #[test]
    #[ignore = "run in a process of its own by the check above"]
    fn a_closed_terminal_waits_as_a_key_and_reads_as_the_end() -> io::Result<()> {
        if !crate::os::is_alone() {
            return Ok(());
        }
        for wait in [Duration::ZERO, Duration::from_secs(5)] {
            let (controller, terminal) = pseudo_terminal();
            let mut hidden = hidden(&terminal)?;
            assert!(!hidden.key_within(Duration::ZERO)?);
            drop(controller);
            assert!(hidden.key_within(wait)?, "{wait:?}");
            assert_eq!(hidden.next_char(true)?, None, "{wait:?}");
        }
        Ok(())
    }

    /// A key that came in time is found by a last look once the time is up, wherever the thread
    /// was held up: before the first look, which is then told what is left, or between two. The
    /// clock is this test's own, and gives one time after the other.
    #[test]
    fn a_key_that_came_while_the_thread_was_held_up_is_found() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        for (times, told) in [
            // The first look waits all the time, or ends early, as at input that is no key.
            (vec![0, 20], vec![20, 0]),
            (vec![0, 5, 20], vec![20, 15, 0]),
            // Held up after it, also long past the time.
            (vec![0, 60], vec![20, 0]),
            // Held up before it, by all but a moment of the time, by all of it, and past it.
            (vec![19, 20], vec![1, 0]),
            (vec![20], vec![0]),
            (vec![21], vec![0]),
        ] {
            let told: Vec<_> = told.into_iter().map(ms).collect();
            // The look that finds the key, by its number; none, where no key comes.
            for finds in [None, Some(1), Some(told.len())] {
                let mut clock = std::iter::once(0).chain(times.iter().copied());
                let mut waits = Vec::new();
                let found = looks_within(
                    || start + ms(clock.next().expect("no look after the last")),
                    ms(20),
                    |left| {
                        waits.push(left);
                        Ok(Some(waits.len()) == finds)
                    },
                );
                assert_eq!(found.unwrap(), finds.is_some(), "{times:?}, {finds:?}");
                let looks = finds.unwrap_or(told.len());
                assert_eq!(waits, told[..looks], "{times:?}, {finds:?}");
            }
        }
    }

    /// By the system's clock a time without a key is waited out, no time is one look that does not
    /// wait, a time too long for the clock has no end, and an interrupted look ends the wait.
    #[test]
    fn a_time_without_a_key_is_waited_out() {
        let short = Duration::from_millis(20);
        let start = Instant::now();
        let mut waits = Vec::new();
        let none = looks_within(Instant::now, short, |left| {
            waits.push(left);
            std::thread::sleep(left);
            Ok(false)
        });
        assert!(!none.unwrap() && start.elapsed() >= short);
        assert_eq!(waits.last(), Some(&Duration::ZERO));

        let mut looks = 0;
        let mut at_once = |found| {
            looks_within(Instant::now, Duration::ZERO, |left| {
                assert_eq!(left, Duration::ZERO);
                looks += 1;
                Ok(found)
            })
            .unwrap()
        };
        assert!(!at_once(false) && at_once(true));
        assert_eq!(looks, 2);

        // A time too long for the clock goes on, in looks of 100 ms at most.
        let mut looks = 0;
        let ended = looks_within(Instant::now, Duration::MAX, |left| {
            assert_eq!(left, Duration::from_millis(100));
            looks += 1;
            match looks {
                3 => Err(io::ErrorKind::Interrupted.into()),
                _ => Ok(false),
            }
        });
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::Interrupted);
    }

    /// The terminal on `descriptor` switched with Ctrl+C left a signal, once it holds the slot a
    /// signal handler restores from, which a release before may hold for a moment.
    fn holding_the_slot(descriptor: RawFd) -> io::Result<HiddenTerminal> {
        (0..200)
            .find_map(|_| {
                let hidden = HiddenTerminal::on(descriptor, None, CtrlC::Signal).ok()?;
                if hidden.lease.is_some() {
                    return Some(hidden);
                }
                drop(hidden);
                std::thread::sleep(Duration::from_millis(10));
                None
            })
            .ok_or_else(|| io::Error::other("the slot stayed taken"))
    }

    /// A signal handler puts back the settings of the terminal that holds the slot, and the
    /// restore after it finds them back already.
    #[test]
    fn a_signal_handler_puts_the_settings_back() -> io::Result<()> {
        let _one = one_reading();
        let (_controller, terminal) = pseudo_terminal();
        let descriptor = terminal.as_raw_fd();
        let before = settings(descriptor)?;
        let mut hidden = holding_the_slot(descriptor)?;
        assert!(!same(&settings(descriptor)?, &before));
        restore_on_signal();
        assert!(same(&settings(descriptor)?, &before));
        hidden.restore()?;
        assert!(same(&settings(descriptor)?, &before));
        Ok(())
    }

    /// The panic hook's last pass leaves a terminal already put back, and the keys typed on it,
    /// alone; a switch that hid it again after a handler, which a second handler leaves alone, it
    /// puts back, the keys typed meanwhile dropped.
    #[test]
    fn the_last_pass_puts_back_what_a_late_switch_hid() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let descriptor = terminal.as_raw_fd();
        let before = settings(descriptor)?;
        let mut hidden = holding_the_slot(descriptor)?;
        let hidden_settings = settings(descriptor)?;
        restore_on_signal();
        assert!(same(&settings(descriptor)?, &before));
        let arrived = || {
            let mut entry = libc::pollfd {
                fd: descriptor,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll reads and writes the one entry, which lives for the call.
            unsafe { libc::poll(&raw mut entry, 1, 1000) };
        };
        type_keys(&controller, b"k\r");
        arrived();
        restore_input_finally();
        let kept = waiting(&terminal) == 2;
        set(descriptor, &hidden_settings)?;
        type_keys(&controller, b"x");
        arrived();
        restore_on_signal();
        let still_hidden = same(&settings(descriptor)?, &hidden_settings);
        // A thread with a table of its own, where the number names nothing, says it could not.
        #[cfg(target_os = "linux")]
        let elsewhere = std::thread::spawn(move || {
            crate::os::own_descriptor_table().then(|| {
                // SAFETY: closes the number in this thread's own table alone; the thread ends next.
                unsafe { libc::close(descriptor) };
                restore_input_finally()
            })
        })
        .join()
        .unwrap();
        #[cfg(not(target_os = "linux"))]
        let elsewhere = Some(false);
        let told = restore_input_finally();
        let back = same(&settings(descriptor)?, &before);
        let dropped = waiting(&terminal) == 0;
        hidden.restore()?;
        assert!(kept && still_hidden && back && dropped && told);
        assert_ne!(elsewhere, Some(true));
        assert!(restore_input_finally(), "nothing is switched");
        Ok(())
    }

    /// A restore from another thread, whatever step the reading is at, leaves the terminal as it
    /// was found once it returns, as that thread may end the process next: while a reading ends,
    /// and while one opens, where it came after the claim. Half of the restores of an opening
    /// count from the claim, which a thread that wakes late would else always come before.
    #[test]
    fn a_restore_on_another_thread_never_returns_to_a_hidden_terminal() -> io::Result<()> {
        let _one = one_reading();
        let (_controller, terminal) = pseudo_terminal();
        let descriptor = terminal.as_raw_fd();
        let before = settings(descriptor)?;
        // How long each takes by itself: the restores come at every point of it, however slow the
        // system's calls are, as under a tracer.
        let begun = Instant::now();
        let mut alone = holding_the_slot(descriptor)?;
        let opening = begun.elapsed();
        alone.restore()?;
        let ending = begun.elapsed() - opening;
        let restored = |start: &std::sync::Barrier, wait: Duration, from_claim: bool| {
            let mark = HANDLER.cancelled.load(Ordering::SeqCst);
            let claims = HANDLER.generation.load(Ordering::SeqCst);
            start.wait();
            let deadline = Instant::now() + Duration::from_secs(1);
            while from_claim
                && HANDLER.generation.load(Ordering::SeqCst) != claims.wrapping_add(2)
                && Instant::now() < deadline
            {
                std::hint::spin_loop();
            }
            let begun = Instant::now();
            while begun.elapsed() < wait {
                std::hint::spin_loop();
            }
            restore_on_signal();
            let shown = settings(descriptor).is_ok_and(|now| same(&now, &before));
            (shown, HANDLER.cancelled.load(Ordering::SeqCst) != mark)
        };
        let mut late = 0;
        for round in 0..400 {
            let point = |whole: Duration| whole * (round % 100) / 100;
            let mut hidden = holding_the_slot(descriptor)?;
            let start = std::sync::Barrier::new(2);
            std::thread::scope(|scope| {
                let other = scope.spawn(|| restored(&start, point(ending), false));
                start.wait();
                let ended = hidden.restore();
                assert!(other.join().unwrap().0, "round {round}: hidden at the end");
                ended
            })?;
            let start = std::sync::Barrier::new(2);
            std::thread::scope(|scope| {
                let other = scope.spawn(|| restored(&start, point(opening), round >= 200));
                start.wait();
                let opened = HiddenTerminal::on(descriptor, None, CtrlC::Signal);
                let (shown, claimed) = other.join().unwrap();
                assert!(shown || !claimed, "round {round}: hidden while it opened");
                late += usize::from(claimed);
                drop(opened);
            });
            assert!(same(&settings(descriptor)?, &before), "round {round}");
        }
        assert!(late > 0, "no restore came while a reading opened");
        Ok(())
    }

    /// A handler waits for a call of the reading's own that is at work on the settings: it looked
    /// at the claim before the handler marked it, and hides the terminal once more. A round whose
    /// call a busy machine drew out past the handler's wait shows nothing.
    #[test]
    fn a_handler_waits_for_a_switch_at_work() -> io::Result<()> {
        let _one = one_reading();
        let (_controller, terminal) = pseudo_terminal();
        let descriptor = terminal.as_raw_fd();
        let before = settings(descriptor)?;
        let whole = Duration::from_millis(10) * SWITCH_STEPS;
        for _ in 0..50 {
            let mut hidden = holding_the_slot(descriptor)?;
            let switched = settings(descriptor)?;
            let mark = HANDLER.cancelled.load(Ordering::SeqCst);
            let (held, waits) = std::thread::scope(|scope| {
                let turn = SwitchTurn::take(hidden.lease).unwrap();
                // Before the handler begins its wait.
                let start = Instant::now();
                let (known, handler) = waiting_thread(scope, restore_on_signal);
                let deadline = start + Duration::from_secs(5);
                while HANDLER.cancelled.load(Ordering::SeqCst) == mark && Instant::now() < deadline
                {
                    std::thread::yield_now();
                }
                let waits = known.waits();
                set(descriptor, &switched).unwrap();
                drop(turn);
                let held = start.elapsed();
                handler.join().unwrap();
                (held, waits)
            });
            let back = same(&settings(descriptor)?, &before);
            // The next call finds the claim marked.
            assert!(SwitchTurn::take(hidden.lease).is_none());
            hidden.restore()?;
            if held < whole {
                assert!(waits, "a handler that did not wait for the turn");
                assert!(back, "hidden after a call of {held:?}");
                return Ok(());
            }
        }
        panic!("every call took longer than the handler waits");
    }

    /// A second handler that comes while the first is at work puts the settings back too, and
    /// drops no input.
    #[test]
    fn a_second_handler_does_not_leave_the_terminal_to_the_first() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let descriptor = terminal.as_raw_fd();
        let before = settings(descriptor)?;
        let mut hidden = holding_the_slot(descriptor)?;
        type_keys(&controller, b"k");
        let deadline = Instant::now() + Duration::from_secs(5);
        while waiting(&terminal) < 1 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        // The first, at work on another thread, has taken the claim up and got no further.
        assert!(take_up(hidden.lease.unwrap()));
        restore_on_signal();
        assert!(same(&settings(descriptor)?, &before));
        // Back in line mode, what was typed counts once its line ends.
        type_keys(&controller, b"\r");
        while waiting(&terminal) < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(waiting(&terminal), 2);
        hidden.restore()
    }

    /// After a signal handler's restore neither a second signal nor the reading's own restore
    /// drains anything: the keys typed since, which the terminal showed, stay for the next reader.
    #[test]
    fn keys_typed_after_a_handlers_restore_stay_for_the_next_reader() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let mut hidden = holding_the_slot(terminal.as_raw_fd())?;
        restore_on_signal();
        type_keys(&controller, b"k\r");
        // The line reaches the terminal's reader a moment after it is typed.
        let mut entry = libc::pollfd {
            fd: terminal.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll reads and writes the one entry, which lives for the call.
        unsafe { libc::poll(&raw mut entry, 1, 1000) };
        restore_on_signal();
        hidden.restore()?;
        // The line reaches the terminal's reader a moment after it is typed.
        let mut entry = libc::pollfd {
            fd: terminal.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll reads and writes the one entry, which lives for the call.
        unsafe { libc::poll(&raw mut entry, 1, 1000) };
        assert_eq!(waiting(&terminal), 2);
        Ok(())
    }

    /// A wait for a key that a handler's restore on another thread does not cut short still ends
    /// `Interrupted`, at the next key or when its time is up.
    #[test]
    fn a_wait_ends_interrupted_after_a_restore_on_another_thread() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let mut hidden = holding_the_slot(terminal.as_raw_fd())?;
        let typist = controller.try_clone()?;
        let reader = Waiter::this();
        let known = reader.clone();
        let restoring = std::thread::spawn(move || {
            let waits = known.waits();
            restore_on_signal();
            // A line, which the restored terminal gives whole: the wait ends there at the latest.
            type_keys(&typist, b"k\r");
            waits
        });
        let waited = reader.through(|| hidden.key_within(Duration::from_secs(20)));
        assert!(restoring.join().unwrap(), "no wait for a key was seen");
        assert_eq!(
            waited.map_err(|error| error.kind()),
            Err(io::ErrorKind::Interrupted)
        );
        Ok(())
    }

    /// A line typed once another thread has put the terminal back is the next reader's, whole,
    /// whichever call waited meanwhile: for a key, for a character or for the rest of one.
    #[test]
    fn a_line_typed_after_a_restore_on_another_thread_is_the_next_readers() -> io::Result<()> {
        type Waiting = fn(&mut HiddenTerminal) -> io::Result<()>;
        let _one = one_reading();
        let waits: [(&str, &[u8], Waiting); 3] = [
            ("a key", b"", |hidden| {
                hidden.key_within(Duration::from_secs(20)).map(drop)
            }),
            ("a character", b"", |hidden| {
                hidden.next_char(true).map(drop)
            }),
            ("the rest of a character", &"ü".as_bytes()[..1], |hidden| {
                hidden.next_char(true).map(drop)
            }),
        ];
        for (what, started, wait) in waits {
            for line in ["k", "word", "über"] {
                let (controller, terminal) = pseudo_terminal();
                let mut hidden = holding_the_slot(terminal.as_raw_fd())?;
                type_keys(&controller, started);
                // It lies at the terminal before the wait begins, which takes it.
                let start = Instant::now();
                while !started.is_empty() && waiting(&terminal) <= 0 {
                    assert!(start.elapsed() < Duration::from_secs(20), "{what}");
                    std::thread::yield_now();
                }
                let reader = Waiter::this();
                let (ended, waits) = std::thread::scope(|scope| {
                    let restoring = scope.spawn(|| {
                        // First the reading takes what there is of the character.
                        let start = Instant::now();
                        while waiting(&terminal) > 0 && start.elapsed() < Duration::from_secs(20) {
                            std::thread::yield_now();
                        }
                        let waits = reader.waits();
                        restore_on_signal();
                        type_keys(&controller, format!("{line}\r").as_bytes());
                        waits
                    });
                    let ended = reader.through(|| wait(&mut hidden));
                    (ended, restoring.join().unwrap())
                });
                assert!(waits, "{what}, {line}: no wait was seen");
                assert_eq!(
                    ended.map_err(|error| error.kind()),
                    Err(io::ErrorKind::Interrupted),
                    "{what}, {line}"
                );
                hidden.restore()?;
                let come = wait_readable(terminal.as_raw_fd(), Some(Duration::from_secs(5)), None);
                assert!(matches!(come?, Waited::Key), "{what}, {line}: no line left");
                let mut read = [0_u8; 16];
                // SAFETY: read writes at most the buffer's length into it, which lives for the
                // call; the terminal has its line, or the end of one, to give.
                let count = unsafe {
                    libc::read(terminal.as_raw_fd(), read.as_mut_ptr().cast(), read.len())
                };
                let read = &read[..usize::try_from(count).unwrap_or(0)];
                assert_eq!(
                    std::str::from_utf8(read),
                    Ok(format!("{line}\n").as_str()),
                    "{what}"
                );
            }
        }
        Ok(())
    }

    /// Runs `wait` while another thread, once it sees this one wait, asks the program to stop and
    /// then types `keys`, as a handler that runs there does, and gives back what the wait ended
    /// with, with whether it was asked during the wait and before `within` had passed since this
    /// call. A request that came too late for an earlier wait is forgotten: it would end this one
    /// at once.
    fn asked_meanwhile<R>(
        (controller, terminal): (&OwnedFd, &OwnedFd),
        keys: &[u8],
        within: Duration,
        wait: impl FnOnce() -> R,
    ) -> (R, bool) {
        crate::signals::clear_suspend();
        std::thread::scope(|scope| {
            let (start, reader) = (Instant::now(), Waiter::this());
            let known = reader.clone();
            let asking = scope.spawn(move || {
                // A byte that came before the call is taken first.
                while waiting(terminal) > 0 && start.elapsed() < Duration::from_secs(20) {
                    std::thread::yield_now();
                }
                let waits = known.waits();
                crate::signals::request_suspend();
                let asked = waits && start.elapsed() < within;
                if !keys.is_empty() {
                    type_keys(controller, keys);
                }
                asked
            });
            let ended = reader.through(wait);
            (
                ended,
                asking
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            )
        })
    }

    /// A request to stop recorded on another thread during a wait ends it `Interrupted` although a
    /// key came with it, or the time ran out before the next look; the key stays for the next
    /// reading, and requests that came together end one wait. Within a character nothing ends the
    /// reading.
    #[test]
    fn a_request_to_stop_comes_before_a_key_and_the_end_of_the_time() -> io::Result<()> {
        // A command that stopped elsewhere in the process would forget the request.
        let _relay = crate::os::unix::relay_turn();
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let interrupted = Err(io::ErrorKind::Interrupted);
        let long = Duration::from_secs(60);
        let mut hidden = hidden(&terminal)?;
        let both = (&controller, &terminal);
        let (waited, asked) = asked_meanwhile(both, b"a", long, || hidden.key_within(long));
        assert_eq!(
            (waited.map_err(|error| error.kind()), asked),
            (interrupted, true)
        );
        assert_eq!(hidden.next_char(true)?, Some('a'));
        let (read, asked) = asked_meanwhile(both, b"b", long, || hidden.next_char(true));
        assert_eq!(
            (read.map_err(|error| error.kind()), asked),
            (Err(io::ErrorKind::Interrupted), true)
        );
        assert_eq!(hidden.next_char(true)?, Some('b'));
        // Shorter than a look at the requests; a thread that came late to ask shows nothing.
        let short = Duration::from_millis(60);
        let ended = (0..50).find_map(|_| {
            let (waited, asked) = asked_meanwhile(both, b"", short, || hidden.key_within(short));
            asked.then_some(waited)
        });
        let ended = ended.expect("no request came in time");
        assert_eq!(ended.map_err(|error| error.kind()), interrupted);
        // Two requests before a wait end that one alone.
        crate::signals::clear_suspend();
        crate::signals::request_suspend();
        crate::signals::request_suspend();
        let mut told = || {
            hidden
                .key_within(Duration::ZERO)
                .map_err(|error| error.kind())
        };
        assert_eq!((told(), told()), (interrupted, Ok(false)));
        crate::signals::request_suspend();
        assert_eq!((told(), told()), (interrupted, Ok(false)));
        crate::signals::request_suspend();
        crate::signals::clear_suspend();
        assert_eq!(told(), Ok(false));
        // The first byte of a character is there; the request that comes before the second waits
        // for the next call.
        type_keys(&controller, &"ü".as_bytes()[..1]);
        while waiting(&terminal) == 0 {
            std::thread::yield_now();
        }
        let (read, asked) =
            asked_meanwhile(both, &"ü".as_bytes()[1..], long, || hidden.next_char(true));
        assert_eq!((read?, asked), (Some('ü'), true));
        // The next reader hears of a request that stands, though this one was told of it, and of
        // one that was answered no more.
        let now = |hidden: &mut HiddenTerminal| {
            (hidden.key_within(Duration::ZERO)).map_err(|error| error.kind())
        };
        assert_eq!(
            (now(&mut hidden), now(&mut hidden)),
            (interrupted, Ok(false))
        );
        drop(hidden);
        let mut next = self::hidden(&terminal)?;
        assert_eq!((now(&mut next), now(&mut next)), (interrupted, Ok(false)));
        drop(next);
        crate::signals::clear_suspend();
        assert_eq!(now(&mut self::hidden(&terminal)?), Ok(false));
        Ok(())
    }

    /// A drain asked to stop reads nothing more and says it did not reach the end.
    #[test]
    fn a_drain_asked_to_stop_leaves_what_waits() {
        let (reader, writer) = io::pipe().unwrap();
        let (reader, writer) = (OwnedFd::from(reader), OwnedFd::from(writer));
        // Not waiting, so that a drain that read on would end rather than hang.
        set_waiting(reader.as_raw_fd(), false);
        type_keys(&writer, b"k");
        assert!(
            drop_waiting(
                reader.as_raw_fd(),
                crate::Reading::LEAST_DROPPED_BYTES,
                || true
            )
            .is_none()
        );
        assert_eq!(waiting(&reader), 1);
    }

    /// A handler on another thread that comes between a reading's look at its claim and the read
    /// after it leaves none waiting: back in line mode, and flushed, the terminal would give that
    /// read nothing before a whole line. A drain and the read of a key, with Enter pressed late
    /// for one that waits all the same. A round whose look a busy machine drew out past the
    /// handler's wait shows nothing.
    #[test]
    fn a_restore_between_a_look_and_a_read_leaves_no_read_waiting() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let descriptor = terminal.as_raw_fd();
        let within = |time: Duration, done: &dyn Fn() -> bool| {
            let deadline = Instant::now() + time;
            while !done() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            done()
        };
        // Whether the read waited, and how long its look took.
        let round = |drain: bool| -> io::Result<(bool, Duration)> {
            let mut hidden = holding_the_slot(descriptor)?;
            if drain {
                hidden.switch(&hidden.draining.unwrap())?;
            } else {
                type_keys(&controller, b"k");
                assert!(within(Duration::from_secs(5), &|| waiting(&terminal) == 1));
            }
            let (lease, ended) = (hidden.lease, AtomicBool::new(false));
            let looked = std::cell::OnceCell::new();
            let waited = std::thread::scope(|scope| {
                let look = || {
                    let start = Instant::now();
                    let cancelled = cancelled_in(lease);
                    let handler = scope.spawn(restore_on_signal);
                    assert!(within(Duration::from_secs(5), &|| cancelled_in(lease)));
                    within(Duration::from_millis(20), &|| handler.is_finished());
                    looked.get_or_init(|| start.elapsed());
                    cancelled
                };
                let enter = scope.spawn(|| {
                    let ended = within(Duration::from_secs(2), &|| ended.load(Ordering::SeqCst));
                    if !ended {
                        type_keys(&controller, b"\r");
                    }
                    !ended
                });
                if drain {
                    drop_waiting(descriptor, 1, look);
                } else {
                    let _ = read_unless(descriptor, look, &mut [0]);
                }
                ended.store(true, Ordering::SeqCst);
                enter.join().unwrap()
            });
            hidden.restore()?;
            Ok((waited, looked.into_inner().unwrap()))
        };
        let whole = Duration::from_millis(10) * SWITCH_STEPS;
        for drain in [true, false] {
            let shown = (0..50).find_map(|_| match round(drain) {
                Ok((_, looked)) if looked >= whole => None,
                shown => Some(shown),
            });
            let (waited, _) = shown.expect("every look took longer than the handler waits")?;
            assert!(!waited, "a read waited for a line (drain: {drain})");
        }
        Ok(())
    }

    /// Once a signal handler has put the settings back, every reading of that terminal is
    /// `Interrupted`, a key typed after it included, and a wait for a key too.
    #[test]
    fn a_restore_by_a_signal_handler_ends_every_reading() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let mut hidden = holding_the_slot(terminal.as_raw_fd())?;
        restore_on_signal();
        type_keys(&controller, b"k");
        let read = hidden.next_char(false).map_err(|error| error.kind());
        assert_eq!(read, Err(io::ErrorKind::Interrupted));
        let waited = hidden
            .key_within(Duration::ZERO)
            .map_err(|error| error.kind());
        assert_eq!(waited, Err(io::ErrorKind::Interrupted));
        Ok(())
    }

    /// A command runs with the echo off and nothing else changed; whatever it leaves, the settings
    /// found come back and what was typed is dropped. A stop signal's handler leaves the echo off,
    /// as the command may be reading hidden keys, and the last pass before an end puts it back. No
    /// hidden reading and no second one opens meanwhile.
    #[test]
    fn the_echo_is_off_until_the_command_has_ended() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let descriptor = terminal.as_raw_fd();
        let before = settings(descriptor)?;
        let quiet = || QuietTerminal::of(SavedTerminal::of(terminal.try_clone()?)?);
        let mut hidden = quiet()?;
        let mut expected = before;
        expected.c_lflag &= !(libc::ECHO | libc::ECHONL);
        assert!(same(&settings(descriptor)?, &expected));
        for busy in [
            quiet().map(|_| ()),
            super::tests::hidden(&terminal).map(|_| ()),
        ] {
            assert_eq!(
                busy.map_err(|error| error.kind()),
                Err(io::ErrorKind::ResourceBusy)
            );
        }
        type_keys(&controller, b"typed early\r");
        let deadline = Instant::now() + Duration::from_secs(5);
        while waiting(&terminal) < 12 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(shown(&controller), "");
        // The command killed at its own hidden reading.
        let left = hidden_from(&expected, CtrlC::Key);
        set(descriptor, &left)?;
        restore_on_signal();
        assert!(same(&settings(descriptor)?, &left));
        hidden.restore()?;
        assert!(same(&settings(descriptor)?, &before));
        assert_eq!(waiting(&terminal), 0);
        let mut ending = quiet()?;
        restore_input_finally();
        assert!(same(&settings(descriptor)?, &before));
        ending.restore()?;
        assert!(same(&settings(descriptor)?, &before));
        drop(quiet()?);
        assert!(same(&settings(descriptor)?, &before));
        super::tests::hidden(&terminal)?.restore()
    }

    /// One hidden reading at a time in the process, on any terminal: a second, on the same one or
    /// another, is refused and changes nothing; once the first is restored, a new one switches.
    #[test]
    fn one_hidden_reading_at_a_time_in_the_process() -> io::Result<()> {
        let _one = one_reading();
        let (_controller, terminal) = pseudo_terminal();
        let (_other_controller, other) = pseudo_terminal();
        let first = hidden(&terminal)?;
        let switched = settings(terminal.as_raw_fd())?;
        let untouched = settings(other.as_raw_fd())?;
        for second in [&terminal, &other] {
            let refused = hidden(second).map(|_| ()).map_err(|error| error.kind());
            assert_eq!(refused, Err(io::ErrorKind::ResourceBusy));
        }
        assert!(same(&settings(terminal.as_raw_fd())?, &switched));
        assert!(same(&settings(other.as_raw_fd())?, &untouched));
        drop(first);
        hidden(&other)?.restore()
    }

    /// A count left by another process reads as idle and is taken over; this process's counts
    /// up and down, and a full count turns a caller away rather than carry into the id.
    #[test]
    fn a_busy_count_belongs_to_its_process() {
        let other = Busy::stamp().wrapping_add(1 << COUNT_BITS);
        let busy = Busy(AtomicUsize::new(other | 3));
        assert!(!busy.busy());
        busy.leave();
        assert_eq!(busy.0.load(Ordering::SeqCst), other | 3);
        assert!(busy.enter());
        assert!(busy.busy());
        busy.leave();
        assert!(!busy.busy());
        let full = Busy(AtomicUsize::new(Busy::stamp() | COUNT));
        assert!(!full.enter());
        assert_eq!(full.0.load(Ordering::SeqCst), Busy::stamp() | COUNT);
        // The highest stamp with a full count is every bit set: no step past it is computed.
        let top = Busy(AtomicUsize::new(usize::MAX));
        assert!(!top.enter_as(!COUNT));
        assert_eq!(top.0.load(Ordering::SeqCst), usize::MAX);
    }

    /// A handler's marks name the claim it acted on: one published late, after a newer claim,
    /// leaves the newer reading alone.
    #[test]
    fn a_late_handler_leaves_a_newer_claim_alone() -> io::Result<()> {
        let _one = one_reading();
        let (_controller, terminal) = pseudo_terminal();
        let mut first = holding_the_slot(terminal.as_raw_fd())?;
        let old = first.lease.unwrap();
        first.restore()?;
        let mut second = holding_the_slot(terminal.as_raw_fd())?;
        HANDLER.cancelled.store(old, Ordering::Release);
        HANDLER.flushed.store(old, Ordering::Release);
        assert!(!second.cancelled_by_signal());
        second.restore()
    }

    /// Where a handler could not drop the input that waited, the reading's restore drops it,
    /// those keys typed after the handler included.
    #[test]
    fn what_a_handler_could_not_drop_the_restore_drops() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let mut hidden = holding_the_slot(terminal.as_raw_fd())?;
        restore_on_signal();
        HANDLER.flushed.store(0, Ordering::Release);
        type_keys(&controller, b"k\r");
        let mut entry = libc::pollfd {
            fd: terminal.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll reads and writes the one entry, which lives for the call.
        unsafe { libc::poll(&raw mut entry, 1, 1000) };
        hidden.restore()?;
        assert_eq!(waiting(&terminal), 0);
        Ok(())
    }

    /// What a test does around a read, told the moment.
    type AroundARead = Box<dyn Fn(Read)>;

    std::thread_local! {
        /// Asked of the next look at the settings under a claim: that it fails.
        static UNREAD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Run by the next restore of this thread between its drain and its flush.
        static RESTORING: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
        /// Run around the reads of a character by this thread.
        static AROUND: std::cell::RefCell<Option<AroundARead>> =
            const { std::cell::RefCell::new(None) };
    }

    /// The moments that [`AROUND`] is told of.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in crate::os::unix) enum Read {
        /// Just before the read.
        Next,
        /// The system refused it, and has yet to be asked why.
        Refused,
        /// None is made: a wait is over without a key, and who can bring the program back is asked.
        Over,
    }

    pub(super) fn around_a_read(moment: Read) {
        AROUND.with_borrow(|work| work.iter().for_each(|work| work(moment)));
    }

    /// Has this thread do `work` around each read of a character from now on.
    pub(in crate::os::unix) fn at_each_read(work: impl Fn(Read) + 'static) {
        AROUND.set(Some(Box::new(work)));
    }

    /// Where nothing tells whether another program has the terminal, its settings end the reading:
    /// neither a signal handler nor the last restore before the process ends changes them after.
    #[test]
    fn a_handler_leaves_the_settings_of_another_program_too() -> io::Result<()> {
        let _one = one_reading();
        let (_controller, terminal) = pseudo_terminal();
        let mut hidden = holding_the_slot(terminal.as_raw_fd())?;
        let mut theirs = hidden.original;
        theirs.c_lflag &= !libc::ECHOK;
        set(terminal.as_raw_fd(), &theirs)?;
        let has = || settings(terminal.as_raw_fd()).map(|now| now.c_lflag & !LOCAL_STATE);
        let theirs = has()?;
        let told = |ended: io::Error| assert_eq!(ended.to_string(), set_by_another().to_string());
        told(hidden.next_char(false).unwrap_err());
        restore_on_signal();
        assert!(restore_input_finally());
        assert_eq!(has()?, theirs);
        told(hidden.restore().unwrap_err());
        assert_eq!(has()?, theirs);
        Ok(())
    }

    /// Does what [`before_the_restore`] was given.
    pub(in crate::os::unix) fn after_the_drain() {
        if let Some(work) = RESTORING.take() {
            work();
        }
    }

    /// Has the next restore of this thread do `work` between its drain and its flush.
    pub(crate) fn before_the_restore(work: impl FnOnce() + 'static) {
        RESTORING.set(Some(Box::new(work)));
    }

    /// Keys that come once the restore has read all that waited, but before the settings are back,
    /// were typed unseen as the line was, and are dropped with it.
    #[test]
    fn keys_typed_after_the_drain_are_dropped_too() -> io::Result<()> {
        let _one = one_reading();
        let (controller, terminal) = pseudo_terminal();
        let mut hidden = hidden(&terminal)?;
        let (keys, input) = (controller.try_clone()?, terminal.try_clone()?);
        before_the_restore(move || {
            type_keys(&keys, b"late\n");
            let deadline = Instant::now() + Duration::from_secs(5);
            while waiting(&input) < 5 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(waiting(&input), 5);
        });
        hidden.restore()?;
        assert!(RESTORING.take().is_none(), "the restore came by here");
        assert_eq!(waiting(&terminal), 0);
        Ok(())
    }

    /// The refusal that [`UNREAD`] asks for, as of a terminal that hung up since it was looked at.
    pub(super) fn unread_for_test() -> io::Result<()> {
        if !UNREAD.take() {
            return Ok(());
        }
        assert!(claimed_now(), "read before the terminal was claimed");
        Err(io::Error::from_raw_os_error(libc::EIO))
    }

    /// The terminal is claimed before its settings are read, and given back when they cannot be:
    /// the next reading or hidden echo has it.
    #[test]
    fn a_failed_read_of_the_settings_gives_the_claim_back() -> io::Result<()> {
        let _one = one_reading();
        let (_controller, terminal) = pseudo_terminal();
        let before = settings(terminal.as_raw_fd())?;
        let quiet = || QuietTerminal::of(SavedTerminal::of(terminal.try_clone()?)?);
        let opens: [&dyn Fn() -> io::Result<()>; 2] =
            [&|| self::hidden(&terminal)?.restore(), &|| {
                quiet()?.restore()
            }];
        for (at, open) in opens.into_iter().enumerate() {
            UNREAD.set(true);
            let refused = open().map_err(|error| error.raw_os_error());
            assert!(!UNREAD.take(), "{at}: refused before the look: {refused:?}");
            assert_eq!(refused, Err(Some(libc::EIO)), "{at}");
            assert!(!claimed_now(), "{at}");
            for open in opens {
                open()?;
            }
            assert!(same(&settings(terminal.as_raw_fd())?, &before), "{at}");
        }
        Ok(())
    }

    /// A descriptor that is no terminal is refused for that each time, never as busy, and before
    /// anything is claimed.
    #[test]
    fn what_is_no_terminal_is_refused_for_that() {
        let _one = one_reading();
        let mut ends = [0; 2];
        // SAFETY: pipe writes two new descriptors into the array, each owned once below.
        assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
        // SAFETY: as above.
        let (reader, _writer) =
            unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
        for _ in 0..2 {
            let refused = HiddenTerminal::on(reader.as_raw_fd(), None, CtrlC::Key)
                .map(|_| ())
                .map_err(|error| error.kind());
            assert_eq!(refused, Err(io::ErrorKind::NotFound));
            assert!(!claimed_now());
        }
    }

    /// A handler of the reading thread, installed without SA_RESTART, runs while the reading
    /// waits: the reading ends `Interrupted`, and the line typed after it stays unread. One that
    /// goes on is ended by a key after ten seconds, and fails the check.
    #[test]
    fn a_handler_on_the_reading_thread_ends_the_wait_and_leaves_the_line() -> io::Result<()> {
        let _one = one_reading();
        extern "C" fn on_signal(_: libc::c_int) {
            restore_on_signal();
        }
        let (controller, terminal) = pseudo_terminal();
        let mut hidden = holding_the_slot(terminal.as_raw_fd())?;
        // SAFETY: an all-zero sigaction is valid; the handler makes only the calls a handler may.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
            assert_eq!(
                libc::sigaction(libc::SIGUSR2, &action, std::ptr::null_mut()),
                0
            );
        }
        let _through = crate::os::unix::LetThrough::new(libc::SIGUSR2);
        // SAFETY: the calling thread's own handle.
        let reader = unsafe { libc::pthread_self() };
        let (ended, end) = std::sync::mpsc::channel();
        let known = Waiter::this();
        let (read, waits) = std::thread::scope(|scope| {
            let signalling = scope.spawn(|| {
                // The end of the reading, however it comes, closes the channel.
                let end = end;
                let waits = known.waits();
                // SAFETY: the reading thread lives until this thread is joined.
                assert_eq!(unsafe { libc::pthread_kill(reader, libc::SIGUSR2) }, 0);
                let waited = end.recv_timeout(Duration::from_secs(10));
                if waited == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                    type_keys(&controller, b"x");
                }
                waits
            });
            let read = known.through(|| hidden.next_char(true));
            let read = read.map_err(|error| error.kind());
            drop::<std::sync::mpsc::Sender<()>>(ended);
            (read, signalling.join().unwrap())
        });
        assert!(waits, "no wait for a key was seen");
        type_keys(&controller, b"k\r");
        let mut entry = libc::pollfd {
            fd: terminal.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll reads and writes the one entry, which lives for the call.
        unsafe { libc::poll(&raw mut entry, 1, 1000) };
        assert_eq!(read, Err(io::ErrorKind::Interrupted));
        assert_eq!(waiting(&terminal), 2);
        hidden.restore()
    }
}
