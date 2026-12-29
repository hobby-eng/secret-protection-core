//! Job control on a terminal: a program behind another group of processes, as a shell starts one
//! with `&`, waits here to be brought to the front before it changes the terminal, or writes to
//! one that stops it for that, and puts nothing back over another program's settings.
#![allow(
    unsafe_code,
    reason = "tcgetpgrp, getpgrp, getpgid, getppid, getsid, fstat, tcgetattr, sigaction, \
              pthread_sigmask, read, ioctl, tcsetpgrp and raise are foreign functions"
)]

#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod tests;

use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(any(target_os = "linux", target_os = "android"))]
use super::job::Job;
use super::signals::pause;
use super::terminal::SignalsBlocked;

/// How often this process was asked to put its terminal back for good, by a signal handler or
/// before it ends: a program that waits to come to the front then waits no longer.
static ASKED: AtomicUsize = AtomicUsize::new(0);

/// Ends the wait of [`come_to_front`], on whichever thread it is. Safe in a handler.
pub(super) fn wait_no_longer() {
    ASKED.fetch_add(1, Ordering::SeqCst);
}

/// How many steps of 10 ms a program that was continued, and still lies behind, goes on before it
/// stops again: a second, in which a signal that came with the SIGCONT, as from `kill %1` in a
/// shell or from `timeout`, reaches its handler and [`wait_no_longer`], whichever thread it takes.
/// Stopped before that, the program would stay so: nobody continues it again. A machine under load
/// has needed more than 100 ms to give that thread a turn.
const STEPS: u32 = 100;

/// The same where no number says who is in front, as under the filter of an isolated program and
/// in a PID namespace of its own: 100 ms, as one brought to the front waits them out too before it
/// goes on.
const STEPS_UNTOLD: u32 = 10;

/// Comes back once this program may change `terminal`. Behind another group of processes it stops
/// here with its group, as the system stops it at the change itself, but with the thread's own
/// signals: one that ends the program does so once it is continued. An error of the kind
/// `Interrupted` where a handler asked for the terminal to be put back since the count `before`
/// ([`asked`]), taken ahead of the caller's own look at what a handler leaves, and from behind once
/// the process is ending, which nothing holds up any more.
///
/// Where the system would stop nothing, as for a group whose shell is gone, it comes back too, and
/// the change that follows gives the error.
pub(super) fn come_to_front(terminal: RawFd, before: usize) -> io::Result<()> {
    loop {
        if asked() != before {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if is_own(group_in_front(terminal)) == Some(true) {
            return Ok(());
        }
        if crate::screen::sealed() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if !stopped_behind(terminal) {
            return Ok(());
        }
        for step in 0..STEPS {
            let front = is_own(group_in_front(terminal));
            if asked() != before || front == Some(true) || (front.is_none() && step >= STEPS_UNTOLD)
            {
                break;
            }
            pause();
        }
    }
}

/// The group in front on `terminal`: negative where the system does not say, as under the filter
/// of an isolated program. What it says of this program, [`is_own`] tells. Safe in a handler.
pub(super) fn group_in_front(terminal: RawFd) -> libc::pid_t {
    // SAFETY: takes a descriptor and answers with a number.
    unsafe { libc::tcgetpgrp(terminal) }
}

/// Whether this program has `terminal` in front, asked where it finds the settings it made changed.
/// `None` where nothing tells: in a worker, or a program that gave its terminal up, which no
/// terminal's job control reaches, and for a terminal that is not its session's.
pub(super) fn has_in_front(terminal: RawFd) -> Option<bool> {
    look(terminal, true)
}

/// Whether the group in front on `terminal` is this program's own, from one answer. `None` also
/// where only a read that could wait for another program's would tell, unless this `may_wait`.
/// Without a wait it is safe in a handler.
fn look(terminal: RawFd, may_wait: bool) -> Option<bool> {
    let (front, own) = groups(terminal)?;
    let told = same_group(front, own);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let told = told.or_else(|| Some(!refuses_reads(terminal, may_wait)?));
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = may_wait;
    told
}

/// The numbers of the group in front on `terminal` and of this program's own, 0 for one that has
/// none here. `None` where nothing tells them.
fn groups(terminal: RawFd) -> Option<(i64, i64)> {
    let front = group_in_front(terminal);
    if front >= 0 {
        // SAFETY: getpgrp only answers.
        return Some((front.into(), unsafe { libc::getpgrp() }.into()));
    }
    if io::Error::last_os_error().raw_os_error() == Some(libc::ENOTTY) {
        return None;
    }
    // The filter of an isolated program refuses the question; the kernel's own record answers.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return on_record(terminal);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    None
}

/// What the kernel's record of this process says of [`groups`].
#[cfg(any(target_os = "linux", target_os = "android"))]
fn on_record(terminal: RawFd) -> Option<(i64, i64)> {
    let node = device(terminal)?;
    if BY_ANOTHER_NAME.contains(&node) && ANOTHERS.load(Ordering::Relaxed) {
        return None;
    }
    Job::now()?.in_front(node)
}

/// Whether the system refuses this program's reads of `terminal`, as it does from behind. It tells
/// who is in front where no number does: in a PID namespace of its own (`bwrap --unshare-pid`, as
/// Flatpak has it) a program sees the group in front and its own as 0 both, where they began
/// outside. A read of nothing takes no key, and is looked at as any other; SIGTTIN, which stops a
/// program that reads from behind, is blocked meanwhile, and the read is refused instead. Whoever
/// else is at a read there holds up every other one, but not one through a descriptor that waits for
/// nothing: one of its own, opened for it, as the caller's is shared with other programs. Where none
/// can be opened, the caller's, if this `may_wait`, and else `None`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn refuses_reads(terminal: RawFd, may_wait: bool) -> Option<bool> {
    let _unstopped = SignalsBlocked::input_stop();
    let flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: a NUL-terminated name, which open only reads.
    let own = unsafe { libc::open(c"/dev/tty".as_ptr(), flags) };
    if own < 0 && !may_wait {
        return None;
    }
    let asked = if own < 0 { terminal } else { own };
    let mut nothing = [0u8; 1];
    // SAFETY: read writes at most no byte into the array, which lives for the call.
    let read = unsafe { libc::read(asked, nothing.as_mut_ptr().cast(), 0) };
    let refused = read < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EIO);
    if own >= 0 {
        // SAFETY: the descriptor opened above, which nothing else holds.
        unsafe { libc::close(own) };
    }
    Some(refused)
}

/// `/dev/tty` and `/dev/console`: other names, with numbers of their own, of a terminal that opens
/// through them.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) const BY_ANOTHER_NAME: [libc::dev_t; 2] = [libc::makedev(5, 0), libc::makedev(5, 1)];

/// Whether standard input or standard error led by such a name to a terminal that is not the
/// session's when a filter was to go in, after which nothing tells that any more.
#[cfg(any(target_os = "linux", target_os = "android"))]
static ANOTHERS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Looks for that, before a filter goes in.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(in crate::os) fn note_anothers_terminal() {
    let anothers = [libc::STDIN_FILENO, libc::STDERR_FILENO].map(|stream| {
        device(stream).is_some_and(|node| BY_ANOTHER_NAME.contains(&node))
            && group_in_front(stream) < 0
            && io::Error::last_os_error().raw_os_error() == Some(libc::ENOTTY)
    });
    if anothers.contains(&true) {
        ANOTHERS.store(true, Ordering::Relaxed);
    }
}

/// The device number of the terminal on `terminal`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn device(terminal: RawFd) -> Option<libc::dev_t> {
    // SAFETY: a zeroed `stat` is valid; fstat writes it, which lives for the call, or fails.
    unsafe {
        let mut found: libc::stat = std::mem::zeroed();
        (libc::fstat(terminal, &raw mut found) == 0).then_some(found.st_rdev)
    }
}

/// Where this program is on a terminal: whose the keys typed there are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Place {
    /// In front: they are its own.
    Front,
    /// Behind another program, whose they are until this one is brought to the front.
    Behind,
    /// Behind, and nobody brings it to the front any more: the system refuses its reads for good.
    Left,
    /// Nothing tells, as [`has_in_front`] says.
    Untold,
}

/// Where this program is on `terminal` now, asked once: the next moment may bring it elsewhere.
pub(super) fn place(terminal: RawFd) -> Place {
    match has_in_front(terminal) {
        Some(true) => Place::Front,
        Some(false) if has_a_shell() => Place::Behind,
        Some(false) => Place::Left,
        None => Place::Untold,
    }
}

/// Whether someone can still bring this program's group to the front, as the system asks before a
/// stop signal stops one of it: the parent of one of the group is of another group of the session,
/// as a shell is. Once that one is gone, whoever takes its place is of another session. Those above
/// this program are asked first. Yes where one of them is not told.
fn has_a_shell() -> bool {
    // From the record alone, whose numbers can be those of another PID namespace than the calls'.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(job) = Job::now() {
        return job.has_a_shell(Job::of, Job::all);
    }
    // SAFETY: these take and give numbers alone.
    let (mut above, group, session) =
        unsafe { (libc::getppid(), libc::getpgrp(), libc::getsid(0)) };
    loop {
        // SAFETY: as above.
        let (its_group, its_session) = unsafe { (libc::getpgid(above), libc::getsid(above)) };
        if its_group != group || its_session < 0 {
            return its_session < 0
                || its_session == session
                || another_has_a_shell(group, session);
        }
        match parent_of(above) {
            Some(next) if next > 0 => above = next,
            _ => return true,
        }
    }
}

/// Whether the parent of one of `group` is of another group of `session`, where the system lists
/// them.
#[cfg(target_os = "macos")]
fn another_has_a_shell(group: libc::pid_t, session: libc::pid_t) -> bool {
    let mut members: [libc::pid_t; 1024] = [0; 1024];
    let size = libc::c_int::try_from(size_of_val(&members)).unwrap_or(0);
    // SAFETY: the call writes at most `size` bytes, the size of the array given.
    let count = unsafe { libc::proc_listpgrppids(group, members.as_mut_ptr().cast(), size) };
    let count = usize::try_from(count).unwrap_or(0);
    members.iter().take(count).any(|&member| {
        // SAFETY: these take and give numbers alone.
        parent_of(member).is_some_and(|parent| unsafe {
            libc::getpgid(parent) != group && libc::getsid(parent) == session
        })
    })
}

#[cfg(not(target_os = "macos"))]
const fn another_has_a_shell(_group: libc::pid_t, _session: libc::pid_t) -> bool {
    false
}

/// The parent of `process`, where the system tells it.
#[cfg(target_os = "macos")]
fn parent_of(process: libc::pid_t) -> Option<libc::pid_t> {
    super::process_info(process)?.pbi_ppid.try_into().ok()
}

#[cfg(not(target_os = "macos"))]
const fn parent_of(_process: libc::pid_t) -> Option<libc::pid_t> {
    None
}

/// Whether `group`, as [`group_in_front`] gives it, is this process's own: `None` where that is not
/// known, as the system gave none or both have no number here. Whoever asks who is in front goes by
/// this. Safe in a handler.
fn is_own(group: libc::pid_t) -> Option<bool> {
    if group < 0 {
        return None;
    }
    // SAFETY: getpgrp only answers.
    same_group(group.into(), unsafe { libc::getpgrp() }.into())
}

/// Whether two numbers of groups are those of one. A group made outside the PID namespace of the
/// program shows as 0, whichever it is: two of those may be any two.
fn same_group(one: i64, other: i64) -> Option<bool> {
    (one != 0 || other != 0).then_some(one == other)
}

/// Whether SIGTTOU, which a change from behind brings, is neither ignored nor blocked on this
/// thread: the change goes through where it is.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn stops_at_a_change() -> bool {
    // SAFETY: a zeroed sigaction and set are valid to write into; both calls write them and
    // change nothing, given no new value; sigismember reads the set.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigaction(libc::SIGTTOU, std::ptr::null(), &raw mut action) == 0
            && action.sa_sigaction != libc::SIG_IGN
            && libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &raw mut mask) == 0
            && libc::sigismember(&raw const mask, libc::SIGTTOU) == 0
    }
}

/// Asks the system for a change of `terminal` that it checks as any other and that changes
/// nothing. Behind another group it stops this program and the rest of its group: whether it did,
/// once the program is continued.
///
/// Linux makes a call that a stop cut short again by itself as soon as the program is continued,
/// which would stop it again before a handler on another thread is done. For this one call a
/// handler that does nothing takes the signal: the call then ends, the system having stopped the
/// others of the group, which an isolated program could not signal itself, and this process stops
/// by the signal of its own that follows.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn stopped_behind(terminal: RawFd) -> bool {
    use std::sync::{Mutex, PoisonError};

    extern "C" fn nothing(_: libc::c_int) {}
    /// One at a time: two at once could each put back the other's handler.
    static TURN: Mutex<()> = Mutex::new(());

    if !stops_at_a_change() {
        return false;
    }
    let behind = {
        let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: zeroed sigactions are valid; the calls fill the mask, read one and write the
        // other, both living for them. The settings lie where no program has memory, so that the
        // ioctl, once the check let it through, reads none and is refused.
        unsafe {
            let mut take: libc::sigaction = std::mem::zeroed();
            take.sa_sigaction = nothing as extern "C" fn(libc::c_int) as libc::sighandler_t;
            libc::sigemptyset(&raw mut take.sa_mask);
            let mut before: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(libc::SIGTTOU, &raw const take, &raw mut before) != 0 {
                return false;
            }
            let nowhere = std::ptr::without_provenance::<libc::termios>(usize::MAX);
            let refused = libc::ioctl(terminal, libc::TCSETS, nowhere) != 0;
            let error = io::Error::last_os_error();
            libc::sigaction(libc::SIGTTOU, &raw const before, std::ptr::null_mut());
            refused && error.kind() == io::ErrorKind::Interrupted
        }
    };
    if behind {
        // SAFETY: raise takes a signal number, and comes back once the program is continued.
        unsafe { libc::raise(libc::SIGTTOU) };
    }
    behind
}

/// As above: Apple's systems end a call that a stop cut short, once the program is continued. A
/// signal that came with the SIGCONT may still wait for the library's own thread, which takes it.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn stopped_behind(terminal: RawFd) -> bool {
    // SAFETY: tcsetpgrp takes integers; no group has this number, so that it changes nothing.
    let refused = unsafe { libc::tcsetpgrp(terminal, -1) } != 0;
    let behind = refused && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted;
    if behind {
        super::signals::take_what_waits();
    }
    behind
}

/// The number of the group in front on `terminal`, 0 where it has none here or nothing gives one:
/// to be kept and compared with a later one of this function, also of another thread. The kernel's
/// record comes first, as every thread can read it: the call is refused to an isolated one, and the
/// two can count in different PID namespaces. Safe in a handler.
pub(super) fn number_in_front(terminal: RawFd) -> libc::pid_t {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let told = on_record(terminal).or_else(|| groups(terminal));
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let told = groups(terminal);
    told.map_or(0, |(front, _)| front.try_into().unwrap_or(0))
}

/// Runs `work`, which puts `terminal` back as a handler asked, and stops nowhere: SIGTTOU waits
/// meanwhile, as nothing may tell a program that it lies behind. `None`, and nothing done, where
/// this program is known to lie behind another one: the terminal has that one's own settings. But
/// a program that switched it from behind, as one that ignores SIGTTOU can, still finds its own
/// there while the group in front has the number that it had `then`, at the switch. Where it has
/// none, the one in front may be another, with a secret typed into it. The signals of the
/// calling thread tell nothing of it, as a program's handler may run with all of them blocked. Safe
/// in a handler.
pub(super) fn unless_behind<T>(
    terminal: RawFd,
    then: libc::pid_t,
    work: impl FnOnce() -> T,
) -> Option<T> {
    if look(terminal, false) == Some(false) {
        let now = number_in_front(terminal);
        if now <= 0 || now != then {
            return None;
        }
    }
    let _unstopped = SignalsBlocked::output_stop();
    Some(work())
}

/// How often this process was asked to put its terminal back for good so far.
pub(super) fn asked() -> usize {
    ASKED.load(Ordering::SeqCst)
}

/// Whether a write to `terminal` from behind another group stops a program (`stty tostop`), and
/// this process is not known to be in front.
pub(super) fn stops_writes(terminal: RawFd) -> bool {
    // SAFETY: a zeroed termios is valid to write into, and lives for the call.
    let stops = unsafe {
        let mut now: libc::termios = std::mem::zeroed();
        libc::tcgetattr(terminal, &raw mut now) == 0 && now.c_lflag & libc::TOSTOP != 0
    };
    stops && is_own(group_in_front(terminal)) != Some(true)
}
