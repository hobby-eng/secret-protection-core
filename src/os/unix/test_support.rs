//! Helpers of the Unix module's tests: a pseudo-terminal, standard error pointed elsewhere, reads
//! that do not wait, and a command that waits a while.

use crate::os::{not_checked, pass_on_what_was_left_out};
use std::fs::File;
use std::os::fd::{AsRawFd, IntoRawFd};

#[path = "../../../tests/support/pty.rs"]
pub(super) mod pty;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use pty::read_now;
pub(crate) use pty::{set_waiting, shown};
pub(crate) use waiting::Waiter;

#[path = "../../../tests/support/child.rs"]
mod child;
pub(crate) use child::code_of_child;

/// Has `terminal` stop a program that writes to it from behind another, as `stty tostop` does.
pub(crate) fn stop_writes_from_behind(terminal: &impl AsRawFd) {
    let mut settings = pty::settings(terminal.as_raw_fd());
    settings.c_lflag |= libc::TOSTOP;
    pty::set(terminal.as_raw_fd(), &settings);
}

/// A new thread of `scope` that runs `call`, which is to wait, and how the others see it wait
/// there.
pub(crate) fn waiting_thread<'scope, T: Send + 'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    call: impl FnOnce() -> T + Send + 'scope,
) -> (Waiter, std::thread::ScopedJoinHandle<'scope, T>) {
    let (say, known) = std::sync::mpsc::channel();
    let thread = std::thread::Builder::new().spawn_scoped(scope, move || {
        let this = Waiter::this();
        say.send(this.clone()).unwrap();
        this.through(call)
    });
    match (known.recv(), thread) {
        (Ok(known), Ok(thread)) => (known, thread),
        (known, thread) => {
            // A thread that is held just before its write would wait on, and the scope for it.
            super::PAUSE.store(3, std::sync::atomic::Ordering::SeqCst);
            let why = (known.err(), thread.err());
            panic!("no thread that is to wait: {why:?}");
        }
    }
}

#[path = "../../../tests/support/waiting.rs"]
mod waiting;

#[cfg(target_os = "linux")]
#[path = "../../../tests/support/threads.rs"]
mod threads;
#[cfg(target_os = "linux")]
pub(crate) use threads::threads_named;

/// A new pseudo-terminal, as [`pty::pseudo_terminal`] gives it: these tests need one.
pub(crate) fn pseudo_terminal() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
    pty::pseudo_terminal().unwrap()
}

#[test]
fn a_read_of_what_waits_tells_how_it_ended_in_a_process_of_its_own() {
    alone(module_path!(), "a_read_of_what_waits_tells_how_it_ended");
}

/// What there is to read is given whole, and an end, an empty pipe and a refused read are told
/// apart. Apart from the check above, as a program that another test starts meanwhile would hold a
/// copy of the writing end for a moment, and the pipe not be at its end.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_read_of_what_waits_tells_how_it_ended() {
    use std::io::{ErrorKind, Write};
    use std::os::fd::AsRawFd;
    if !is_alone() {
        return;
    }
    let read = |of: std::os::fd::RawFd| {
        let (read, ended) = pty::read_now(of);
        (read, ended.map(|error| error.kind()))
    };
    let (reader, mut writer) = std::io::pipe().unwrap();
    let nothing_more = Some(ErrorKind::WouldBlock);
    assert_eq!(read(reader.as_raw_fd()), (Vec::new(), nothing_more));
    writer.write_all(&[7; 300]).unwrap();
    assert_eq!(read(reader.as_raw_fd()), (vec![7; 300], nothing_more));
    // The writing end gives nothing to read.
    let (nothing, refused) = pty::read_now(writer.as_raw_fd());
    let refused = refused.and_then(|error| error.raw_os_error());
    assert_eq!((nothing, refused), (Vec::new(), Some(libc::EBADF)));
    drop(writer);
    assert_eq!(read(reader.as_raw_fd()), (Vec::new(), None));
}

/// A descriptor that cannot be set not to wait fails the check that needs it so: one that is not
/// open, and on Linux one open for its path alone, whose flags are told but not changed.
#[test]
fn a_descriptor_that_cannot_be_set_not_to_wait_fails_the_check() {
    use std::os::fd::AsRawFd;
    let fails_at = |descriptor, step: &str| {
        let said = crate::panics::panic_of(|| set_waiting(descriptor, false));
        assert!(
            said.as_deref().is_some_and(|said| said.contains(step)),
            "{said:?}"
        );
    };
    fails_at(-1, "F_GETFL: ");
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut of_the_path = std::fs::File::options();
        of_the_path.read(true).custom_flags(libc::O_PATH);
        let of_the_path = of_the_path.open("/dev/null").unwrap();
        fails_at(of_the_path.as_raw_fd(), "F_SETFL: ");
    }
    let null = std::fs::File::open("/dev/null").unwrap();
    set_waiting(null.as_raw_fd(), false);
}

/// Standard error pointed at `descriptor` for a test in a process of its own, the old one put back
/// when this drops.
pub(crate) struct ErrorTo {
    _to: StreamTo,
}

impl ErrorTo {
    pub(crate) fn new(descriptor: i32) -> Self {
        Self {
            _to: StreamTo::new(libc::STDERR_FILENO, descriptor),
        }
    }
}

/// The same for the standard stream of the number `stream`.
pub(crate) struct StreamTo {
    stream: i32,
    saved: std::os::fd::OwnedFd,
}

impl StreamTo {
    pub(crate) fn new(stream: i32, descriptor: i32) -> Self {
        use std::os::fd::FromRawFd;
        // SAFETY: dup and dup2 take integers; the copy is owned once, here.
        let saved = unsafe {
            let saved = libc::dup(stream);
            assert!(saved >= 0);
            assert_eq!(libc::dup2(descriptor, stream), stream);
            std::os::fd::OwnedFd::from_raw_fd(saved)
        };
        Self { stream, saved }
    }
}

impl Drop for StreamTo {
    fn drop(&mut self) {
        // SAFETY: dup2 takes integers; the copy lives until this returns.
        unsafe { libc::dup2(self.saved.as_raw_fd(), self.stream) };
    }
}

/// The terminal on `terminal` opened again, for reading alone.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn for_reading(terminal: &impl AsRawFd) -> std::os::fd::OwnedFd {
    use std::os::fd::FromRawFd;
    let mut name = [0_u8; 128];
    // SAFETY: ttyname_r writes at most the buffer's length and ends the name there; open reads
    // that name and makes a descriptor, owned once, here.
    unsafe {
        let named = libc::ttyname_r(terminal.as_raw_fd(), name.as_mut_ptr().cast(), name.len());
        assert_eq!(named, 0);
        let opened = libc::open(name.as_ptr().cast(), libc::O_RDONLY | libc::O_NOCTTY);
        assert!(opened >= 0);
        std::os::fd::OwnedFd::from_raw_fd(opened)
    }
}

/// A pseudo-terminal of `columns` columns and 24 rows.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn sized_terminal(columns: u16) -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
    let ends = pseudo_terminal();
    let size = libc::winsize {
        ws_row: 24,
        ws_col: columns,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ reads the struct, which lives for the call.
    let set = unsafe { libc::ioctl(ends.1.as_raw_fd(), libc::TIOCSWINSZ, &raw const size) };
    assert_eq!(set, 0);
    ends
}

/// Whether the hidden reading of `terminal` has switched all that it switches.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn gives_keys(terminal: &impl AsRawFd) -> bool {
    pty::gives_keys(&pty::settings(terminal.as_raw_fd()))
}

/// Stops the output of the terminal on `terminal`, as Ctrl+S does, or lets it go on again: on
/// Linux, where a stopped pseudo-terminal takes no more output.
#[cfg(target_os = "linux")]
pub(crate) fn stop_output_for_test(terminal: &impl std::os::fd::AsRawFd, stopped: bool) {
    let action = if stopped { libc::TCOOFF } else { libc::TCOON };
    // SAFETY: tcflow takes a descriptor the caller holds, and an integer.
    assert_eq!(unsafe { libc::tcflow(terminal.as_raw_fd(), action) }, 0);
}

/// Runs `work` while the process, and with it every thread, has the umask `umask`: for a test in a
/// process of its own.
pub(crate) fn under_umask<T>(umask: libc::mode_t, work: impl FnOnce() -> T) -> T {
    // SAFETY: umask takes a mode and answers with the one before.
    let before = unsafe { libc::umask(umask) };
    let done = work();
    // SAFETY: as above.
    unsafe { libc::umask(before) };
    done
}

/// Lets a signal through on this thread while it lives, as the program that started the tests may
/// have left it blocked, and puts the mask back after.
pub(crate) struct LetThrough(libc::sigset_t);

impl LetThrough {
    /// Lets `signal` through on the calling thread; a child of `fork` may call it too.
    pub(crate) fn new(signal: libc::c_int) -> Self {
        // SAFETY: all-zero sets are valid; the calls fill one, read it and write the mask from
        // before into the other, both living for them.
        unsafe {
            let mut one: libc::sigset_t = std::mem::zeroed();
            let mut before: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut one);
            libc::sigaddset(&raw mut one, signal);
            let set = libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const one, &raw mut before);
            assert_eq!(set, 0);
            Self(before)
        }
    }
}

impl Drop for LetThrough {
    fn drop(&mut self) {
        // SAFETY: pthread_sigmask reads the set, which lives for the call.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &raw const self.0, std::ptr::null_mut())
        };
    }
}

/// The turn of the tests that start a command under the stop-signal relay or end the relay: its
/// state is the process's one, so two such tests at once would end each other's relay.
static RELAY_TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Waits for the relay's turn and holds it while the guard lives.
pub(crate) fn relay_turn() -> std::sync::MutexGuard<'static, ()> {
    RELAY_TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The variable that has [`waits_when_asked`] wait, for so many seconds.
const WAIT_SECONDS: &str = "SPC_TEST_WAIT_SECONDS";

/// A command that waits `seconds` and ends with 0, as `sleep` does, and as `true` does for 0: this
/// test program run again for [`waits_when_asked`] alone. The iOS simulator found neither `sleep`
/// nor `true` by name, but starts the test's own program.
pub(crate) fn waiting_command(seconds: u64) -> std::process::Command {
    // The test's name, as the harness lists it: the module's path without the crate's name.
    let (_, module) = module_path!().split_once("::").unwrap();
    let mut command = std::process::Command::new(crate::own_program().unwrap());
    command
        .args(["--exact", &format!("{module}::waits_when_asked")])
        .args(["--test-threads=1", "--quiet"])
        .env(WAIT_SECONDS, seconds.to_string())
        .stdout(std::process::Stdio::null());
    command
}

/// The variable that has [`waits_when_asked`] read its standard input to its end, then exit
/// with 7.
pub(crate) const WAIT_GATE: &str = "SPC_TEST_WAIT_GATE";

/// Waits the seconds [`WAIT_SECONDS`] names, in the process [`waiting_command`] starts, or, where
/// [`WAIT_GATE`] is set, until its standard input ends, and ends with 7; in the test run itself,
/// which sets neither, it ends at once.
#[test]
fn waits_when_asked() {
    if std::env::var_os(WAIT_GATE).is_some() {
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut Vec::new()).unwrap();
        std::process::exit(7);
    }
    if let Some(seconds) = std::env::var_os(WAIT_SECONDS) {
        let seconds: u64 = seconds.to_str().unwrap().parse().unwrap();
        std::thread::sleep(std::time::Duration::from_secs(seconds));
    }
}

/// The variable by which [`alone`] tells a test that the process is its own.
const ALONE: &str = "SPC_TEST_ALONE";

/// Whether the test made a named pipe at `path`, for a check, `what`, that is left out where the
/// system lets it make none, as Android's policy does in the folder its tests run in, and named.
pub(crate) fn pipe_at(path: &std::path::Path, what: &str) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: a C string that lives for the call.
    if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } == 0 {
        return true;
    }
    let error = std::io::Error::last_os_error();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    not_checked(&format!("{what}: {error}"));
    false
}

/// Whether the system has a rename in `folder` that refuses a taken name, as a file made there and
/// moved to a free name shows. Asked apart from the library, whose own answer would else decide by
/// itself what is checked.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub(crate) fn renames_to_new_names(folder: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let (asked, free) = (folder.join("asked"), folder.join("free"));
    std::fs::write(&asked, b"").unwrap();
    let name = |path: &std::path::Path| std::ffi::CString::new(path.as_os_str().as_bytes());
    let (from, to) = (name(&asked).unwrap(), name(&free).unwrap());
    let (from, to) = (from.as_ptr(), to.as_ptr());
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: both names are C strings that live for the call.
    let renamed = unsafe {
        let (call, here) = (libc::SYS_renameat2, libc::AT_FDCWD);
        libc::syscall(call, here, from, here, to, libc::RENAME_NOREPLACE) == 0
    };
    #[cfg(target_vendor = "apple")]
    // SAFETY: as above.
    let renamed = unsafe { libc::renamex_np(from, to, libc::RENAME_EXCL) } == 0;
    let refused = std::io::Error::last_os_error();
    let lacking = [libc::EINVAL, libc::ENOSYS, libc::ENOTSUP, libc::EOPNOTSUPP];
    assert!(
        renamed
            || refused
                .raw_os_error()
                .is_some_and(|code| lacking.contains(&code)),
        "{refused}"
    );
    std::fs::remove_file(if renamed { free } else { asked }).unwrap();
    renamed
}

/// Other Unix systems have no such rename.
#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
pub(crate) fn renames_to_new_names(_folder: &std::path::Path) -> bool {
    false
}

/// The Landlock ABI of the kernel, asked apart from the library as in [`renames_to_new_names`]; 0
/// or less without Landlock.
#[cfg(target_os = "linux")]
pub(crate) fn landlock_abi() -> libc::c_long {
    let nothing = std::ptr::null::<u8>();
    // SAFETY: with a null attribute and the version flag the call only returns a number.
    unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, nothing, 0_usize, 1_u32) }
}

/// Whether a folder's mode can refuse this process a change of its entries: root may change any,
/// so that a check of such a refusal, `what`, is left out there, and named.
pub(crate) fn modes_refuse(what: &str) -> bool {
    // SAFETY: geteuid takes nothing and only answers.
    let root = unsafe { libc::geteuid() } == 0;
    if root {
        not_checked(&format!(
            "{what}: root may change a folder whatever its mode"
        ));
    }
    !root
}

#[cfg(target_os = "linux")]
#[path = "../../../tests/support/pidfd.rs"]
mod pidfd;
#[cfg(target_os = "linux")]
pub(crate) use pidfd::{no_pidfd, no_pidfd_by};

/// A folder on a second volume, as a drive shows one.
#[cfg(target_os = "linux")]
pub(crate) struct SecondDrive {
    path: std::path::PathBuf,
    /// What shows at its path once it is taken out.
    beneath: std::path::PathBuf,
}

#[cfg(target_os = "linux")]
impl SecondDrive {
    /// `None`, and said why, where this system has no second volume at `/dev/shm`, or one that
    /// takes no folder of this user's; a panic where the folder could not be made for another
    /// reason.
    pub(crate) fn new(name: &str) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let shared = std::path::Path::new("/dev/shm");
        let beneath = crate::fixture_root(&format!("beneath-{name}"));
        let volume = |path: &std::path::Path| std::fs::metadata(path).map(|found| found.dev());
        let made = made_apart(volume(shared), volume(&beneath), || {
            crate::fixture_in(shared, name)
        });
        let none = match made {
            Ok(path) => return Some(Self { path, beneath }),
            Err(none) => none,
        };
        std::fs::remove_dir_all(&beneath).unwrap();
        match none {
            NoDrive::LeftOut(why) => {
                not_checked(&format!("another volume in the place of a drive: {why}"));
                None
            }
            NoDrive::Failed(error) => {
                panic!("no folder in {} for a drive: {error}", shared.display())
            }
        }
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// From now on the volume beneath shows at its path.
    pub(crate) fn take_out(&self) {
        std::fs::remove_dir_all(&self.path).unwrap();
        std::os::unix::fs::symlink(&self.beneath, &self.path).unwrap();
    }
}

/// Why there is no [`SecondDrive`].
#[cfg(target_os = "linux")]
#[derive(Debug)]
enum NoDrive {
    /// The system has none for this user, for the reason given.
    LeftOut(String),
    /// It may have one: a step failed that should not.
    Failed(std::io::Error),
}

/// What `make` makes on the volume `shared`, where that is another than the test's `own`. It is
/// left out where there is none, and where it takes nothing of this user's, as one mounted to be
/// read only. Any other error does not say so, and fails.
#[cfg(target_os = "linux")]
fn made_apart<T>(
    shared: std::io::Result<u64>,
    own: std::io::Result<u64>,
    make: impl FnOnce() -> std::io::Result<T>,
) -> Result<T, NoDrive> {
    use std::io::ErrorKind::{NotFound, PermissionDenied, ReadOnlyFilesystem};
    let none = || NoDrive::LeftOut("this system has no second one".to_owned());
    let shared = match shared {
        Err(error) if error.kind() == NotFound => return Err(none()),
        shared => shared.map_err(NoDrive::Failed)?,
    };
    if shared == own.map_err(NoDrive::Failed)? {
        return Err(none());
    }
    make().map_err(|error| match error.kind() {
        PermissionDenied | ReadOnlyFilesystem => {
            NoDrive::LeftOut(format!("the second one takes no folder: {error}"))
        }
        _ => NoDrive::Failed(error),
    })
}

/// Only a system without a second volume for this user leaves the checks on one out, and says
/// which it is: a full volume or a look that fails is told as what it is.
#[cfg(target_os = "linux")]
#[test]
fn only_a_system_without_a_second_volume_has_none() {
    use std::io::{Error, ErrorKind};
    let failed = |kind: ErrorKind| Err(Error::from(kind));
    // What is said where the checks are left out, else the error they fail with.
    let (absent, refused) = (
        "this system has no second one",
        "the second one takes no folder",
    );
    for (shared, own, made, expected) in [
        (Ok(1), Ok(2), Ok(()), Ok(())),
        (Ok(1), Ok(1), Ok(()), Err(Ok(absent))),
        (failed(ErrorKind::NotFound), Ok(1), Ok(()), Err(Ok(absent))),
        (
            Ok(1),
            Ok(2),
            Err(Error::from_raw_os_error(libc::EROFS)),
            Err(Ok(refused)),
        ),
        (
            Ok(1),
            Ok(2),
            Err(Error::from_raw_os_error(libc::EACCES)),
            Err(Ok(refused)),
        ),
        (
            failed(ErrorKind::PermissionDenied),
            Ok(1),
            Ok(()),
            Err(Err(ErrorKind::PermissionDenied)),
        ),
        (
            Ok(1),
            failed(ErrorKind::NotFound),
            Ok(()),
            Err(Err(ErrorKind::NotFound)),
        ),
        (
            Ok(1),
            Ok(2),
            Err(Error::from(ErrorKind::AlreadyExists)),
            Err(Err(ErrorKind::AlreadyExists)),
        ),
        (
            Ok(1),
            Ok(2),
            Err(Error::from_raw_os_error(libc::ENOSPC)),
            Err(Err(ErrorKind::StorageFull)),
        ),
    ] {
        let case = format!("{shared:?} {own:?} {made:?}");
        let mut asked = false;
        let answer = made_apart(shared, own, || {
            asked = true;
            made
        });
        match (&answer, expected) {
            (Ok(()), Ok(())) => {}
            (Err(NoDrive::LeftOut(why)), Err(Ok(said))) => assert!(why.starts_with(said), "{case}"),
            (Err(NoDrive::Failed(error)), Err(Err(kind))) => {
                assert_eq!(error.kind(), kind, "{case}")
            }
            _ => panic!("{case}: {answer:?}"),
        }
        // Nothing is made where there is no second volume, or none that a look could tell.
        assert_eq!(asked, case.starts_with("Ok(1) Ok(2)"), "{case}");
    }
}

#[cfg(target_os = "linux")]
impl Drop for SecondDrive {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir_all(&self.path);
        let _ = std::fs::remove_dir_all(&self.beneath);
    }
}

/// What `work` gives with standard input closed and one number free above standard error: one thing
/// more can be held open there, and what is opened after it gets the closed stream's number and
/// cannot move from it. For a process of its own ([`alone`]).
pub(crate) fn with_one_descriptor_left<T>(work: impl FnOnce() -> T) -> T {
    let free = File::open("/dev/null").unwrap().as_raw_fd();
    // SAFETY: closes the standard input of this process, which nothing else here uses.
    assert_eq!(unsafe { libc::close(0) }, 0);
    let given = with_numbers_below(libc::rlim_t::try_from(free + 1).unwrap(), work);
    // Standard input is open again, for the next call.
    assert_eq!(File::open("/dev/null").unwrap().into_raw_fd(), 0);
    given
}

/// What `work` gives where nothing more can be opened. For a process of its own ([`alone`]).
pub(crate) fn with_no_descriptor_left<T>(work: impl FnOnce() -> T) -> T {
    with_numbers_below(0, work)
}

/// What `work` gives where `count` things more can be opened. For a process of its own ([`alone`]).
pub(crate) fn with_descriptors_left<T>(count: usize, work: impl FnOnce() -> T) -> T {
    with_numbers_below(256, || {
        let mut held = Vec::new();
        while let Ok(file) = File::open("/dev/null") {
            held.push(file);
        }
        held.truncate(held.len() - count);
        work()
    })
}

/// What `work` gives where what is opened takes a number below `end` or fails.
fn with_numbers_below<T>(end: libc::rlim_t, work: impl FnOnce() -> T) -> T {
    let mut before = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the struct, which lives for the call.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut before) };
    assert_eq!(read, 0);
    let limit = libc::rlimit {
        rlim_cur: end,
        ..before
    };
    // SAFETY: setrlimit reads the struct, which lives for the call.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
    let given = work();
    // SAFETY: as above.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &before) }, 0);
    given
}

/// Whether [`alone`] started this process for one test.
pub(crate) fn is_alone() -> bool {
    std::env::var_os(ALONE).is_some()
}

/// Runs the ignored test `name` of the module at `path`, as `module_path!` gives it, in a process
/// of its own: one that changes what is the whole process's, that a mapping or a program of another
/// test's would disturb, or that forks, since a child made while another test has a protected stack
/// in use can end by a memory fault ([`crate::run_on_protected_stack`]). What it says it left out
/// is passed on.
pub(crate) fn alone(path: &str, name: &str) {
    let (_, module) = path.split_once("::").unwrap();
    let output = std::process::Command::new(crate::own_program().unwrap())
        .args([
            &format!("{module}::{name}"),
            "--exact",
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(ALONE, "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && said.contains("1 passed"),
        "{}\n{said}{errors}",
        output.status
    );
    pass_on_what_was_left_out(&said);
    pass_on_what_was_left_out(&errors);
}

/// No answer of `fork` that names no child shows anything of one, whatever other children there are.
#[test]
fn a_fork_that_made_no_child_passes_no_check() {
    let mut other = waiting_command(0).spawn().unwrap();
    for none in [-1, 0] {
        std::panic::catch_unwind(|| code_of_child(none)).unwrap_err();
    }
    let made = libc::pid_t::try_from(other.id()).unwrap();
    assert_eq!(code_of_child(made), 0);
    // Reaped above, and by no wait for any child.
    other.wait().unwrap_err();
}

#[test]
fn a_limit_too_low_asks_for_no_lock_in_a_process_of_its_own() {
    alone(module_path!(), "a_limit_too_low_asks_for_no_lock");
}

/// Apart from the check above, as it needs the kernel's own refusal, which a sanitizer's `mlock`
/// does not give.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn the_kernel_refuses_a_work_area_under_a_limit_of_nothing_in_a_process_of_its_own() {
    alone(
        module_path!(),
        "the_kernel_refuses_a_work_area_under_a_limit_of_nothing",
    );
}

/// Sets the lock limit, soft and hard, to nothing.
fn no_lock_limit() {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit reads the struct, which lives for the call.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &none) }, 0);
}

/// Under a lock limit of nothing, soft and hard, a work area of a page asks for no lock on
/// Apple's systems and the BSDs, which read the limit first, and is not locked there; Linux and
/// Android ask the kernel, whose `mlock` refuses, as the check below sees.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_limit_too_low_asks_for_no_lock() {
    if !is_alone() {
        return;
    }
    no_lock_limit();
    let page = super::page_size();
    let kernel_asked = cfg!(any(target_os = "linux", target_os = "android"));
    assert_eq!(super::lock_asked(page), kernel_asked);
    if !kernel_asked {
        assert!(!super::Pages::work_area(page).unwrap().locked);
    }
}

/// Under a lock limit of nothing the kernel refuses the lock of a work area of a page, but where no
/// limit holds what the thread locks, as root's in the first user namespace: there it is locked.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
#[ignore = "run in a process of its own by the check above"]
fn the_kernel_refuses_a_work_area_under_a_limit_of_nothing() {
    if !is_alone() {
        return;
    }
    no_lock_limit();
    let area = super::Pages::work_area(super::page_size()).unwrap();
    match crate::memory::lock_limit_lifted() {
        Some(lifted) => assert_eq!(area.locked, lifted),
        None => {
            // On Android nothing tells the first user namespace from another.
            let told = cfg!(target_os = "linux")
                && std::fs::read("/proc/thread-self/status").is_ok()
                && std::fs::read_link("/proc/self/ns/user").is_ok();
            assert!(!told, "/proc tells whether a limit holds the lock");
            not_checked("/proc does not tell whether a limit holds the lock");
        }
    }
}

/// Makes reads of `file` not wait, for a test that takes what a terminal showed.
pub(crate) fn set_nonblocking_for_test(file: &impl std::os::fd::AsRawFd) {
    // SAFETY: fcntl takes a descriptor the caller holds, and integers.
    unsafe {
        let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
}

/// Whether the C library starts a program with a pidfd of it, asked of the library itself.
#[cfg(target_os = "linux")]
pub(crate) fn has_pidfd_spawn() -> bool {
    // SAFETY: dlsym reads the name, a C string, and only looks it up.
    !unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"pidfd_spawn".as_ptr()) }.is_null()
}
