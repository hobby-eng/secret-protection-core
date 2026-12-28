//! Helpers of the Unix module's tests: a pseudo-terminal, standard error pointed elsewhere, reads
//! that do not wait, and a command that waits a while.

use crate::os::{NOT_CHECKED, not_checked};

/// A new pseudo-terminal for the tests: its controller, and the terminal end, which is no
/// controlling terminal of this process. ptsname's name lives in the C library's one buffer, so
/// tests that run at once take turns at it.
pub(crate) fn pseudo_terminal() -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    static NAMING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = NAMING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: posix_openpt opens a new controller, checked, then owned once here; grantpt and
    // unlockpt take its descriptor; ptsname gives a NUL-terminated name that open reads at once,
    // in this turn.
    unsafe {
        let controller = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(controller >= 0);
        let controller = OwnedFd::from_raw_fd(controller);
        assert_eq!(libc::grantpt(controller.as_raw_fd()), 0);
        assert_eq!(libc::unlockpt(controller.as_raw_fd()), 0);
        let name = libc::ptsname(controller.as_raw_fd());
        assert!(!name.is_null());
        let terminal = libc::open(name, libc::O_RDWR | libc::O_NOCTTY);
        assert!(terminal >= 0);
        (controller, OwnedFd::from_raw_fd(terminal))
    }
}

/// Standard error pointed at `descriptor` for a test in a process of its own, the old one put back
/// when this drops.
pub(crate) struct ErrorTo(std::os::fd::OwnedFd);

impl ErrorTo {
    pub(crate) fn new(descriptor: i32) -> Self {
        use std::os::fd::FromRawFd;
        // SAFETY: dup and dup2 take integers; the copy is owned once, here.
        unsafe {
            let saved = libc::dup(libc::STDERR_FILENO);
            assert!(saved >= 0);
            assert_eq!(
                libc::dup2(descriptor, libc::STDERR_FILENO),
                libc::STDERR_FILENO
            );
            Self(std::os::fd::OwnedFd::from_raw_fd(saved))
        }
    }
}

impl Drop for ErrorTo {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: dup2 takes integers; the copy lives until this returns.
        unsafe { libc::dup2(self.0.as_raw_fd(), libc::STDERR_FILENO) };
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
pub(crate) struct Drive {
    path: std::path::PathBuf,
    /// What shows at its path once it is taken out.
    beneath: std::path::PathBuf,
}

#[cfg(target_os = "linux")]
impl Drive {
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

/// Why there is no [`Drive`].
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
impl Drop for Drive {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir_all(&self.path);
        let _ = std::fs::remove_dir_all(&self.beneath);
    }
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
        "{said}{errors}"
    );
    for line in said.lines().chain(errors.lines()) {
        if let Some((_, what)) = line.split_once(NOT_CHECKED) {
            not_checked(what.trim_start());
        }
    }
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
        None => not_checked("/proc does not tell whether a limit holds the lock"),
    }
}
