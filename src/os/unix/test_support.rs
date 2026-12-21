//! Helpers of the Unix module's tests: a pseudo-terminal, standard error pointed elsewhere, reads
//! that do not wait, and a command that waits a while.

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

/// The variable that names a FIFO [`waits_when_asked`] reads to its end, then exits with 7.
pub(crate) const WAIT_GATE: &str = "SPC_TEST_WAIT_GATE";

/// Waits the seconds [`WAIT_SECONDS`] names, in the process [`waiting_command`] starts, or, where
/// [`WAIT_GATE`] names a FIFO, until it is written and closed, and ends with 7; in the test run
/// itself, which names neither, it ends at once.
#[test]
fn waits_when_asked() {
    if let Some(gate) = std::env::var_os(WAIT_GATE) {
        let mut opened = std::fs::File::open(gate).unwrap();
        std::io::Read::read_to_end(&mut opened, &mut Vec::new()).unwrap();
        std::process::exit(7);
    }
    if let Some(seconds) = std::env::var_os(WAIT_SECONDS) {
        let seconds: u64 = seconds.to_str().unwrap().parse().unwrap();
        std::thread::sleep(std::time::Duration::from_secs(seconds));
    }
}

/// Makes a FIFO at `path`, which only this user may open.
pub(crate) fn make_fifo(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: mkfifo reads the NUL-terminated name, which lives for the call.
    if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The variable that runs [`a_limit_too_low_asks_for_no_lock`] in a process of its own.
const LOW_LIMIT: &str = "SPC_TEST_LOW_LOCK_LIMIT";

/// The lock limit is the whole process's, so the check that lowers it runs alone.
#[test]
fn a_limit_too_low_asks_for_no_lock_in_a_process_of_its_own() {
    let (_, module) = module_path!().split_once("::").unwrap();
    let output = std::process::Command::new(crate::own_program().unwrap())
        .args([
            &format!("{module}::a_limit_too_low_asks_for_no_lock"),
            "--exact",
            "--ignored",
            "--test-threads=1",
        ])
        .env(LOW_LIMIT, "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && said.contains("1 passed"),
        "{said}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Under a lock limit of nothing, soft and hard, a work area of a page is not locked. Apple's
/// systems and the BSDs refuse it before any `mlock`, as their limit is read first; Linux and
/// Android ask the kernel, whose `mlock` refuses.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_limit_too_low_asks_for_no_lock() {
    if std::env::var_os(LOW_LIMIT).is_none() {
        return;
    }
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit reads the struct, which lives for the call.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &none) }, 0);
    let page = super::page_size();
    assert_eq!(
        super::lock_asked(page),
        cfg!(any(target_os = "linux", target_os = "android"))
    );
    let area = super::Pages::work_area(page).unwrap();
    assert!(!area.locked);
}
