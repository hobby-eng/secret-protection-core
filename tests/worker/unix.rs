//! Unix worker roles: programs that start a worker from a changed state, such as closed
//! standard streams, a descriptor left open or a terminal.
use super::*;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::pty::{as_set, pseudo_terminal, settings};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::fd::AsRawFd;

/// A new named pipe of this test program's own, for the use that `name` tells.
pub(super) fn named_pipe(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("spc-{name}-{}", std::process::id()));
    let text = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str());
    let text = std::ffi::CString::new(text).unwrap();
    // SAFETY: the NUL-terminated path is valid; mkfifo refuses an existing entry.
    let made = unsafe { libc::mkfifo(text.as_ptr(), 0o600) };
    assert_eq!(made, 0, "mkfifo: {}", std::io::Error::last_os_error());
    path
}

/// `serve` closes no descriptor: the start of a worker closed what it would have inherited before
/// the program ran. A program that opened a file before it called `serve` keeps the file, and its
/// report says that its start was not clean. The test stands in for the parent, takes the report
/// and sends no request.
#[cfg(unix)]
pub(super) fn a_late_serve_closes_nothing() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env(ROLE, "late")
        .env("SECRET_PROTECTION_CORE_WORKER", "0,0")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success(), "the file was closed: {output:?}");
    assert_eq!(output.stdout.len(), Protection::ALL.len() + 1);
    assert_eq!(output.stdout.last(), Some(&0), "it calls its start clean");
}

/// A text in the worker's variable that is no setting starts no worker, and nothing closes a
/// descriptor before `main`: the program keeps one its parent left it. A channel's name is no
/// part of a setting on Unix, nor are numbers of descriptors.
#[cfg(unix)]
pub(super) fn a_program_without_a_setting_keeps_what_it_inherited() {
    // SAFETY: dup takes an integer and returns a new descriptor without close-on-exec.
    let left = unsafe { libc::dup(0) };
    assert!(left > 2);
    let named = format!("0,0,{left}");
    // Bit 8 is reserved: no option uses it, so its setting is none.
    for text in ["none", "", "0,2", "256,0", "0,0,channel", &named] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .env(ROLE, "kept")
            .env(KEPT, left.to_string())
            .env("SECRET_PROTECTION_CORE_WORKER", text)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{text:?} closed what the program had"
        );
        // The role ran, not a worker, which writes no such line.
        assert_eq!(
            output.stdout, b"kept\n",
            "{text:?} started no program of its own"
        );
    }
    // SAFETY: closes the descriptor made above, which nothing else owns.
    unsafe { libc::close(left) };
}

/// The start-up code of a worker, as that of a library linked to the program, finds no descriptor
/// of its parent's: the start closed them before the program ran, not by their numbers after. A
/// pipe the parent leaves open is looked for among the pipes the worker had before `main`.
#[cfg(unix)]
pub(super) fn a_worker_inherits_nothing_its_libraries_could_find() {
    let mut ends = [0; 2];
    // SAFETY: pipe writes two new descriptors without close-on-exec, closed below.
    assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
    // SAFETY: an all-zero `stat` is valid, and fstat writes it for the descriptor or fails.
    let mut status: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    assert_eq!(unsafe { libc::fstat(ends[0], &mut status) }, 0);
    assert!(ends.iter().all(|fd| (3..256).contains(fd)), "{ends:?}");
    let parents = status.st_ino.to_string();
    let control = std::process::Command::new(std::env::current_exe().unwrap())
        .env(ROLE, "pipes-control")
        .env_remove("SECRET_PROTECTION_CORE_WORKER")
        .output()
        .unwrap();
    assert!(control.status.success(), "{control:?}");
    let observed = std::str::from_utf8(&control.stdout).unwrap().trim();
    assert!(
        observed.split(',').any(|inode| inode == parents),
        "{observed}"
    );
    let mut worker = Worker::start(Options::new(), &required()).unwrap();
    let found = worker.call(b"pipes before main", 1000).unwrap();
    let found = found.as_str().unwrap();
    assert!(!found.split(',').any(|inode| inode == parents), "{found}");
    for end in ends {
        // SAFETY: closes a descriptor made above, once.
        unsafe { libc::close(end) };
    }
}

/// A program started with its standard streams closed makes the worker's pipes there, at 0 to 2,
/// and must move them before it hands them on. The `streamless` role closes them and starts a
/// worker of each kind; its exit says whether both answered.
#[cfg(unix)]
pub(super) fn a_program_without_streams_starts_workers() {
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .env(ROLE, "streamless")
        .status()
        .unwrap();
    assert!(status.success(), "{status}");
}

/// A program whose SIGPIPE is at its default, as a C program's is, gets an error from a call whose
/// worker ends while the request is still being written, rather than being ended by the signal:
/// the `sigpipe-default` role sets it so, sends a request past the worker's limit and past what
/// the channel holds, and checks.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn a_worker_that_ends_mid_request_leaves_its_parent_running() {
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .env(ROLE, "sigpipe-default")
        .status()
        .unwrap();
    assert!(status.success(), "{status}");
}

/// The `sigpipe-default` role.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn sigpipe_default() {
    // SAFETY: sets this process's disposition of SIGPIPE back to the default; no handler runs.
    let previous = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    assert_ne!(previous, libc::SIG_ERR);
    let mut worker = Worker::start(Options::new(), &required()).unwrap();
    // Past the worker's limit, which ends it after the length, and past any channel's buffer.
    let request = vec![0_u8; 8 << 20];
    let ended = worker.call(&request, 16).map(drop);
    // A write told it, which without the crate's care raises the signal, and not a read.
    assert_eq!(ended.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
}

/// The key Ctrl+Z reaches every program of the terminal's foreground job, so also a worker that is
/// just being started: the `suspended-starts` role gets it again and again during its starts.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn a_start_goes_on_through_ctrl_z() {
    use std::os::unix::process::CommandExt;
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env(ROLE, "suspended-starts")
        .process_group(0)
        .output()
        .unwrap();
    crate::support::role_ended("suspended-starts", output.status, &output.stderr);
}

/// The `suspended-starts` role: the program takes Ctrl+Z as a request, while a thread sends it to
/// the whole job every millisecond. A worker that the key stopped would never report.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn suspended_starts() {
    use secret_protection_core::{StopHandling, suspend_requested};
    StopHandling::new().install().unwrap();
    let started = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !started.load(Ordering::SeqCst) {
                // SAFETY: sends a signal to this role's own process group.
                assert_eq!(unsafe { libc::kill(0, libc::SIGTSTP) }, 0);
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let starts = std::panic::catch_unwind(|| {
            // The other thread may come to run only once five quick starts are over.
            let waited = std::time::Instant::now();
            while !suspend_requested() {
                assert!(waited.elapsed() < COMING, "no Ctrl+Z came");
                std::thread::yield_now();
            }
            for _ in 0..5 {
                let mut worker = Worker::start_within(Options::new(), &[], COMING).unwrap();
                assert_eq!(worker.call(b"public", 6).unwrap().as_bytes(), b"cilbup");
                assert!(worker.end());
            }
        });
        started.store(true, Ordering::SeqCst);
        starts.unwrap();
    });
    assert!(suspend_requested());
}

/// TIOCSTI: of linux/ioctls.h, and of sys/ttycom.h on macOS (`_IOW('t', 114, char)`), which
/// libc 0.2.191 lacks there.
#[cfg(target_os = "linux")]
pub(super) const TIOCSTI: libc::Ioctl = libc::TIOCSTI;
#[cfg(target_os = "macos")]
pub(super) const TIOCSTI: libc::c_ulong = 0x8001_7472;

/// A worker on the terminal gets the terminal without the session that would let it type into
/// it (TIOCSTI): the `on-a-terminal` role runs on a new pseudo-terminal and checks.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn a_worker_on_a_terminal_cannot_type_into_it() {
    // Its other streams are pipes, whatever runs the tests: the role knows which is a terminal.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env(ROLE, "on-a-terminal")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{}: {said}", output.status);
}

/// The variable that names, to the `first-terminal` role, the standard stream whose terminal its
/// worker is to get, or `none`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const FIRST: &str = "SECRET_PROTECTION_CORE_TEST_FIRST";

/// A worker on the terminal gets the first of standard input, standard error and standard output
/// that is a terminal, and `/dev/null` where none is one: the controller of a pseudo-terminal,
/// which `isatty` calls a terminal too, is none. The `first-terminal` role gets each set of
/// streams, whatever runs the tests, starts such a worker and checks.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn a_worker_gets_the_first_terminal() {
    use std::os::fd::OwnedFd;
    let (controller, one) = pseudo_terminal().unwrap();
    let (_other_controller, other) = pseudo_terminal().unwrap();
    let null = || OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
    let again = |of: &OwnedFd| of.try_clone().unwrap();
    // Standard input, output and error, and the number of the one to be used.
    for (input, output, error, first) in [
        (null(), null(), null(), "none"),
        (again(&one), null(), null(), "0"),
        (null(), again(&one), null(), "1"),
        (null(), null(), again(&one), "2"),
        (again(&one), again(&other), again(&other), "0"),
        (null(), again(&other), again(&one), "2"),
        (again(&controller), null(), null(), "none"),
        (again(&controller), again(&other), null(), "1"),
        (again(&controller), again(&other), again(&one), "2"),
    ] {
        let shown = [&input, &output, &error].map(|stream| identity(stream.as_raw_fd()));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .env(ROLE, "first-terminal")
            .env(FIRST, first)
            .stdin(input)
            .stdout(output)
            .stderr(error)
            .status()
            .unwrap();
        // The role's own words went to its streams.
        assert!(status.success(), "{first} of {shown:?}: {status}");
    }
}

/// The `first-terminal` role.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn first_terminal() {
    let null = std::fs::File::open("/dev/null").unwrap();
    let expected = match std::env::var(FIRST).unwrap().as_str() {
        "none" => null.as_raw_fd(),
        stream => stream.parse().unwrap(),
    };
    let mut worker = Worker::start_on_terminal(Options::new(), &required()).unwrap();
    // It leaves the session, so that it cannot type into the shell.
    assert_eq!(worker.call(b"session", 10).unwrap().as_bytes(), b"true");
    let stderr = worker.call(b"stderr", 100).unwrap();
    assert_eq!(stderr.as_str().unwrap(), identity(expected));
}

/// The `on-a-terminal` role: its standard input is a new pseudo-terminal.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn on_a_terminal() {
    let (controller, terminal) = pseudo_terminal().unwrap();
    // SAFETY: dup2 takes descriptors that live for the call.
    let moved = unsafe { libc::dup2(terminal.as_raw_fd(), libc::STDIN_FILENO) };
    assert_eq!(moved, libc::STDIN_FILENO);
    drop(terminal);
    let mut worker = Worker::start_on_terminal(Options::new(), &required()).unwrap();
    assert_eq!(worker.call(b"session", 10).unwrap().as_bytes(), b"true");
    let stderr = worker.call(b"stderr", 100).unwrap();
    assert_eq!(stderr.as_str().unwrap(), identity(libc::STDIN_FILENO));
    // Refused by the filter or because this is not the worker's controlling terminal. macOS
    // answers EPERM on a terminal open for reading, whose settings the worker may read and
    // change: likely its sandbox, as the kernel answers EPERM only without read access, and
    // EACCES where the terminal is not the controlling one.
    let typed = worker.call(b"type", 10).unwrap();
    let refused: libc::c_int = typed.as_str().unwrap().parse().unwrap();
    if crate::support::LINUX_SECCOMP {
        assert_eq!(refused, libc::EACCES);
    } else if cfg!(target_os = "macos") {
        assert!(matches!(refused, libc::EPERM | libc::EACCES), "{refused}");
    } else {
        assert!(refused > 0, "terminal input was accepted");
    }
    let mut waiting: libc::c_int = 0;
    // SAFETY: FIONREAD writes the number of bytes waiting into an int that lives for the call.
    let asked = unsafe { libc::ioctl(libc::STDIN_FILENO, libc::FIONREAD, &raw mut waiting) };
    assert_eq!(asked, 0);
    assert_eq!(waiting, 0, "input reached the terminal");
    // The isolated worker reads a hidden line: the keys typed once its prompt shows come back as
    // the line, the terminal shows none of them, and its settings are as before.
    let before = settings(libc::STDIN_FILENO);
    let (line, screen) = std::thread::scope(|scope| {
        let typist = scope.spawn(|| {
            let prompt = read_until(&controller, "Password: ");
            // Backspace, a word, Ctrl+U, an arrow key, two-byte UTF-8, Enter; or, when no
            // prompt came, Ctrl+C, which ends the reading.
            let keys = if prompt.is_some() {
                "pass\x7fs w\x15\x1b[Asec\u{e9}t\r"
            } else {
                "\x03"
            };
            type_keys(&controller, keys);
            Some(prompt? + &read_until(&controller, "\n")?)
        });
        let line = worker.call_within(b"hidden", 100, COMING);
        (line.unwrap(), typist.join().unwrap())
    });
    assert_eq!(line.as_str().unwrap(), "line:sec\u{e9}t");
    let screen = screen.unwrap();
    let after_prompt = screen.strip_prefix("Password: ").unwrap();
    assert!(
        after_prompt
            .chars()
            .all(|shown| shown == '\r' || shown == '\n'),
        "{screen:?}"
    );
    let after = settings(libc::STDIN_FILENO);
    assert_eq!(as_set(&after), as_set(&before));
    drop(worker);
    // A controller, whose name opens a new terminal, is no terminal: the worker gets none.
    // SAFETY: dup2 takes the controller's descriptor, which lives for the call.
    let moved = unsafe { libc::dup2(controller.as_raw_fd(), libc::STDIN_FILENO) };
    assert_eq!(moved, libc::STDIN_FILENO);
    let mut worker = Worker::start_on_terminal(Options::new(), &required()).unwrap();
    let stderr = worker.call(b"stderr", 100).unwrap();
    let null = std::fs::File::open("/dev/null").unwrap();
    assert_eq!(stderr.as_str().unwrap(), identity(null.as_raw_fd()));
}

/// Writes `keys` to the controller of a pseudo-terminal, as typed on it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn type_keys(controller: &std::os::fd::OwnedFd, keys: &str) {
    // SAFETY: write reads the bytes of `keys`, which live for the call.
    let written = unsafe { libc::write(controller.as_raw_fd(), keys.as_ptr().cast(), keys.len()) };
    assert_eq!(usize::try_from(written).ok(), Some(keys.len()));
}

/// What the controller of a pseudo-terminal shows until `end` appears, or `None` where the terminal
/// is gone, or shows nothing more within [`COMING`], before that.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_until(controller: &std::os::fd::OwnedFd, end: &str) -> Option<String> {
    let mut shown = Vec::new();
    let mut late = std::time::Instant::now() + COMING;
    while !String::from_utf8_lossy(&shown).contains(end) {
        let mut ready = libc::pollfd {
            fd: controller.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll reads and writes the one pollfd, which lives for the call.
        let polled = unsafe { libc::poll(&raw mut ready, 1, 100) };
        if polled != 1 {
            // Nothing yet, or a signal ended the wait, which says nothing of the terminal.
            let interrupted = polled < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted;
            if (polled == 0 || interrupted) && std::time::Instant::now() < late {
                continue;
            }
            return None;
        }
        let mut buffer = [0_u8; 256];
        // SAFETY: read writes at most the buffer's length into it.
        let read = unsafe { libc::read(controller.as_raw_fd(), buffer.as_mut_ptr().cast(), 256) };
        let read = usize::try_from(read).ok().filter(|&read| read > 0)?;
        shown.extend_from_slice(&buffer[..read]);
        late = std::time::Instant::now() + COMING;
    }
    Some(String::from_utf8_lossy(&shown).into_owned())
}

/// The `streamless` role.
#[cfg(unix)]
pub(super) fn streamless() {
    for stream in 0..=2 {
        // SAFETY: closes a standard stream of this process, which nothing here uses again.
        unsafe { libc::close(stream) };
    }
    let still_closed = || {
        for stream in 0..=2 {
            // SAFETY: F_GETFD only reads descriptor state.
            assert_eq!(unsafe { libc::fcntl(stream, libc::F_GETFD) }, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EBADF)
            );
        }
    };
    still_closed();
    let mut worker = Worker::start(Options::new(), &required()).unwrap();
    still_closed();
    assert_eq!(worker.call(b"public", 100).unwrap().as_bytes(), b"cilbup");
    let mut on_terminal = Worker::start_on_terminal(Options::new(), &required()).unwrap();
    still_closed();
    assert_eq!(
        on_terminal.call(b"public", 100).unwrap().as_bytes(),
        b"cilbup"
    );
}

/// The `kept` role: the descriptor its parent left it is still open.
#[cfg(unix)]
pub(super) fn kept() {
    let left: i32 = std::env::var(KEPT).unwrap().parse().unwrap();
    // SAFETY: fcntl with F_GETFD takes integers and only reads.
    assert_ne!(unsafe { libc::fcntl(left, libc::F_GETFD) }, -1);
    println!("kept");
}

/// The parent's ends of a worker's channel are sockets on Linux: another process of the same user
/// may open a pipe of this one again through `/proc/PID/fd`, which a socket refuses.
#[cfg(target_os = "linux")]
pub(super) fn a_workers_channel_cannot_be_opened_again() {
    use secret_protection_core::{ChannelKind, open_channels};
    // Sockets only: a descriptor of another kind may close meanwhile and give its number away.
    let before: Vec<i32> = (open_channels().unwrap().channels.iter())
        .filter(|channel| channel.kind == ChannelKind::Socket)
        .map(|channel| channel.descriptor)
        .collect();
    let mut worker = Worker::start(Options::new(), &required()).unwrap();
    let ends: Vec<i32> = (open_channels().unwrap().channels.into_iter())
        .filter(|channel| !before.contains(&channel.descriptor))
        .filter(|channel| channel.kind == ChannelKind::Socket)
        .map(|channel| channel.descriptor)
        .collect();
    assert_eq!(ends.len(), 2, "{ends:?}");
    for end in ends {
        let path = format!("/proc/self/fd/{end}");
        let refused = std::fs::OpenOptions::new()
            .read(true)
            .open(&path)
            .unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(libc::ENXIO), "{path}");
    }
    assert_eq!(worker.call(b"session", 10).unwrap().as_bytes(), b"true");
}

/// The library's thread that waits for a worker lets no stop signal through, so that each goes to
/// a thread of the program's: macOS would keep one for that thread, asleep as long as the worker
/// lives, where the program was stopped as it came. Linux tells the mask of each thread.
#[cfg(target_os = "linux")]
pub(super) fn the_waiting_thread_takes_no_signal() {
    let waiting = || crate::threads::threads_named("worker-wait");
    // The thread of an earlier check's worker told its end, and may still be ending itself.
    let late = std::time::Instant::now() + COMING;
    while !waiting().is_empty() && std::time::Instant::now() < late {
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(waiting().is_empty(), "a thread that waits for no worker");
    let worker = Worker::start(Options::new(), &[]).unwrap();
    let masks: Vec<u64> = waiting()
        .into_iter()
        .map(|task| {
            let status = std::fs::read_to_string(task.join("status")).unwrap();
            let blocked = status.lines().find_map(|line| line.strip_prefix("SigBlk:"));
            u64::from_str_radix(blocked.unwrap().trim(), 16).unwrap()
        })
        .collect();
    assert_eq!(masks.len(), 1, "one worker, one thread that waits for it");
    for signal in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP] {
        assert_ne!(masks[0] & 1 << (signal - 1), 0, "signal {signal}");
    }
    drop(worker);
}

/// The numbers of the signals that the calling thread blocks, but the real-time ones.
#[cfg(unix)]
pub(super) fn blocked_signals() -> String {
    // SAFETY: an all-zero set is valid; pthread_sigmask changes nothing without a set to read and
    // writes the mask, and sigismember reads it.
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        assert_eq!(
            libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &raw mut mask),
            0
        );
        (1..32)
            .filter(|&signal| libc::sigismember(&raw const mask, signal) == 1)
            .map(|signal| signal.to_string())
            .collect::<Vec<_>>()
            .join(",")
    }
}
