// long: one program of roles, each a worker the parent starts again, read best whole.
//! Exercises worker admission, request limits, transport failure and shutdown. The parent
//! and worker use the same executable. The outcomes depend on the platform and on whether
//! the launcher acquired a stable handle for termination.
#![allow(
    unsafe_code,
    reason = "the checks look at descriptors and sessions with the system's calls"
)]
#![allow(
    clippy::print_stdout,
    reason = "a test program with a main of its own reports each check, as a test harness does"
)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "a test program with a main of its own, which clippy does not see as a test: a failed \
              check panics, as in a test harness"
)]

#[path = "support/patience.rs"]
mod patience;
#[cfg(target_os = "linux")]
#[path = "support/pidfd.rs"]
mod pidfd;
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "support/pty.rs"]
mod pty;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
#[path = "support/secret_pages.rs"]
mod secret_pages;
#[cfg(windows)]
#[path = "support/snapshot.rs"]
mod snapshot;
#[path = "support/run.rs"]
mod support;
#[cfg(target_os = "linux")]
#[path = "support/threads.rs"]
mod threads;
use patience::{COMING, unpaused};
use support::run;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use secret_protection_core::{
    Keystroke, Options, Protection, Secret, SecretLine, Worker, WorkerError, serve,
};

/// The longest request the worker takes.
const MOST: usize = 1 << 20;
/// The answer to one of that length, or longer.
const WHOLE: &str = "whole";
/// An answer far beyond what a pipe holds (64 KiB on Linux).
const HUGE: usize = 4 << 20;
/// The variable that gives a child of the test its part.
const ROLE: &str = "SECRET_PROTECTION_CORE_TEST_ROLE";
/// The variable that names, to the `kept` role, the descriptor its parent left it.
#[cfg(unix)]
const KEPT: &str = "SECRET_PROTECTION_CORE_TEST_KEPT";

/// Set in a worker that was asked to stay after its pipes close: on Unix until its parent closes
/// the gate or is gone, elsewhere until it is killed.
#[cfg(unix)]
static EXIT_GATE: std::sync::OnceLock<std::fs::File> = std::sync::OnceLock::new();
#[cfg(not(unix))]
static LINGERS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Inodes of all FIFOs found at descriptors 3 through 255 before `main`. Two words retain
/// the full inode even when the target has no 64-bit atomics.
#[cfg(unix)]
static PIPES_BEFORE_MAIN: [[std::sync::atomic::AtomicU32; 3]; 253] =
    [const { [const { std::sync::atomic::AtomicU32::new(0) }; 3] }; 253];

/// An unreadable descriptor invalidates the observation even if the other pipes were seen.
#[cfg(unix)]
static PIPE_SCAN_FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Fills [`PIPES_BEFORE_MAIN`], before `main`, with calls that need nothing set up.
#[cfg(unix)]
extern "C" fn record_pipes_before_main() {
    let mut found = 0;
    for descriptor in 3..256 {
        // SAFETY: an all-zero `stat` is valid, and fstat writes it for the descriptor or fails.
        let mut status: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        let open = unsafe { libc::fstat(descriptor, &mut status) } == 0;
        if !open && std::io::Error::last_os_error().raw_os_error() != Some(libc::EBADF) {
            PIPE_SCAN_FAILED.store(true, Ordering::Relaxed);
        }
        let pipe = open && status.st_mode & libc::S_IFMT == libc::S_IFIFO;
        if let Some([low, high, present]) = PIPES_BEFORE_MAIN.get(found).filter(|_| pipe) {
            #[allow(clippy::useless_conversion, reason = "ino_t can be u32 or u64")]
            let inode = u64::from(status.st_ino);
            low.store(inode as u32, Ordering::Relaxed);
            high.store((inode >> 32) as u32, Ordering::Relaxed);
            present.store(1, Ordering::Relaxed);
            found += 1;
        }
    }
}

/// Puts [`record_pipes_before_main`] among the functions the system runs before `main`.
#[cfg(unix)]
#[used]
#[cfg_attr(target_os = "linux", unsafe(link_section = ".init_array"))]
#[cfg_attr(
    target_vendor = "apple",
    unsafe(link_section = "__DATA,__mod_init_func,mod_init_funcs")
)]
static RECORD_PIPES_BEFORE_MAIN: extern "C" fn() = record_pipes_before_main;

/// AddressSanitizer asks the program for its options. Its leak check needs ptrace, which an
/// isolated process refuses, and a worker gets no environment to turn it off in.
#[cfg(target_os = "linux")]
#[unsafe(no_mangle)]
pub extern "C" fn __asan_default_options() -> *const std::ffi::c_char {
    c"detect_leaks=0".as_ptr()
}

/// How long the worker takes at least before it answers `slow`.
const SLOW: Duration = Duration::from_secs(3);

/// How many requests this worker has had.
static REQUESTS: AtomicUsize = AtomicUsize::new(0);

/// The worker's answers, by request.
fn answer(request: &[u8]) -> Secret {
    let had = REQUESTS.fetch_add(1, Ordering::Relaxed) + 1;
    let text = match request {
        // Short, so that a request longer than the worker may take cannot fail for its answer.
        long if long.len() >= MOST => WHOLE.to_owned(),
        #[cfg(windows)]
        b"test token metadata" => windows::token_metadata(),
        #[cfg(windows)]
        b"new thread" => windows::a_new_thread_opens(),
        // The worker's own return-address policy, read by this test's code, not the library's.
        #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
        b"returns policy" => support::windows_returns_flags()
            .map_or_else(|| "none".to_owned(), |flags| format!("{flags:#x}")),
        b"environment" => std::env::vars_os()
            .map(|(name, _)| name.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(","),
        #[cfg(unix)]
        b"descriptors" => descriptors(),
        #[cfg(unix)]
        b"stderr" => identity(libc::STDERR_FILENO),
        #[cfg(unix)]
        b"pipes before main" if PIPE_SCAN_FAILED.load(Ordering::Relaxed) => {
            panic!("could not inspect the inherited descriptors")
        }
        #[cfg(unix)]
        b"pipes before main" => PIPES_BEFORE_MAIN
            .iter()
            .filter(|entry| entry[2].load(Ordering::Relaxed) != 0)
            .map(|[low, high, _]| {
                u64::from(low.load(Ordering::Relaxed))
                    | (u64::from(high.load(Ordering::Relaxed)) << 32)
            })
            .map(|inode| inode.to_string())
            .collect::<Vec<_>>()
            .join(","),
        #[cfg(unix)]
        // SAFETY: getsid and getpid take integers and touch no memory.
        b"session" => (unsafe { libc::getsid(0) == libc::getpid() }).to_string(),
        #[cfg(unix)]
        b"blocked signals" => unix::blocked_signals(),
        b"pid" => std::process::id().to_string(),
        // This one counted too.
        b"requests so far" => had.to_string(),
        b"large" => "x".repeat(100),
        b"huge" => "x".repeat(HUGE),
        #[cfg(unix)]
        bytes if bytes.starts_with(b"wait for ") => {
            use std::os::unix::ffi::OsStrExt;
            let path = std::ffi::OsStr::from_bytes(&bytes[9..]);
            let file = std::fs::File::open(path).unwrap();
            assert!(EXIT_GATE.set(file).is_ok());
            std::process::id().to_string()
        }
        #[cfg(not(unix))]
        b"linger" => {
            LINGERS.store(true, Ordering::Relaxed);
            "lingers".to_owned()
        }
        b"slow" => {
            std::thread::sleep(SLOW);
            "slow".to_owned()
        }
        // As `slow`, with a sign for the parent that the worker is at it: this pipe held open to
        // read, or on Windows threads of its own. It goes on until the parent ends it, or on Unix,
        // where not every parent can, writes a byte, so that a look that the machine holds up still
        // finds the sign.
        #[cfg(unix)]
        bytes if bytes.starts_with(b"slow at ") => {
            use std::io::Read;
            use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};
            let mut reading = std::fs::File::options();
            reading.read(true).custom_flags(libc::O_NONBLOCK);
            let mut sign = reading
                .open(std::ffi::OsStr::from_bytes(&bytes[8..]))
                .unwrap();
            let start = std::time::Instant::now();
            // Nothing is read while nobody writes, and refused while someone only has it open.
            while start.elapsed() < COMING && sign.read(&mut [0]).unwrap_or(0) == 0 {
                std::thread::sleep(Duration::from_millis(5));
            }
            "slow".to_owned()
        }
        #[cfg(windows)]
        b"slow at threads" => {
            for _ in 0..windows::MARKS {
                std::thread::spawn(|| std::thread::sleep(COMING));
            }
            std::thread::sleep(COMING);
            "slow".to_owned()
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        b"type" => {
            let key = b'x';
            // SAFETY: TIOCSTI reads the one byte given, which lives for the call.
            let typed = unsafe { libc::ioctl(libc::STDERR_FILENO, unix::TIOCSTI, &raw const key) };
            if typed == 0 {
                "typed".to_owned()
            } else {
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(0)
                    .to_string()
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        b"hidden" => {
            let mut line = SecretLine::with_capacity(64);
            match secret_protection_core::read_hidden_line("Password: ", &mut line) {
                Ok(secret_protection_core::LineEnd::Entered) => format!("line:{}", line.as_str()),
                Ok(end) => format!("{end:?}"),
                Err(error) => format!("error:{:?}", error.kind()),
            }
        }
        // A second call of `serve` in a worker: it returns at once and serves nothing.
        b"again" => serve(MOST, answer).to_string(),
        [1, ..] | [2] | [3] => {
            // A password typed in a window, one keystroke per request, would be collected in a
            // `SecretLine` kept by the worker; here each request stands alone.
            let mut line = SecretLine::with_capacity(8);
            line.apply(Keystroke::from_bytes(request).unwrap()).unwrap();
            line.characters().to_string()
        }
        other => other.iter().rev().map(|&byte| char::from(byte)).collect(),
    };
    let mut secret = Secret::with_capacity(text.len());
    secret.push(text.as_bytes()).unwrap();
    secret
}

/// The worker's open descriptors, as /proc/self/fd or /dev/fd lists them, its listing excepted.
#[cfg(unix)]
fn descriptors() -> String {
    let listed = if cfg!(target_vendor = "apple") {
        "/dev/fd"
    } else {
        "/proc/self/fd"
    };
    let mut numbers: Vec<i32> = std::fs::read_dir(listed)
        .unwrap()
        .map(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_str()
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect();
    // The listing has closed. Its number may have been a hole below another open fd.
    numbers.retain(|&number| {
        // SAFETY: F_GETFD only reads the state of this descriptor.
        if unsafe { libc::fcntl(number, libc::F_GETFD) } != -1 {
            return true;
        }
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );
        false
    });
    numbers.sort_unstable();
    numbers
        .iter()
        .map(|&number| {
            // Where a descriptor above the standard streams leads, where the system says.
            match std::fs::read_link(format!("/proc/self/fd/{number}")) {
                Ok(target) if number > 2 => format!("{number}={}", target.display()),
                _ => number.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// The device and inode of what `descriptor` leads to, or "closed".
#[cfg(unix)]
fn identity(descriptor: i32) -> String {
    // SAFETY: an all-zero `stat` is valid, and fstat writes it for the descriptor or fails.
    let mut status: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    if unsafe { libc::fstat(descriptor, &mut status) } != 0 {
        return "closed".to_owned();
    }
    format!("{}:{}", status.st_dev, status.st_ino)
}

/// What a worker has open while it serves: its standard streams, and /dev/null, which takes
/// the place of its pipes once it serves no more.
#[cfg(unix)]
fn its_own() -> &'static [u8] {
    if cfg!(target_os = "linux") {
        b"0,1,2,3=/dev/null"
    } else {
        b"0,1,2,3"
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the table of every check and role of the program, read best whole"
)]
fn main() {
    #[cfg(target_os = "linux")]
    support::first_user_namespace();
    // The `late` role opens a file of its own before it comes to `serve`.
    #[cfg(unix)]
    let early = (std::env::var(ROLE).as_deref() == Ok("late"))
        .then(|| std::fs::File::open("/dev/null").unwrap());
    #[cfg(target_os = "linux")]
    let _sibling =
        (std::env::var("SECRET_PROTECTION_CORE_WORKER").as_deref() == Ok("12,0")).then(|| {
            // The fixture reserves the two Windows-only flags for a pre-main sibling on
            // Linux. The real launcher controls the environment and all descriptors.
            let (ready, receiver) = std::sync::mpsc::sync_channel(0);
            let sibling = std::thread::spawn(move || {
                ready.send(()).unwrap();
                std::thread::park();
            });
            receiver.recv().unwrap();
            sibling
        });
    if serve(MOST, answer) {
        // `serve` closed nothing: the file the program opened first is still its own.
        #[cfg(unix)]
        if let Some(file) = early {
            std::process::exit(i32::from(file.metadata().is_err()));
        }
        // A worker that was asked to linger does not end when its pipes close.
        #[cfg(unix)]
        if let Some(mut gate) = EXIT_GATE.get() {
            use std::io::Read;
            // EOF is the parent's release. A dead test parent also closes its writer.
            assert_eq!(gate.read(&mut [0]).unwrap(), 0);
        }
        // Far longer than its parent waits for anything: only its parent ends it within a check.
        #[cfg(not(unix))]
        if LINGERS.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(patience::ALARM.into()));
        }
        return;
    }
    // Not before `serve`: a worker has the mask that its parent's start gave it.
    #[cfg(unix)]
    support::let_signals_through();
    match std::env::var(ROLE).as_deref() {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_endian = "little"
        ))]
        Ok("without-listing") => return linux::without_listing(),
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_endian = "little"
        ))]
        Ok("unwaited") => return linux::unwaited(),
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_endian = "little"
        ))]
        Ok("separate-table") => return linux::separate_table(),
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_endian = "little"
        ))]
        Ok("first-reply") => return linux::first_reply(),
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_endian = "little"
        ))]
        Ok("memory-baseline") => return linux::memory_baseline(),
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_endian = "little"
        ))]
        Ok("unexamined") => return linux::unexamined(),
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_endian = "little"
        ))]
        Ok("without-setsid") => return linux::without_setsid(),
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_endian = "little"
        ))]
        Ok("unsignalling") => return linux::unsignalling(Options::new()),
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_endian = "little"
        ))]
        Ok("unsignalling-by-filter") => {
            return linux::unsignalling(Options::new().signals_to_self_only());
        }
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_endian = "little"
        ))]
        Ok("unsignalling-everywhere") => {
            return linux::unsignalling(Options::new().signals_to_self_only().all_threads());
        }
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_endian = "little"
        ))]
        Ok("without-null") => return linux::without_null(),
        Ok("unserved") => return unserved(),
        Ok("first-steps") => return first_steps(),
        #[cfg(windows)]
        Ok("channels") => return channels_told(),
        #[cfg(windows)]
        Ok("window-turn") => return windows::window_turn_role(),
        #[cfg(windows)]
        Ok("turn-elsewhere") => return windows::turn_elsewhere_role(),
        #[cfg(unix)]
        Ok("pipes-control") => {
            let pipes = answer(b"pipes before main");
            #[allow(
                clippy::print_stdout,
                reason = "the control reports the inherited pipes"
            )]
            {
                println!("{}", pipes.as_str().unwrap());
            }
            return;
        }
        #[cfg(unix)]
        Ok("kept") => return unix::kept(),
        #[cfg(unix)]
        Ok("signalled") => return cancel::signalled(),
        #[cfg(unix)]
        Ok("streamless") => return unix::streamless(),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Ok("sigpipe-default") => return unix::sigpipe_default(),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Ok("suspended-starts") => return unix::suspended_starts(),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Ok("on-a-terminal") => return unix::on_a_terminal(),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Ok("first-terminal") => return unix::first_terminal(),
        _ => {}
    }
    if !cfg!(any(target_os = "linux", target_os = "macos", windows)) {
        run(
            "every start answers Unsupported where no worker starts",
            || {
                let unsupported = |started: Result<Worker, WorkerError>| {
                    assert!(matches!(
                        started,
                        Err(WorkerError::Start(error)) if error.kind() == std::io::ErrorKind::Unsupported
                    ));
                };
                unsupported(Worker::start(Options::new(), &[]));
                unsupported(Worker::start_within(Options::new(), &[], Duration::ZERO));
                unsupported(Worker::start_on_terminal(Options::new(), &[]));
            },
        );
        support::finish();
        return;
    }
    // Where any process of the user may attach, no Linux worker starts, and that is all there is
    // to check: CI runs this program once more with ptrace_scope 0, and says so by the variable;
    // without it CI fails here, as it has to start workers.
    #[cfg(target_os = "linux")]
    if !support::attaching_restricted() || !support::first_user_namespace() {
        run(
            "no worker starts while any process of the user may attach",
            || {
                for started in [
                    Worker::start(Options::new(), &[]),
                    Worker::start_within(Options::new(), &[], COMING),
                    Worker::start_on_terminal(Options::new(), &[]),
                ] {
                    assert!(matches!(
                        started,
                        Err(WorkerError::Start(error))
                            if error.kind() == std::io::ErrorKind::PermissionDenied
                    ));
                }
                let set = |name| std::env::var_os(name).is_some();
                assert!(
                    !set("CI") || set("SECRET_PROTECTION_CORE_ATTACHING_ALLOWED"),
                    "on CI no worker starts: others may attach"
                );
                support::not_checked("a worker that starts, by all other checks of this program");
            },
        );
        support::finish();
        return;
    }
    #[cfg(target_os = "linux")]
    run(
        "a worker with another thread at its start is refused before a request",
        || {
            // That thread could hold a descriptor table of its own, which no census reads.
            let options = Options::new().refuse_dynamic_code().microsoft_signed_only();
            let refused = Worker::start(options, &[]).unwrap_err();
            assert!(matches!(refused, WorkerError::Unclean), "{refused}");
        },
    );
    run(
        "a worker answers what it is asked, isolated",
        a_worker_answers_isolated,
    );
    #[cfg(target_os = "linux")]
    run(
        "the thread that waits for a worker takes no signal of the program's",
        unix::the_waiting_thread_takes_no_signal,
    );
    run(
        "a worker gets nothing of its parent's but its pipes",
        a_worker_gets_nothing_but_its_pipes,
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    run(
        "a worker on the terminal gets the first standard stream that is one, or /dev/null",
        unix::a_worker_gets_the_first_terminal,
    );
    #[cfg(target_os = "linux")]
    run(
        "a worker applies the options it is given",
        a_worker_applies_its_options,
    );
    run(
        "a worker that lacks a required protection is stopped before any request",
        a_worker_lacking_a_protection_is_stopped,
    );
    run(
        "a refused answer ends the worker at once, however long the answer",
        a_refused_answer_ends_the_worker,
    );
    run(
        "a request beyond the worker's limit ends it",
        a_request_beyond_the_limit_ends_the_worker,
    );
    run(
        "a lingering worker is terminated only with a stable process handle",
        a_worker_that_lingers_is_killed,
    );
    run(
        "the end after a failed call gives the answer of its shutdown again, without a wait",
        the_end_after_a_failed_call_gives_its_answer_again,
    );
    run(
        "a call past its deadline fails at once and gives the worker up",
        a_call_past_its_deadline_gives_up,
    );
    run(
        "the timer of the cancel checks ends with its work, a panic included",
        cancel::the_timer_ends_with_its_work,
    );
    run(
        "a cancelled call sends nothing before its request and gives the worker up after",
        cancel::a_cancelled_call_gives_the_worker_up,
    );
    run(
        "a deadline that ends a call comes before a cancel",
        cancel::a_deadline_comes_before_a_cancel,
    );
    run(
        "the channels to a worker are told, also while a call waits for it",
        the_channels_to_a_worker_are_told,
    );
    run(
        "a Ctrl+C a reading recorded cancels a call as the signal would",
        cancel::a_recorded_ctrl_c_cancels_a_call,
    );
    run(
        "a call that a repeated Ctrl+C cancels goes on after the first",
        cancel::a_repeated_ctrl_c_cancels_a_call,
    );
    #[cfg(unix)]
    run(
        "a SIGINT the program's handlers take cancels its call",
        cancel::a_signal_cancels_a_call,
    );
    run(
        "a program that takes every first step in the guide's order starts its worker",
        every_first_step_in_order,
    );
    run(
        "a program that reaches the start of a worker before serve starts none",
        a_worker_starts_no_worker,
    );
    #[cfg(unix)]
    run(
        "a program that comes to serve with a file of its own keeps it and is not clean",
        unix::a_late_serve_closes_nothing,
    );
    #[cfg(unix)]
    run(
        "a program whose worker variable holds no setting keeps what it inherited",
        unix::a_program_without_a_setting_keeps_what_it_inherited,
    );
    #[cfg(unix)]
    run(
        "a worker's start-up code finds no descriptor of its parent's",
        unix::a_worker_inherits_nothing_its_libraries_could_find,
    );
    #[cfg(windows)]
    run(
        "another process that opens the worker's pipe first does not stop the start",
        a_stray_client_does_not_stop_the_start,
    );
    #[cfg(windows)]
    run(
        "the program that starts workers imports only DLLs that Windows takes from System32",
        windows::imports_come_from_the_system,
    );
    #[cfg(windows)]
    run(
        "a thread a worker starts after its isolation is one the worker can open",
        || {
            let mut worker = Worker::start(Options::new(), &required()).unwrap();
            let opened = worker.call(b"new thread", 4096).unwrap();
            assert_eq!(opened.as_str(), Some("opened"));
        },
    );
    #[cfg(windows)]
    run(
        "workers start together, and while others of the same AppContainer end",
        || {
            let failed = many_at_once();
            assert!(failed.is_empty(), "{} failed: {failed:#?}", failed.len());
        },
    );
    #[cfg(windows)]
    run(
        "a start waits for a turn another holds, and goes on without one it cannot have",
        || {
            // How long the start alone took, and what came of it: the worker's first answer and
            // its end take a time of their own.
            let timed = |start: &dyn Fn() -> Result<Worker, WorkerError>| {
                let begun = std::time::Instant::now();
                let started = start();
                (begun.elapsed(), started)
            };
            let answers = |started: Result<Worker, WorkerError>| {
                let answer = started.unwrap().call(b"public", 100);
                assert_eq!(answer.unwrap().as_bytes(), b"cilbup");
            };
            let held = windows::hold_turn();
            // The deadline comes before the turn: the start is late.
            let within = Duration::from_secs(5);
            let (took, late) = held.waited_on_by(within, || {
                timed(&|| Worker::start_within(Options::new(), &[], within))
            });
            match late {
                Err(WorkerError::Start(error)) => {
                    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
                }
                other => panic!("{other:?}"),
            }
            assert!(took >= Duration::from_millis(4900), "{took:?}");
            // Without a deadline it waits out the patience of 10 seconds and goes on.
            let (took, started) = timed(&|| Worker::start(Options::new(), &[]));
            drop(held);
            assert!(took >= Duration::from_secs(9), "{took:?}");
            answers(started);
            // A turn whose name another object took is gone without waiting.
            let taken = windows::turn_name_taken();
            let (started, took) = unpaused(|_| Worker::start(Options::new(), &[]));
            drop(taken);
            assert!(took < Duration::from_secs(5), "{took:?}");
            answers(started);
        },
    );
    #[cfg(windows)]
    run(
        "a start is seen at its turn by this process's own handle alone",
        windows::only_this_process_comes_to_the_turn,
    );
    #[cfg(windows)]
    run(
        "a start after the entry for a window waits for its turn as before it",
        || {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .env(ROLE, "window-turn")
                .output()
                .unwrap();
            support::role_ended("window-turn", output.status, &output.stderr);
        },
    );
    #[cfg(unix)]
    run(
        "a worker starts from a protected stack",
        a_worker_starts_from_a_protected_stack,
    );
    #[cfg(unix)]
    run(
        "a program whose standard streams are closed starts both kinds of worker",
        unix::a_program_without_streams_starts_workers,
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    run(
        "a parent whose SIGPIPE is at its default gets an error when its worker ends mid-request",
        unix::a_worker_that_ends_mid_request_leaves_its_parent_running,
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    run(
        "a start goes on through every Ctrl+Z that comes during it",
        unix::a_start_goes_on_through_ctrl_z,
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    run(
        "a worker on a terminal reads and writes it but cannot type into it",
        unix::a_worker_on_a_terminal_cannot_type_into_it,
    );
    #[cfg(target_os = "linux")]
    run(
        "a worker's channel cannot be opened again through /proc",
        unix::a_workers_channel_cannot_be_opened_again,
    );
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_endian = "little"
    ))]
    {
        run(
            "a worker that cannot list what it inherited is refused",
            || linux::role("without-listing"),
        );
        run(
            "the first worker reply preserves Linux secret memory eligibility",
            || linux::role("first-reply"),
        );
        run(
            "channel enumeration follows the calling thread descriptor table",
            || linux::role("separate-table"),
        );
        run(
            "a program that ignores SIGCHLD still ends its worker",
            || linux::role("unwaited"),
        );
        run(
            "channels that cannot be looked at are listed as unknown, in a list not whole",
            || linux::role("unexamined"),
        );
        run(
            "a worker that cannot leave the session, or dies before it reports, is refused",
            || linux::role("without-setsid"),
        );
        run(
            "a program that may not signal others ends a stubborn worker, or says so in time",
            || {
                linux::role("unsignalling");
                linux::role("unsignalling-by-filter");
                linux::role("unsignalling-everywhere");
            },
        );
        run(
            "without /dev/null a worker that serves no more still ends its streams",
            || linux::role("without-null"),
        );
    }
    support::finish();
}

/// What every worker must have on the systems where it starts.
fn required() -> Vec<Protection> {
    let mut required = vec![Protection::WholeProcess];
    #[cfg(target_os = "linux")]
    if support::initial_pid_namespace() {
        required.push(Protection::NoMemoryReading);
    }
    #[cfg(target_os = "macos")]
    if support::hardened() {
        required.push(Protection::NoMemoryReading);
    }
    #[cfg(windows)]
    required.push(Protection::NoMemoryReading);
    if cfg!(unix) {
        required.push(Protection::NoCoreDumps);
    }
    if cfg!(target_os = "macos") || support::LINUX_SECCOMP {
        required.extend([Protection::NoNewSockets, Protection::NoFileChanges]);
    }
    if cfg!(windows) || support::LINUX_SECCOMP {
        required.push(Protection::NoNewPrograms);
    }
    if cfg!(windows) || speculation_can_be_limited() {
        required.push(Protection::SpeculationLimited);
    }
    if cfg!(windows) {
        required.extend([
            Protection::NoNewSockets,
            Protection::NoPlantedLibraries,
            Protection::DesktopRestricted,
            Protection::LowIntegrity,
        ]);
    }
    required
}

/// Whether this kernel limits both kinds of speculation for a program that asks, or has no need
/// to, by its own answer before anything is changed. Linux on AArch64 gives a program no control
/// of indirect branches, and a virtual machine may be given none of either kind.
fn speculation_can_be_limited() -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        /// PR_GET_SPECULATION_CTRL, and the bits "the program may change it" and "off".
        const GET: libc::c_int = 52;
        const CHANGEABLE_OR_OFF: libc::c_int = 0b101;
        [0, 1].into_iter().all(|kind: libc::c_ulong| {
            // SAFETY: prctl takes integers and touches no memory of this process.
            let state = unsafe {
                libc::prctl(
                    GET,
                    kind,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            };
            state == 0 || (state > 0 && state & CHANGEABLE_OR_OFF != 0)
        })
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    false
}

fn a_worker_answers_isolated() {
    let result = Worker::start(Options::new(), &required());
    #[cfg(windows)]
    if let Err(ref error) = result {
        let mut observer = Worker::start(Options::new(), &[]).unwrap();
        let diagnostic = observer.call(b"test token metadata", 4096).unwrap();
        panic!(
            "strict startup failed: {error:?}; fresh AppContainer measurement: {:?}",
            diagnostic.as_str()
        );
    }
    let mut worker = result.unwrap();
    assert!(worker.isolation().whole_process, "{worker:?}");
    // The guard of returns, asked for at the worker's creation, is reported on Windows as the
    // worker's own policy reads back. The output says what this process's policy read, what the
    // worker's read and what the worker reported, so that a passed check shows which case it
    // was; neither reading tells why a guard is off.
    #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        use secret_protection_core::Outcome;
        let returns = worker.isolation().outcome(Protection::ProtectedReturns);
        let flags = crate::support::windows_returns_flags();
        // The worker's own policy, read there by this test's code, decides its report: the guard
        // on and enforced is `Confirmed`, a policy without it `Refused`, no answer `Unknown`.
        let read = worker.call(b"returns policy", 64).unwrap();
        let read = String::from_utf8_lossy(read.as_bytes()).into_owned();
        println!(
            "    (return addresses: this process's policy {flags:#x?}, the worker's {read}, \
             reported {returns:?})"
        );
        // Only `none` says Windows did not answer; anything else that reads as no number fails.
        let expected = if read == "none" {
            Outcome::Unknown
        } else {
            let own = read
                .strip_prefix("0x")
                .and_then(|digits| u32::from_str_radix(digits, 16).ok())
                .unwrap_or_else(|| panic!("the worker's policy reads {read:?}"));
            if crate::support::windows_returns_guarded(own) {
                Outcome::Confirmed
            } else {
                Outcome::Refused
            }
        };
        assert_eq!(returns, expected, "the worker read {read}; {worker:?}");
        match flags {
            // A Windows that does not answer for this process does not for its worker either.
            None => {
                assert_eq!(returns, Outcome::Unknown, "{worker:?}");
                crate::support::not_checked("a Windows that answers the return-address policy");
            }
            // Where this process's own policy reads the guard on and enforced, the worker, which
            // asks for it at its creation, must read it so too.
            Some(flags) if crate::support::windows_returns_guarded(flags) => {
                assert_eq!(returns, Outcome::Confirmed, "{worker:?}");
            }
            Some(_) => {
                assert!(
                    matches!(returns, Outcome::Confirmed | Outcome::Refused),
                    "{worker:?}"
                );
                if returns == Outcome::Refused {
                    crate::support::not_checked(
                        "a worker whose policy reads the guard of returns on and enforced",
                    );
                }
            }
        }
    }
    assert_eq!(worker.call(b"public", 100).unwrap().as_bytes(), b"cilbup");
    // Its debug text shows what holds, and nothing it was sent.
    let shown = format!("{worker:?}");
    assert!(
        shown.starts_with("Worker { isolation:") && !shown.contains("public"),
        "{shown}"
    );
    // Keystrokes, as a window sends them.
    let key = Keystroke::Char('ж').to_bytes();
    assert_eq!(worker.call(key.as_bytes(), 10).unwrap().as_bytes(), b"1");
    assert_eq!(worker.call(b"", 10).unwrap().as_bytes(), b"");
    // A worker serves once.
    assert_eq!(worker.call(b"again", 10).unwrap().as_bytes(), b"false");
    // An answer as long as allowed passes.
    assert_eq!(worker.call(b"large", 100).unwrap().as_bytes().len(), 100);
    // A request longer than the worker's first buffer of 4 KiB gets a larger one.
    let long: Vec<u8> = (b'a'..=b'z').cycle().take(5000).collect();
    let reversed: Vec<u8> = long.iter().rev().copied().collect();
    assert_eq!(worker.call(&long, 5000).unwrap().as_bytes(), reversed);
}

fn a_worker_gets_nothing_but_its_pipes() {
    // A descriptor opened without close-on-exec, which a started program would inherit.
    #[cfg(unix)]
    // SAFETY: dup takes an integer and returns a new descriptor, closed below.
    let leaked = unsafe { libc::dup(0) };
    #[cfg(unix)]
    assert!(leaked > 2);
    let mut worker = Worker::start(Options::new(), &required()).unwrap();
    let environment = worker.call(b"environment", 1000).unwrap();
    let names = environment.as_str().unwrap();
    // Windows starts no process in an AppContainer without a few variables of its own, and
    // points those of the user's folders at the container's.
    // Windows on ARM64 adds PROCESSOR_ARCHITECTURE itself to an environment that lacks it: the
    // name of the processor, nothing of the parent's.
    let systems: &[&str] = if cfg!(all(windows, target_arch = "aarch64")) {
        &[
            "SystemRoot",
            "LOCALAPPDATA",
            "TEMP",
            "TMP",
            "PROCESSOR_ARCHITECTURE",
        ]
    } else if cfg!(windows) {
        &["SystemRoot", "LOCALAPPDATA", "TEMP", "TMP"]
    } else {
        &[]
    };
    // A measurement of coverage gives the worker the name of its profile, which the profiling
    // runtime may echo in a variable of its own.
    let measured = |name: &str| cfg!(coverage) && name.contains("LLVM_PROFILE");
    assert!(
        names
            .split(',')
            .all(|name| name == "SECRET_PROTECTION_CORE_WORKER"
                || systems.contains(&name)
                || measured(name)),
        "{names}"
    );
    assert!(names.contains("SECRET_PROTECTION_CORE_WORKER"), "{names}");
    #[cfg(unix)]
    {
        assert_eq!(
            worker.call(b"descriptors", 100).unwrap().as_bytes(),
            its_own()
        );
        assert_eq!(worker.call(b"session", 10).unwrap().as_bytes(), b"true");
        // Nor the mask of the thread that started it, which blocks every signal.
        let blocked = worker.call(b"blocked signals", 100).unwrap();
        assert_eq!(blocked.as_str().unwrap(), "");
        // Its standard error goes to /dev/null; `unix::a_worker_gets_the_first_terminal` checks
        // that of a worker on the terminal.
        let null = std::fs::File::open("/dev/null").unwrap();
        let stderr = worker.call(b"stderr", 100).unwrap();
        let null = std::os::fd::AsRawFd::as_raw_fd(&null);
        assert_eq!(stderr.as_str().unwrap(), identity(null));
        // SAFETY: closes the descriptor opened above, once.
        unsafe { libc::close(leaked) };
    }
}

/// The options of the filter, which only Linux and Android have; Android starts no worker.
#[cfg(target_os = "linux")]
fn a_worker_applies_its_options() {
    let options = Options::new().refuse_file_locks().refuse_sendmsg();
    let required = [Protection::FileLocksRefused, Protection::SendmsgRefused];
    let worker = Worker::start(options, &required);
    if support::LINUX_SECCOMP {
        let worker = worker.unwrap();
        assert!(worker.isolation().file_locks_refused && worker.isolation().sendmsg_refused);
    } else {
        let WorkerError::Missing(missing) = worker.unwrap_err() else {
            panic!("worker did not report its missing seccomp options");
        };
        assert_eq!(missing.missing, required);
    }
    // Without the options neither holds, and the worker says they were not asked for.
    let plain = Worker::start(Options::new(), &[]).unwrap();
    assert!(!plain.isolation().file_locks_refused && !plain.isolation().sendmsg_refused);
    assert_eq!(
        plain.isolation().outcome(Protection::SendmsgRefused),
        secret_protection_core::Outcome::NotRequested
    );
}

fn a_worker_lacking_a_protection_is_stopped() {
    // A protection no worker has here: Linux and macOS load any DLL, Windows writes files where a
    // low label allows it.
    let impossible = if cfg!(windows) {
        Protection::NoFileChanges
    } else {
        Protection::MicrosoftSignedOnly
    };
    let error = Worker::start(Options::new(), &[Protection::WholeProcess, impossible]).unwrap_err();
    let said = error.to_string();
    assert!(
        said.starts_with("the worker is not isolated enough"),
        "{said}"
    );
    let WorkerError::Missing(missing) = error else {
        panic!("{error:?}");
    };
    assert_eq!(missing.missing, [impossible]);
    assert!(missing.isolation.whole_process);
}

/// Runs `end` here, where a worker it ends belongs, and ends the process with a failure when it
/// does not come back: a worker that waits for its parent, which waits for it, would hang
/// the test for ever.
fn comes_back(end: impl FnOnce()) {
    let (done, finished) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
        // A panic of `end` drops the sender, and the test fails by that panic.
        if finished.recv_timeout(COMING) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            #[allow(clippy::print_stderr, reason = "the test says why it ends the process")]
            {
                eprintln!("not done within {COMING:?}");
            }
            std::process::exit(1);
        }
    });
    end();
    let _ = done.send(());
    watchdog.join().unwrap();
}

/// Whether the parent refused an answer longer than it allows, and no failure before that one
/// ended the call.
fn too_long(answer: &std::io::Result<Secret>) -> bool {
    matches!(answer, Err(error) if error.kind() == std::io::ErrorKind::InvalidData)
}

/// Whether a call failed as its worker ended, by itself or at a request longer than it takes: the
/// channel broke off in the request or before the answer, which the systems tell in different ways.
/// An answer too long and a deadline end a call with other errors.
fn broken_off(answer: &std::io::Result<Secret>) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionReset, UnexpectedEof};
    matches!(
        answer,
        Err(error) if [BrokenPipe, ConnectionReset, UnexpectedEof].contains(&error.kind())
    )
}

fn a_refused_answer_ends_the_worker() {
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    // The worker is left writing an answer that no pipe holds whole.
    let refused = worker
        .call(b"huge", HUGE - 1)
        .map(|_| ())
        .map_err(|error| error.kind());
    assert_eq!(refused, Err(std::io::ErrorKind::InvalidData));
    // The worker was given up: every later call is refused.
    let refused = worker
        .call(b"public", 100)
        .map(|_| ())
        .map_err(|error| error.kind());
    assert_eq!(refused, Err(std::io::ErrorKind::BrokenPipe));
    assert!(worker.end(), "failed exchange left the worker running");
    // The same from a drop alone, with the answer never read.
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    assert!(too_long(&worker.call(b"huge", 10)));
    comes_back(move || drop(worker));
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_endian = "little"
    ))]
    linux::a_failed_call_ends_the_worker_before_it_is_dropped();
}

fn a_request_beyond_the_limit_ends_the_worker() {
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    let longest = worker.call(&vec![b'x'; MOST], 10).unwrap();
    assert_eq!(longest.as_bytes(), WHOLE.as_bytes());
    // The worker reads the length, takes nothing more and ends: the call fails.
    assert!(broken_off(&worker.call(&vec![b'x'; MOST + 1], 10)));
    assert_eq!(
        worker.call(b"public", 100).unwrap_err().kind(),
        std::io::ErrorKind::BrokenPipe
    );
    comes_back(move || drop(worker));
    // A worker that lives on after it stopped serving does not keep its parent waiting: its
    // streams ended with `serve`, so the request it left unread fails at once, and it does not end
    // before it is let go or killed.
    comes_back(|| {
        let (mut worker, held) = lingering();
        assert!(broken_off(&worker.call(&vec![b'x'; MOST + 1], 10)));
        assert_eq!(
            worker.call(b"public", 10).unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        held.let_go();
    });
}

/// The variable that marks the `first-steps` role as started again without swap.
const STARTED_AGAIN: &str = "SECRET_PROTECTION_CORE_TEST_FIRST_STEPS";

/// The first steps of `main` in the order docs/API.md gives, after `serve`, which `main` asked and
/// which found no worker's setting: what the program inherited is closed, it is started again
/// where the system can keep it off swap, and its worker starts and answers.
fn first_steps() {
    use secret_protection_core::{Keep, NoSwap, close_inherited, restart_without_swap};
    // SAFETY: `main` has opened nothing that is still open, and no thread runs.
    let kept = unsafe { close_inherited(Keep::Nothing) };
    let swap = restart_without_swap(STARTED_AGAIN);
    let again = std::env::var_os(STARTED_AGAIN).is_some();
    assert_eq!(kept, Ok(Vec::new()), "started again: {again}");
    if cfg!(not(target_os = "linux")) {
        assert_eq!(swap, NoSwap::Unsupported);
    }
    assert!(!again || matches!(swap, NoSwap::Forbidden | NoSwap::NotTaken));
    if cfg!(target_os = "linux") && !again {
        support::not_checked(&format!("the steps of a program started again: {swap:?}"));
    }
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    assert_eq!(worker.call(b"cba", 10).unwrap().as_bytes(), b"abc");
    assert!(worker.end());
}

/// The `first-steps` role, started with a descriptor it is not meant to have on Unix.
fn every_first_step_in_order() {
    #[cfg(unix)]
    // SAFETY: dup takes an integer and returns a new descriptor without close-on-exec.
    let left = unsafe { libc::dup(0) };
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env(ROLE, "first-steps")
        .env_remove(STARTED_AGAIN)
        .output()
        .unwrap();
    #[cfg(unix)]
    // SAFETY: closes the descriptor made above, which nothing else owns.
    unsafe {
        assert!(left > 2);
        libc::close(left);
    }
    support::role_ended("first-steps", output.status, &output.stderr);
}

/// A program whose `main` reached `Worker::start` before `serve` would start itself without
/// end, each copy waiting for the next. In a process started as a worker the start is refused.
fn a_worker_starts_no_worker() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env(ROLE, "unserved")
        // No setting that `serve` takes: the program goes on as one that did not call it.
        .env("SECRET_PROTECTION_CORE_WORKER", "none")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// What the system tells of the entries of `open` whose kind the inventory could not tell.
fn unknown(open: &secret_protection_core::OpenChannels) -> String {
    let unknown = (open.channels.iter())
        .filter(|channel| channel.kind == secret_protection_core::ChannelKind::Unknown);
    #[cfg(windows)]
    return unknown
        .map(|channel| windows::told_of(channel.descriptor))
        .collect::<Vec<_>>()
        .join("; ");
    #[cfg(not(windows))]
    format!("{} unknown", unknown.count())
}

/// What this process holds of a worker is in the inventory under the numbers the worker tells, of
/// a kind that is told, and nothing else is new there: [`OpenChannels::only`] passes with those
/// numbers and what was open before the start, before a call and while one waits for the worker's
/// answer, where Windows answers no question about its pipe. Without them it names them all. The
/// memory Windows shares with the process by itself is there before the first worker and left out.
fn the_channels_to_a_worker_are_told() {
    #[cfg(windows)]
    windows::without_inherited_handles("channels");
    #[cfg(not(windows))]
    channels_told();
}

/// [`the_channels_to_a_worker_are_told`] in this process; on Windows the `channels` role.
fn channels_told() {
    use secret_protection_core::{ChannelKind, OpenChannels, open_channels};
    #[cfg(windows)]
    {
        use secret_protection_core::{Keep, close_inherited};
        // SAFETY: the role's first step: nothing in the process owns an inherited handle.
        let kept = unsafe { close_inherited(Keep::Nothing) };
        assert_eq!(kept, Ok(Vec::new()));
    }
    let start = open_channels().unwrap();
    let at_start = start.shared_mappings.clone();
    assert!(
        cfg!(any(windows, coverage)) || at_start.is_empty(),
        "{at_start:?}"
    );
    let look = || {
        let mut open = open_channels().unwrap();
        (open.shared_mappings).retain(|mapping| !at_start.contains(mapping));
        open
    };
    // The first start opens what this process keeps for the next ones too.
    assert!(Worker::start(Options::new(), &[]).unwrap().end());
    let before: Vec<i32> = (look().channels.iter())
        .map(|channel| channel.descriptor)
        .collect();
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    let numbers = worker.channels();
    assert!(numbers.is_sorted(), "{numbers:?}");
    let told = |open: OpenChannels| {
        let kinds: Vec<ChannelKind> = (open.channels.iter())
            .filter(|channel| numbers.contains(&channel.descriptor))
            .map(|channel| channel.kind)
            .collect();
        let ends = kinds
            .iter()
            .filter(|kind| matches!(kind, ChannelKind::Pipe | ChannelKind::Socket));
        assert_eq!(ends.count(), 2, "{kinds:?}");
        assert_eq!(kinds.len(), numbers.len(), "{kinds:?}");
        assert!(!kinds.contains(&ChannelKind::Unknown), "{kinds:?}");
        let left = open.clone().only(&before).unwrap_err();
        let left: Vec<i32> = left.channels.iter().map(|c| c.descriptor).collect();
        assert_eq!(left, numbers, "{open:?}");
        let expected = [&before[..], &numbers[..]].concat();
        assert!(
            open.clone().only(&expected).is_ok(),
            "{open:?} {}, shared at the start {at_start:?}",
            unknown(&open)
        );
    };
    told(look());
    // The worker answers `SLOW` after it has the request. So it had it by that long before the
    // answer, and the answer came no sooner than that long after the call began: a look between the
    // two was made while the call waited, and only such a one counts. The call itself opens
    // something for a moment at its end, for the answer. A machine that is held up may leave no
    // look there, and the call is made again.
    let during = (0..5).any(|_| {
        let asked = std::time::Instant::now();
        let (looks, answered) = std::thread::scope(|scope| {
            let looks = scope.spawn(|| {
                let mut looks = Vec::new();
                while asked.elapsed() < SLOW {
                    let began = std::time::Instant::now();
                    let open = look();
                    looks.push((began, open, std::time::Instant::now()));
                    std::thread::sleep(SLOW / 50);
                }
                looks
            });
            let answer = worker.call(b"slow", 10);
            let answered = std::time::Instant::now();
            assert_eq!(answer.unwrap().as_bytes(), b"slow");
            (looks.join().unwrap(), answered)
        });
        let waited = looks
            .into_iter()
            .filter(|(began, _, ended)| *began + SLOW >= answered && *ended <= asked + SLOW);
        waited.map(|(_, open, _)| told(open)).count() > 0
    });
    assert!(during, "no look fell within a call");
    assert_eq!(worker.channels(), numbers, "a call leaves them as they are");
    // Given up, it holds its process alone, where the system gave something that stands for it.
    assert!(too_long(&worker.call(b"slow", 1)));
    assert!(worker.given_up());
    assert_eq!(worker.channels().len(), numbers.len() - 2);
    drop(worker);
    let after = look();
    assert!(after.clone().only(&before).is_ok(), "{after:?}");
    // The same check without the handles and mappings of the start.
    let since = open_channels().unwrap().only_since(&start, &before);
    assert_eq!(since, Ok(()));
}

/// A process of the same user may open the worker's pipe before the worker does, as a program
/// that looks at every pipe would. It is put off, and the worker starts all the same. Here a
/// thread of the test takes the pipe as soon as it is listed, a few times. It opens only a pipe
/// whose name carries this process's number, which every pipe of its workers does and no other
/// program's, and that was not there when it began: other programs' workers, starting or
/// running, are never opened: pipes named as another process's workers' are, and one of this
/// process's from before, stay untouched through the starts, a failed one included. It stops and
/// is joined however the test ends.
#[cfg(windows)]
fn a_stray_client_does_not_stop_the_start() {
    use std::sync::atomic::AtomicUsize;
    /// Stops the thread and waits for it when dropped, on a failed assertion too.
    struct Stray(
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        Option<std::thread::JoinHandle<()>>,
    );
    impl Drop for Stray {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
            if let Some(thread) = self.1.take() {
                let _ = thread.join();
            }
        }
    }
    // Every pipe of this process's workers carries its number; no other program's does.
    let own = format!("secret-protection-core.{:08x}.", std::process::id());
    let workers = || -> std::collections::HashSet<std::ffi::OsString> {
        std::fs::read_dir(r"\\.\pipe\")
            .map(|entries| {
                entries
                    .map_while(Result::ok)
                    .map(|entry| entry.file_name())
                    .filter(|name| name.to_string_lossy().starts_with(&own))
                    .collect()
            })
            .unwrap_or_default()
    };
    // Random digits, as a worker's pipe name has.
    let random = || {
        let half = || {
            std::hash::BuildHasher::hash_one(&std::collections::hash_map::RandomState::new(), 0_u8)
        };
        format!("{:016x}{:016x}", half(), half())
    };
    // A pipe of this process's from before the thread began, which the snapshot holds, and two
    // of another process's, made after it, which only their number keeps out.
    let earlier = windows::Listener::new(&format!("{own}{}", random()));
    let before = workers();
    let other = std::process::id() ^ 0x8000_0000;
    let others = [
        windows::Listener::new(&format!("secret-protection-core.{other:08x}.{}", random())),
        windows::Listener::new(&format!(
            "secret-protection-core.{:08x}.{}",
            other.wrapping_add(1),
            random()
        )),
    ];
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let taken = std::sync::Arc::new(AtomicUsize::new(0));
    let (stop, count) = (std::sync::Arc::clone(&done), std::sync::Arc::clone(&taken));
    let thread = std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            // A listing that fails ends this pass; the next one lists again.
            for entry in std::fs::read_dir(r"\\.\pipe\")
                .unwrap()
                .map_while(Result::ok)
            {
                let ours = entry.file_name().to_string_lossy().starts_with(&own)
                    && !before.contains(&entry.file_name());
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                if ours && let Ok(pipe) = std::fs::File::open(entry.path()) {
                    // The pipe of a worker of this process, which its server confirms, is held.
                    if served_here(&pipe) {
                        count.fetch_add(1, Ordering::Relaxed);
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    drop(pipe);
                }
            }
        }
    });
    let stray = Stray(done, Some(thread));
    // The thread is listing pipes by the time a worker's appears. Every start succeeds; one in
    // which the thread came first is enough, and several are tried for it.
    std::thread::sleep(Duration::from_millis(200));
    for _ in 0..8 {
        let mut worker = Worker::start(Options::new(), &required()).unwrap();
        assert_eq!(worker.call(b"public", 100).unwrap().as_bytes(), b"cilbup");
        if taken.load(Ordering::Relaxed) > 0 {
            break;
        }
    }
    // A start that fails after its worker began: the worker's admission is refused.
    // The worker began and reported, and its admission is refused for what Windows has not.
    let refused = Worker::start(Options::new(), &[Protection::NoControllingTerminal]);
    assert!(
        matches!(&refused, Err(WorkerError::Missing(missing))
            if missing.missing == [Protection::NoControllingTerminal]),
        "{refused:?}"
    );
    drop(stray);
    // The one observer took a pipe of this run's workers, and none of the three listeners.
    assert!(
        earlier.untouched(),
        "the observer opened this process's pipe from before it began"
    );
    assert!(
        others.iter().all(windows::Listener::untouched),
        "the observer opened another process's pipe"
    );
    assert!(
        taken.load(Ordering::Relaxed) > 0,
        "the test never took a pipe"
    );
}

/// Whether this process holds the server end of `pipe`: its own worker's.
#[cfg(windows)]
fn served_here(pipe: &std::fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    let mut server = 0;
    // SAFETY: the handle is the open pipe, and the call writes one number.
    let read = unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) } != 0;
    read && server == std::process::id()
}

/// The `unserved` role: the worker's variable is set, and the program is past `serve`.
fn unserved() {
    match Worker::start(Options::new(), &[]) {
        Err(WorkerError::Start(error)) => assert_eq!(error.kind(), std::io::ErrorKind::Other),
        other => panic!("{other:?}"),
    }
}

/// How many workers start at the same moment in the checks of starts together, and how many times
/// each of their threads starts one.
#[cfg(windows)]
const AT_ONCE: usize = 16;
#[cfg(windows)]
const ROUNDS: usize = 24;

/// Starts [`AT_ONCE`] workers at the same moment, [`ROUNDS`] times; each answers once and ends,
/// while the others of its round start. Returns what failed, with the error's words.
#[cfg(windows)]
fn many_at_once() -> Vec<String> {
    use std::sync::{Arc, Barrier};
    let together = Arc::new(Barrier::new(AT_ONCE));
    let threads: Vec<_> = (0..AT_ONCE)
        .map(|_| {
            let together = Arc::clone(&together);
            std::thread::spawn(move || {
                let mut failed = Vec::new();
                for _ in 0..ROUNDS {
                    together.wait();
                    // A panic counts as a failure of its round: the thread goes on to the next
                    // meeting, which the others would wait for without end.
                    let answer = std::panic::catch_unwind(|| {
                        Worker::start(Options::new(), &[])
                            .map_err(|error| error.to_string())
                            .and_then(|mut worker| {
                                worker
                                    .call(b"public", 100)
                                    .map_err(|error| format!("the call: {error}"))
                            })
                    })
                    .unwrap_or_else(|_| Err("a panic".to_owned()));
                    match answer {
                        Ok(answer) if answer.as_bytes() == b"cilbup" => {}
                        Ok(_) => failed.push("a wrong answer".to_owned()),
                        Err(error) => failed.push(error),
                    }
                }
                failed
            })
        })
        .collect();
    threads
        .into_iter()
        .flat_map(|thread| thread.join().unwrap())
        .collect()
}

/// A call past its deadline ends the worker; it does not wait for the late answer. Where the parent
/// has nothing to end the worker through, the check lets it go.
fn a_call_past_its_deadline_gives_up() {
    // A start past its deadline fails, at whatever step it was.
    match Worker::start_within(Options::new(), &[], Duration::ZERO) {
        Err(WorkerError::Start(error)) => {
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        }
        other => panic!("{other:?}"),
    }
    let mut worker = Worker::start_within(Options::new(), &[], COMING).unwrap();
    let answer = worker.call_within(b"abc", 10, COMING).unwrap();
    assert_eq!(answer.as_bytes(), b"cba");
    let slow = cancel::Slow::of(&mut worker);
    let within = Duration::from_millis(300);
    let (late, took) = unpaused(|_| worker.call_within(&slow.request(), 10, within));
    assert_eq!(late.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    // The deadline, and the bounded wait for the worker to end.
    assert!(took < Duration::from_millis(2900), "{took:?}");
    let after = worker.call(b"abc", 10).unwrap_err();
    assert_eq!(after.kind(), std::io::ErrorKind::BrokenPipe);
    slow.over();
}

/// What keeps a worker of [`lingering`] from ending once its channels close.
struct Held {
    /// The worker ends when this closes.
    #[cfg(unix)]
    gate: std::fs::File,
    /// Its process ID.
    #[cfg(unix)]
    id: String,
    /// Whether the parent has a stable handle to end it through.
    can_force: bool,
}

impl Held {
    /// Lets the worker end, and waits until it has where only that ends it.
    fn let_go(self) {
        #[cfg(unix)]
        drop(self.gate);
        #[cfg(unix)]
        gone(self.id.parse().unwrap());
    }
}

/// Waits until the worker `id`, which is ended or let go, has ended and is collected: no check
/// leaves one behind.
#[cfg(unix)]
fn gone(id: libc::id_t) {
    let start = std::time::Instant::now();
    while observed_child(id) != ChildState::Collected {
        assert!(start.elapsed() < COMING, "the worker is still there");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A worker that does not end by itself when its channels close.
fn lingering() -> (Worker, Held) {
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    #[cfg(unix)]
    let (gate, id) = exit_gate(&mut worker);
    #[cfg(not(unix))]
    assert_eq!(worker.call(b"linger", 10).unwrap().as_bytes(), b"lingers");
    let held = Held {
        #[cfg(target_os = "linux")]
        can_force: linux_pidfd(&id),
        #[cfg(not(target_os = "linux"))]
        can_force: cfg!(windows),
        #[cfg(unix)]
        gate,
        #[cfg(unix)]
        id,
    };
    (worker, held)
}

/// A failed exchange shuts the worker down, and that is its one shutdown: `end` gives the answer
/// it found again, `false` too, whether the worker has ended since or still runs, and then without
/// another wait, for which it is given a long grace.
fn the_end_after_a_failed_call_gives_its_answer_again() {
    const LONG: Duration = Duration::from_secs(12);
    comes_back(|| {
        for ended_since in [true, false] {
            let (mut worker, held) = lingering();
            assert!(too_long(&worker.call(b"huge", 10)));
            assert!(worker.given_up());
            worker.set_end_grace(LONG);
            let can_force = held.can_force;
            let still_held = if ended_since {
                held.let_go();
                None
            } else {
                Some(held)
            };
            let (ended, took) = unpaused(|_| worker.end());
            assert_eq!(ended, can_force, "ended since: {ended_since}");
            assert!(took < LONG / 2, "{took:?}");
            if let Some(held) = still_held {
                held.let_go();
            }
        }
    });
}

/// A lingering worker can be terminated through a stable process handle. On platforms
/// without one, the parent stops waiting and reports that the worker is still running. Either
/// way the end waits first for the grace: one under the least is raised to it, and a longer
/// one is waited whole. Windows' wait may end a clock tick early.
fn a_worker_that_lingers_is_killed() {
    comes_back(|| {
        let tick = Duration::from_millis(16);
        for (asked, waited) in [
            (Duration::from_millis(200), Worker::LEAST_END_GRACE),
            (Duration::from_millis(1500), Duration::from_millis(1500)),
        ] {
            let (mut worker, held) = lingering();
            worker.set_end_grace(asked);
            let ending = std::time::Instant::now();
            assert_eq!(worker.end(), held.can_force);
            let took = ending.elapsed();
            assert!(took + tick >= waited, "{asked:?}: {took:?}");
            #[cfg(unix)]
            assert_eq!(
                observed_child(held.id.parse().unwrap()),
                if held.can_force {
                    ChildState::Collected
                } else {
                    ChildState::Running
                }
            );
            held.let_go();
        }
    });
}

/// What the kernel says of a child of this process, by the number this process has for it: `/proc`,
/// where a system has it, may show those of another PID namespace.
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
enum ChildState {
    Running,
    Exited,
    Collected,
}

/// WNOWAIT leaves collection to the library's waiter. An exited child still waiting
/// to be collected returns success here. ECHILD marks the end of our parent relationship.
#[cfg(unix)]
fn observed_child(pid: libc::id_t) -> ChildState {
    loop {
        // SAFETY: zero represents a siginfo buffer without an event, including si_pid 0.
        let mut status: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: the PID belongs to the launched worker and the status buffer is writable.
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid,
                &raw mut status,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result == 0 {
            #[cfg(target_vendor = "apple")]
            let ended = status.si_pid;
            // SAFETY: the call wrote the number of a child that ended, or left the zero.
            #[cfg(not(target_vendor = "apple"))]
            let ended = unsafe { status.si_pid() };
            if ended == 0 {
                return ChildState::Running;
            }
            assert_eq!(ended as libc::id_t, pid);
            return ChildState::Exited;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            assert_eq!(error.raw_os_error(), Some(libc::ECHILD), "{error}");
            return ChildState::Collected;
        }
    }
}

#[cfg(unix)]
fn exit_gate(worker: &mut Worker) -> (std::fs::File, String) {
    use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};
    let path = unix::named_pipe("exit-gate");
    let bootstrap = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&path)
        .unwrap();
    let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let request = [b"wait for ".as_slice(), path.as_os_str().as_bytes()].concat();
    let reply = worker.call(&request, 16);
    std::fs::remove_file(&path).unwrap();
    drop(bootstrap);
    let id = String::from_utf8(reply.unwrap().as_bytes().to_vec()).unwrap();
    (writer, id)
}

/// Whether this process holds a pidfd of the worker `pid`, as it must wherever another launch, made
/// here apart from the crate's, gives one.
#[cfg(target_os = "linux")]
fn linux_pidfd(pid: &str) -> bool {
    let needle = format!("Pid:\t{pid}");
    let held = std::fs::read_dir("/proc/thread-self/fdinfo")
        .unwrap()
        .any(|entry| {
            std::fs::read_to_string(entry.unwrap().path())
                .is_ok_and(|info| info.lines().any(|line| line == needle))
        });
    let lacking = pidfd::no_pidfd();
    assert_eq!(
        held,
        lacking.is_none(),
        "a pidfd of the worker: {lacking:?}"
    );
    if let Some(why) = lacking {
        support::not_checked(&format!("a worker ended by force: {why}"));
    }
    held
}

#[cfg(unix)]
fn a_worker_starts_from_a_protected_stack() {
    use secret_protection_core::{StackProperties, run_on_protected_stack};
    // No code runs between `fork` and the start of the worker, so the stack it is started from,
    // which a forked child would find empty, does not matter.
    let run = run_on_protected_stack(256 << 10, StackProperties::default(), || {
        let mut worker = Worker::start(Options::new(), &required()).unwrap();
        worker.call(b"public", 100).unwrap().as_bytes().to_vec()
    })
    .unwrap();
    assert_eq!(run.value, b"cilbup");
}

#[path = "worker/cancel.rs"]
mod cancel;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
#[path = "worker/linux.rs"]
mod linux;

#[cfg(unix)]
#[path = "worker/unix.rs"]
mod unix;

#[cfg(windows)]
#[path = "worker/windows.rs"]
mod windows;
