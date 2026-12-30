//! A program that panics while a hidden reading and a private screen are up, for the isolation
//! tests: built in the release profile, which aborts on a panic, so that only the crate's panic
//! hook puts the terminal back and leaves the screen. As the argument, `stopped`, on Linux, stops
//! the terminal's output first and leaves a writer waiting on it, so that the hook can only give up
//! by its deadline; `reenter` has the screen on another thread, which the program's own hook lets
//! leave it and try a new one before the abort.
//!
//! The file that the variable `SECRET_PROTECTION_CORE_ABORT_REPORT` names tells the test what the
//! end alone does not: `ready` once all of that stands, right before the panic on purpose, and how
//! the thread of `reenter` fared after it. What could not be set up is told there instead, and
//! ends the program with 3, not by an abort; a panic before `ready` leaves no word at all.
#![allow(
    clippy::panic,
    clippy::unwrap_used,
    reason = "a test program that panics on purpose and fails at once otherwise"
)]

#[cfg(unix)]
use secret_protection_core::{CtrlC, HiddenInput, PrivateScreen};
#[cfg(unix)]
use std::io::{self, Write};
#[cfg(unix)]
use std::sync::{Arc, Mutex, mpsc};

/// How long to wait for what has to come: under the check's own limit, one minute, even twice, so
/// that this program says first what did not come.
#[cfg(unix)]
const COMING: std::time::Duration = std::time::Duration::from_secs(25);

/// What is up at the panic.
#[cfg(unix)]
type Up = (HiddenInput, Option<Arc<PrivateScreen>>);

#[cfg(unix)]
fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let set_up = if mode == "reenter" {
        screen_elsewhere()
    } else {
        screen_here(mode == "stopped")
    };
    let _up = set_up.unwrap_or_else(|failed| {
        report(&format!("not set up: {failed}")).unwrap();
        std::process::exit(3)
    });
    report("ready").unwrap();
    panic!("on purpose");
}

/// Adds a line to the report, where the variable names one.
#[cfg(unix)]
fn report(line: &str) -> io::Result<()> {
    let Some(path) = std::env::var_os("SECRET_PROTECTION_CORE_ABORT_REPORT") else {
        return Ok(());
    };
    let mut file = std::fs::File::options()
        .append(true)
        .create(true)
        .open(path)?;
    file.write_all(format!("{line}\n").as_bytes())
}

/// The screen on another thread. The program's own hook goes first: the crate's, put ahead of it,
/// runs it after its cleanup, and it waits until that thread has left the screen and tried a new
/// one.
#[cfg(unix)]
fn screen_elsewhere() -> io::Result<Up> {
    let (go, gone) = mpsc::channel::<()>();
    let (done, finished) = mpsc::channel::<()>();
    let previous = Mutex::new(Some((go, finished)));
    std::panic::set_hook(Box::new(move |_| {
        if let Some((go, finished)) = previous.lock().unwrap().take() {
            go.send(()).unwrap();
            let _ = finished.recv_timeout(COMING);
        }
    }));
    let input = HiddenInput::open(CtrlC::Key)?;
    let (entered, up) = mpsc::channel::<io::Result<()>>();
    std::thread::Builder::new().spawn(move || {
        let shown = PrivateScreen::enter().and_then(|screen| {
            screen.write("owner words")?;
            Ok(screen)
        });
        let screen = match shown {
            Ok(screen) => screen,
            Err(refused) => return entered.send(Err(refused)).unwrap(),
        };
        entered.send(Ok(())).unwrap();
        gone.recv().unwrap();
        // The guard's ordinary leave, once the crate's hook has run; then a new screen.
        let left = screen.leave().is_ok();
        let entered = PrivateScreen::enter().map(|again| again.write("late screen words"));
        let answer = entered.map_or_else(|refused| refused.to_string(), |_| "entered".into());
        report(&format!("left {left}, then: {answer}")).unwrap();
        done.send(()).unwrap();
    })?;
    up.recv().map_err(io::Error::other)??;
    Ok((input, None))
}

/// The screen on this thread, and where the output is to be `stopped`, a writer that waits on it.
#[cfg(unix)]
#[allow(unsafe_code, reason = "tcflow is a foreign function")]
fn screen_here(stopped: bool) -> io::Result<Up> {
    if stopped {
        // The message would wait on the stopped output as well, and the process with it.
        std::panic::set_hook(Box::new(|_| {}));
    }
    let input = HiddenInput::open(CtrlC::Key)?;
    let screen = Arc::new(PrivateScreen::enter()?);
    screen.write("abort words")?;
    #[cfg(target_os = "linux")]
    if stopped {
        // The screen's own thread waits until a write is asked of it. Asked with the output
        // stopped, it waits in another place, for room at the terminal.
        let at_rest = screen_waits(|_| true)?;
        // SAFETY: tcflow takes integers.
        if unsafe { libc::tcflow(2, libc::TCOOFF) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let waiting = Arc::clone(&screen);
        std::thread::Builder::new()
            .spawn(move || waiting.write(&"waiting words ".repeat(2000)))
            .and_then(|_| screen_waits(|place| place != at_rest))
            .inspect_err(|_| {
                // The screen is left on the way out, which the stopped output would hold up.
                // SAFETY: as above.
                unsafe { libc::tcflow(2, libc::TCOON) };
            })?;
    }
    Ok((input, Some(screen)))
}

/// Where in the kernel the screen's own thread waits, once that is a place `sought`; `TimedOut`
/// where it never does.
#[cfg(target_os = "linux")]
fn screen_waits(sought: impl Fn(&str) -> bool) -> io::Result<String> {
    use std::time::{Duration, Instant};
    let late = Instant::now() + COMING;
    while Instant::now() < late {
        for thread in std::fs::read_dir("/proc/self/task")? {
            let thread = thread?.path();
            let read = |file: &str| match std::fs::read_to_string(thread.join(file)) {
                // A thread that has just ended has neither file.
                Err(ended)
                    if ended.kind() == io::ErrorKind::NotFound
                        || ended.raw_os_error() == Some(libc::ESRCH) =>
                {
                    Ok(String::new())
                }
                text => text,
            };
            let place = read("wchan")?;
            if read("comm")?.trim() == "private-screen"
                && !["", "0"].contains(&place.as_str())
                && sought(&place)
            {
                return Ok(place);
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let waited = "the screen's thread came to no such wait";
    Err(io::Error::new(io::ErrorKind::TimedOut, waited))
}

#[cfg(not(unix))]
fn main() {}
