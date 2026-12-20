//! A program that panics while a hidden reading and a private screen are up, for the isolation
//! tests: built in the release profile, which aborts on a panic, so that only the crate's panic
//! hook puts the terminal back and leaves the screen. As the argument, `stopped` stops the
//! terminal's output first and leaves a writer waiting on it, so that the hook can only give up
//! by its deadline; `reenter` has the screen on another thread, which the program's own hook lets
//! leave it and try a new one before the abort, and which writes how both went to the file the
//! variable `SECRET_PROTECTION_CORE_ABORT_REPORT` names.
#![allow(
    clippy::panic,
    clippy::unwrap_used,
    reason = "a test program that panics on purpose and fails at once otherwise"
)]

#[cfg(unix)]
#[allow(unsafe_code, reason = "tcflow is a foreign function")]
fn main() {
    use secret_protection_core::{CtrlC, HiddenInput, PrivateScreen};
    use std::sync::mpsc;
    let mode = std::env::args().nth(1).unwrap_or_default();
    if mode == "stopped" {
        // The message would wait on the stopped output as well, and the process with it.
        std::panic::set_hook(Box::new(|_| {}));
    }
    // The program's own hook goes first: the crate's, put ahead of it, runs it after its cleanup.
    let (go, gone) = mpsc::channel::<()>();
    let (done, finished) = mpsc::channel::<()>();
    if mode == "reenter" {
        let previous = std::sync::Mutex::new(Some((go, finished)));
        std::panic::set_hook(Box::new(move |_| {
            if let Some((go, finished)) = previous.lock().unwrap().take() {
                go.send(()).unwrap();
                let _ = finished.recv_timeout(std::time::Duration::from_secs(2));
            }
        }));
    }
    let _input = HiddenInput::open(CtrlC::Key).unwrap();
    if mode == "reenter" {
        let (entered, up) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            let screen = PrivateScreen::enter().unwrap();
            screen.write("owner words").unwrap();
            entered.send(()).unwrap();
            gone.recv().unwrap();
            // The guard's ordinary leave, once the crate's hook has run; then a new screen.
            let left = screen.leave().is_ok();
            let entered = PrivateScreen::enter().map(|again| again.write("late screen words"));
            let report = format!("left {left}, entered {}", entered.is_ok());
            if let Some(path) = std::env::var_os("SECRET_PROTECTION_CORE_ABORT_REPORT") {
                std::io::Write::write_all(
                    &mut std::fs::File::create_new(path).unwrap(),
                    report.as_bytes(),
                )
                .unwrap();
            }
            done.send(()).unwrap();
        });
        up.recv().unwrap();
        panic!("on purpose");
    }
    let screen = std::sync::Arc::new(PrivateScreen::enter().unwrap());
    screen.write("abort words").unwrap();
    if mode == "stopped" {
        // SAFETY: tcflow takes integers.
        assert_eq!(unsafe { libc::tcflow(2, libc::TCOOFF) }, 0);
        let waiting = std::sync::Arc::clone(&screen);
        let writer = std::thread::spawn(move || waiting.write(&"waiting words ".repeat(2000)));
        std::thread::sleep(std::time::Duration::from_millis(200));
        // Still waiting for room; a write that ended ends the program without the abort.
        if writer.is_finished() {
            std::process::exit(3);
        }
    }
    panic!("on purpose");
}

#[cfg(not(unix))]
fn main() {}
