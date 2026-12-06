//! The stop signals in a process of their own: recorded, handed to the thread of
//! `on_stop_signal`, Ctrl+Z as a request or as Ctrl+C, and passed on to a command.
#![allow(unsafe_code, reason = "raise and signal are foreign functions")]

use std::process::Command;
use std::sync::Mutex;
use std::sync::mpsc;
use std::time::Duration;

use secret_protection_core::{
    StopHandling, StopSignal, Suspend, forget_cancel, on_stop_signal, own_program, record_cancel,
    run_passing_stop_signals, stop_signal, suspend_requested,
};

fn raise(signal: libc::c_int) {
    // SAFETY: raise takes a signal number; the handlers installed take it.
    assert_eq!(unsafe { libc::raise(signal) }, 0);
}

pub(crate) fn stop_signals_role() {
    StopHandling::new().install().unwrap();
    let (sender, received) = mpsc::channel();
    let sender = Mutex::new(sender);
    on_stop_signal(move |signal| {
        let _ = sender.lock().unwrap().send(signal);
    })
    .unwrap();
    let next = || received.recv_timeout(Duration::from_secs(5)).unwrap();
    // Ctrl+Z as a request: the program is asked, nothing is recorded.
    raise(libc::SIGTSTP);
    assert!(suspend_requested());
    assert_eq!(stop_signal(), None);
    // Ctrl+Z as Ctrl+C: recorded as an interrupt, which a cancel forgets.
    StopHandling::new()
        .suspend(Suspend::AsInterrupt)
        .install()
        .unwrap();
    raise(libc::SIGTSTP);
    assert_eq!(stop_signal(), Some(StopSignal::Interrupt));
    assert_eq!(next(), StopSignal::Interrupt);
    forget_cancel();
    assert_eq!(stop_signal(), None);
    // An install that leaves Ctrl+Z alone keeps what the last one set for it.
    StopHandling::new()
        .suspend(Suspend::Unhandled)
        .install()
        .unwrap();
    raise(libc::SIGTSTP);
    assert_eq!(stop_signal(), Some(StopSignal::Interrupt));
    assert_eq!(next(), StopSignal::Interrupt);
    forget_cancel();
    // SIGTERM after a cancel: the cancel is the first, and once it is forgotten SIGTERM stays.
    record_cancel();
    raise(libc::SIGTERM);
    assert_eq!(stop_signal(), Some(StopSignal::Interrupt));
    assert_eq!(next(), StopSignal::Terminate);
    forget_cancel();
    assert_eq!(stop_signal(), Some(StopSignal::Terminate));
    // A cancel after SIGTERM: forgotten, it leaves SIGTERM.
    record_cancel();
    forget_cancel();
    assert_eq!(stop_signal(), Some(StopSignal::Terminate));
    // A program whose children the system reaps by itself is refused a command: the number of
    // one could pass to another process while the signals still went to it.
    // SAFETY: signal takes a number and a disposition, put back below.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
    let refused = run_passing_stop_signals(&mut Command::new("true")).map(|_| ());
    // SAFETY: as above.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
    assert_eq!(
        refused.map_err(|error| error.kind()),
        Err(std::io::ErrorKind::Unsupported)
    );
    // A command started after it gets it at once, and ends by it.
    let mut command = Command::new(own_program().unwrap());
    command.env(crate::ROLE, "stop-waiter");
    let end = run_passing_stop_signals(&mut command).unwrap();
    assert_eq!(end.signal(), Some(libc::SIGTERM), "{end:?}");
    assert_eq!((end.code(), end.killed()), (143, true));
    assert_eq!(end.stop_signal(), Some(StopSignal::Terminate));
}

/// Waits for a signal that ends it.
pub(crate) fn stop_waiter_role() {
    std::thread::sleep(Duration::from_secs(30));
    std::process::exit(1);
}
