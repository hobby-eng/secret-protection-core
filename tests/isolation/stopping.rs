//! The stop signals in a process of their own: recorded, handed to the thread of
//! `on_stop_signal`, Ctrl+Z as a request or as Ctrl+C, and passed on to a command.
#![allow(unsafe_code, reason = "raise, signal and prctl are foreign functions")]

use std::process::Command;
use std::sync::Mutex;
use std::sync::mpsc;
use std::time::Duration;

use secret_protection_core::{
    StopHandling, StopSignal, Suspend, forget_cancel, on_stop_signal, own_program, record_cancel,
    repeated_stop_signal, run_passing_stop_signals, stop_signal, suspend_requested,
};

use crate::support::code_of_child;

fn raise(signal: libc::c_int) {
    // SAFETY: raise takes a signal number; the handlers installed take it.
    assert_eq!(unsafe { libc::raise(signal) }, 0);
}

fn stop_signals_role() {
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
    // A second Ctrl+C repeats the first, and both are forgotten together.
    raise(libc::SIGINT);
    assert_eq!(repeated_stop_signal(), None);
    raise(libc::SIGINT);
    assert_eq!(repeated_stop_signal(), Some(StopSignal::Interrupt));
    assert_eq!(
        (next(), next()),
        (StopSignal::Interrupt, StopSignal::Interrupt)
    );
    forget_cancel();
    assert_eq!((stop_signal(), repeated_stop_signal()), (None, None));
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
    a_child_of_fork_wakes_nothing_of_its_parent(&received);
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
    assert!(!end.signal_refused());
    #[cfg(any(target_os = "linux", target_os = "android"))]
    a_refused_signal_is_told_for_its_command_alone();
}

/// The role of these tests named `role`.
pub(crate) fn role(role: &str) {
    match role {
        "stop-signals" => stop_signals_role(),
        "stop-waiter" => stop_waiter_role(),
        _ => stop_blocked_role(),
    }
}

/// SIGTERM, still recorded, goes to each command at its start, and the end of a command waits for
/// the relay to try what was marked for it. Where a filter of the starting thread, which the
/// thread passing them on takes too, refuses every way to send it, the command runs to its end and
/// says the signal was refused; the next command, without the filter, does not.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn a_refused_signal_is_told_for_its_command_alone() {
    let refused = std::thread::spawn(|| {
        refuse_sending_signals();
        run_passing_stop_signals(&mut Command::new("true")).unwrap()
    })
    .join()
    .unwrap();
    assert!(refused.signal_refused(), "{refused:?}");
    assert_eq!(refused.code(), 0, "{refused:?}");
    let next = run_passing_stop_signals(&mut Command::new("true")).unwrap();
    assert!(!next.signal_refused(), "{next:?}");
}

/// Refuses pidfd_send_signal and kill with EPERM on this thread and the threads it starts.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn refuse_sending_signals() {
    let step = |code, jf, k| libc::sock_filter { code, jt: 0, jf, k };
    let refuse = libc::SECCOMP_RET_ERRNO | libc::EPERM.cast_unsigned();
    // Load the call's number; refuse the two, allow the rest.
    let program = [
        step(0x20, 0, 0),
        step(0x15, 1, u32::try_from(libc::SYS_pidfd_send_signal).unwrap()),
        step(0x06, 0, refuse),
        step(0x15, 1, u32::try_from(libc::SYS_kill).unwrap()),
        step(0x06, 0, refuse),
        step(0x06, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let filter = libc::sock_fprog {
        len: u16::try_from(program.len()).unwrap(),
        filter: program.as_ptr().cast_mut(),
    };
    let none: libc::c_ulong = 0;
    // SAFETY: prctl takes words and the program, which lives for the call; without TSYNC the
    // filter binds this thread alone.
    unsafe {
        assert_eq!(
            libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                none,
                none,
                none
            ),
            0
        );
        assert_eq!(
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                &raw const filter
            ),
            0
        );
    }
}

/// A child of `fork` inherits the handlers and what they wake: its signal is its own, recorded
/// there and not in its parent, whose work does not run for it; the parent's own signal still
/// wakes it.
fn a_child_of_fork_wakes_nothing_of_its_parent(received: &mpsc::Receiver<StopSignal>) {
    assert_eq!(repeated_stop_signal(), None);
    // SAFETY: the child calls only raise, a look at what is recorded, an atomic, and `_exit`,
    // which a child of `fork` may.
    let child = unsafe { libc::fork() };
    if child == 0 {
        // SAFETY: raise takes a signal number; the handlers inherited take it before it returns.
        let sent = unsafe { libc::raise(libc::SIGHUP) } == 0;
        let code = match repeated_stop_signal() {
            _ if !sent => 2,
            Some(StopSignal::Hangup) => 0,
            _ => 3,
        };
        // SAFETY: `_exit` ends the child at once.
        unsafe { libc::_exit(code) };
    }
    assert_eq!(
        code_of_child(child),
        0,
        "2: the child sent no signal; 3: its handler recorded none"
    );
    assert_eq!(
        received.recv_timeout(Duration::from_millis(500)),
        Err(mpsc::RecvTimeoutError::Timeout)
    );
    assert_eq!(repeated_stop_signal(), None, "the child's signal came here");
    raise(libc::SIGHUP);
    assert_eq!(
        received.recv_timeout(Duration::from_secs(5)),
        Ok(StopSignal::Hangup)
    );
}

/// The signals blocked as a launcher may leave them: an install leaves the mask as it is and
/// says so to nobody, and one asked to unblock them lets a signal that waited through at once.
fn stop_blocked_role() {
    let handled = [
        libc::SIGINT,
        libc::SIGQUIT,
        libc::SIGTERM,
        libc::SIGHUP,
        libc::SIGTSTP,
        libc::SIGABRT,
    ];
    // SAFETY: an all-zero set is valid; sigemptyset and sigaddset fill it, and pthread_sigmask
    // reads it, all living for the calls.
    unsafe {
        let mut blocked: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut blocked);
        for signal in handled.into_iter().chain([libc::SIGUSR1]) {
            libc::sigaddset(&raw mut blocked, signal);
        }
        assert_eq!(
            libc::pthread_sigmask(libc::SIG_BLOCK, &raw const blocked, std::ptr::null_mut()),
            0
        );
    }
    let blocked = |signal| {
        // SAFETY: as above, the mask in force written into the set and nothing changed.
        unsafe {
            let mut mask: libc::sigset_t = std::mem::zeroed();
            assert_eq!(
                libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &raw mut mask),
                0
            );
            libc::sigismember(&raw const mask, signal) == 1
        }
    };
    raise(libc::SIGTERM);
    StopHandling::new().install().unwrap();
    assert!(handled.into_iter().all(blocked));
    assert_eq!(stop_signal(), None);
    // Ctrl+Z left alone stays blocked too.
    StopHandling::new()
        .suspend(Suspend::Unhandled)
        .unblock_signals()
        .install()
        .unwrap();
    assert_eq!(stop_signal(), Some(StopSignal::Terminate));
    assert_eq!(
        handled.map(blocked),
        [false, false, false, false, true, false]
    );
    StopHandling::new().unblock_signals().install().unwrap();
    assert!(!handled.into_iter().any(blocked));
    // What is not handled here is the program's own.
    assert!(blocked(libc::SIGUSR1));
}

/// Waits for a signal that ends it.
fn stop_waiter_role() {
    std::thread::sleep(Duration::from_secs(30));
    std::process::exit(1);
}
