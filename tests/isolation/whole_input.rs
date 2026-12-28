//! Standard input read whole through `StandardInput`: a pipe whose reading a stop signal ends and
//! that goes on after, a file and an input that is empty. A Windows console's is in `console`.

use std::io::{ErrorKind, Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use secret_protection_core::{
    ChannelKind, Isolation, Secret, StandardInput, forget_cancel, open_channels, record_cancel,
    stop_signal,
};

use crate::support::Started;

/// The roles of this file.
pub(crate) const ROLES: [&str; 5] = [PIPE, FILE, EMPTY, BYTE_AFTER_A_STOP, END_AFTER_A_STOP];
const PIPE: &str = "whole-input-pipe";
const FILE: &str = "whole-input-file";
const EMPTY: &str = "whole-input-empty";
/// A stop recorded, then a byte or the end of the input.
const BYTE_AFTER_A_STOP: &str = "whole-input-stop-byte";
const END_AFTER_A_STOP: &str = "whole-input-stop-end";

/// The signals that [`PIPE`] sends its own threads.
#[cfg(unix)]
const SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGUSR1, libc::SIGTSTP];

/// What the file holds: longer than the first buffer of [`Secret::read_from`].
fn found() -> Vec<u8> {
    (0..=250_u8).cycle().take(40 << 10).collect()
}

/// Starts `role` on `input`, to be waited for step by step.
fn start(role: &'static str, input: Stdio) -> Started {
    Started::new(role, &mut command(role, input))
}

fn command(role: &str, input: Stdio) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.env(crate::ROLE, role).stdin(input);
    command
}

/// Starts [`PIPE`] and writes to it, the last of it only once the role has gone through its waits;
/// on Unix a second time where a launcher left the signals it needs blocked.
pub(crate) fn a_stop_ends_a_reading_which_goes_on_after() {
    let ends_well = |mut role: Started| {
        let mut input = role.input();
        input.write_all(b"first").unwrap();
        if role.reaches("each wait ended by a stop") {
            input.write_all(b"last bytes").unwrap();
        }
        drop(input);
        role.ends("the rest of the input read");
    };
    ends_well(start(PIPE, Stdio::piped()));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let mut blocked = command(PIPE, Stdio::piped());
        // SAFETY: between fork and exec the child only changes its signal mask, which may be done
        // there, by a set on its own stack.
        unsafe {
            blocked.pre_exec(|| {
                crate::support::set_mask(libc::SIG_BLOCK, &SIGNALS);
                Ok(())
            });
        }
        ends_well(Started::new(PIPE, &mut blocked));
    }
}

/// Starts [`BYTE_AFTER_A_STOP`] and [`END_AFTER_A_STOP`] and sends each its input only once it says
/// that the stop is recorded. Whether the reading waited by then no program sees from outside: that
/// a stop during the wait ends it is checked in the library's `os::unix::input` and
/// `os::windows::input`.
pub(crate) fn a_stop_comes_before_input_that_came_after_it() {
    for (role, sent) in [(BYTE_AFTER_A_STOP, &b"x"[..]), (END_AFTER_A_STOP, b"")] {
        for _ in 0..3 {
            let mut role = start(role, Stdio::piped());
            let mut input = role.input();
            if role.reaches("the stop recorded") {
                input.write_all(sent).unwrap();
            }
            drop(input);
            role.ends("the stop told and the input read after it");
        }
    }
}

/// A file removed when dropped, also where a check fails in between.
struct Removed(std::path::PathBuf);

impl Drop for Removed {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Starts [`FILE`] and [`EMPTY`].
pub(crate) fn a_file_and_an_empty_input_are_read_to_their_end() {
    let path = std::env::temp_dir().join(format!("spc-whole-input-{}", std::process::id()));
    let file = Removed(path);
    std::fs::write(&file.0, found()).unwrap();
    let input = std::fs::File::open(&file.0).unwrap();
    start(FILE, input.into()).ends("the file read whole");
    start(EMPTY, Stdio::null()).ends("the empty input read");
}

pub(crate) fn role(role: &str) {
    match role {
        PIPE => pipe(),
        BYTE_AFTER_A_STOP | END_AFTER_A_STOP => {
            let mut input = StandardInput::open().unwrap();
            let start = std::sync::Barrier::new(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    start.wait();
                    // Time for the reading to come to its wait; one that begins later ends all the
                    // same.
                    std::thread::sleep(Duration::from_millis(12));
                    record_cancel();
                    std::io::stdout().write_all(b".").unwrap();
                    std::io::stdout().flush().unwrap();
                });
                start.wait();
                stopped(&mut input);
            });
            // What came after the stop is there for the next readings.
            let mut rest = Vec::new();
            input.read_to_end(&mut rest).unwrap();
            let expected: &[u8] = if role == BYTE_AFTER_A_STOP { b"x" } else { b"" };
            assert_eq!(rest, expected);
        }
        FILE | EMPTY => {
            let expected = if role == FILE { found() } else { Vec::new() };
            let input = StandardInput::open().unwrap();
            let _isolation = Isolation::enter();
            let read = Secret::read_from(input, 1 << 20, &[]).unwrap();
            assert!(read.as_bytes() == expected, "{} bytes", expected.len());
        }
        _ => panic!("unknown role {role}"),
    }
}

/// The error a reading ends with once a stop is recorded, which no reader repeats.
fn stopped(input: &mut StandardInput) {
    let start = Instant::now();
    let error = input.read(&mut [0; 64]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Other, "{error}");
    assert!(stop_signal().is_some());
    assert!(start.elapsed() < Duration::from_secs(20));
    forget_cancel();
}

fn pipe() {
    let mut input = StandardInput::open().unwrap();
    let number = input.channel().unwrap();
    let open = open_channels().unwrap();
    let listed = (open.channels.iter()).find(|channel| channel.descriptor == number);
    assert_eq!(listed.unwrap().kind, ChannelKind::Pipe, "{open:?}");
    // Recorded before the reading: nothing is taken of what waits. A read that asks for nothing
    // does not look for it.
    record_cancel();
    assert_eq!(input.read(&mut []).unwrap(), 0);
    stopped(&mut input);
    let mut byte = [0; 1];
    assert_eq!(input.read(&mut byte).unwrap(), 1);
    assert_eq!(&byte, b"f");
    assert_eq!(input.read(&mut []).unwrap(), 0);
    let mut rest = [0; 64];
    input.read_exact(&mut rest[..4]).unwrap();
    assert_eq!(&rest[..4], b"irst");
    // Recorded on another thread, with time for the reading to come to its wait before; one that
    // begins later ends all the same.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            record_cancel();
        });
        stopped(&mut input);
    });
    #[cfg(unix)]
    {
        // In a session of its own, whose processes no shell continues, the system leaves out the
        // stop that Ctrl+Z asks for.
        // SAFETY: setsid takes nothing; this process leads no group.
        assert_ne!(unsafe { libc::setsid() }, -1);
        interrupted(&mut input);
        asked_to_stop(&mut input);
        without_a_wait(&mut input);
    }
    // After isolation the copy is still there to be read.
    let _isolation = Isolation::enter();
    std::io::stdout().write_all(b".").unwrap();
    std::io::stdout().flush().unwrap();
    let last = Secret::read_from(&mut input, 64, &[]).unwrap();
    assert_eq!(last.as_bytes(), b"last bytes");
    assert_eq!(input.read(&mut rest).unwrap(), 0);
}

/// A SIGINT ends the wait of a thread that its handler does not run on; a signal that a handler of
/// the program's own takes does not, neither on that thread nor on the waiting one, whose wait it
/// cuts short.
#[cfg(unix)]
fn interrupted(input: &mut StandardInput) {
    use secret_protection_core::StopHandling;
    extern "C" fn own(_: libc::c_int) {}
    let own = own as extern "C" fn(libc::c_int);
    // SAFETY: signal takes a number and a handler that does nothing.
    let before = unsafe { libc::signal(libc::SIGUSR1, own as libc::sighandler_t) };
    assert_ne!(before, libc::SIG_ERR);
    StopHandling::new().install().unwrap();
    let (say, reader) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let reading = scope.spawn(move || {
            // SAFETY: pthread_self takes nothing.
            say.send(unsafe { libc::pthread_self() }).unwrap();
            stopped(input);
        });
        let reader = reader.recv().unwrap();
        // SAFETY: pthread_self takes nothing.
        let this = unsafe { libc::pthread_self() };
        for (thread, signal) in [
            (reader, libc::SIGUSR1),
            (this, libc::SIGUSR1),
            (this, libc::SIGINT),
        ] {
            std::thread::sleep(Duration::from_millis(200));
            assert!(!reading.is_finished(), "ended before signal {signal}");
            // SAFETY: sends a signal that is handled to this thread, or to the reading one, which
            // is not joined yet.
            assert_eq!(unsafe { libc::pthread_kill(thread, signal) }, 0);
        }
        reading.join().unwrap();
    });
}

/// Ctrl+Z, which asks the program to stop, ends the reading too, with no stop signal recorded.
#[cfg(unix)]
fn asked_to_stop(input: &mut StandardInput) {
    // SAFETY: sends this thread a signal that is handled.
    assert_eq!(unsafe { libc::raise(libc::SIGTSTP) }, 0);
    assert!(secret_protection_core::suspend_requested());
    let error = input.read(&mut [0; 64]).unwrap_err();
    assert_eq!((error.kind(), stop_signal()), (ErrorKind::Other, None));
    secret_protection_core::suspend_now();
    assert!(!secret_protection_core::suspend_requested());
}

/// An input set not to wait says that nothing is there, as the system does.
#[cfg(unix)]
fn without_a_wait(input: &mut StandardInput) {
    let set = |on: bool| {
        // SAFETY: fcntl reads and sets the flags of standard input, and touches no memory.
        unsafe {
            let flags = libc::fcntl(0, libc::F_GETFL);
            assert_ne!(flags, -1, "{}", std::io::Error::last_os_error());
            let flags = if on {
                flags | libc::O_NONBLOCK
            } else {
                flags & !libc::O_NONBLOCK
            };
            assert_eq!(libc::fcntl(0, libc::F_SETFL, flags), 0);
        }
    };
    set(true);
    let nothing = input.read(&mut [0; 64]).map_err(|error| error.kind());
    set(false);
    assert_eq!(nothing, Err(ErrorKind::WouldBlock));
}
