//! A reading beneath a shell, each in a session of its own on a pseudo-terminal: what it does with
//! the keys and the settings while the shell is in front, and once nobody is there to bring it back.

use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Duration;

use super::super::terminal::HiddenTerminal;
use super::super::terminal::tests::{Read, at_each_read};
use super::super::test_support::pty::{as_set, set, settings};
use super::super::test_support::{alone, is_alone, pseudo_terminal};
use super::*;
use crate::input::CtrlC;

/// Runs `program` in a process of a group of its own, beneath this one, which stands for the shell:
/// it leads a session on a new terminal. The program holds the one descriptor of the controller.
/// For a test in a process of its own, as it forks.
fn beneath_a_shell(program: impl FnOnce(OwnedFd, OwnedFd) + std::panic::UnwindSafe) {
    let (controller, terminal) = pseudo_terminal();
    lead_a_session_on(&terminal);
    // SAFETY: the child ends with `_exit`, and no other thread of this process holds a lock, as it
    // runs one test alone.
    let child = unsafe { libc::fork() };
    if child == 0 {
        let done = std::panic::catch_unwind(move || {
            // SAFETY: these take and give numbers alone; the signal is ignored in this process
            // alone, so that a change from behind goes through.
            unsafe {
                libc::signal(libc::SIGTTOU, libc::SIG_IGN);
                assert_eq!(libc::setpgid(0, 0), 0);
            }
            program(controller, terminal);
        });
        // SAFETY: ends the child at once with the answer.
        unsafe { libc::_exit(i32::from(done.is_err())) };
    }
    assert!(child > 0, "fork: {}", io::Error::last_os_error());
    drop((controller, terminal));
    let mut status = 0;
    // SAFETY: waits for the child just made, writing its status.
    assert_eq!(unsafe { libc::waitpid(child, &raw mut status, 0) }, child);
    assert_eq!(status, 0, "the program failed");
}

/// Has this process, which leads none, lead a session whose terminal is `terminal`. The hang-up at
/// the end, which reaches it and the program in front, ends nothing.
fn lead_a_session_on(terminal: &OwnedFd) {
    // libc declares TIOCSCTTY narrower than ioctl takes it on Apple systems.
    #[cfg(target_vendor = "apple")]
    let take = libc::c_ulong::from(libc::TIOCSCTTY);
    #[cfg(not(target_vendor = "apple"))]
    let take = libc::TIOCSCTTY;
    // SAFETY: setsid takes nothing, signal and ioctl a descriptor and numbers.
    let leads = unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::setsid() > 0 && libc::ioctl(terminal.as_raw_fd(), take, 0) == 0
    };
    assert!(leads, "{}", io::Error::last_os_error());
}

/// Brings `group` to the front on `terminal`.
fn bring(terminal: RawFd, group: libc::pid_t) {
    // SAFETY: takes a descriptor and a number.
    let brought = unsafe { libc::tcsetpgrp(terminal, group) };
    assert_eq!(brought, 0, "{}", io::Error::last_os_error());
}

/// The numbers of the shell's group and of the program's, in the program.
fn shell_and_program() -> (libc::pid_t, libc::pid_t) {
    // SAFETY: these give numbers alone.
    unsafe { (libc::getppid(), libc::getpgrp()) }
}

fn type_keys(controller: &OwnedFd, keys: &[u8]) {
    use std::io::Write;
    let mut controller = std::fs::File::from(controller.try_clone().unwrap());
    controller.write_all(keys).unwrap();
}

fn hidden(terminal: &OwnedFd) -> HiddenTerminal {
    HiddenTerminal::on(terminal.as_raw_fd(), None, CtrlC::Key).unwrap()
}

#[test]
fn a_read_refused_as_the_front_goes_is_made_again_in_a_process_of_its_own() {
    alone(
        module_path!(),
        "a_read_refused_as_the_front_goes_is_made_again",
    );
}

/// Another program can come to the front between the look and the read, which is then refused, and
/// this one be back before that is asked why: the reading goes on. A terminal that is gone refuses
/// the program in front too, and that is told.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_read_refused_as_the_front_goes_is_made_again() {
    if !is_alone() {
        return;
    }
    beneath_a_shell(|controller, terminal| {
        let number = terminal.as_raw_fd();
        let (shell, own) = shell_and_program();
        bring(number, own);
        let mut hidden = hidden(&terminal);
        let away = std::cell::Cell::new(false);
        at_each_read(move |moment| match moment {
            Read::Next if !away.replace(true) => bring(number, shell),
            Read::Next => away.set(false),
            Read::Refused => bring(number, own),
            Read::Over => {}
        });
        for key in ['a', 'b'] {
            type_keys(&controller, key.encode_utf8(&mut [0]).as_bytes());
            assert_eq!(hidden.next_char(false).unwrap(), Some(key));
        }
        at_each_read(|_| {});
        drop(controller);
        let ended = hidden.next_char(false);
        let ended = ended.map_err(|error| error.raw_os_error());
        assert!(
            matches!(ended, Ok(None) | Err(Some(libc::EIO))),
            "{ended:?}"
        );
    });
}

#[test]
fn a_program_behind_another_reads_nothing_in_a_process_of_its_own() {
    alone(module_path!(), "a_program_behind_another_reads_nothing");
}

/// While the shell is in front the reading tries no read. One could go through once the shell has
/// set its own settings and brought the program back, and would wait there for a whole line, shown
/// as it is typed. It tries none with the settings of the shell and none with its own.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_program_behind_another_reads_nothing() {
    if !is_alone() {
        return;
    }
    beneath_a_shell(|controller, terminal| {
        let number = terminal.as_raw_fd();
        let (shell, own) = shell_and_program();
        bring(number, own);
        let shells = settings(number);
        let mut hidden = hidden(&terminal);
        at_each_read(move |moment| {
            let reads = moment != Read::Over;
            assert!(
                !reads || place(number) == Place::Front,
                "a read from behind"
            );
        });
        for (key, shown) in [('a', true), ('b', false)] {
            if shown {
                set(number, &shells);
            }
            bring(number, shell);
            type_keys(&controller, b"shells\n");
            let before = worked();
            let looked = hidden.key_within(Duration::from_millis(150)).unwrap();
            assert!(!looked, "a key of the shell's");
            // It sleeps meanwhile, though a key waits all the time.
            let took = worked() - before;
            assert!(took < Duration::from_millis(50), "{took:?}");
            let keys = controller.try_clone().unwrap();
            let shell_types_fg = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(150));
                // SAFETY: takes a descriptor and a number: the shell takes its line.
                assert_eq!(unsafe { libc::tcflush(number, libc::TCIFLUSH) }, 0);
                bring(number, own);
                // Hidden again by then: what is typed before is dropped.
                std::thread::sleep(Duration::from_millis(300));
                type_keys(&keys, key.encode_utf8(&mut [0]).as_bytes());
            });
            assert_eq!(hidden.next_char(false).unwrap(), Some(key), "{shown}");
            shell_types_fg.join().unwrap();
        }
        // In front too, a key typed while the terminal shows it is none of the reading's.
        let keys = controller.try_clone().unwrap();
        let shows = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            set(number, &shells);
            type_keys(&keys, b"shown\n");
        });
        assert!(!hidden.key_within(Duration::from_millis(300)).unwrap());
        shows.join().unwrap();
        hidden.restore().unwrap();
        assert_eq!(as_set(&settings(number)), as_set(&shells));
    });
}

/// How long this thread has run on a processor.
fn worked() -> Duration {
    // SAFETY: a zeroed timespec is valid; the call writes it, which lives for it.
    let time = unsafe {
        let mut time: libc::timespec = std::mem::zeroed();
        assert_eq!(
            libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut time),
            0
        );
        time
    };
    Duration::new(
        time.tv_sec.try_into().unwrap(),
        time.tv_nsec.try_into().unwrap(),
    )
}

#[test]
fn a_program_is_behind_until_its_shell_is_gone_in_a_process_of_its_own() {
    alone(
        module_path!(),
        "a_program_is_behind_until_its_shell_is_gone",
    );
}

/// Who is in front is told on the session's terminal, and the same by a read of nothing. A program
/// under others of its own group, as in a script, waits behind the shell as they do, and no more
/// once the shell is gone, though its own parent is there still.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_program_is_behind_until_its_shell_is_gone() {
    use std::io::{Read, Write};
    if !is_alone() {
        return;
    }
    let (mut told, tells) = io::pipe().unwrap();
    let mut tells = std::panic::AssertUnwindSafe(tells);
    beneath_a_shell(move |_controller, terminal| {
        let number = terminal.as_raw_fd();
        let (shell, own) = shell_and_program();
        // SAFETY: SIGTTIN is ignored in this process and its children alone: no read stops them.
        unsafe { libc::signal(libc::SIGTTIN, libc::SIG_IGN) };
        for (group, at) in [(own, Place::Front), (shell, Place::Behind)] {
            bring(number, group);
            in_a_child(|| in_a_child(|| assert_eq!(place(number), at)));
            #[cfg(target_os = "linux")]
            for may_wait in [false, true] {
                let refused = refuses_reads(number, may_wait);
                assert_eq!(refused, Some(at == Place::Behind));
            }
        }
        // SAFETY: getpid only answers.
        let this = unsafe { libc::getpid() };
        // Not waited for: this process ends, and with it what joins the group to the shell.
        // SAFETY: the child ends with `_exit`; no other thread of this process holds a lock.
        if unsafe { libc::fork() } == 0 {
            let done = std::panic::catch_unwind(move || {
                // SAFETY: getppid only answers.
                while unsafe { libc::getppid() } == this {
                    pause();
                }
                in_a_child(|| assert_eq!(place(number), Place::Left));
                tells.write_all(b"told").unwrap();
            });
            // SAFETY: ends the child at once.
            unsafe { libc::_exit(i32::from(done.is_err())) };
        }
    });
    let mut said = String::new();
    told.read_to_string(&mut said).unwrap();
    assert_eq!(said, "told", "once the shell is gone");
}

#[test]
fn a_handler_has_the_last_word_with_a_program_left_behind_in_a_process_of_its_own() {
    alone(
        module_path!(),
        "a_handler_has_the_last_word_with_a_program_left_behind",
    );
}

/// A reading that nobody brings to the front any more ends with the system's error, but
/// `Interrupted` where a handler puts the settings back just as that is found.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_handler_has_the_last_word_with_a_program_left_behind() {
    use std::io::{Read as _, Write};
    if !is_alone() {
        return;
    }
    let (mut told, tells) = io::pipe().unwrap();
    let mut tells = std::panic::AssertUnwindSafe(tells);
    beneath_a_shell(move |controller, terminal| {
        // SAFETY: getpid only answers.
        let this = unsafe { libc::getpid() };
        // SAFETY: as in the check above, which leaves such a child too.
        if unsafe { libc::fork() } == 0 {
            let done = std::panic::catch_unwind(move || {
                // SAFETY: getppid only answers.
                while unsafe { libc::getppid() } == this {
                    pause();
                }
                let number = terminal.as_raw_fd();
                // SAFETY: these give numbers alone; the shell leads the session.
                let (shell, own) = unsafe { (libc::getsid(0), libc::getpgrp()) };
                // No handler, a restore, or a request to suspend while checking the shell.
                #[derive(Clone, Copy, Debug)]
                enum During {
                    Neither,
                    Restore,
                    Suspend,
                }
                use During::{Neither, Restore, Suspend};
                let mut results = Vec::new();
                for (look, action) in [
                    (false, Neither),
                    (false, Restore),
                    (false, Suspend),
                    (true, Neither),
                    (true, Restore),
                    (true, Suspend),
                ] {
                    crate::signals::clear_suspend();
                    bring(number, own);
                    let mut input = hidden(&terminal);
                    bring(number, shell);
                    at_each_read(move |moment| {
                        assert!(moment == Read::Over, "a read from behind");
                        match action {
                            Neither => (),
                            Restore => super::super::terminal::restore_on_signal(),
                            Suspend => crate::signals::request_suspend(),
                        }
                    });
                    let result = if look {
                        input.key_within(Duration::from_millis(50))
                    } else {
                        input
                            .next_char(matches!(action, Suspend))
                            .map(|key| key.is_some())
                    };
                    if !look && matches!(action, Neither) {
                        assert_eq!(result.as_ref().unwrap_err().raw_os_error(), Some(libc::EIO));
                    } else {
                        results.push(result.map_err(|error| error.kind()));
                    }
                }
                let stopped = Err(io::ErrorKind::Interrupted);
                assert_eq!(results, [stopped, stopped, Ok(true), stopped, stopped]);
                // A key arrived in front but the terminal went back to the shell just
                // before read. A handler can run while the EIO is being resolved too.
                for action in [Restore, Suspend] {
                    crate::signals::clear_suspend();
                    bring(number, own);
                    let mut input = hidden(&terminal);
                    at_each_read(move |moment| match moment {
                        Read::Next => bring(number, shell),
                        Read::Refused => match action {
                            Restore => super::super::terminal::restore_on_signal(),
                            Suspend => crate::signals::request_suspend(),
                            Neither => unreachable!(),
                        },
                        Read::Over => {}
                    });
                    type_keys(&controller, b"x");
                    let error = input.next_char(true).unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::Interrupted, "{action:?}");
                }
                tells.write_all(b"told").unwrap();
            });
            // SAFETY: ends the child at once.
            unsafe { libc::_exit(i32::from(done.is_err())) };
        }
    });
    let mut said = String::new();
    told.read_to_string(&mut said).unwrap();
    assert_eq!(said, "told");
}

/// Runs `check` in a child of `fork`, which is to go through.
fn in_a_child(check: impl FnOnce()) {
    // SAFETY: the child ends with `_exit`; no other thread of this process holds a lock.
    let child = unsafe { libc::fork() };
    if child == 0 {
        let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(check));
        // SAFETY: ends the child at once with the answer.
        unsafe { libc::_exit(i32::from(done.is_err())) };
    }
    assert!(child > 0, "fork: {}", io::Error::last_os_error());
    let mut status = 0;
    // SAFETY: waits for the child just made, writing its status.
    assert_eq!(unsafe { libc::waitpid(child, &raw mut status, 0) }, child);
    assert_eq!(status, 0, "the child failed");
}

#[test]
fn a_program_that_left_its_parent_has_the_shell_of_its_group_in_a_process_of_its_own() {
    alone(
        module_path!(),
        "a_program_that_left_its_parent_has_the_shell_of_its_group",
    );
}

/// A shell brings a group back as long as any of it is its child: a program whose own parent went,
/// so that others are above it, waits with the rest of the group, and no longer than there is one.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_program_that_left_its_parent_has_the_shell_of_its_group() {
    use std::io::{Read, Write};
    if !is_alone() {
        return;
    }
    let (mut told, tells) = io::pipe().unwrap();
    let mut tells = std::panic::AssertUnwindSafe(tells);
    beneath_a_shell(move |_controller, terminal| {
        let number = terminal.as_raw_fd();
        bring(number, shell_and_program().0);
        // SAFETY: SIGTTIN is ignored in this process and its children alone: no read stops them.
        unsafe { libc::signal(libc::SIGTTIN, libc::SIG_IGN) };
        let (mut looked, looks) = io::pipe().unwrap();
        let mut looks = std::panic::AssertUnwindSafe(looks);
        in_a_child(move || {
            // SAFETY: getpid only answers.
            let parent = unsafe { libc::getpid() };
            // Not waited for: its parent ends first.
            // SAFETY: the child ends with `_exit`; no other thread of this process holds a lock.
            if unsafe { libc::fork() } != 0 {
                return;
            }
            let done = std::panic::catch_unwind(move || {
                // SAFETY: getppid only answers.
                while unsafe { libc::getppid() } == parent {
                    pause();
                }
                assert_eq!(place(number), Place::Behind);
                looks.write_all(b".").unwrap();
                let start = std::time::Instant::now();
                while place(number) != Place::Left {
                    assert!(start.elapsed() < crate::patience::COMING, "still behind");
                    pause();
                }
                tells.write_all(b"told").unwrap();
            });
            // SAFETY: ends the child at once.
            unsafe { libc::_exit(i32::from(done.is_err())) };
        });
        looked.read_exact(&mut [0]).unwrap();
    });
    let mut said = String::new();
    told.read_to_string(&mut said).unwrap();
    assert_eq!(
        said, "told",
        "once the group's last child of the shell is gone"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_look_waits_for_no_other_reader_in_a_process_of_its_own() {
    alone(module_path!(), "a_look_waits_for_no_other_reader");
}

/// Whoever reads the terminal meanwhile, another program of the group or another thread, holds up
/// no other read, which a look that waited for it would stand behind until a key comes.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_look_waits_for_no_other_reader() {
    if !is_alone() {
        return;
    }
    beneath_a_shell(|controller, terminal| {
        let number = terminal.as_raw_fd();
        bring(number, shell_and_program().1);
        std::thread::scope(|scope| {
            let (seen, reader) = super::super::test_support::waiting_thread(scope, || {
                let mut line = [0; 2];
                // SAFETY: writes at most two bytes into the array.
                unsafe { libc::read(number, line.as_mut_ptr().cast(), 2) }
            });
            assert!(seen.waits(), "nobody reads");
            let (answers, answer) = std::sync::mpsc::channel();
            scope.spawn(move || answers.send(refuses_reads(number, false)).unwrap());
            let answered = answer.recv_timeout(crate::patience::COMING);
            type_keys(&controller, b"a\n");
            assert_eq!(reader.join().unwrap(), 2);
            assert_eq!(answered, Ok(Some(false)));
        });
    });
}

#[cfg(target_os = "linux")]
#[test]
fn a_namespace_without_numbers_tells_who_is_in_front_in_a_process_of_its_own() {
    alone(
        module_path!(),
        "a_namespace_without_numbers_tells_who_is_in_front",
    );
}

/// In a PID namespace of its own a program sees the group in front and its own as 0, whichever is
/// there.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_namespace_without_numbers_tells_who_is_in_front() {
    if !is_alone() {
        return;
    }
    beneath_a_shell(|_controller, terminal| {
        let number = terminal.as_raw_fd();
        let (shell, own) = shell_and_program();
        let mut stopping = settings(number);
        stopping.c_lflag |= libc::TOSTOP;
        set(number, &stopping);
        for (group, at) in [(own, true), (shell, false)] {
            bring(number, group);
            in_a_child(|| {
                // SAFETY: takes flags; this process has one thread.
                if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWPID) } != 0 {
                    let error = io::Error::last_os_error();
                    crate::os::not_checked_without_namespaces(&format!("a PID namespace: {error}"));
                    return;
                }
                in_a_child(|| {
                    // SAFETY: getpgrp only answers.
                    let numbers = (group_in_front(number), unsafe { libc::getpgrp() });
                    assert_eq!(numbers, (0, 0));
                    assert_eq!(has_in_front(number), Some(at));
                    assert!(stops_writes(number), "in front as far as numbers tell");
                    assert_eq!(crate::leads_session(), Some(false));
                });
            });
        }
    });
}

#[test]
fn a_terminal_of_another_session_tells_nothing_in_a_process_of_its_own() {
    alone(
        module_path!(),
        "a_terminal_of_another_session_tells_nothing",
    );
}

/// Neither by its own name nor on Linux by `/dev/tty`, as the other session opened it, and under a filter,
/// where the kernel's record alone answers, by what was noted before.
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_terminal_of_another_session_tells_nothing() {
    if !is_alone() {
        return;
    }
    let (_controller, others) = pseudo_terminal();
    lead_a_session_on(&others);
    let by_its_other_name = std::fs::File::open("/dev/tty").unwrap();
    in_a_child(|| {
        let (_controller, own) = pseudo_terminal();
        lead_a_session_on(&own);
        assert_eq!(place(own.as_raw_fd()), Place::Front);
        assert_eq!(place(others.as_raw_fd()), Place::Untold);
        let other = by_its_other_name.as_raw_fd();
        // On macOS that name leads to the terminal of whoever uses it.
        let own_by_name = cfg!(target_vendor = "apple");
        let by_name = if own_by_name {
            Place::Front
        } else {
            Place::Untold
        };
        assert_eq!(place(other), by_name);
        #[cfg(target_os = "linux")]
        {
            let on_its_record =
                |terminal| on_record(terminal).map(|(front, own)| front == own && own > 0);
            assert_eq!(on_its_record(own.as_raw_fd()), Some(true));
            note_anothers_terminal();
            // Its own one by that name, which every program has.
            let its_own = std::fs::File::open("/dev/tty").unwrap();
            assert_eq!(on_its_record(its_own.as_raw_fd()), Some(true));
            let _input = super::super::test_support::StreamTo::new(libc::STDIN_FILENO, other);
            note_anothers_terminal();
            assert_eq!(on_its_record(other), None);
            assert_eq!(on_its_record(own.as_raw_fd()), Some(true));
        }
    });
}

#[cfg(target_os = "linux")]
#[test]
fn a_handler_makes_no_read_that_could_wait_in_a_process_of_its_own() {
    alone(module_path!(), "a_handler_makes_no_read_that_could_wait");
}

/// Where the program can open no descriptor of its own for the look, as in a sandbox without
/// `/dev/tty`, only one that may wait for another reader makes it through the caller's.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "run in a process of its own by the check above"]
fn a_handler_makes_no_read_that_could_wait() {
    if !is_alone() {
        return;
    }
    let (_controller, terminal) = pseudo_terminal();
    in_a_child(|| {
        // SAFETY: takes nothing; the child leads no group, so it begins a session with no terminal.
        assert!(unsafe { libc::setsid() } > 0);
        assert!(std::fs::File::open("/dev/tty").is_err());
        let asked = [false, true].map(|may_wait| refuses_reads(terminal.as_raw_fd(), may_wait));
        assert_eq!(asked, [None, Some(false)]);
    });
}
