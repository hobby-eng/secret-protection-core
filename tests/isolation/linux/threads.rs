//! A process that already has another thread when it isolates itself: with
//! `Options::all_threads` the layer and the filter from Landlock ABI 8, and the filter alone on a
//! kernel without Landlock, reach that thread too; without it the thread keeps what isolation
//! takes from the caller.

use super::*;

/// Whether this thread may still make a new file, tried at `path`, where nothing lies.
fn makes_a_file(path: &std::path::Path) -> bool {
    let made =
        given(fs::File::create_new(path)).unwrap_or_else(|error| panic!("{path:?}: {error}"));
    if made {
        fs::remove_file(path).unwrap();
    }
    made
}

/// Whether this thread may still signal the program that started this one: only a layer that takes
/// signals, from Landlock ABI 6, keeps it from that here, with `EPERM`.
fn signals_its_parent() -> bool {
    // SAFETY: getppid takes nothing, and kill with signal 0 only asks whether a signal could be
    // sent.
    let refused = unsafe { libc::kill(libc::getppid(), 0) } != 0;
    let error = io::Error::last_os_error();
    assert!(
        !refused || error.raw_os_error() == Some(libc::EPERM),
        "a signal to the parent: {error}"
    );
    !refused
}

/// The `all-threads` role, and the `one-thread-only` role without the option. A socket and a file
/// are refused by the filter, a file by the layer too; a signal to the parent by the layer alone.
pub(crate) fn threads_role(sync: bool) {
    use secret_protection_core::{Options, Outcome, Protection, Reach};
    use std::sync::mpsc;
    // The other thread waits for a question, and answers whether it could open a socket and a
    // new file for writing, and signal the parent.
    let (ask, asked) = mpsc::channel::<()>();
    let (answer, answers) = mpsc::channel::<(bool, bool, bool)>();
    let sibling = std::thread::spawn(move || {
        while asked.recv().is_ok() {
            let path = std::env::temp_dir().join(format!("spc-threads-{}", std::process::id()));
            answer
                .send((makes_a_socket(), makes_a_file(&path), signals_its_parent()))
                .unwrap();
        }
    });
    ask.send(()).unwrap();
    let before = (answers.recv(), signals_its_parent());
    assert_eq!(
        before,
        (Ok((true, true, true)), true),
        "before the isolation"
    );
    let options = if sync {
        Options::new().all_threads()
    } else {
        Options::new()
    };
    let isolation = Isolation::enter_with(options);
    ask.send(()).unwrap();
    let (socket, file, signal) = answers.recv().unwrap();
    let reach = |protection| {
        (isolation.measures().into_iter())
            .find(|measure| measure.protection == protection)
            .map(|measure| measure.reach)
    };
    // The layer goes onto every thread from Landlock ABI 8 (Linux 7.0), and the filter only
    // where the layer did, or on a kernel without Landlock, where it waits for no layer.
    let abi = landlock_abi();
    let reaches = sync && !(1..8).contains(&abi);
    assert_eq!(
        (socket, file),
        (!reaches, !reaches),
        "Landlock ABI {abi}: {isolation:?}"
    );
    let layer_reaches = sync && abi >= 8;
    assert_eq!(
        (signal, signals_its_parent()),
        (!layer_reaches, abi < 6),
        "Landlock ABI {abi}: {isolation:?}"
    );
    assert_eq!(
        isolation.outcome(Protection::SignalsWithinLayer) == Outcome::Confirmed,
        abi >= 6,
        "Landlock ABI {abi}: {isolation:?}"
    );
    let far = |reaches| {
        if reaches {
            Reach::Process
        } else {
            Reach::Thread
        }
    };
    if abi >= 6 {
        let layer = reach(Protection::SignalsWithinLayer);
        assert_eq!(layer, Some(far(layer_reaches)), "Landlock ABI {abi}");
    }
    let process = far(reaches);
    assert_eq!(reach(Protection::NoNewSockets), Some(process));
    assert_eq!(reach(Protection::NoFileChanges), Some(process));
    assert_eq!(
        isolation.whole_process, reaches,
        "Landlock ABI {abi}: {isolation:?}"
    );
    // The namespaces need one thread whatever the option, and a limit on speculation reaches the
    // threads started after it alone.
    assert!(!isolation.empty_network);
    assert_eq!(reach(Protection::SpeculationLimited), Some(Reach::Thread));
    drop(ask);
    sibling.join().unwrap();
    // Below ABI 8 the check above shows only that the call says so, and without Landlock the
    // filter alone.
    if sync {
        say_where_no_layer_reaches("the layer reaching another thread");
        say_where_no_thread_is_reached("the filter reaching another thread");
    }
}

/// Says that `part` was not checked where the kernel has no Landlock, or one that puts nothing onto
/// other threads.
fn say_where_no_layer_reaches(part: &str) {
    if landlock_abi() < 1 {
        crate::support::not_checked(&format!("{part}: the kernel has no Landlock"));
    }
    say_where_no_thread_is_reached(part);
}

/// Says that `part`, for which a filter alone would do, was not checked where the kernel's Landlock
/// puts nothing onto other threads, which then keeps the filter from them too.
fn say_where_no_thread_is_reached(part: &str) {
    let abi = landlock_abi();
    if (1..8).contains(&abi) {
        crate::support::not_checked(&format!(
            "{part}: Landlock ABI {abi} has no thread synchronization"
        ));
    }
}

/// The `foreign-sibling` role: a thread that holds a filter of its own makes the kernel refuse
/// the filter that allows everything, put onto every thread first, so the whole call stays on
/// the calling thread, the layer too, and says so.
pub(crate) fn foreign_sibling_role() {
    use secret_protection_core::{Options, Protection, Reach};
    use std::sync::mpsc;
    let (ready, filtered) = mpsc::channel::<()>();
    let (ask, asked) = mpsc::channel::<()>();
    let (answer, answers) = mpsc::channel::<bool>();
    let sibling = std::thread::spawn(move || {
        let allow = [libc::sock_filter {
            code: 0x06, // BPF_RET | BPF_K
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        }];
        let program = libc::sock_fprog {
            len: 1,
            filter: allow.as_ptr().cast_mut(),
        };
        // SAFETY: prctl takes integers, and the filter points to one instruction that lives for
        // the call.
        unsafe {
            assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
            assert_eq!(
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &raw const program
                ),
                0
            );
        }
        ready.send(()).unwrap();
        while asked.recv().is_ok() {
            let path = std::env::temp_dir().join(format!("spc-foreign-{}", std::process::id()));
            answer.send(makes_a_file(&path)).unwrap();
        }
    });
    filtered.recv().unwrap();
    let isolation = Isolation::enter_with(Options::new().all_threads());
    // No layer went onto the other thread either: it still makes a new file.
    ask.send(()).unwrap();
    assert!(answers.recv().unwrap(), "{isolation:?}");
    let reach = (isolation.measures().into_iter())
        .find(|measure| measure.protection == Protection::NoNewSockets)
        .map(|measure| (measure.outcome, measure.reach));
    assert_eq!(
        reach.map(|(_, reach)| reach),
        Some(Reach::Thread),
        "{isolation:?}"
    );
    assert!(isolation.no_new_sockets && !isolation.whole_process);
    drop(ask);
    sibling.join().unwrap();
    say_where_no_thread_is_reached("another thread's own filter keeping the layer off it");
}

/// The `repeated` role: calls with the option after the first add no filter, as each one stays
/// on every call of every thread, and keep the whole process.
pub(crate) fn repeated_role() {
    use secret_protection_core::Options;
    let (_park, parked) = std::sync::mpsc::channel::<()>();
    let sibling = std::thread::spawn(move || {
        let _ = parked.recv();
    });
    let first = Isolation::enter_with(Options::new().all_threads());
    let filters = crate::seccomp_filters();
    for _ in 0..20 {
        let again = Isolation::enter_with(Options::new().all_threads());
        assert_eq!(again.whole_process, first.whole_process, "{again:?}");
    }
    crate::holds_more_filters(filters, 0);
    drop(_park);
    sibling.join().unwrap();
    say_where_no_thread_is_reached("the whole process kept by a repeated call");
}

/// The `asked-again` role: a program isolates itself while it has one thread, starts others and
/// asks again before it takes a secret. Every thread has what the first one had, so the second
/// report says what the first did, how far each protection reaches included, also of one that is
/// not confirmed, as in the other `asked-again` roles.
///
/// `lacking` is the protection this system does not give, with what the report says of it.
pub(crate) fn asked_again_role(
    lacking: Option<(
        secret_protection_core::Protection,
        secret_protection_core::Outcome,
    )>,
) {
    use secret_protection_core::{Options, Protection};
    let first = Isolation::enter_with(Options::new());
    if let Some((protection, outcome)) = lacking {
        assert_eq!(first.outcome(protection), outcome, "{first:?}");
    }
    // Asked while the process has one thread: the kernel gives a user namespace to no other.
    let no_network = (!first.empty_network).then(no_empty_network);
    let (park, parked) = std::sync::mpsc::channel::<()>();
    let sibling = std::thread::spawn(move || {
        let _ = parked.recv();
    });
    let again = Isolation::enter_with(Options::new());
    says_the_same(again, first);
    if let Some(why) = no_network {
        crate::support::not_checked(&format!("the empty network asked again: {why}"));
    } else {
        let mut required = vec![Protection::EmptyNetwork, Protection::NoNewSockets];
        required.retain(|&required| lacking.is_none_or(|(lacking, _)| lacking != required));
        assert!(again.require_process_wide(&required).is_ok());
    }
    drop(park);
    sibling.join().unwrap();
}

/// The `forked-threads` role: a child of `fork` inherits its parent's filter, whose signal rule
/// names the parent. With a thread of its own started before, a filter it puts in again reaches
/// the calling thread alone, and with `all_threads` every thread.
pub(crate) fn forked_threads_role() {
    use secret_protection_core::{Options, Outcome, Protection, Reach};
    let first = Isolation::enter_with(Options::new().signals_to_self_only());
    assert!(
        first.signals_to_self_only && first.whole_process,
        "{first:?}"
    );
    // SAFETY: fork in a process of one thread; the child runs only the checks below and leaves
    // by _exit.
    let child = unsafe { libc::fork() };
    assert!(child >= 0);
    if child == 0 {
        let (park, parked) = std::sync::mpsc::channel::<()>();
        let sibling = std::thread::spawn(move || {
            let _ = parked.recv();
        });
        let reach = |isolation: &Isolation| {
            (isolation.measures().into_iter())
                .find(|measure| measure.protection == Protection::SignalsToSelfOnly)
                .map(|measure| (measure.outcome, measure.reach))
        };
        // The first report puts the filter in; only the second one looks for a record of it.
        let calling = [(); 2].map(|()| {
            let own = Isolation::enter_with(Options::new().signals_to_self_only());
            reach(&own) == Some((Outcome::Confirmed, Reach::Thread))
                && own.signals_to_self_only
                && !own.whole_process
        });
        let all = Isolation::enter_with(Options::new().signals_to_self_only().all_threads());
        let every =
            reach(&all) == Some((Outcome::Confirmed, Reach::Process)) && all.signals_to_self_only;
        // The parent's rule stays: the child cannot signal itself, its own rule notwithstanding.
        // SAFETY: kill with signal 0 only asks whether a signal could be sent.
        let refused = unsafe { libc::kill(libc::getpid(), 0) } == -1
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::EACCES);
        drop(park);
        let _ = sibling.join();
        let code =
            i32::from(calling != [true; 2]) | i32::from(!every) << 1 | i32::from(!refused) << 2;
        // SAFETY: ends the child without running its parent's exit handlers.
        unsafe { libc::_exit(code) };
    }
    assert_eq!(
        crate::support::code_of_child(child),
        0,
        "1: the calling thread's filter was taken for every thread's; 2: TSYNC did not reach \
         them; 4: the child could signal itself"
    );
}
