//! The roles a child of the test plays on Linux: each isolates itself under a condition of
//! its own and ends well when the answer is as it should be.

use super::*;
use crate::support::code_of_child;

/// What the crate asks `mlockall` for: the pages of now and of later, each once it is touched.
const ALL_MEMORY: libc::c_int = libc::MCL_CURRENT | libc::MCL_FUTURE | libc::MCL_ONFAULT;

/// The `locked` role. A lock that took is still reported by a later call that does not ask
/// for it, and never by words about a call that was not made; a child made by `fork`, which
/// inherits no lock, does not report it.
pub(crate) fn locked_role() {
    use secret_protection_core::{Options, Outcome, Protection};
    let of = |isolation: Isolation| {
        isolation
            .measures()
            .into_iter()
            .find(|measure| measure.protection == Protection::MemoryLocked)
            .unwrap()
    };
    let isolation = Isolation::enter_with(Options::new().lock_all_memory());
    let buffer = vec![1_u8; 1 << 20];
    assert_eq!(
        buffer.iter().map(|&byte| usize::from(byte)).sum::<usize>(),
        1 << 20
    );
    let status = crate::support::proc_text("/proc/self/status").unwrap();
    let locked_kib: u64 = status
        .lines()
        .find_map(|line| line.strip_prefix("VmLck:"))
        .and_then(|value| value.trim().trim_end_matches(" kB").trim().parse().ok())
        .unwrap();
    let again = Isolation::enter();
    if isolation.memory_locked {
        assert!(locked_kib > 0, "{locked_kib}");
        assert!(again.memory_locked, "{again:?}");
        assert_eq!(of(again).evidence, "mlockall was accepted in this process");
        // SAFETY: the process has one thread, so the child may go on as any process.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork: {}", io::Error::last_os_error());
        if child == 0 {
            let inherited = Isolation::enter().memory_locked;
            // SAFETY: ends the child at once, without the parent's exit handlers.
            unsafe { libc::_exit(i32::from(inherited)) };
        }
        let status = code_of_child(child);
        assert_eq!(status, 0, "the child reported its parent's lock");
    } else {
        assert_eq!(of(isolation).outcome, Outcome::Refused);
        assert_eq!(of(isolation).evidence, "mlockall was refused");
        assert_eq!(of(again).outcome, Outcome::NotRequested);
        assert_eq!(of(again).evidence, "the call did not ask for it");
        // The kernel is asked here too, for the same lock.
        // SAFETY: mlockall takes flags and touches no memory of this process.
        let answer = unsafe { libc::mlockall(ALL_MEMORY) };
        assert_eq!(answer, -1, "the kernel locks it");
        let refused = io::Error::last_os_error();
        crate::support::not_checked(&format!("a lock of all memory that took: {refused}"));
    }
}

/// The soft and the hard data limit, in bytes, that the `limited` role ends with where it starts
/// with the hard limit `hard`: 200 MiB, which it sets, and 256 MiB, which it asks for, neither
/// above a hard limit that is lower.
pub(crate) fn data_limits_under(hard: u64) -> (u64, u64) {
    (hard.min(200 << 20), hard.min(256 << 20))
}

/// The `limited` role: the memory limit and the controlling terminal, as options. Both read back,
/// the limit holds, memory within it given and a reservation past it refused, and a stricter limit
/// the process had, soft or hard, stays as it was.
pub(crate) fn limited_role() {
    use crate::support::{given, refused_past_the_limit};
    use secret_protection_core::{Options, Outcome, Protection};
    let data = || {
        let mut data = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes the struct, which lives for the call.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_DATA, &mut data) }, 0);
        data
    };
    #[allow(
        clippy::useless_conversion,
        reason = "rlim_t is u64 on 64-bit systems and u32 on 32-bit ones"
    )]
    let most = u64::from(data().rlim_max);
    const WITHIN: usize = 64 << 20;
    let given_before = given(WITHIN).is_some();
    let refused_past_the_limit = refused_past_the_limit();
    let (soft, hard) = data_limits_under(most);
    let limit = |bytes: u64| libc::rlim_t::try_from(bytes).unwrap();
    let stricter = libc::rlimit {
        rlim_cur: limit(soft),
        ..data()
    };
    // SAFETY: setrlimit reads the struct, which lives for the call.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &stricter) }, 0);
    let isolation = Isolation::enter_with(Options::new().limit_memory(256).leave_terminal());
    assert!(isolation.memory_limited, "{isolation:?}");
    let after = data();
    assert_eq!((after.rlim_cur, after.rlim_max), (limit(soft), limit(hard)));
    assert_eq!(
        isolation.outcome(Protection::NoControllingTerminal),
        Outcome::Confirmed
    );
    if soft < 128 << 20 {
        crate::support::not_checked(
            "64 MiB within the memory limit: the hard limit it started with is under 128 MiB",
        );
    } else if given_before {
        assert!(given(WITHIN).is_some());
    } else {
        crate::support::not_checked_off_ci(
            "64 MiB within the memory limit: they are refused before the limit too",
        );
    }
    refused_past_the_limit();
    // Not asked, neither is reported as asked.
    let again = Isolation::enter();
    assert_eq!(
        again.outcome(Protection::MemoryLimited),
        Outcome::NotRequested
    );
}

/// The `mapped-root` role: started in a user namespace of its own that maps its user to 0, the
/// process reads 0 for its IDs, which are its user's outside, and so none of root's. Nor are they in
/// a namespace inside that one, as Flatpak and bubblewrap make two, where they map to the 0 above,
/// not 0 again, 0 there too, or the number that the system's root shows there for want of one.
pub(crate) fn mapped_root_role() {
    let left_out = |reason: &str| {
        crate::support::never_with_namespaces(reason);
        crate::support::not_checked(&format!("an ID that maps to 0 above it: {}", reason.trim()));
    };
    let (of_none, _) = super::of_none();
    for (role, inside) in [
        ("mapped-to-0", 1000),
        ("0-mapped-to-0", 0),
        ("none-mapped-to-0", of_none),
    ] {
        match super::in_a_user_namespace(role, Some((inside, inside))) {
            Err(reason) => left_out(&reason),
            Ok(output) => {
                let said = String::from_utf8_lossy(&output.stderr);
                if output.status.code() == Some(crate::support::SKIPPED) {
                    left_out(&said);
                } else {
                    assert!(output.status.success(), "{role}: {said}");
                }
            }
        }
    }
    is_no_administrator_as(0);
}

/// The `mapped-to-0` role, `0-mapped-to-0` and `none-mapped-to-0`: a namespace inside that of the
/// `mapped-root` role, where the user is `inside`.
pub(crate) fn mapped_to_0_role(inside: libc::uid_t) {
    let map = fs::read_to_string("/proc/self/uid_map").unwrap();
    let expected = [&inside.to_string(), "0", "1"];
    assert_eq!(Vec::from_iter(map.split_whitespace()), expected);
    is_no_administrator_as(inside);
}

/// Checks that the program, which reads `id` for its user's here, runs as no administrator.
fn is_no_administrator_as(id: libc::uid_t) {
    use secret_protection_core::{Outcome, Protection};
    let (mut real, mut effective, mut saved) = (1, 1, 1);
    // SAFETY: getresuid writes the three IDs, which live for the call.
    let read = unsafe { libc::getresuid(&mut real, &mut effective, &mut saved) };
    assert_eq!((read, real, effective, saved), (0, id, id, id));
    let isolation = Isolation::enter();
    assert_eq!(
        isolation.outcome(Protection::NotAdministrator),
        Outcome::Confirmed,
        "{isolation:?}"
    );
    crate::expect_no_administrator(isolation);
}

/// The `awake` role: the hold of the system awake outlasts Ctrl+C and Ctrl+\ that the program
/// takes, which a terminal sends to every program of the job.
pub(crate) fn awake_role() {
    use secret_protection_core::{KeepAwake, StopHandling, StopSignal, stop_signal};
    let program = super::inhibit::PROGRAM;
    if !super::inhibit::is_installed() {
        crate::support::skip_role(&format!("no {program}, as on a system without systemd"));
    }
    // SAFETY: setpgid takes numbers, 0 for this process: a group of its own, so that the signals
    // sent below reach no other program of the tests.
    assert_eq!(unsafe { libc::setpgid(0, 0) }, 0);
    StopHandling::new().install().unwrap();
    let reason = format!("secret-protection-core test group ({})", std::process::id());
    // A line of the list ends with what is held back, why and how.
    let blocks_sleep = |line: &str| {
        line.trim_end()
            .strip_suffix("block")
            .and_then(|line| line.trim_end().strip_suffix(reason.as_str()))
            .filter(|line| line.ends_with(' '))
            .and_then(|line| line.split_ascii_whitespace().next_back())
            .is_some_and(|held| held.split(':').any(|what| what == "sleep"))
    };
    // Only a listing that ended well says so, and only of a hold that blocks sleep.
    let holds = |listing: &std::process::Output| {
        listing.status.success()
            && String::from_utf8_lossy(&listing.stdout)
                .lines()
                .any(blocks_sleep)
    };
    for (what, mode, code, said) in [
        ("sleep", "block", 0, true),
        ("shutdown:sleep", "block", 0, true),
        ("shutdown", "block", 0, false),
        ("sleep", "delay", 0, false),
        ("sleep other", "block", 0, false),
        ("sleep", "block", 1, false),
    ] {
        let script = format!("echo 'program 0 root 1 program {what} {reason} {mode}'; exit {code}");
        let listing = std::process::Command::new("/bin/sh")
            .args(["-c", &script])
            .output();
        assert_eq!(holds(&listing.unwrap()), said, "{what} {mode} {code}");
    }
    let listed = || {
        let listing = std::process::Command::new(program)
            .args(["--list", "--no-pager", "--no-legend"])
            .output()
            .unwrap();
        holds(&listing)
    };
    let hold = match KeepAwake::new(&reason) {
        // An answer that came late may come in time now.
        Err(late) if late.kind() == std::io::ErrorKind::TimedOut => KeepAwake::new(&reason),
        answer => answer,
    };
    let hold = match hold {
        Ok(hold) => hold,
        Err(refused) => {
            // Refused to this user, that is, and not for a wrong request of the crate's: the
            // system's own program does not get the same hold either, or not in the time that the
            // crate waits.
            assert!(
                super::inhibit::is_loginds(&refused),
                "logind does not refuse the hold that the crate has not got: {refused}"
            );
            crate::support::skip_role(&format!("no hold: {refused}"))
        }
    };
    assert!(listed());
    for signal in [libc::SIGINT, libc::SIGQUIT] {
        // SAFETY: kill takes a process group, 0 for this one, and a signal number, whose handler
        // is the crate's here.
        assert_eq!(unsafe { libc::kill(0, signal) }, 0);
    }
    // logind drops a hold a moment after its holder ends.
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert_eq!(stop_signal(), Some(StopSignal::Interrupt));
    assert!(listed(), "the hold went with the signals of the job");
    drop(hold);
}

/// The `wide-limited` role: limits past the 64 GiB that 16 bits of MiB held reach `RLIMIT_DATA`
/// whole, both bounds, unless one was lower already: the largest, `u32::MAX` MiB, then 16 TiB, as
/// AddressSanitizer maps some 14 TiB for itself. Where `rlim_t` has 32 bits, as on 32-bit Linux
/// with glibc, 4,096 MiB cannot be held and reads as refused, the limit as it was, and 4,095 MiB,
/// the most it holds, is set.
pub(crate) fn wide_limited_role() {
    use secret_protection_core::{Options, Outcome, Protection};
    let data = || {
        let mut data = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes the struct, which lives for the call.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_DATA, &mut data) }, 0);
        (u64::from(data.rlim_cur), u64::from(data.rlim_max))
    };
    // Each limit asked, in MiB, and whether the system's limit type holds it.
    let steps: &[(u32, bool)] = if libc::rlim_t::try_from(1_u64 << 40).is_ok() {
        &[(u32::MAX, true), (1 << 24, true)]
    } else {
        &[(4096, false), (4095, true)]
    };
    for &(mebibytes, held) in steps {
        let before = data();
        let isolation = Isolation::enter_with(Options::new().limit_memory(mebibytes));
        let after = data();
        let bytes = u64::from(mebibytes) << 20;
        if held {
            assert!(isolation.memory_limited, "{mebibytes} MiB: {isolation:?}");
            assert_eq!(after, (before.0.min(bytes), before.1.min(bytes)));
        } else {
            assert_eq!(
                isolation.outcome(Protection::MemoryLimited),
                Outcome::Refused,
                "{mebibytes} MiB"
            );
            assert_eq!(after, before);
        }
    }
}

/// The `forked` role: the signal rule names the process that asked for it. A child made by
/// `fork` inherits the rule with its parent's number: it must not report the protection until
/// it asks and gets a rule of its own, and a thread that did not ask never reports another
/// thread's.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) fn forked_role() {
    use secret_protection_core::{Options, Outcome, Protection};
    let options = Options::new().signals_to_self_only();
    let own = Isolation::enter_with(options);
    assert!(own.signals_to_self_only, "{own:?}");
    // SAFETY: the process has one thread, so the child may go on as any process.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork: {}", io::Error::last_os_error());
    if child == 0 {
        let silent = Isolation::enter().outcome(Protection::SignalsToSelfOnly);
        let asked = Isolation::enter_with(options).outcome(Protection::SignalsToSelfOnly);
        // By its own filter, that is: another error says nothing of the parent.
        // SAFETY: signal 0 only asks whether a signal could be sent; getppid takes nothing.
        let refused = unsafe { libc::kill(libc::getppid(), 0) } == -1
            && io::Error::last_os_error().raw_os_error() == Some(libc::EACCES);
        let wrong = silent == Outcome::Confirmed || asked != Outcome::Confirmed || !refused;
        // SAFETY: ends the child at once, without the parent's exit handlers.
        unsafe { libc::_exit(i32::from(wrong)) };
    }
    let status = code_of_child(child);
    assert_eq!(status, 0, "the child took its parent's rule for its own");
    // A second thread of a child gets a rule of the child's own. The first thread still holds
    // the parent's alone, and says nothing of the second thread's.
    // SAFETY: as above.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork: {}", io::Error::last_os_error());
    if child == 0 {
        let more = options.refuse_sendmsg();
        let other = std::thread::spawn(move || {
            Isolation::enter_with(more).outcome(Protection::SignalsToSelfOnly)
        });
        let others = other.join().unwrap_or(Outcome::Refused);
        let own = Isolation::enter().outcome(Protection::SignalsToSelfOnly);
        let wrong = others != Outcome::Confirmed || own == Outcome::Confirmed;
        // SAFETY: as above.
        unsafe { libc::_exit(i32::from(wrong)) };
    }
    let status = code_of_child(child);
    assert_eq!(status, 0, "a thread took another thread's rule for its own");
    // Nor after an update of the filter that failed: from here on no further filter goes in.
    install_a_filter_refusing_filters();
    // SAFETY: as above.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork: {}", io::Error::last_os_error());
    if child == 0 {
        let more = options.refuse_sendmsg();
        let asked = Isolation::enter_with(more).outcome(Protection::SignalsToSelfOnly);
        // SAFETY: as above.
        unsafe { libc::_exit(i32::from(asked == Outcome::Confirmed)) };
    }
    let status = code_of_child(child);
    assert_eq!(
        status, 0,
        "a refused filter left the parent's rule read as the child's"
    );
}

/// The `unmasked` role: the system refuses to block signals, so a handler could fork on the
/// thread that holds the gate of secret memory. No secret memory is taken then.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) fn unmasked_role() {
    install_a_filter_answering(libc::SYS_rt_sigprocmask, None, libc::EPERM);
    let secret = Secret::with_capacity(16);
    assert!(!is_secret_memory(&secret));
    assert!(secret.is_out_of_dumps() && secret.is_out_of_children());
}

/// The `window-secrets` role: a program with a window isolates itself while it has one thread, and
/// its first secret, made once it has another, still gets secret memory, as after a full isolation.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) fn window_secrets_role() {
    // Asked apart from the crate, which would else decide by itself whether this is checked.
    if !crate::secret_pages::gives(1) {
        crate::support::skip_role("the kernel gives this process no secret memory");
    }
    let _ = Isolation::enter_for_window();
    let other = std::thread::spawn(std::thread::park);
    let secret = Secret::with_capacity(1);
    assert!(is_secret_memory(&secret));
    other.thread().unpark();
    other.join().unwrap();
}

/// The `policed` role: someone else's policy refuses just what the probes try, a socket, an
/// io_uring, a program and a file lock, and no filter of this crate's goes in. None of
/// these reads as confirmed, and a program that requires one stops.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) fn policed_role() {
    use secret_protection_core::{Options, Outcome, Protection};
    for call in [
        libc::SYS_socket,
        libc::SYS_io_uring_setup,
        libc::SYS_execve,
        libc::SYS_flock,
    ] {
        install_a_filter_answering(call, None, libc::EACCES);
    }
    install_a_filter_refusing_filters();
    let options = Options::new().refuse_file_locks();
    let isolation = Isolation::enter_with(options);
    for protection in [
        Protection::NoNewSockets,
        Protection::NoNewPrograms,
        Protection::FileLocksRefused,
    ] {
        assert_eq!(
            isolation.outcome(protection),
            Outcome::Unknown,
            "{protection}: {isolation:?}"
        );
    }
    let required = [Protection::NoNewSockets];
    let missing = Isolation::enter_requiring(options, &required).unwrap_err();
    assert_eq!(missing.missing, required);
}

/// The `undumpable-refused` role: someone else's policy refuses to clear the dumpable flag. The
/// isolation then enters no user namespace, in which every process of the user would hold the
/// right to read this one, and confirms neither the core-dump ban nor the empty network.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) fn undumpable_refused_role() {
    let before = fs::read_link("/proc/self/ns/user").unwrap();
    install_a_filter_answering(
        libc::SYS_prctl,
        Some(libc::PR_SET_DUMPABLE as u32),
        libc::EPERM,
    );
    let isolation = Isolation::enter();
    let after = fs::read_link("/proc/self/ns/user").unwrap();
    assert_eq!(after, before, "a user namespace was entered");
    assert!(
        !isolation.empty_network && !isolation.no_core_dumps,
        "{isolation:?}"
    );
}

/// The `own-pids` role: in a PID namespace of its own, as in a container, a tracer outside
/// it would read as none. The reading of memory is then unknown, not confirmed. Only a
/// child is in the new namespace. Where the limit allows a lock of all memory, a grandchild
/// in a further namespace has the child's number, 1, and must not take its lock for its own.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) fn own_pids_role() {
    use secret_protection_core::{Options, Outcome, Protection};
    // The namespaces it started in are read and kept here, as before an isolation enters its own:
    // the user namespace entered below is then no reason for the answer there, the PID namespace
    // alone is. Only a process that is not dumpable looks at them.
    // SAFETY: prctl takes integers.
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) }, 0);
    crate::support::check_memory_reading(Isolation::enter_for_window());
    if !crate::support::first_user_namespace() {
        crate::support::not_checked("a PID namespace apart from the user namespace around it");
    }
    super::enter_pid_namespace();
    // SAFETY: the process has one thread, so the child may go on as any process.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork: {}", io::Error::last_os_error());
    if child == 0 {
        let reading = Isolation::enter().outcome(Protection::NoMemoryReading);
        if reading != Outcome::Unknown {
            std::process::exit(1);
        }
        let locked = Isolation::enter_with(Options::new().lock_all_memory()).memory_locked;
        // SAFETY: mlockall and unshare take flags only; the grandchild ends at once, and this child
        // waits for it and reads its status.
        unsafe {
            // Where the crate holds no lock, the kernel is asked for the same one.
            let code = if !locked && libc::mlockall(ALL_MEMORY) == 0 {
                4
            } else if !locked {
                2
            } else if libc::unshare(libc::CLONE_NEWPID) != 0 {
                3
            } else {
                let grandchild = libc::fork();
                if grandchild == 0 {
                    libc::_exit(i32::from(Isolation::enter().memory_locked));
                }
                code_of_child(grandchild)
            };
            // Ends the child at once, without the parent's exit handlers.
            libc::_exit(code);
        }
    }
    assert!(child > 0, "{}", io::Error::last_os_error());
    let status = code_of_child(child);
    let left_out = |refused: &str| {
        let left_out = format!("nested lock ownership: {refused} was refused");
        crate::support::never_with_namespaces(&left_out);
        crate::support::not_checked(&left_out);
    };
    match status {
        2 => left_out("mlockall"),
        3 => left_out("the second PID namespace"),
        4 => panic!("the kernel locks all memory, and the crate holds no such lock"),
        code => assert_eq!(code, 0, "namespace child failed"),
    }
}

/// The `relayered` role: the kernel refuses the Landlock layer once, here for want of a free
/// descriptor, and the filter goes in without it. The next call tries the layer again and
/// records it with one more filter; a third call adds nothing.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) fn relayered_role() {
    use secret_protection_core::{Outcome, Protection};
    if landlock_abi() < 6 {
        crate::support::skip_role(
            "this kernel's Landlock has no signal scope: the second try is not checked",
        );
    }
    let scope = Protection::SignalsWithinLayer;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the struct and setrlimit reads one; both live for the calls.
    // The three standard streams are open, so a limit of three leaves no descriptor free.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
        let none_free = libc::rlimit {
            rlim_cur: 3,
            ..limit
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &none_free), 0);
    }
    let first = Isolation::enter();
    assert_eq!(first.outcome(scope), Outcome::Refused, "{first:?}");
    // SAFETY: as above.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
    let before = crate::seccomp_filters();
    let second = Isolation::enter();
    assert_eq!(second.outcome(scope), Outcome::Confirmed, "{second:?}");
    crate::holds_more_filters(before, 1);
    says_the_same(Isolation::enter(), second);
    crate::holds_more_filters(before, 1);
}

/// The `unlayered` role: the kernel knows Landlock, but refuses to apply the layer, as it
/// does beyond sixteen layers. The filter still goes in; the signal scope, which only the
/// layer brings, must read as refused, and writing files as refused by the filter.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) fn unlayered_role() {
    use secret_protection_core::{Outcome, Protection};
    install_a_filter_answering(libc::SYS_landlock_restrict_self, None, libc::EPERM);
    let isolation = Isolation::enter();
    assert!(
        isolation.no_file_changes && isolation.no_new_sockets,
        "{isolation:?}"
    );
    assert_eq!(
        isolation.outcome(Protection::SignalsWithinLayer),
        Outcome::Refused,
        "{isolation:?}"
    );
    says_the_same(Isolation::enter(), isolation);
}

/// The `unlisted` role: the kernel refuses to list directories, so no thread can be looked at
/// for a tracer: the reading of memory is unknown, and a program that requires the protection
/// stops. The count of threads comes from `/proc/self/status`, which needs no listing, so the
/// process is still taken for the one thread it is.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) fn unlisted_role() {
    use secret_protection_core::{Options, Outcome, Protection};
    install_a_filter_answering(libc::SYS_getdents64, None, libc::EACCES);
    let isolation = Isolation::enter();
    assert_eq!(
        isolation.outcome(Protection::NoMemoryReading),
        Outcome::Unknown,
        "{isolation:?}"
    );
    assert!(isolation.whole_process, "{isolation:?}");
    let required = [Protection::NoCoreDumps, Protection::NoMemoryReading];
    let missing = Isolation::enter_requiring(Options::new(), &required).unwrap_err();
    assert_eq!(missing.missing, [Protection::NoMemoryReading]);
}

/// The `nothing-applied` role: a process with another thread gets neither the filter nor the layer.
/// The report has no whole process, and the reason it gives claims neither for the calling thread.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) fn nothing_applied_role() {
    use secret_protection_core::{Outcome, Protection};
    install_a_filter_answering(libc::SYS_landlock_restrict_self, None, libc::EPERM);
    super::install_a_filter_refusing_filters();
    let (park, parked) = std::sync::mpsc::channel::<()>();
    let sibling = std::thread::spawn(move || {
        let _ = parked.recv();
    });
    let isolation = Isolation::enter();
    drop(park);
    sibling.join().unwrap();
    for none in [
        Protection::NoNewSockets,
        Protection::NoFileChanges,
        Protection::SignalsWithinLayer,
    ] {
        assert!(!isolation.has(none), "{isolation:?}");
    }
    assert_eq!(
        isolation.outcome(Protection::WholeProcess),
        Outcome::Refused,
        "{isolation:?}"
    );
    super::whole_process_is_not_claimed(isolation);
}

/// The `no-namespaces` role: the system refuses the three namespaces in one call, and would give
/// fewer of them. The report has no empty network, and the reason the test tells is that refusal.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) fn no_namespaces_role() {
    let all = libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWIPC;
    install_a_filter_answering(libc::SYS_unshare, Some(all as u32), libc::ENOSPC);
    let isolation = Isolation::enter();
    assert!(!isolation.empty_network, "{isolation:?}");
    let refused = std::io::Error::from_raw_os_error(libc::ENOSPC);
    let why = super::no_empty_network();
    assert!(
        why.ends_with(&format!("in one call were refused: {refused}")),
        "{why}"
    );
}

/// The `old-marks` role: a filter that answers the mark of this crate's 0.1 line, as one put in
/// through another dependency of the same program does, is not taken for this version's: the
/// call puts its own filter in, and the option it asked for holds.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) fn old_marks_role() {
    use secret_protection_core::{Options, Outcome, Protection};
    // "SPC1" answered with every bit that line's mark had.
    install_a_filter_answering(libc::SYS_prctl, Some(0x5350_4331), 0xE00 | 0x3F);
    let before = crate::seccomp_filters();
    let isolation = Isolation::enter_with(Options::new().refuse_file_locks());
    crate::holds_more_filters(before, 1);
    assert_eq!(
        isolation.outcome(Protection::FileLocksRefused),
        Outcome::Confirmed,
        "{isolation:?}"
    );
}

/// The speculation roles. In `speculating` the kernel refuses to turn speculation off; in
/// `unspeculated` it does not say how speculation stands, as AArch64 does for indirect
/// branches. A refusal reads as refused unless the processor needs no limit, what cannot be
/// read as unknown, and a program that requires the protection stops.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) fn speculation_role(readable: bool) {
    use secret_protection_core::{Options, Outcome, Protection};
    // PR_GET_SPECULATION_CTRL and PR_SET_SPECULATION_CTRL.
    let (get, set) = (52, 53);
    let limited = Protection::SpeculationLimited;
    let expected = if readable {
        install_a_filter_answering(libc::SYS_prctl, Some(set), libc::EPERM);
        let isolation = Isolation::enter();
        speculation_is_limited_as_reported(isolation);
        if isolation.speculation_limited {
            // Limited without a call, so a refused one changes nothing.
            eprintln!(
                "{}the processor needs no speculation limit, or it is on for good; a refused \
                 limit was not exercised",
                crate::support::NOT_CHECKED
            );
            Outcome::Confirmed
        } else {
            Outcome::Refused
        }
    } else {
        install_a_filter_answering(libc::SYS_prctl, Some(get), libc::ENODEV);
        Outcome::Unknown
    };
    let isolation = Isolation::enter();
    assert_eq!(isolation.outcome(limited), expected, "{isolation:?}");
    assert_eq!(
        Isolation::enter_requiring(Options::new(), &[limited]).is_ok(),
        expected == Outcome::Confirmed
    );
}

/// The other `asked-again` roles: `asked_again_role` where the kernel does not say how speculation
/// stands, as on processors without the control, where it has no Landlock, and where it takes no
/// filter of this crate's, as on processors that the crate writes none for.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) fn asked_again_lacking_role(role: &str) {
    use secret_protection_core::{Options, Outcome, Protection as P, Reach};
    let (lacking, outcome) = match role {
        "asked-again-unspeculated" => {
            // PR_GET_SPECULATION_CTRL.
            install_a_filter_answering(libc::SYS_prctl, Some(52), libc::ENODEV);
            (P::SpeculationLimited, Outcome::Unknown)
        }
        "asked-again-unlayered" => {
            install_a_filter_answering(libc::SYS_landlock_create_ruleset, None, libc::ENOSYS);
            (P::SignalsWithinLayer, Outcome::Refused)
        }
        _ => {
            install_a_filter_refusing_filters();
            (P::NoNewSockets, Outcome::Refused)
        }
    };
    super::asked_again_role(Some((lacking, outcome)));
    if role == "asked-again-unfiltered" {
        // A policy of one thread's own is not taken for the process's.
        let own = std::thread::spawn(|| {
            install_a_filter_answering(libc::SYS_execve, None, libc::EACCES);
            Isolation::enter_with(Options::new()).measures()
        });
        let own = own.join().unwrap();
        let programs = own.iter().find(|own| own.protection == P::NoNewPrograms);
        let found = programs.map(|programs| (programs.outcome, programs.reach));
        assert_eq!(found, Some((Outcome::Unknown, Reach::Thread)));
    }
}

/// Installs a filter that answers `call` with `error`, whatever its first argument or only
/// for `first`, and allows every other call.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
fn install_a_filter_answering(call: libc::c_long, first: Option<u32>, error: i32) {
    let instruction = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let allow = instruction(0x06, 0, 0, libc::SECCOMP_RET_ALLOW);
    // Load the call's number; any other call is allowed.
    let mut program = vec![
        instruction(0x20, 0, 0, 0),
        instruction(0x15, 1, 0, call as u32),
        allow,
    ];
    if let Some(first) = first {
        // The low half of the first argument, which lies first on these machines.
        program.extend([
            instruction(0x20, 0, 0, 16),
            instruction(0x15, 1, 0, first),
            allow,
        ]);
    }
    program.push(instruction(
        0x06,
        0,
        0,
        libc::SECCOMP_RET_ERRNO | error as u32,
    ));
    let filter = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: prctl takes integers, and seccomp a pointer to instructions that live for the call;
    // the kernel copies them.
    unsafe {
        assert_eq!(
            libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong
            ),
            0
        );
        // Not by prctl, which a role may have had refused.
        assert_eq!(
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                0u32,
                &raw const filter
            ),
            0
        );
    }
}

/// The `traced` roles: once the test has attached to the first thread, enters the isolation,
/// from that thread or from a `sibling`, and says whether its memory is reported unreadable.
pub(crate) fn traced_role(sibling: bool) {
    let report = || {
        let mut byte = [0];
        io::stdin().read_exact(&mut byte).unwrap();
        let isolation = Isolation::enter();
        println!(
            "{}",
            if isolation.no_memory_reading {
                "unreadable"
            } else {
                "readable"
            }
        );
    };
    if sibling {
        std::thread::spawn(report).join().unwrap();
    } else {
        report();
    }
    super::super::idle();
}
