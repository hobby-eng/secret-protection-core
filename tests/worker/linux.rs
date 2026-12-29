//! Linux worker integration roles.
use super::*;

/// A failed call must have collected the child before the Worker is dropped.
pub(super) fn a_failed_call_ends_the_worker_before_it_is_dropped() {
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    let id = worker.call(b"pid", 16).unwrap();
    let id = std::str::from_utf8(id.as_bytes()).unwrap().parse().unwrap();
    assert_eq!(observed_child(id), ChildState::Running);
    assert!(too_long(&worker.call(b"huge", 10)));
    assert_eq!(
        observed_child(id),
        ChildState::Collected,
        "worker was not collected"
    );
}

/// The `unsignalling` roles: a program that isolated itself after it started a worker, by which
/// its own thread can signal the worker no more. The one that waits for the worker was there
/// before, and still ends a worker that does not end by itself. Where `Options::all_threads` took
/// that thread in too, ending the worker returns in time, without the wait after a signal that
/// nobody sent, and says that the worker is left behind.
pub(super) fn unsignalling(options: Options) {
    use secret_protection_core::{Isolation, Protection};
    const GRACE: Duration = Duration::from_secs(3);
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    worker.set_end_grace(GRACE);
    let (gate, id) = exit_gate(&mut worker);
    let can_force = linux_pidfd(&id);
    let number = id.parse().unwrap();
    // Asked apart from the crate, which would else decide by itself what is checked here.
    let abi = support::landlock_abi();
    let isolation = Isolation::enter_with(options);
    // SAFETY: kill with signal 0 only asks whether a signal could be sent.
    let own = unsafe { libc::kill(id.parse().unwrap(), 0) } == 0;
    let scoped = [
        Protection::SignalsWithinLayer,
        Protection::SignalsToSelfOnly,
    ]
    .map(|protection| isolation.outcome(protection));
    assert_eq!(
        own,
        !scoped.contains(&secret_protection_core::Outcome::Confirmed),
        "{isolation:?}"
    );
    if own {
        assert!(
            abi < 6,
            "Landlock ABI {abi} has a signal scope: {isolation:?}"
        );
        support::not_checked("a worker ended by another thread: this kernel has no signal scope");
    }
    // The grace by the clock beside the call alone: the count's own thread starts and ends around
    // it.
    let ((ended, took), unpaused) = unpaused(|_| {
        let start = std::time::Instant::now();
        (worker.end(), start.elapsed())
    });
    assert_eq!(
        ended,
        can_force && (own || !isolation.whole_process),
        "{isolation:?}"
    );
    assert!(took >= GRACE, "a worker ended before its grace: {took:?}");
    if ended {
        assert_eq!(observed_child(number), ChildState::Collected);
    } else {
        // Well before the end of the wait after a signal, which is as long as the grace.
        assert!(unpaused < GRACE * 5 / 3, "{unpaused:?}");
    }
    drop(gate);
    within(Duration::from_secs(20), move || {
        while observed_child(number) != ChildState::Collected {
            std::thread::sleep(Duration::from_millis(10));
        }
    });
}

pub(super) fn role(name: &str) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env(ROLE, name)
        .output()
        .unwrap();
    super::support::role_ended(name, output.status, &output.stderr);
}

/// The answer of a filter that refuses a call with `error`.
const fn errno(error: i32) -> u32 {
    libc::SECCOMP_RET_ERRNO | error as u32
}

/// Installs a filter, which a started worker inherits, that gives `calls` the answers named
/// and allows every other call.
fn refuse(calls: &[(libc::c_long, u32)]) {
    let instruction = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    // Load the call's number, then answer or go on, call by call.
    let mut program = vec![instruction(0x20, 0, 0, 0)];
    for &(call, answer) in calls {
        program.push(instruction(0x15, 0, 1, call as u32));
        program.push(instruction(0x06, 0, 0, answer));
    }
    program.push(instruction(0x06, 0, 0, libc::SECCOMP_RET_ALLOW));
    install(&mut program);
}

/// Installs a filter, which a started worker inherits, that refuses every open for both
/// reading and writing, as a worker opens /dev/null, and allows every other call.
fn refuse_read_write_opens() {
    let instruction = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    // The flags are the third argument of openat; their two lowest bits say how it opens.
    install(&mut [
        instruction(0x20, 0, 0, 0),
        instruction(0x15, 0, 4, libc::SYS_openat as u32),
        instruction(0x20, 0, 0, 32),
        instruction(0x54, 0, 0, libc::O_ACCMODE as u32),
        instruction(0x15, 0, 1, libc::O_RDWR as u32),
        instruction(0x06, 0, 0, errno(libc::EACCES)),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
    ]);
}

/// Installs `program` as a filter of this process and of what it starts.
fn install(program: &mut [libc::sock_filter]) {
    let filter = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: prctl takes integers and, for the filter, a pointer to instructions that live
    // for the call; the kernel copies them.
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
        assert_eq!(
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                &raw const filter,
                0 as libc::c_ulong,
                0 as libc::c_ulong
            ),
            0
        );
    }
}

/// The `unexamined` role: a sandbox refuses `fstat` on one descriptor. The list of descriptors
/// still reads, says it is not whole, and gives that one as unknown, never a kind it was not
/// seen to be; the others keep their kinds.
pub(super) fn unexamined() {
    use secret_protection_core::ChannelKind;
    use std::os::fd::AsRawFd;
    let hidden = std::fs::File::open("/dev/null").unwrap();
    let target = u32::try_from(hidden.as_raw_fd()).unwrap();
    let instruction = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let refused = libc::SECCOMP_RET_ERRNO | libc::EACCES as u32;
    // The call's number; for each way to `fstat`, the descriptor in its first argument.
    let mut program = vec![
        instruction(0x20, 0, 0, 0),
        instruction(0x15, 2, 0, libc::SYS_fstat as u32),
        instruction(0x15, 1, 0, libc::SYS_newfstatat as u32),
        instruction(0x15, 0, 3, libc::SYS_statx as u32),
        instruction(0x20, 0, 0, 16),
        instruction(0x15, 0, 1, target),
        instruction(0x06, 0, 0, refused),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
    ];
    install(&mut program);
    let open = secret_protection_core::open_channels().unwrap();
    assert!(!open.complete, "{open:?}");
    let kind = |descriptor: i32| {
        let channel = open
            .channels
            .iter()
            .find(|channel| channel.descriptor == descriptor);
        channel.map(|channel| (channel.kind, channel.writable))
    };
    assert_eq!(kind(hidden.as_raw_fd()), Some((ChannelKind::Unknown, None)));
    assert!(
        kind(2).is_some_and(|(kind, _)| kind != ChannelKind::Unknown),
        "{open:?}"
    );
}

/// The `unwaited` role: a program that ignores SIGCHLD, as many services do, has its ended
/// children taken off the system's list at once. Ending its worker still says that it ended.
pub(super) fn unwaited() {
    // SAFETY: sets the action of one signal to the system's own "ignore".
    let before = unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
    assert_ne!(before, libc::SIG_ERR);
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    assert_eq!(worker.call(b"public", 100).unwrap().as_bytes(), b"cilbup");
    assert!(worker.end(), "the worker was not seen to end");
}

/// Without a readable list of descriptors the worker cannot know what it holds: it says so,
/// and the parent ends it before any request. A list cut short is not complete for
/// `open_channels` either.
pub(super) fn without_listing() {
    refuse(&[(libc::SYS_getdents64, errno(libc::EACCES))]);
    match Worker::start(Options::new(), &[]) {
        Err(WorkerError::Unclean) => {}
        other => panic!("{other:?}"),
    }
    let open = secret_protection_core::open_channels().unwrap();
    assert!(!open.complete, "{open:?}");
}

/// Without a writable `/dev/null`, refusing an oversized request still closes the channel, while
/// the worker is there: it ends only once its gate opens, and a call that waited for that would
/// end the role. Later calls on the same worker return `BrokenPipe`.
pub(super) fn without_null() {
    const GRACE: Duration = Duration::from_millis(1500);
    refuse_read_write_opens();
    within(Duration::from_secs(20), || {
        let mut worker = Worker::start(Options::new(), &[]).unwrap();
        worker.set_end_grace(GRACE);
        let (gate, _id) = exit_gate(&mut worker);
        let start = std::time::Instant::now();
        assert!(broken_off(&worker.call(&vec![b'x'; MOST + 1], 10)));
        // A worker that had ended would be given no grace.
        let took = start.elapsed();
        assert!(took >= GRACE, "the worker was gone: {took:?}");
        assert_eq!(
            worker.call(b"public", 10).unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        drop(gate);
    });
}

/// A worker that cannot leave its parent's session says so and gets no request, on the
/// terminal as well, where the session would let it type into the shell: by whatever error a filter
/// refuses it. One that dies before it reports is an error of the start, at once: here the kernel
/// kills it at the same call. A worker that may only not ask for its session leads one all the same.
pub(super) fn without_setsid() {
    refuse(&[(libc::SYS_getsid, errno(libc::EPERM))]);
    drop(Worker::start(Options::new(), &[]).unwrap());
    for refusal in [libc::EPERM, libc::EACCES, libc::ENOSYS, libc::ETIMEDOUT] {
        refuse(&[(libc::SYS_setsid, errno(refusal))]);
        let error = Worker::start(Options::new(), &[]).unwrap_err();
        assert!(matches!(error, WorkerError::Unclean), "{error:?}");
        assert_eq!(error.to_string(), "the worker's start was not clean");
        let error = Worker::start_on_terminal(Options::new(), &required()).unwrap_err();
        assert!(matches!(error, WorkerError::Unclean), "{error:?}");
        // Nor does a deadline change that, unless it comes first: then the start is late, by
        // whatever it failed at that moment.
        let minute = Duration::from_secs(60);
        let error = Worker::start_within(Options::new(), &[], minute).unwrap_err();
        assert!(matches!(error, WorkerError::Unclean), "{error:?}");
        for turn in 0..100 {
            let soon = Duration::from_micros(100 + 20 * turn);
            match Worker::start_within(Options::new(), &[], soon).unwrap_err() {
                WorkerError::Unclean => {}
                WorkerError::Start(late) if late.kind() == std::io::ErrorKind::TimedOut => {}
                other => panic!("{soon:?}: {other:?}"),
            }
        }
    }
    // The killed worker would leave a core dump, or hold up its end until one is collected.
    crate::support::keep_collectors_out();
    refuse(&[(libc::SYS_setsid, libc::SECCOMP_RET_KILL_PROCESS)]);
    let error = Worker::start(Options::new(), &[]).unwrap_err();
    let said = error.to_string();
    assert!(said.starts_with("the start of the worker failed"), "{said}");
    let WorkerError::Start(cause) = error else {
        panic!("{error:?}");
    };
    assert_eq!(cause.kind(), std::io::ErrorKind::UnexpectedEof);
}

/// This child changes only the descriptor table of its own thread.
pub(super) fn separate_table() {
    use std::os::fd::AsRawFd;
    let worker = std::thread::spawn(|| {
        // SAFETY: unshare takes only flags and preserves the caller's existing descriptors.
        if unsafe { libc::unshare(libc::CLONE_FILES) } != 0 {
            return false;
        }
        let files: Vec<_> = (0..8)
            .map(|_| std::fs::File::open("/dev/null").unwrap())
            .collect();
        let report = secret_protection_core::open_channels().unwrap();
        assert!(report.complete);
        assert!(files.iter().all(|f| {
            report
                .channels
                .iter()
                .any(|c| c.descriptor == f.as_raw_fd())
        }));
        true
    });
    if !worker.join().unwrap() {
        support::skip_role_off_ci("the host denied a separate descriptor table");
    }
}

fn kernel_secret(secret: &Secret) -> bool {
    let addr = secret.as_bytes().as_ptr() as usize;
    crate::support::proc_text("/proc/self/maps")
        .unwrap()
        .lines()
        .any(|line| {
            let Some((range, _)) = line.split_once(' ') else {
                return false;
            };
            let Some((start, end)) = range.split_once('-') else {
                return false;
            };
            let start = usize::from_str_radix(start, 16).unwrap();
            let end = usize::from_str_radix(end, 16).unwrap();
            (start..end).contains(&addr) && line.ends_with("/secretmem (deleted)")
        })
}

pub(super) fn memory_baseline() {
    println!("{}", kernel_secret(&Secret::zeroed(8)));
}

pub(super) fn first_reply() {
    // Asked apart from the crate, which would else decide by itself whether this is checked, and
    // again below: other processes of this user may hold the room for a while.
    let room = crate::secret_pages::gives(1);
    let baseline = std::process::Command::new(std::env::current_exe().unwrap())
        .env(ROLE, "memory-baseline")
        .output()
        .unwrap();
    assert!(baseline.status.success());
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    let reply = worker.call(b"public", 16).unwrap();
    let lay_there = [kernel_secret(&reply), baseline.stdout == b"true\n"];
    assert!(worker.end());
    if lay_there != [true; 2] {
        assert!(
            !(room && crate::secret_pages::gives(1)),
            "the kernel gives secret memory; whether the reply and the control process's secret \
             lay in it: {lay_there:?}"
        );
        support::skip_role("the kernel gives no secret memory, or not all the time");
    }
}
