// long: every check of what Linux and Android refuse, each beside its role, read best whole.
//! What Linux and Android show of an isolated process: the checks and the roles of their own.
#![allow(
    clippy::useless_conversion,
    reason = "a call's answer is a c_long, which is the c_int or u32 it is converted to on 32-bit ARM"
)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::mem::size_of;
use std::net::{TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener};
use std::path::Path;
use std::ptr;

use secret_protection_core::{Isolation, Secret};

use crate::support::landlock_abi;

#[path = "../support/inhibit.rs"]
mod inhibit;
mod roles;
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
mod threads;

pub(crate) use roles::*;
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(crate) use threads::*;

/// Requests of linux/fsverity.h, linux/fscrypt.h and linux/btrfs.h that change a file or make
/// a folder through a descriptor open only for reading.
const FS_IOC_ENABLE_VERITY: u32 = 0x4080_6685;
const FS_IOC_SET_ENCRYPTION_POLICY: u32 = 0x800c_6613;
const BTRFS_IOC_SUBVOL_CREATE: u32 = 0x5000_940e;

/// Calls that the filter refuses whatever their arguments, by libc's numbers, a source of
/// their own beside the filter's table, and by Linux 7.0's where libc 0.2.191 lacks them.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
const REFUSED_CALLS: &[libc::c_long] = &[
    libc::SYS_socket,
    libc::SYS_socketpair,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_ptrace,
    libc::SYS_process_vm_writev,
    libc::SYS_pidfd_getfd,
    libc::SYS_kcmp,
    libc::SYS_process_madvise,
    libc::SYS_ioprio_set,
    libc::SYS_open_by_handle_at,
    // Linux on riscv64 and loongarch64 has no renameat, and no filter.
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_endian = "little"
    ))]
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_unlinkat,
    libc::SYS_mkdirat,
    libc::SYS_mknodat,
    libc::SYS_linkat,
    libc::SYS_symlinkat,
    libc::SYS_truncate,
    libc::SYS_fallocate,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_fchown,
    libc::SYS_fchownat,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_fsetxattr,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
    libc::SYS_fremovexattr,
    libc::SYS_utimensat,
    libc::SYS_mount,
    452, // fchmodat2
    463, // setxattrat
    466, // removexattrat
    469, // file_setattr
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_mount_setattr,
    467, // open_tree_attr
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_accept,
    libc::SYS_accept4,
    libc::SYS_sendmmsg,
    libc::SYS_msgget,
    libc::SYS_msgsnd,
    libc::SYS_msgrcv,
    libc::SYS_msgctl,
    libc::SYS_shmget,
    libc::SYS_shmat,
    libc::SYS_shmctl,
    libc::SYS_shmdt,
    libc::SYS_semget,
    libc::SYS_semop,
    libc::SYS_semtimedop,
    libc::SYS_semctl,
    libc::SYS_mq_open,
    libc::SYS_mq_unlink,
    libc::SYS_mq_timedsend,
    libc::SYS_mq_timedreceive,
    libc::SYS_mq_notify,
    libc::SYS_mq_getsetattr,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_keyctl,
    libc::SYS_process_vm_readv,
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_userfaultfd,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
];
/// The older calls that x86-64 has and AArch64 does not.
#[cfg(target_arch = "x86_64")]
const OLDER_CALLS: &[libc::c_long] = &[
    libc::SYS_creat,
    libc::SYS_rename,
    libc::SYS_unlink,
    libc::SYS_rmdir,
    libc::SYS_mkdir,
    libc::SYS_mknod,
    libc::SYS_link,
    libc::SYS_symlink,
    libc::SYS_chmod,
    libc::SYS_chown,
    libc::SYS_lchown,
    libc::SYS_utime,
    libc::SYS_utimes,
    libc::SYS_futimesat,
];
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
const OLDER_CALLS: &[libc::c_long] = &[];

/// Even a single thread entering isolation lowers the hard core dump limit for the
/// whole process. The later abort timing check needs the runner's original limit.
pub(super) fn isolated_thread_role() {
    if crate::support::LINUX_SECCOMP {
        an_isolated_thread_is_refused_what_the_filter_names();
    } else {
        a_thread_without_seccomp_reports_its_protections();
    }
}

/// In a thread of its own, so that the rest of the test process stays free: what the filter
/// and Landlock refuse is refused, and what a secret command needs still works.
fn an_isolated_thread_is_refused_what_the_filter_names() {
    let folder = std::env::temp_dir().join(format!(
        "secret-protection-core-isolation-{}",
        std::process::id()
    ));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&folder).unwrap();
    let file = folder.join("file");
    fs::write(&file, "public").unwrap();
    // Opened before: /dev/ptmx opens only for reading and writing.
    let (_controller, terminal) = crate::pty::pseudo_terminal().unwrap();
    let mut idle = super::child("idle");
    let secret_memory = is_secret_memory(&Secret::with_capacity(1));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let unconnected = tcp_socket();
    let name = format!("secret-protection-core-{}", std::process::id());
    let _abstract_listener = abstract_listener(&name);
    let unix_unconnected = unix_socket();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (connected, peer) = UnixDatagram::pair().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let isolation = Isolation::enter();
            crate::support::check_memory_reading(isolation);
            assert!(
                isolation.no_core_dumps && isolation.no_new_sockets && isolation.no_file_changes,
                "{isolation:?}"
            );
            assert!(!isolation.whole_process && !isolation.empty_network);
            whole_process_is_not_claimed(isolation);
            // Confirmed for this thread alone: the rule for every thread refuses it, and says why.
            let wide = isolation
                .require_process_wide(&[secret_protection_core::Protection::NoNewSockets])
                .unwrap_err();
            for missing in [
                secret_protection_core::Protection::WholeProcess,
                secret_protection_core::Protection::NoNewSockets,
            ] {
                assert!(wide.missing.contains(&missing), "{:?}", wide.missing);
            }
            // A thread it starts holds its filter, which a further call finds although the
            // process has other threads: no filter is added.
            let filters = super::seccomp_filters();
            std::thread::scope(|inner| {
                inner.spawn(|| {
                    says_the_same(Isolation::enter(), isolation);
                    super::holds_more_filters(filters, 0);
                });
            });
            // The filter's own targets: the calls exist under these numbers there.
            #[cfg(all(
                any(target_arch = "x86_64", target_arch = "aarch64"),
                target_endian = "little"
            ))]
            calls_are_refused(idle.id());
            #[cfg(all(
                any(target_arch = "x86_64", target_arch = "aarch64"),
                target_endian = "little"
            ))]
            other_processes_are_out_of_reach(idle.id());
            connecting_is_refused(&unconnected, listener.local_addr().unwrap().port());
            abstract_connecting_is_refused(&unix_unconnected, &name);
            sockets_opened_before_keep_only_their_connection(
                &udp,
                udp_receiver.local_addr().unwrap(),
                &connected,
                &peer,
            );
            the_dump_settings_cannot_be_undone();
            signals_reach_no_other_process(idle.id());
            speculation_is_limited_as_reported(isolation);
            files_stay_as_they_are(&folder, &file);
            what_a_secret_command_needs_still_works(&terminal, secret_memory);
            the_terminal_takes_no_typed_input(&terminal);
        });
    });
    // The rest of the process is not isolated.
    TcpListener::bind("127.0.0.1:0").unwrap();
    fs::rename(&file, folder.join("renamed")).unwrap();
    idle.stdin = None;
    idle.wait().unwrap();
    fs::remove_file(folder.join("renamed")).unwrap();
    fs::remove_dir(&folder).unwrap();
}

/// The fallback can confirm the dump limit and may install Landlock without a seccomp filter.
fn a_thread_without_seccomp_reports_its_protections() {
    let isolation = std::thread::spawn(|| {
        Isolation::enter_with(secret_protection_core::Options::new().all_threads())
    })
    .join()
    .unwrap();
    assert!(
        isolation.no_core_dumps && !isolation.whole_process,
        "{isolation:?}"
    );
    assert!(!isolation.no_new_sockets, "{isolation:?}");
    assert!(!isolation.no_file_changes, "{isolation:?}");
    assert!(!isolation.no_new_programs, "{isolation:?}");
}

/// Installs a filter that allows every call, as the system or a container installs one of its
/// own before a program starts.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(super) fn install_a_foreign_filter() {
    let mut allow = [libc::sock_filter {
        code: 0x06, // BPF_RET | BPF_K
        jt: 0,
        jf: 0,
        k: libc::SECCOMP_RET_ALLOW,
    }];
    let program = libc::sock_fprog {
        len: 1,
        filter: allow.as_mut_ptr(),
    };
    // SAFETY: prctl takes integers and, for the filter, a pointer to one instruction that
    // lives for the call; the kernel copies it.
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
                &raw const program,
                0 as libc::c_ulong,
                0 as libc::c_ulong
            ),
            0
        );
    }
}

/// In a thread of its own: a first call without options refuses neither file locks nor
/// `sendmsg`; a call with them adds one filter that refuses both; further calls, with or
/// without them, add none and keep them.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(super) fn options_add_one_filter_at_most() {
    use secret_protection_core::{Options, Protection};
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let before = super::seccomp_filters();
            let plain = Isolation::enter();
            assert!(
                !plain.file_locks_refused && !plain.sendmsg_refused,
                "{plain:?}"
            );
            super::holds_more_filters(before, 1);
            let options = Options::new().refuse_file_locks().refuse_sendmsg();
            let required = [Protection::FileLocksRefused, Protection::SendmsgRefused];
            let strict = Isolation::enter_requiring(options, &required).unwrap();
            super::holds_more_filters(before, 2);
            says_the_same(Isolation::enter_with(options), strict);
            says_the_same(Isolation::enter(), strict);
            super::holds_more_filters(before, 2);
            // Signals only to the process itself, with one more filter.
            let options = options.signals_to_self_only();
            let own = Isolation::enter_with(options);
            assert!(own.signals_to_self_only, "{own:?}");
            // The Landlock scope is a claim of its own, by what the layer brought.
            assert_eq!(own.signals_within_layer, landlock_abi() >= 6, "{own:?}");
            super::holds_more_filters(before, 3);
            // SAFETY: kill with signal 0 only checks; getppid and getpid take nothing. A
            // signal through a descriptor of a process is refused whatever the descriptor.
            unsafe {
                assert_eq!(
                    error_of(libc::kill(libc::getppid(), 0).into()),
                    Some(libc::EACCES)
                );
                assert_eq!(libc::kill(libc::getpid(), 0), 0);
                let own_process = libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0);
                assert!(own_process >= 0);
                // pidfd_open returned a fresh descriptor owned only by this role.
                let own_process = OwnedFd::from_raw_fd(i32::try_from(own_process).unwrap());
                let sent = libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    own_process.as_raw_fd(),
                    0,
                    0,
                    0,
                );
                assert_eq!(error_of(sent), Some(libc::EACCES));
            }
            let file = File::open("/dev/null").unwrap();
            // SAFETY: flock and fcntl take a descriptor and integers, or a struct that lives
            // for the call, and the filter refuses them before the kernel reads it.
            unsafe {
                let locked = libc::flock(file.as_raw_fd(), libc::LOCK_EX);
                assert_eq!(error_of(locked.into()), Some(libc::EACCES));
                // A lease is a lock that other processes see and wait for.
                let leased = libc::fcntl(file.as_raw_fd(), libc::F_SETLEASE, libc::F_RDLCK);
                assert_eq!(error_of(leased.into()), Some(libc::EACCES), "F_SETLEASE");
                // An owner of the descriptor would get its signals, whatever process it is.
                let owner = libc::fcntl(file.as_raw_fd(), libc::F_SETOWN, libc::getppid());
                assert_eq!(error_of(owner.into()), Some(libc::EACCES), "F_SETOWN");
                // `struct f_owner_ex`, F_OWNER_PID and F_SETOWN_EX of linux/fcntl.h, which
                // libc 0.2.191 lacks.
                #[repr(C)]
                struct OwnerEx {
                    kind: libc::c_int,
                    pid: libc::pid_t,
                }
                let named = OwnerEx {
                    kind: 1,
                    pid: libc::getppid(),
                };
                let owner = libc::fcntl(file.as_raw_fd(), 15, &raw const named);
                assert_eq!(error_of(owner.into()), Some(libc::EACCES), "F_SETOWN_EX");
                // F_SETSIG, and O_ASYNC, with which a terminal names its foreground group itself;
                // other flags still change.
                // F_SETSIG is 10; libc 0.2.191 names it on few systems.
                let signal = libc::fcntl(file.as_raw_fd(), 10, libc::SIGIO);
                assert_eq!(error_of(signal.into()), Some(libc::EACCES), "F_SETSIG");
                let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
                let made = libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_ASYNC);
                assert_eq!(error_of(made.into()), Some(libc::EACCES), "O_ASYNC");
                let plain = libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
                assert_eq!(plain, 0, "O_NONBLOCK");
                // F_SETDELEG of Linux 7.0, a delegated lease, which libc 0.2.191 lacks.
                let delegated = libc::fcntl(file.as_raw_fd(), 1040, 0);
                assert_eq!(error_of(delegated.into()), Some(libc::EACCES), "F_SETDELEG");
            }
            // The strict mode names what it lacks.
            let missing =
                Isolation::enter_requiring(Options::new(), &[Protection::MicrosoftSignedOnly]);
            assert_eq!(
                missing.map_err(|error| error.missing),
                Err(vec![Protection::MicrosoftSignedOnly])
            );
        });
    });
}

/// With the signal option alone, the fcntl rule refuses owners, F_SETSIG and O_ASYNC, and lets
/// locks and other flags through, which only the lock option would refuse.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(super) fn the_signal_option_alone_refuses_owners_and_async() {
    use secret_protection_core::Options;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let own = Isolation::enter_with(Options::new().signals_to_self_only());
            assert!(
                own.signals_to_self_only && !own.file_locks_refused,
                "{own:?}"
            );
            let file = File::open("/dev/null").unwrap();
            let fd = file.as_raw_fd();
            // SAFETY: fcntl and flock take a descriptor and integers.
            unsafe {
                let owner = libc::fcntl(fd, libc::F_SETOWN, libc::getppid());
                assert_eq!(error_of(owner.into()), Some(libc::EACCES), "F_SETOWN");
                // F_SETSIG is 10; libc 0.2.191 names it on few systems.
                assert_eq!(
                    error_of(libc::fcntl(fd, 10, libc::SIGIO).into()),
                    Some(libc::EACCES)
                );
                let flags = libc::fcntl(fd, libc::F_GETFL);
                let made = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_ASYNC);
                assert_eq!(error_of(made.into()), Some(libc::EACCES), "O_ASYNC");
                assert_eq!(libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK), 0);
                assert_eq!(libc::flock(fd, libc::LOCK_SH), 0, "flock");
            }
        });
    });
}

/// Two threads started side by side, neither from the other, each install a filter of their
/// own, once.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(super) fn sibling_threads_get_one_filter_each() {
    let before = super::seccomp_filters();
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                for _ in 0..3 {
                    assert!(Isolation::enter().no_file_changes);
                }
                super::holds_more_filters(before, 1);
            });
        }
    });
    super::holds_more_filters(before, 0);
}

/// Installs a filter that refuses to install another filter through prctl, with EPERM, and
/// allows every other call.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(super) fn install_a_filter_refusing_filters() {
    let instruction = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let mut program = [
        instruction(0x20, 0, 0, 0), // load the call's number
        instruction(0x15, 0, 3, libc::SYS_prctl as u32),
        instruction(0x20, 0, 0, 16), // load the option
        instruction(0x15, 0, 1, libc::PR_SET_SECCOMP as u32),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
        instruction(0x06, 0, 0, libc::SECCOMP_RET_ALLOW),
    ];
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

#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
fn calls_are_refused(idle: u32) {
    for &number in REFUSED_CALLS.iter().chain(OLDER_CALLS) {
        // SAFETY: a descriptor of -1 and null pointers: without the filter, every call fails at
        // once and changes nothing.
        let result = unsafe { libc::syscall(number, -1_i64, 0_i64, 0_i64, 0_i64, 0_i64, 0_i64) };
        assert_eq!(error_of(result), Some(libc::EACCES), "call {number}");
    }
    let pid = libc::pid_t::try_from(idle).unwrap();
    // SAFETY: attaching passes no memory; it would stop the idle child, which the test ends.
    let attach = unsafe { libc::ptrace(libc::PTRACE_ATTACH, pid, 0_i64, 0_i64) };
    assert_eq!(error_of(attach), Some(libc::EACCES), "ptrace");
    // openat2, whose flags the filter cannot read, and a call newer than Linux 7.0.
    for number in [437, 472] {
        // SAFETY: as above.
        let result = unsafe { libc::syscall(number, -1_i64, 0_i64, 0_i64, 0_i64) };
        assert_eq!(error_of(result), Some(libc::ENOSYS), "call {number}");
    }
}

/// Limits, scheduling and pages of another process are refused; this process's own stay open.
/// Only where the filter is written, which also has every call checked here.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
fn other_processes_are_out_of_reach(idle: u32) {
    let pid = libc::pid_t::try_from(idle).unwrap();
    // SAFETY: each call reads or writes only the values given, which live for the call; with
    // the filter the calls on the idle child change nothing, and without it they change only
    // that child, which the test ends.
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        let other = libc::syscall(
            libc::SYS_prlimit64,
            pid,
            libc::RLIMIT_CORE,
            0_i64,
            &raw mut limit,
        );
        assert_eq!(error_of(other), Some(libc::EACCES), "prlimit64");
        // The caller names itself 0; its own number is refused too, since a child of `fork`
        // inherits the filter and that number would name its parent.
        let own = libc::syscall(
            libc::SYS_prlimit64,
            0,
            libc::RLIMIT_CORE,
            0_i64,
            &raw mut limit,
        );
        assert_eq!(own, 0, "prlimit64 of 0");
        let by_number = libc::syscall(
            libc::SYS_prlimit64,
            libc::getpid(),
            libc::RLIMIT_CORE,
            0_i64,
            &raw mut limit,
        );
        assert_eq!(
            error_of(by_number),
            Some(libc::EACCES),
            "prlimit64 by number"
        );
        let lowered = libc::setpriority(libc::PRIO_PROCESS, pid as libc::id_t, 19);
        assert_eq!(error_of(lowered.into()), Some(libc::EACCES), "setpriority");
        let mut cpus: libc::cpu_set_t = std::mem::zeroed();
        let size = size_of::<libc::cpu_set_t>();
        assert_eq!(libc::sched_getaffinity(0, size, &raw mut cpus), 0);
        let moved = libc::sched_setaffinity(pid, size, &raw const cpus);
        assert_eq!(
            error_of(moved.into()),
            Some(libc::EACCES),
            "sched_setaffinity"
        );
        assert_eq!(libc::sched_setaffinity(0, size, &raw const cpus), 0);
        let pages = libc::syscall(libc::SYS_move_pages, pid, 0_i64, 0_i64, 0_i64, 0_i64, 0_i64);
        assert_eq!(error_of(pages), Some(libc::EACCES), "move_pages");
        // Without the filter each fails otherwise, at its null or zero arguments.
        for number in [
            libc::SYS_migrate_pages,
            libc::SYS_get_robust_list,
            libc::SYS_sched_setparam,
            libc::SYS_sched_setscheduler,
            libc::SYS_sched_setattr,
        ] {
            let result = libc::syscall(number, pid, 0_i64, 0_i64, 0_i64);
            assert_eq!(error_of(result), Some(libc::EACCES), "call {number}");
        }
    }
}

/// A terminal opened before cannot be given typed input (TIOCSTI), which its shell would read
/// as the user's own keys.
fn the_terminal_takes_no_typed_input(terminal: &OwnedFd) {
    let key = b'x';
    // SAFETY: TIOCSTI reads the one byte given, which lives for the call.
    let typed = unsafe { libc::ioctl(terminal.as_raw_fd(), libc::TIOCSTI, &raw const key) };
    assert_eq!(error_of(typed.into()), Some(libc::EACCES));
}

/// A TCP socket opened before connects nowhere: on little-endian x86-64 and ARM64 the filter
/// refuses the call itself, whatever the kernel's Landlock, and elsewhere, without a filter,
/// Landlock alone does, from Linux 6.7 (its ABI 4). Both say `EACCES`, so the answer does not tell
/// which one it was.
fn connecting_is_refused(socket: &OwnedFd, port: u16) {
    let abi = landlock_abi();
    let filtered = cfg!(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_endian = "little"
    ));
    let address = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: connect reads the address, which lives for the call.
    let result = unsafe {
        libc::connect(
            socket.as_raw_fd(),
            (&raw const address).cast(),
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    let expected = (filtered || abi >= 4).then_some(libc::EACCES);
    assert_eq!(error_of(result.into()), expected, "Landlock {abi}");
}

/// A UNIX socket opened before connects to no abstract address on which a process outside the
/// layer listens: on little-endian x86-64 and ARM64 the filter refuses the call itself, whatever
/// the address and the kernel's Landlock, with `EACCES`, and elsewhere, without a filter, Landlock
/// alone does, from Linux 6.12 (its ABI 6), with `EPERM`.
fn abstract_connecting_is_refused(socket: &OwnedFd, name: &str) {
    let abi = landlock_abi();
    // An abstract address starts with a zero byte, and its length counts only its name.
    let mut address = libc::sockaddr_un {
        sun_family: libc::AF_UNIX as libc::sa_family_t,
        sun_path: [0; 108],
    };
    for (slot, &byte) in address.sun_path[1..].iter_mut().zip(name.as_bytes()) {
        *slot = byte as libc::c_char;
    }
    let length = size_of::<libc::sa_family_t>() + 1 + name.len();
    // SAFETY: connect reads `length` bytes of the address, which lives for the call.
    let result = unsafe {
        libc::connect(
            socket.as_raw_fd(),
            (&raw const address).cast(),
            libc::socklen_t::try_from(length).unwrap(),
        )
    };
    let expected = if cfg!(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_endian = "little"
    )) {
        Some(libc::EACCES)
    } else {
        (abi >= 6).then_some(libc::EPERM)
    };
    assert_eq!(error_of(result.into()), expected, "Landlock {abi}");
}

/// A datagram with an address of its own is refused by the filter, where there is one, through a
/// socket opened before, while a socket connected before still sends to its peer.
fn sockets_opened_before_keep_only_their_connection(
    udp: &UdpSocket,
    to: std::net::SocketAddr,
    connected: &UnixDatagram,
    peer: &UnixDatagram,
) {
    let refused = udp
        .send_to(b"public", to)
        .map_err(|error| error.raw_os_error());
    assert_eq!(refused, Err(Some(libc::EACCES)));
    connected.send(b"public").unwrap();
    let mut received = [0; 6];
    assert_eq!(peer.recv(&mut received).unwrap(), 6);
}

/// The dump flag and the tracer setting, which would let other programs of the user read the
/// memory again, are refused.
fn the_dump_settings_cannot_be_undone() {
    for (option, value) in [
        (libc::PR_SET_DUMPABLE, 1),
        (libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY),
        // PR_SCHED_CORE, whose cookie can be shared to and from other processes.
        (62, 0),
    ] {
        // SAFETY: prctl takes integers and touches no memory of this process.
        let result = unsafe {
            libc::prctl(
                option,
                value,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        assert_eq!(
            error_of(result.into()),
            Some(libc::EACCES),
            "option {option}"
        );
    }
    assert_eq!(
        // SAFETY: PR_GET_DUMPABLE takes only integer arguments.
        unsafe {
            libc::prctl(
                libc::PR_GET_DUMPABLE,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        },
        0
    );
}

/// From Linux 6.12 (Landlock's ABI 6), no signal reaches a process outside the layer, such as
/// the idle child started before.
fn signals_reach_no_other_process(idle: u32) {
    let abi = landlock_abi();
    let pid = libc::pid_t::try_from(idle).unwrap();
    // SAFETY: kill takes integers; SIGCONT leaves a running process as it is.
    let result = unsafe { libc::kill(pid, libc::SIGCONT) };
    let expected = (abi >= 6).then_some(libc::EPERM);
    assert_eq!(error_of(result.into()), expected, "Landlock {abi}");
}

/// `speculation_limited` says what the kernel reads back for both kinds of speculation, and a
/// disabled one cannot be enabled again.
fn speculation_is_limited_as_reported(isolation: Isolation) {
    let limited = [0 as libc::c_ulong, 1].iter().all(|&which| {
        // SAFETY: prctl takes integers and touches no memory of this process.
        let state = unsafe {
            libc::prctl(
                52,
                which,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if state > 0 && state & 8 != 0 {
            // SAFETY: as above; PR_SPEC_ENABLE.
            let enabled = unsafe {
                libc::prctl(
                    53,
                    which,
                    2 as libc::c_ulong,
                    0 as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            };
            assert_eq!(
                error_of(enabled.into()),
                Some(libc::EPERM),
                "selector {which}"
            );
        }
        // Not affected; off for good; or off and not for a program to change.
        state == 0 || state > 0 && (state & 8 != 0 || state & 5 == 4)
    });
    assert_eq!(isolation.speculation_limited, limited, "{isolation:?}");
}

/// Started with a tracer attached, a process is not reported unreadable: the tracer keeps
/// reading. The test attaches to one thread of the child, as a debugger would, without stopping
/// it, and lets the child enter the isolation: in the `traced` role from the first thread, in the
/// `traced-sibling` role from another one, which shares the memory. It attaches to the first
/// thread, and to the last one alone.
pub(super) fn a_process_with_any_thread_traced_is_not_reported_unreadable() {
    for (role, last) in [
        ("traced", false),
        ("traced-sibling", false),
        ("traced-sibling", true),
    ] {
        let mut process = super::child(role);
        let first = process.id();
        let thread = if last {
            crate::support::proc_of(first).map(|shown| last_thread(&shown, first))
        } else {
            Some(first)
        };
        let Some(thread) = thread else {
            process.kill().unwrap();
            process.wait().unwrap();
            crate::support::not_checked(
                "a tracer of the last thread: /proc shows the numbers of another PID namespace",
            );
            continue;
        };
        reads_as_readable_to_a_tracer_of(process, libc::pid_t::try_from(thread).unwrap());
    }
}

/// The last thread of the process `first`, which /proc has as `shown`, once it has more than one.
fn last_thread(shown: &std::path::Path, first: u32) -> u32 {
    let started = std::time::Instant::now();
    loop {
        let listed = fs::read_dir(shown.join("task")).unwrap().flatten();
        let threads = listed.filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok());
        let last = threads.max().unwrap();
        if last != first {
            return last;
        }
        assert!(
            started.elapsed() < crate::patience::COMING,
            "no second thread"
        );
        std::thread::yield_now();
    }
}

fn reads_as_readable_to_a_tracer_of(mut process: std::process::Child, thread: libc::pid_t) {
    // SAFETY: seizing passes no memory; the child keeps running.
    let seized = unsafe { libc::ptrace(libc::PTRACE_SEIZE, thread, 0_i64, 0_i64) };
    assert_eq!(seized, 0, "{}", io::Error::last_os_error());
    process.stdin.as_mut().unwrap().write_all(b"x").unwrap();
    let mut line = String::new();
    BufReader::new(process.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    // A traced child would stop at a signal; SIGKILL ends it whatever its state.
    process.kill().unwrap();
    if process.id().cast_signed() != thread {
        // The process ends only once its tracer has taken the end of a thread that it traces.
        // SAFETY: waits for a thread this one traces, and stores nothing.
        let ended = unsafe { libc::waitpid(thread, std::ptr::null_mut(), libc::__WALL) };
        assert_eq!(ended, thread, "{}", io::Error::last_os_error());
    }
    process.wait().unwrap();
    assert_eq!(line, "readable\n");
}

/// A program started in a user namespace its user owns, as `unshare -U` makes, may be attached to
/// by any process of that user from outside, whatever its dumpable flag says.
pub(super) fn a_program_in_a_user_namespace_is_open_to_its_user() {
    started_in_a_user_namespace("in-user-namespace", None);
}

/// IDs that are 0 inside a user namespace alone, as `unshare -r` maps them, are no root's.
pub(super) fn ids_mapped_to_roots_are_no_roots() {
    // SAFETY: takes nothing and only answers.
    if unsafe { libc::geteuid() } == 0 {
        return crate::support::skip("the process runs as root outside the namespace too");
    }
    started_in_a_user_namespace("mapped-root", Some((0, 0)));
}

/// Where a program starts in a user namespace that maps its IDs, its first report reads them
/// there. The isolation's own namespace has no map, so a later report says what that one said, also
/// once the program has threads, and where its user bears the number that stands for those without
/// one, as that of a container's `nobody` does.
pub(super) fn a_report_in_a_mapped_namespace_is_read_once() {
    // SAFETY: both take nothing and cannot fail.
    let to_themselves = Some(unsafe { (libc::geteuid(), libc::getegid()) });
    started_in_a_user_namespace("in-mapped-namespace", to_themselves);
    started_in_a_user_namespace("in-mapped-namespace", Some(of_none()));
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_endian = "little"
    ))]
    started_in_a_user_namespace("asked-again", to_themselves);
}

/// The prefix of a role that starts the one it names in a user namespace of its own.
pub(crate) const IN_A_NAMESPACE: &str = "start in a user namespace: ";
/// What that role says once it is in the namespace, and what it waits for then.
const IN_IT: &str = "in it\n";
const GO_ON: &str = "go on\n";

/// Checks how `role` ends that is started as [`in_a_user_namespace`] says.
fn started_in_a_user_namespace(role: &str, inside: Option<(libc::uid_t, libc::gid_t)>) {
    match in_a_user_namespace(role, inside) {
        Ok(output) => crate::support::role_ended(role, output.status, &output.stderr),
        Err(reason) => {
            crate::support::never_with_namespaces(&reason);
            crate::support::skip(&reason);
        }
    }
}

/// Starts `role` in a user namespace of its own, and tells how it ended. No ID maps outside it, or
/// this user's and its group's alone, which are `inside` there: both, as the kernel gives a program
/// whose user or group does not map no namespace inside that one. The maps are written from here,
/// as a system may take the right to do that from a program in such a namespace. Only a map that
/// the system refuses is an error; where it refuses the namespace, the role says so.
fn in_a_user_namespace(
    role: &str,
    inside: Option<(libc::uid_t, libc::gid_t)>,
) -> Result<std::process::Output, String> {
    let mut child = super::child(&format!("{IN_A_NAMESPACE}{role}"));
    let mut said = String::new();
    BufReader::new(child.stdout.as_mut().unwrap())
        .read_line(&mut said)
        .unwrap();
    if said == IN_IT {
        let mapped = match (crate::support::proc_of(child.id()), inside) {
            (None, _) => Err("/proc shows the numbers of another PID namespace".to_owned()),
            (Some(_), None) => Ok(()),
            (Some(process), Some(inside)) => match map_this_user(&process, inside) {
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Err(format!(
                    "this user could not be mapped in a user namespace: {error}"
                )),
                written => {
                    written.unwrap();
                    Ok(())
                }
            },
        };
        if let Err(reason) = mapped {
            child.kill().unwrap();
            child.wait().unwrap();
            return Err(reason);
        }
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(GO_ON.as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success() || said == IN_IT, "{said:?}");
    Ok(output)
}

/// Maps this user and its group, which are `inside` there, into the user namespace of the process
/// at `process` in /proc, which has no map yet. A user without rights may map its group only once the namespace gives up
/// `setgroups`.
fn map_this_user(process: &Path, inside: (libc::uid_t, libc::gid_t)) -> io::Result<()> {
    // SAFETY: both take nothing and cannot fail.
    let (user, group) = unsafe { (libc::geteuid(), libc::getegid()) };
    let write = |name: &str, text: String| fs::write(process.join(name), text);
    write("setgroups", "deny".to_owned())?;
    write("gid_map", format!("{} {group} 1", inside.1))?;
    write("uid_map", format!("{} {user} 1", inside.0))
}

/// The roles that begin with [`IN_A_NAMESPACE`]: this program goes into a user namespace of its
/// own and starts there anew as the role `next`.
pub(super) fn into_a_user_namespace_role(next: &str) {
    use std::os::unix::process::CommandExt;
    let program = std::env::current_exe().unwrap();
    enter_a_user_namespace();
    print!("{IN_IT}");
    io::stdout().flush().unwrap();
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).unwrap();
    assert_eq!(answer, GO_ON);
    let failed = std::process::Command::new(program)
        .env(super::ROLE, next)
        .exec();
    panic!("{next} did not start: {failed}");
}

/// Puts a role's process, which has one thread, in a user namespace of its own. Where the system
/// gives none, by its policy, its limits or its kernel, the role ends as skipped; another failure
/// fails it.
fn enter_a_user_namespace() {
    // SAFETY: unshare takes flags only.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } == 0 {
        return;
    }
    skip_without_namespaces(&format!(
        "no user namespace of its own: {}",
        no_namespace_here()
    ));
}

/// Ends a role that `reason` keeps from a namespace, or from doing in one what it needs.
fn skip_without_namespaces(reason: &str) -> ! {
    crate::support::never_with_namespaces(reason);
    crate::support::skip_role(reason)
}

/// Marks the empty network, `what` of it, as left out, with the reason that the test finds.
pub(super) fn no_empty_network_checked(what: &str, why: &str) {
    let left_out = format!("{what}: {why}");
    crate::support::never_with_namespaces(&left_out);
    crate::support::not_checked(&left_out);
}

/// Why `unshare` just now gave no namespace: any error but those of a system that has none for this
/// process ends the role as failed.
fn no_namespace_here() -> io::Error {
    let refused = io::Error::last_os_error();
    let none_here = [
        // As AppArmor refuses it to the programs it confines.
        libc::EACCES,
        libc::EPERM,
        libc::EINVAL,
        libc::ENOSYS,
        libc::ENOSPC,
        libc::EUSERS,
    ];
    assert!(
        (refused.raw_os_error()).is_some_and(|code| none_here.contains(&code)),
        "unshare: {refused}"
    );
    refused
}

/// Checks that a report made `again` says all that the one `before` it said, how far each
/// protection reaches and on what evidence included.
pub(crate) fn says_the_same(again: Isolation, before: Isolation) {
    assert_eq!(again, before);
}

/// The numbers that a user and a group without one in a user namespace show there, which the system
/// may set apart from each other.
pub(super) fn of_none() -> (libc::uid_t, libc::gid_t) {
    told_of_none(|which| fs::read_to_string(format!("/proc/sys/kernel/{which}")).unwrap())
}

/// [`of_none`] by what `read` gives of each setting.
fn told_of_none(read: impl Fn(&str) -> String) -> (libc::uid_t, libc::gid_t) {
    let number = |which| read(which).trim().parse().unwrap();
    (number("overflowuid"), number("overflowgid"))
}

/// Neither is taken for the other, nor for the number that most systems have for both.
pub(super) fn two_numbers_of_none() {
    let read = |which: &str| match which {
        "overflowuid" => "65533\n".to_owned(),
        "overflowgid" => "65531\n".to_owned(),
        _ => panic!("{which}"),
    };
    assert_eq!(told_of_none(read), (65533, 65531));
    assert_eq!(told_of_none(|_| "65534\n".to_owned()), (65534, 65534));
}

/// The `in-mapped-namespace` role: started in a user namespace that maps its user and its group.
/// Without either map the kernel would refuse the isolation a namespace in this one,
/// and the check would pass with nothing shown.
pub(super) fn in_mapped_namespace_role() {
    use secret_protection_core::{Outcome, Protection};
    assert!(!crate::support::first_user_namespace());
    for map in ["/proc/self/uid_map", "/proc/self/gid_map"] {
        assert!(!fs::read_to_string(map).unwrap().is_empty(), "{map}");
    }
    let first = Isolation::enter();
    super::expect_no_administrator(first);
    assert_ne!(
        first.outcome(Protection::NotAdministrator),
        Outcome::Unknown
    );
    for _ in 0..2 {
        says_the_same(Isolation::enter(), first);
    }
    if !fs::read_to_string("/proc/self/uid_map").unwrap().is_empty() {
        no_empty_network_checked("user IDs that map to nothing any more", &no_empty_network());
    }
}

/// The `in-user-namespace` role: started in a namespace of its own, its memory reads unknown
/// after isolation, and no worker starts. The namespace has no map, so that the user's three IDs
/// show as one there whatever they are, and nothing says that none is root's.
pub(super) fn in_user_namespace_role() {
    use secret_protection_core::{Options, Outcome, Protection, Worker, WorkerError};
    // Before the isolation, whose filter would refuse the worker's sockets on its own.
    let started = Worker::start(Options::new(), &[]);
    assert!(matches!(
        started,
        Err(WorkerError::Start(error)) if error.kind() == io::ErrorKind::PermissionDenied
    ));
    let isolation = Isolation::enter();
    assert_eq!(
        isolation.outcome(Protection::NoMemoryReading),
        Outcome::Unknown
    );
    let of_root = isolation.outcome(Protection::NotAdministrator);
    assert_ne!(of_root, Outcome::Confirmed);
}

/// In a child process, which may lock all its memory: the answer agrees with the kernel's
/// count of locked memory, and the process still allocates and works.
pub(super) fn locking_all_memory_is_reported() {
    super::role_ends_well("locked");
}

/// In a child process: the memory limit and the controlling terminal are given up as asked.
pub(super) fn the_memory_limit_and_the_terminal_are_reported() {
    for (hard, expected) in [
        (u64::MAX, (200 << 20, 256 << 20)),
        (256 << 20, (200 << 20, 256 << 20)),
        (224 << 20, (200 << 20, 224 << 20)),
        (100 << 20, (100 << 20, 100 << 20)),
    ] {
        assert_eq!(data_limits_under(hard), expected, "{hard}");
    }
    let output = super::child("limited").wait_with_output().unwrap();
    crate::support::role_ended("limited", output.status, &output.stderr);
}

/// Starts this program again in `role` and expects it to end well.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
pub(super) fn role_ends_well(role: &str) {
    let output = super::child(role).wait_with_output().unwrap();
    crate::support::role_ended(role, output.status, &output.stderr);
}

/// A listener on an abstract UNIX address, made outside every Landlock layer.
fn abstract_listener(name: &str) -> UnixListener {
    let address = SocketAddr::from_abstract_name(name).unwrap();
    UnixListener::bind_addr(&address).unwrap()
}

/// A UNIX stream socket, not connected.
fn unix_socket() -> OwnedFd {
    // SAFETY: socket takes integers and returns a new descriptor, which nothing else owns.
    unsafe {
        let socket = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(socket >= 0);
        OwnedFd::from_raw_fd(socket)
    }
}

/// A TCP socket, not connected.
fn tcp_socket() -> OwnedFd {
    // SAFETY: socket takes integers and returns a new descriptor, which nothing else owns.
    unsafe {
        let socket = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(socket >= 0);
        OwnedFd::from_raw_fd(socket)
    }
}

fn files_stay_as_they_are(folder: &Path, file: &Path) {
    let refused = |result: io::Result<()>| {
        result.map_err(|error| error.raw_os_error()) == Err(Some(libc::EACCES))
    };
    assert!(refused(OpenOptions::new().write(true).open(file).map(drop)));
    assert!(refused(File::create(folder.join("new")).map(drop)));
    assert!(refused(fs::rename(file, folder.join("renamed"))));
    assert!(refused(fs::remove_file(file)));
    assert!(refused(fs::create_dir(folder.join("folder"))));
    // The filter refuses such an open itself: Landlock leaves a pipe open, which is no file of
    // a file system. On x86-64 also through open, which glibc's open does not issue; a mode of
    // 0 leaves the write bits to its flags.
    let (_reader, writer) = io::pipe().unwrap();
    let pipe = format!("/proc/self/fd/{}", writer.as_raw_fd());
    #[cfg(target_arch = "x86_64")]
    {
        let path = std::ffi::CString::new(pipe.as_str()).unwrap();
        // SAFETY: open reads the path, which lives for the call.
        let result = unsafe { libc::syscall(libc::SYS_open, path.as_ptr(), libc::O_WRONLY, 0_i64) };
        assert_eq!(error_of(result), Some(libc::EACCES), "open");
    }
    assert!(refused(OpenOptions::new().write(true).open(pipe).map(drop)));
    // Reading stays open; an ioctl that changes a file through a descriptor open for reading
    // is refused.
    assert_eq!(fs::read(file).unwrap(), b"public");
    let (file, folder) = (File::open(file).unwrap(), File::open(folder).unwrap());
    for (target, request) in [
        (&file, FS_IOC_ENABLE_VERITY),
        (&folder, FS_IOC_SET_ENCRYPTION_POLICY),
        (&folder, BTRFS_IOC_SUBVOL_CREATE),
    ] {
        // SAFETY: a null argument: without the filter, the call fails at once.
        let result =
            unsafe { libc::ioctl(target.as_raw_fd(), request.into(), ptr::null_mut::<u8>()) };
        assert_eq!(error_of(result.into()), Some(libc::EACCES), "{request:#x}");
    }
}

fn what_a_secret_command_needs_still_works(terminal: &OwnedFd, secret_memory: bool) {
    let terminal = terminal.as_raw_fd();
    // SAFETY: a termios and a winsize of zeros are valid; each call fills or reads the one it
    // is given, which lives for the call. tcgetattr and tcsetattr use the termios2 requests of
    // newer C libraries.
    unsafe {
        let mut settings: libc::termios = std::mem::zeroed();
        assert_eq!(libc::ioctl(terminal, libc::TCGETS, &raw mut settings), 0);
        assert_eq!(libc::tcgetattr(terminal, &raw mut settings), 0);
        for when in [libc::TCSANOW, libc::TCSADRAIN, libc::TCSAFLUSH] {
            assert_eq!(libc::tcsetattr(terminal, when, &raw const settings), 0);
        }
        let mut size: libc::winsize = std::mem::zeroed();
        assert_eq!(libc::ioctl(terminal, libc::TIOCGWINSZ, &raw mut size), 0);
        // tcflush drops the input waiting on the terminal, and only that.
        assert_eq!(libc::tcflush(terminal, libc::TCIFLUSH), 0);
        for queue in [libc::TCOFLUSH, libc::TCIOFLUSH] {
            let result = libc::tcflush(terminal, queue);
            assert_eq!(error_of(result.into()), Some(libc::EACCES), "{queue}");
        }
    }
    // A secret still gets secret memory where the rest of the process gets it.
    assert_eq!(is_secret_memory(&Secret::with_capacity(1)), secret_memory);
    super::threads_and_a_work_area_still_work();
}

/// What a process of one thread reports on Linux, and the side effects of the empty network.
pub(super) fn expect_whole_process(isolation: Isolation) {
    crate::support::check_memory_reading(isolation);
    assert!(isolation.no_core_dumps, "{isolation:?}");
    for confirmed in [
        isolation.no_new_sockets,
        isolation.no_file_changes,
        isolation.no_new_programs,
    ] {
        assert_eq!(confirmed, crate::support::LINUX_SECCOMP, "{isolation:?}");
    }
    if isolation.empty_network {
        // No ID map is written in the new user namespace.
        // SAFETY: getuid and getgid only read.
        let (user, group) = unsafe { (libc::getuid(), libc::getgid()) };
        let of_none = std::env::var(super::OF_NONE).unwrap();
        assert_eq!(format!("{user} {group}"), of_none);
        assert_eq!(interfaces().unwrap(), ["lo"]);
        // System V objects and POSIX queues of its own.
        let parent = std::env::var_os(super::PARENT_IPC).unwrap();
        assert_ne!(
            fs::read_link("/proc/self/ns/ipc").unwrap().as_os_str(),
            parent
        );
    } else {
        no_empty_network_checked("the empty network", &no_empty_network());
    }
}

/// The reason that a report gives for a process not covered whole claims no more than that: whether
/// the filter and the layer are on the calling thread is for the other measures to say.
pub(crate) fn whole_process_is_not_claimed(isolation: Isolation) {
    let whole = secret_protection_core::Protection::WholeProcess;
    let measures = isolation.measures();
    let measure = measures.iter().find(|measure| measure.protection == whole);
    assert_eq!(
        measure.unwrap().evidence,
        "the process had other threads, or could not be shown to have one, and not every thread \
         was shown to be isolated; each measure says how far it goes"
    );
}

/// Gives the process a user namespace of its own, and its children a PID namespace. A role ends
/// here, with the system's reason, where the two in one call are refused. The user's number outside.
pub(crate) fn enter_pid_namespace() -> libc::uid_t {
    // SAFETY: getuid only answers.
    let own = unsafe { libc::getuid() };
    // SAFETY: unshare takes flags only.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWPID) } != 0 {
        skip_without_namespaces(&format!(
            "a user and a PID namespace in one call were refused: {}",
            no_namespace_here()
        ));
    }
    own
}

/// The same, as root there. Where the system gives the namespaces and lets nothing be done in them,
/// as Ubuntu's AppArmor, the role ends too.
pub(crate) fn enter_pid_namespace_as_root() {
    let own = enter_pid_namespace();
    if let Err(refused) = fs::write("/proc/self/uid_map", format!("0 {own} 1")) {
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
        skip_without_namespaces(&format!(
            "this user could not be mapped in a user namespace: {refused}"
        ));
    }
}

/// Covers /proc for this process, root of a user namespace, and for those it starts.
pub(crate) fn cover_proc() {
    let (none, root, proc) = (c"none".as_ptr(), c"/".as_ptr(), c"/proc".as_ptr());
    // SAFETY: unshare takes flags, and mount names that end in a zero byte and live for the calls.
    let covered = unsafe {
        let apart = libc::MS_REC | libc::MS_PRIVATE;
        let nothing = std::ptr::null();
        libc::unshare(libc::CLONE_NEWNS) == 0
            && libc::mount(none, root, nothing, apart, nothing.cast()) == 0
            && libc::mount(none, proc, c"tmpfs".as_ptr(), 0, nothing.cast()) == 0
    };
    if !covered {
        let refused = io::Error::last_os_error();
        skip_without_namespaces(&format!(
            "/proc could not be covered in a namespace: {refused}"
        ));
    }
}

/// The network interfaces the process sees, by their names: two heading lines, then "name: ...".
fn interfaces() -> io::Result<Vec<String>> {
    let devices = crate::support::proc_text("/proc/self/net/dev")?;
    let names = devices
        .lines()
        .skip(2)
        .filter_map(|line| line.split(':').next());
    Ok(names.map(|name| name.trim().to_owned()).collect())
}

/// Why this process has no empty network of its own, as the test finds it with the same three
/// namespaces in one call and the same two tables; a system that gives one after all fails the
/// check.
pub(super) fn no_empty_network() -> String {
    let own = || fs::read_link("/proc/self/ns/ipc").unwrap().into_os_string();
    let mut made = "the namespaces were made";
    if Some(own()) == std::env::var_os(super::PARENT_IPC) {
        let namespaces = libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWIPC;
        // SAFETY: unshare takes flags only.
        if unsafe { libc::unshare(namespaces) } != 0 {
            let refused = io::Error::last_os_error();
            return format!(
                "a user, a network and an IPC namespace in one call were refused: {refused}"
            );
        }
        made = "the namespaces are given to the test alone";
    }
    let routes = crate::support::proc_text("/proc/self/net/route");
    match (interfaces(), routes) {
        (Err(unread), _) | (_, Err(unread)) => {
            format!("{made}, and a table of their network cannot be read: {unread}")
        }
        // As where the kernel gives each network its tunnels.
        (Ok(found), _) if found != ["lo"] => {
            format!("{made}, and their network has more than the loopback: {found:?}")
        }
        // A heading at most.
        (_, Ok(routes)) if routes.lines().count() > 1 => {
            format!("{made}, and their network has routes: {routes:?}")
        }
        _ => panic!("{made}, and their network is empty: the report left that out"),
    }
}

/// The error number of a call that returned -1, or `None` for one that succeeded.
fn error_of(result: libc::c_long) -> Option<i32> {
    (result == -1).then(|| io::Error::last_os_error().raw_os_error().unwrap_or(0))
}

/// Whether this thread was given what it asked for: it was not only where the filter or the
/// Landlock layer refused it, both with `EACCES`. Another error, as of a system with no descriptor
/// left, says nothing of them and comes back.
fn given<T>(answer: io::Result<T>) -> io::Result<bool> {
    match answer {
        Ok(_) => Ok(true),
        Err(refused) if refused.raw_os_error() == Some(libc::EACCES) => Ok(false),
        Err(failed) => Err(failed),
    }
}

/// Whether this thread may still make a new socket: one that needs no network of the system's, nor
/// an address there.
pub(crate) fn makes_a_socket() -> bool {
    given(UnixDatagram::unbound()).unwrap_or_else(|error| panic!("a new socket: {error}"))
}

/// Only what the isolation refuses with counts as its refusal; a process that cannot open one more
/// descriptor is told as what it is.
pub(crate) fn only_a_refusal_of_the_isolation_is_one() {
    let failed = |code| Err::<(), _>(io::Error::from_raw_os_error(code));
    let answered = |answer| given(answer).map_err(|error| error.raw_os_error());
    assert_eq!(answered(Ok(())), Ok(true));
    assert_eq!(answered(failed(libc::EACCES)), Ok(false));
    for other in [libc::EPERM, libc::EMFILE, libc::EADDRNOTAVAIL, libc::EEXIST] {
        assert_eq!(answered(failed(other)), Err(Some(other)));
    }
    // This process has not isolated itself.
    assert!(makes_a_socket());
}

/// Whether the pages of `secret` are secret memory, as /proc/self/maps names them.
fn is_secret_memory(secret: &Secret) -> bool {
    let address = secret.as_bytes().as_ptr() as usize;
    let maps = crate::support::proc_text("/proc/self/maps").unwrap();
    maps.lines().any(|line| {
        let range = line
            .split(' ')
            .next()
            .and_then(|range| range.split_once('-'));
        let holds = range.is_some_and(|(start, end)| {
            let bound = |hex| usize::from_str_radix(hex, 16).unwrap();
            (bound(start)..bound(end)).contains(&address)
        });
        holds && line.ends_with("/secretmem (deleted)")
    })
}
