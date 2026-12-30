// long: one program of roles, each a child process it starts again, read best whole.
//! Where the pages of a secret and of a work area lie, as the system reports them. The program has a
//! `main` of its own (`harness = false`): a process under a low lock limit, which may end by a
//! signal, is a child process that it starts again in a role.
#![allow(
    unsafe_code,
    reason = "the system calls that tell where pages lie and set the lock limit"
)]
#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a test program with a main of its own reports each check, as a test harness does"
)]
#![allow(
    clippy::unwrap_used,
    reason = "a test program with a main of its own, which clippy does not see as a test: a failed \
              check panics, as in a test harness"
)]

#[cfg(target_os = "linux")]
#[path = "support/estimate.rs"]
mod estimate;
#[cfg(not(target_arch = "wasm32"))]
#[path = "secret_memory/heap.rs"]
mod heap;
#[cfg(windows)]
#[path = "support/panics.rs"]
mod panics;
#[path = "support/patience.rs"]
mod patience;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "secret_memory/refused.rs"]
mod refused;
#[cfg(target_os = "linux")]
#[path = "support/secret_pages.rs"]
mod secret_pages;
#[path = "support/run.rs"]
mod support;
#[cfg(target_os = "linux")]
#[path = "support/systemd.rs"]
mod systemd;
#[cfg(target_os = "linux")]
#[path = "support/there.rs"]
mod there;
use support::run;

use secret_protection_core::Secret;
#[cfg(not(target_arch = "wasm32"))]
use secret_protection_core::WorkArea;

/// AddressSanitizer asks the program for its options. Its leak check needs ptrace, which an
/// isolated process refuses, and a worker gets no environment to turn it off in.
#[cfg(target_os = "linux")]
#[unsafe(no_mangle)]
pub extern "C" fn __asan_default_options() -> *const std::ffi::c_char {
    c"detect_leaks=0".as_ptr()
}

fn main() {
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(end) = heap::call_asked() {
        std::process::exit(end);
    }
    // This size cannot fit between the guard pages, including on a 32-bit host.
    #[cfg(unix)]
    if std::env::var(NO_MEMORY).is_ok() {
        drop(Secret::with_capacity(usize::MAX));
        return;
    }
    #[cfg(target_os = "linux")]
    if std::env::var(linux::ROLE).is_ok_and(|role| linux_role(&role)) {
        return;
    }
    // WebAssembly has no pages of its own to give a secret: it is a heap buffer there.
    #[cfg(any(target_os = "linux", windows))]
    run(
        if cfg!(windows) {
            "Windows shows a secret's pages locked where the secret says so, and not once closed"
        } else {
            "Linux shows a secret's pages kept out of core dumps, and locked where it says so"
        },
        the_system_shows_a_secrets_pages_as_it_says,
    );
    #[cfg(target_os = "linux")]
    run(
        "a secret works under every lock limit and says whether it is locked",
        linux::a_secret_works_under_every_lock_limit,
    );
    #[cfg(target_os = "linux")]
    run(
        "the first lock raises the soft lock limit to the hard one",
        || linux::role_ends_well("raised"),
    );
    #[cfg(target_os = "linux")]
    run(
        "a reading counts as unlocked only what its reader may have written",
        || linux::role_ends_well("unwound"),
    );
    #[cfg(target_os = "linux")]
    swap_and_memory_figures();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    run(
        "the room to lock falls by what a locked work area takes",
        the_room_to_lock_falls_by_a_locked_work_area,
    );
    #[cfg(target_os = "linux")]
    run(
        "no forked child inherits a descriptor of secret memory",
        linux::no_forked_child_inherits_secret_memory,
    );
    #[cfg(target_os = "linux")]
    run(
        "a descriptor that cannot be read leaves a child without an answer",
        linux::a_descriptor_that_cannot_be_read_leaves_a_child_without_an_answer,
    );
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    secret_memory_given_and_refused();
    #[cfg(target_os = "linux")]
    run(
        "a process that had threads before its first secret takes no secret memory",
        || linux::role_ends_well("late"),
    );
    #[cfg(target_os = "linux")]
    run(
        "a secret made under a lock that a fork handler waits for does not hang",
        || linux::role_ends_well("gated"),
    );
    #[cfg(not(target_arch = "wasm32"))]
    run(
        "the work area lies on pages of its own, locked where the limit allows",
        the_work_area_lies_on_pages_of_its_own,
    );
    #[cfg(target_os = "linux")]
    run(
        "a large buffer let go unwritten makes none of its pages resident",
        || linux::role_ends_well("unwritten"),
    );
    #[cfg(target_os = "linux")]
    run(
        "six hundred secrets in secret memory stay out of the channel check",
        linux::many_secrets_stay_out_of_the_channel_check,
    );
    #[cfg(windows)]
    run(
        "a query for a locked page that fails is no answer",
        windows::a_failed_query_is_no_answer_about_a_page,
    );
    #[cfg(windows)]
    run(
        "eight secrets of 512 KiB are each locked",
        eight_secrets_of_512_kib_are_each_locked,
    );
    #[cfg(windows)]
    run(
        "work on a protected stack runs on locked pages as deep as the size asked",
        work_on_a_protected_stack_runs_on_locked_pages,
    );
    run(
        "six hundred secrets made one after another each report their core-dump exclusion",
        six_hundred_secrets_made_one_after_another_report_their_core_dump_exclusion,
    );
    #[cfg(all(any(unix, windows), not(target_os = "linux")))]
    run(
        "a locked page let go serves the next secret of a page or less, wiped",
        a_locked_page_let_go_serves_the_next_small_secret_wiped,
    );
    // The kernel charges secret memory to the user: the pages this process keeps would leave the
    // role less of it, so they go back first.
    #[cfg(target_os = "linux")]
    run(
        "a locked page let go serves the next secret of a page or less, wiped",
        || {
            let _given_back = secret_protection_core::lockable_bytes();
            linux::role_ends_well("cache");
        },
    );
    #[cfg(target_os = "linux")]
    run(
        "under a lock limit of four pages the cache keeps secret memory and no lesser page",
        || {
            let _given_back = secret_protection_core::lockable_bytes();
            linux::role_ends_well("cache-mixed");
        },
    );
    #[cfg(target_os = "linux")]
    run(
        "under a lock limit of 16 pages a process without secret memory keeps its 16 locked pages",
        || linux::role_ends_well("kept-ordinary"),
    );
    #[cfg(target_os = "linux")]
    run(
        "a lock of a work area or a stack refused while kept pages fill the limit holds once they \
         go back, none otherwise",
        || linux::role_ends_well("lock-retry"),
    );
    #[cfg(unix)]
    run(
        "a child of fork leaves the buffers of its parent alone and uses its own",
        a_child_of_fork_leaves_the_buffers_of_its_parent_alone,
    );
    #[cfg(not(target_arch = "wasm32"))]
    missing_memory();
    support::finish();
}

/// Plays the Linux role `role`; `false` where there is none of that name.
#[cfg(target_os = "linux")]
fn linux_role(role: &str) -> bool {
    match role {
        "child" => linux::secrets_under_every_lock_limit(),
        "forks" => linux::secrets_made_during_forks(),
        "late" => linux::first_secret_among_threads(),
        "gated" => linux::a_secret_under_a_fork_handlers_lock(),
        "unwritten" => linux::buffers_let_go_unwritten(),
        "unwound" => linux::only_the_readers_own_unwind_counts(),
        "cache" => linux::small_secrets_take_kept_pages(),
        "cache-mixed" => linux::the_cache_keeps_no_lesser_page(),
        "kept-ordinary" => linux::ordinary_pages_are_kept(),
        "lock-retry" => linux::a_refused_lock_takes_the_room_kept_pages_held(),
        "raised" => linux::the_first_lock_raises_the_soft_limit(),
        "no-swap" => linux::restarted_without_swap(),
        "memory" => linux::tells_available_memory(),
        "memory-data" => linux::tells_available_memory_under_a_data_limit(),
        "memory-data-renamed" => {
            linux::takes_a_name_cut_inside_a_character();
            linux::tells_available_memory_under_a_data_limit();
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        "given" => refused::secrets_lie_in_the_secret_memory_there_is(),
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        "refused" => refused::a_refusal_takes_nothing_from_another_thread(),
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        "past-the-limit" => refused::secrets_past_the_limit_leave_other_threads_memory(),
        _ => return false,
    }
    true
}

/// The checks of what a call does where the system or the heap gives no memory.
#[cfg(not(target_arch = "wasm32"))]
fn missing_memory() {
    #[cfg(unix)]
    run(
        "a secret beyond what the system gives ends the program as a full heap does",
        a_secret_beyond_the_system_ends_the_program,
    );
    run(
        "a call that promises an error comes back whatever the heap refuses it",
        heap::every_call_comes_back,
    );
    #[cfg(any(
        target_os = "android",
        target_vendor = "apple",
        all(windows, target_env = "gnu")
    ))]
    run(
        "protected work is refused where the system keeps no word for its thread",
        heap::work_without_a_word_for_its_thread_is_refused,
    );
    #[cfg(target_os = "linux")]
    run(
        "a heap that is full at the first secret costs no later one its secret memory",
        heap::a_full_heap_costs_no_later_secret_its_memory,
    );
}

/// The checks that the crate takes the secret memory the kernel gives, and of what other threads
/// keep where it is refused, on the systems where the crate asks for it.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn secret_memory_given_and_refused() {
    run(
        "secrets lie in secret memory wherever the kernel gives any",
        || linux::role_ends_well("given"),
    );
    run(
        "a refusal of secret memory takes nothing that another thread was given meanwhile",
        || linux::role_ends_well("refused"),
    );
    run(
        "secrets past the lock limit leave the memory of other threads alone",
        || linux::role_ends_well("past-the-limit"),
    );
}

/// The checks of a start without swap and of what the memory still to be had or locked depends on.
#[cfg(target_os = "linux")]
fn swap_and_memory_figures() {
    run(
        "a program starts again without swap where the user's systemd can, and says why not",
        linux::a_program_starts_again_without_swap,
    );
    run(
        "a failed measure of memory is not taken for a system without scopes",
        linux::a_failed_measure_is_not_taken_for_a_missing_scope,
    );
    run(
        "a limit above a scope that cannot be read counts as one",
        linux::a_limit_above_a_scope_that_cannot_be_read_counts,
    );
    run(
        "a limit of the process that is spent leaves nothing, and is told from other limits",
        linux::a_spent_limit_of_the_process_leaves_nothing,
    );
    run(
        "the lock capability counts in the first user namespace alone",
        linux::the_lock_capability_counts_in_the_first_user_namespace_alone,
    );
    run(
        "the memory available counts the limit of the process's group",
        linux::available_memory_counts_the_group,
    );
    run(
        "the memory available counts the soft data limit",
        linux::available_memory_counts_the_data_limit,
    );
}

/// The variable that starts this program again to ask for a secret no system gives.
#[cfg(unix)]
const NO_MEMORY: &str = "SECRET_PROTECTION_CORE_TEST_NO_MEMORY";

/// `Secret::with_capacity` ends the program when the system gives no pages, as a `Vec` does when
/// the heap is full: the program does not go on without the secret it asked for.
#[cfg(unix)]
fn a_secret_beyond_the_system_ends_the_program() {
    use std::os::unix::process::ExitStatusExt;
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env(NO_MEMORY, "1")
        .output()
        .unwrap();
    assert_eq!(output.status.signal(), Some(libc::SIGABRT), "{output:?}");
    // For the memory it did not get, and for nothing else that aborts.
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("memory allocation of "), "{output:?}");
}

/// A child of `fork` that goes on holds owners of its parent's buffers, whose pages are gone or
/// zeros without a lock there. It drops them without touching the pages, they report nothing,
/// and reaching their bytes ends it; a buffer it makes itself works. The parent's are unharmed.
#[cfg(unix)]
fn a_child_of_fork_leaves_the_buffers_of_its_parent_alone() {
    use secret_protection_core::ClosedSecret;
    let mut secret = Some(Secret::with_capacity(32));
    if let Some(secret) = secret.as_mut() {
        secret.push(b"the parent's").unwrap();
    }
    let mut area = WorkArea::new(8192).unwrap();
    area.as_mut_slice()[0] = 73;
    let mut area = Some(area);
    let mut closed = Some(ClosedSecret::with_capacity(16));
    assert!(closed.as_ref().is_some_and(ClosedSecret::is_closed));
    let status = in_child(|| {
        let reports = secret.as_ref().is_some_and(|secret| {
            !secret.is_locked() && !secret.is_out_of_dumps() && !secret.is_out_of_children()
        }) && area.as_ref().is_some_and(|area| {
            !area.is_locked() && !area.is_out_of_dumps() && !area.is_out_of_children()
        }) && closed
            .as_ref()
            .is_some_and(|closed| !closed.is_locked() && !closed.is_closed())
            // Its debug text names the size without reaching the pages, which would end the child.
            && area
                .as_ref()
                .is_some_and(|area| format!("{area:?}") == "WorkArea(8192 bytes, hidden)");
        drop((secret.take(), area.take(), closed.take()));
        let mut own = Secret::with_capacity(8);
        let works = own.push(b"own").is_ok() && own.as_bytes() == b"own";
        reports && works
    });
    assert_eq!(status, Ending::Exit(0));
    // Fork inside the callback, then return normally on both sides. The child never
    // dereferences a pre-fork borrow. Its scope guard belongs to the old generation.
    let mut live = ClosedSecret::with_capacity(8);
    live.push(b"public").unwrap();
    let child = live.read(|_| {
        // SAFETY: this test process is single-threaded at the fork.
        unsafe { libc::fork() }
    });
    assert!(child >= 0);
    if child == 0 {
        let closed = live.is_closed();
        drop(live);
        // SAFETY: finish the child without running the parent's exit handlers.
        unsafe { libc::_exit(i32::from(closed)) };
    }
    let mut status = -1;
    // SAFETY: child is the positive PID returned by this fork.
    let waited = unsafe { libc::waitpid(child, &mut status, 0) };
    assert_eq!(waited, child);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    assert!(live.is_closed());
    assert_eq!(live.read(|b| b.to_vec()), b"public");
    let status = in_child(|| {
        secret
            .as_ref()
            .is_some_and(|secret| secret.as_bytes().is_empty())
    });
    assert_eq!(status, Ending::Signal(libc::SIGABRT));
    assert_eq!(secret.unwrap().as_bytes(), b"the parent's");
    assert_eq!(area.unwrap().as_slice()[0], 73);
}

/// Runs [`small_secrets_take_kept_pages`] where it is the process's own check.
#[cfg(all(any(unix, windows), not(target_os = "linux")))]
fn a_locked_page_let_go_serves_the_next_small_secret_wiped() {
    cache_filled(small_secrets_take_kept_pages());
}

/// Says when the cache took fewer than its 16 pages, which a lock limit that holds fewer causes,
/// and on Linux secret memory that other processes of this user hold.
#[cfg(any(unix, windows))]
fn cache_filled(counts: Option<Counts>) {
    if let Some(counts) = counts.filter(|counts| counts.taken < 16) {
        assert!(
            !(counts.room && room_for(SMALL, counts.given)),
            "the system has {SMALL} such pages for this process: {counts:?}"
        );
        support::not_checked(
            "a cache filled to its 16 pages: the system had no room for them here",
        );
    }
}

/// How many small secrets fill the cache: more than its 16 pages.
#[cfg(any(unix, windows))]
const SMALL: usize = 20;

/// Of [`SMALL`] small secrets: how many were locked, how many of those the cache took when they
/// were let go, whether the process had a secret in secret memory by then, and whether the system
/// had [`room_for`] all of them before, on pages of the kind that the cache took by then.
#[cfg(any(unix, windows))]
#[derive(Debug)]
#[cfg_attr(
    not(target_os = "linux"),
    allow(dead_code, reason = "only a check on Linux looks at `locked`")
)]
struct Counts {
    locked: usize,
    taken: usize,
    given: bool,
    room: bool,
}

/// Whether the system now has `pages` pages for this process of the kind that the cache takes:
/// secret memory where the process has `had` some or the kernel gives any, else pages it locks,
/// which Windows does once the process asks for a larger working set. Asked apart from the crate,
/// which would else decide by itself what is checked.
#[cfg(any(unix, windows))]
fn room_for(pages: usize, had: bool) -> bool {
    #[cfg(target_os = "linux")]
    if had || secret_pages::gives(1) {
        return secret_pages::gives(pages);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = had;
    #[cfg(unix)]
    let locks = kernel_locks(pages * page_size());
    #[cfg(windows)]
    let locks = pages > 0;
    locks
}

/// Whether the kernel locks `bytes` bytes more of this process now, asked without the crate.
#[cfg(unix)]
fn kernel_locks(bytes: usize) -> bool {
    // SAFETY: maps new memory where the kernel chooses, locks it and gives it back, which unlocks
    // it.
    unsafe {
        let access = libc::PROT_READ | libc::PROT_WRITE;
        let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        let mapped = libc::mmap(std::ptr::null_mut(), bytes, access, flags, -1, 0);
        assert_ne!(mapped, libc::MAP_FAILED);
        let locked = libc::mlock(mapped, bytes) == 0;
        assert_eq!(libc::munmap(mapped, bytes), 0);
        locked
    }
}

/// A secret of a page or less takes the page an earlier one let go of, wiped, and typed values do
/// too; a larger secret and a closed one give their pages back. The cache takes a locked page, on
/// Windows one left out of error reports, and on Linux, once the process has had secret memory, a
/// page of it alone. At most 16 pages wait, `lockable_bytes` gives them back, and a child of
/// `fork` takes none of its parent's. Where the system tells whether pages are still there, Linux
/// by their mappings and Windows by their lock, the check counts them, as a new mapping may take a
/// freed address. On Linux it runs in a process of its own, whose own secrets tell whether it has
/// had secret memory. `None` where the system has no page that the cache takes.
#[cfg(any(unix, windows))]
fn small_secrets_take_kept_pages() -> Option<Counts> {
    use secret_protection_core::{ClosedSecret, SecretVec, lockable_bytes};
    use std::collections::HashSet;
    let at = |secret: &Secret| secret.as_bytes().as_ptr().addr();
    #[cfg(target_os = "linux")]
    let in_secret_memory = linux::in_secret_memory;
    #[cfg(not(target_os = "linux"))]
    let in_secret_memory = |_: usize| false;
    // Whether the cache takes a secret's page when it is let go, as it decides: `given` says
    // whether the process has had secret memory.
    let taken = |secret: &Secret, given: bool| {
        secret.is_locked()
            && (!cfg!(windows) || secret.is_out_of_dumps())
            && (!given || in_secret_memory(at(secret)))
    };
    // What marks the pages at these addresses, and how many of them are still there.
    #[cfg(target_os = "linux")]
    let marks = |addresses: &[usize]| -> Vec<std::ops::Range<usize>> {
        let mappings = linux::mappings().into_iter().map(|mapping| mapping.range());
        mappings
            .filter(|range| addresses.iter().any(|address| range.contains(address)))
            .collect()
    };
    #[cfg(target_os = "linux")]
    let left = |ranges: &[std::ops::Range<usize>]| {
        let mappings = linux::mappings().into_iter().map(|mapping| mapping.range());
        mappings.filter(|range| ranges.contains(range)).count()
    };
    #[cfg(windows)]
    let marks = <[usize]>::to_vec;
    #[cfg(windows)]
    let left = |addresses: &[usize]| {
        let locked = |&address: &usize| windows::locked(std::ptr::without_provenance(address));
        addresses.iter().filter(|address| locked(address)).count()
    };
    let _given_back = lockable_bytes();
    let room = room_for(1, false);
    let mut first = Secret::with_capacity(100);
    first.push(&[7; 100]).unwrap();
    let mut given = in_secret_memory(at(&first));
    if !taken(&first, given) {
        assert!(
            !(room && room_for(1, given)),
            "the system has a page that the cache takes, and the first secret got none"
        );
        support::not_checked("a page kept: the system has none here that the cache takes");
        return None;
    }
    let page = at(&first);
    #[cfg(any(target_os = "linux", windows))]
    let kept = marks(&[page]);
    drop(first);
    #[cfg(any(target_os = "linux", windows))]
    assert_eq!(left(&kept), 1);
    let whole = Secret::zeroed(page_size());
    assert_eq!(at(&whole), page);
    assert!(whole.as_bytes().iter().all(|&byte| byte == 0));
    drop(whole);
    let mut values = SecretVec::<u64>::with_capacity(4);
    values.push(u64::MAX).unwrap();
    assert_eq!(values.as_ptr().addr(), page);
    drop(values);
    let again = Secret::zeroed(32);
    assert_eq!(at(&again), page);
    assert!(again.as_bytes().iter().all(|&byte| byte == 0));
    // Each takes new pages and gives them back.
    let larger = Secret::zeroed(page_size() + 1);
    let mut closed = ClosedSecret::preferring_lock(8);
    closed.push(b"public").unwrap();
    let others = [at(&larger), closed.read(<[u8]>::as_ptr).addr()];
    given |= others.iter().any(|&address| in_secret_memory(address));
    assert!(!others.contains(&page));
    #[cfg(any(target_os = "linux", windows))]
    let others = marks(&others);
    drop((larger, closed, again));
    #[cfg(any(target_os = "linux", windows))]
    assert_eq!(left(&others), 0);
    #[cfg(unix)]
    {
        let ending = in_child(|| {
            let mut own = Secret::with_capacity(8);
            own.push(b"own").is_ok() && own.as_bytes() == b"own"
        });
        assert_eq!(ending, Ending::Exit(0));
    }
    let had = given;
    let room = room_for(SMALL, had);
    let many: Vec<Secret> = (0..SMALL)
        .map(|_| {
            let mut secret = Secret::with_capacity(8);
            secret.push(b"public").unwrap();
            secret
        })
        .collect();
    let addresses: HashSet<usize> = many.iter().map(at).collect();
    given |= addresses.iter().any(|&address| in_secret_memory(address));
    // Only a page the cache takes is kept, at most 16; a lock limit that holds fewer pages keeps
    // fewer, and a locked page the cache does not take is given back.
    let locked: Vec<usize> = many
        .iter()
        .filter(|secret| secret.is_locked())
        .map(at)
        .collect();
    let takes: Vec<usize> = many
        .iter()
        .filter(|secret| taken(secret, given))
        .map(at)
        .collect();
    let expected = takes.len().min(16);
    #[cfg(any(target_os = "linux", windows))]
    let (kept, passed_over) = (
        marks(&addresses.iter().copied().collect::<Vec<_>>()),
        marks(
            &locked
                .iter()
                .copied()
                .filter(|address| !takes.contains(address))
                .collect::<Vec<_>>(),
        ),
    );
    drop(many);
    #[cfg(any(target_os = "linux", windows))]
    {
        let counts = format!("{} of {SMALL} locked, {} taken", locked.len(), takes.len());
        assert_eq!(left(&kept), expected, "{counts}");
        assert_eq!(left(&passed_over), 0, "{counts}");
    }
    let next: Vec<Secret> = (0..SMALL).map(|_| Secret::zeroed(8)).collect();
    let reused = next.iter().filter(|secret| addresses.contains(&at(secret)));
    assert!(reused.count() >= expected);
    assert!(next.iter().all(|secret| secret.as_bytes() == [0; 8]));
    drop(next);
    let _given_back = lockable_bytes();
    #[cfg(any(target_os = "linux", windows))]
    assert_eq!(left(&kept), 0);
    Some(Counts {
        locked: locked.len(),
        taken: takes.len(),
        given,
        room: room && had == given,
    })
}

/// How a child ended.
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
enum Ending {
    Exit(i32),
    Signal(i32),
}

/// Runs `check` in a child of `fork`, which ends with 0 when it holds and 1 when not, and waits
/// for exactly that child. Only from one thread: the child of a process with threads may make
/// only the calls of a signal handler.
#[cfg(unix)]
fn in_child(check: impl FnOnce() -> bool) -> Ending {
    // SAFETY: the child runs `check` and ends at once without returning.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork failed");
    if child == 0 {
        let held = check();
        // SAFETY: ends the child without running the parent's exit handlers.
        unsafe { libc::_exit(i32::from(!held)) };
    }
    let mut status = 0;
    // SAFETY: waits for the child just made and writes its status.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    if libc::WIFEXITED(status) {
        Ending::Exit(libc::WEXITSTATUS(status))
    } else {
        Ending::Signal(libc::WTERMSIG(status))
    }
}

/// What the system reports of the pages; the unit tests check what `Secret` reports itself. Linux
/// marks each mapping kept out of core dumps, and one that is locked: a secret without room under
/// the lock limit is not, and says so. Windows shows the lock alone, not what a crash report leaves
/// out. Neither shows a page that was swapped out or dumped.
#[cfg(any(target_os = "linux", windows))]
fn the_system_shows_a_secrets_pages_as_it_says() {
    let mut secret = Secret::with_capacity(16);
    secret.push(b"public").unwrap();
    #[cfg(target_os = "linux")]
    linux::secret_pages_are_marked(&secret);
    #[cfg(windows)]
    assert!(windows::locked(secret.as_bytes().as_ptr()));
    // Windows unlocks a page it makes inaccessible: a secret made locked keeps its pages locked
    // and open, and one made to close says that its lock is gone, as the system shows.
    #[cfg(windows)]
    {
        let mut kept = secret_protection_core::ClosedSecret::locked(16).unwrap();
        kept.push(b"public").unwrap();
        let address = kept.read(<[u8]>::as_ptr);
        assert!(!kept.is_closed() && kept.is_locked());
        assert!(
            windows::locked(address),
            "the pages of a secret made locked left the working set"
        );
        let mut closed = secret_protection_core::ClosedSecret::with_capacity(16);
        closed.push(b"public").unwrap();
        assert!(closed.is_closed() && !closed.is_locked());
        // Opened again and read, its page is back in the working set, but not locked.
        let relocked = closed.read(|bytes| {
            std::hint::black_box(bytes[0]);
            windows::locked(bytes.as_ptr())
        });
        assert!(!relocked, "Windows kept the lock of a page it closed");
    }
}

/// Where a limit holds locking, the room `lockable_bytes` tells falls by at least what a locked
/// work area takes, and comes back when it is dropped. A secret is not used: on Linux it may lie
/// in secret memory, which newer kernels charge to the user, out of the process's count.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn the_room_to_lock_falls_by_a_locked_work_area() {
    const SIZE: u64 = 256 << 10;
    let Some(before) = secret_protection_core::lockable_bytes() else {
        // Read apart from the crate, which would else decide by itself whether this is checked.
        let held = has_a_lock_limit();
        #[cfg(target_os = "linux")]
        let held = held && no_lock_limit() != Some(true);
        assert!(
            !held,
            "a limit holds locking, and the room it leaves is not told"
        );
        return support::skip("nothing limits locking here");
    };
    if before < 4 * SIZE {
        // The kernel is asked for such a lock, as the crate would else decide this by itself. On
        // macOS the room told leaves out all that is wired for the process, not its locks alone: a
        // lock larger by as much leaves no doubt.
        #[cfg(target_os = "macos")]
        let beside = wired();
        #[cfg(not(target_os = "macos"))]
        let beside = 0;
        let locks = kernel_locks((4 * SIZE + beside).try_into().unwrap());
        let limit = lock_limit();
        assert!(!locks, "{before} bytes of room under a limit of {limit}");
        return support::skip("less than a mebibyte may be locked");
    }
    let area = secret_protection_core::WorkArea::locked(256 << 10).unwrap();
    let held = secret_protection_core::lockable_bytes();
    assert!(
        held.is_some_and(|held| held + SIZE <= before),
        "{before} {held:?}"
    );
    drop(area);
    let after = secret_protection_core::lockable_bytes();
    assert!(
        after.is_some_and(|after| after >= before),
        "{before} {after:?}"
    );
}

#[cfg(not(target_arch = "wasm32"))]
fn the_work_area_lies_on_pages_of_its_own() {
    const BYTES: usize = 1028 * 1024;
    #[cfg(target_os = "linux")]
    let before = linux::mappings();
    let area = WorkArea::new(BYTES).unwrap();
    // Unix locks the area when RLIMIT_MEMLOCK holds all of it, Linux also where no limit holds what
    // the thread locks; Windows once the working set grew by its size, which the process of a user
    // may ask for.
    #[cfg(unix)]
    let lockable = lock_limit() >= u64::try_from(BYTES.next_multiple_of(page_size())).unwrap();
    #[cfg(not(unix))]
    let lockable = true;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let lockable = if lockable {
        Some(true)
    } else {
        no_lock_limit()
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let lockable = Some(lockable);
    match lockable {
        Some(lockable) => assert_eq!(area.is_locked(), lockable),
        None => crate::support::not_checked(
            "the lock of the work area: /proc does not tell whether a limit holds it",
        ),
    }
    #[cfg(target_os = "linux")]
    linux::work_area_is_marked(&before, &area);
}

/// Each secret grows the working set by its own pages, as a work area does, so that more than the
/// mebibyte it once grew by in all stays locked.
#[cfg(windows)]
fn eight_secrets_of_512_kib_are_each_locked() {
    let secrets: Vec<Secret> = (0..8).map(|_| Secret::with_capacity(512 << 10)).collect();
    for (index, secret) in secrets.iter().enumerate() {
        assert!(secret.is_locked(), "secret {index} is not locked");
        assert!(windows::locked(secret.as_bytes().as_ptr()));
    }
}

/// The thread's own stack, held for the work: its pages are locked as far down as the size asked,
/// and a panic of the work comes back to the caller.
#[cfg(windows)]
fn work_on_a_protected_stack_runs_on_locked_pages() {
    use secret_protection_core::{StackProperties, run_on_protected_stack};
    let every = StackProperties {
        locked: true,
        out_of_dumps: true,
        out_of_children: true,
    };
    let run = run_on_protected_stack(512 << 10, every, || {
        let near = [0x5a_u8; 64];
        (
            windows::locked(std::hint::black_box(&near).as_ptr()),
            deep_page_locked(),
        )
    })
    .unwrap();
    assert_eq!(run.properties, every);
    assert_eq!(run.value, (true, true));
    let none = StackProperties::default();
    #[allow(
        clippy::panic,
        reason = "the work fails on purpose, so that its panic comes back"
    )]
    let said = panics::panic_of(|| {
        run_on_protected_stack(64 << 10, none, || panic!("the work's own")).is_ok()
    });
    assert_eq!(said.as_deref(), Some("the work's own"));
}

/// Whether the lowest page of a frame that takes most of the 512 KiB asked is locked.
#[cfg(windows)]
#[inline(never)]
fn deep_page_locked() -> bool {
    let deep = [0_u8; 448 << 10];
    windows::locked(std::hint::black_box(&deep).as_ptr())
}

/// Windows on x86-64 and AArch64 has pages of 4 KiB.
#[cfg(windows)]
fn page_size() -> usize {
    4096
}

#[cfg(unix)]
fn page_size() -> usize {
    // SAFETY: sysconf takes an integer and only reports the process page size.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).unwrap()
}

fn six_hundred_secrets_made_one_after_another_report_their_core_dump_exclusion() {
    // More than the 512 error-report exclusions that Windows holds for a process: each secret
    // gives its own back. Each is more than a page on every system, as a single page let go is
    // kept for the next secret.
    let out_of_dumps = cfg!(any(target_os = "linux", target_os = "android", windows));
    for _ in 0..600 {
        let secret = Secret::with_capacity((64 << 10) + 1);
        assert_eq!(secret.is_out_of_dumps(), out_of_dumps);
    }
}

/// RLIMIT_MEMLOCK, the most memory this process may lock: the soft limit and the hard one.
#[cfg(unix)]
#[allow(
    clippy::useless_conversion,
    reason = "rlim_t is u64 on 64-bit systems and u32 on 32-bit ARM"
)]
fn lock_limits() -> (u64, u64) {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the struct, which lives for the call.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) };
    assert_eq!(read, 0);
    (u64::from(limit.rlim_cur), u64::from(limit.rlim_max))
}

/// The soft limit of [`lock_limits`], the one in force.
#[cfg(unix)]
fn lock_limit() -> u64 {
    lock_limits().0
}

/// The bytes that macOS keeps wired for this process, read without the crate.
#[cfg(target_os = "macos")]
fn wired() -> u64 {
    // SAFETY: rusage_info_v4 holds integers alone, for which zero bytes are a value.
    let mut usage: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    // SAFETY: writes the struct of the flavor named, which lives for the call.
    let read = unsafe {
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V4,
            (&raw mut usage).cast(),
        )
    };
    assert_eq!(read, 0, "{}", std::io::Error::last_os_error());
    usage.ri_wired_size
}

/// Whether the soft limit is a figure at all.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(
    clippy::useless_conversion,
    reason = "rlim_t is u64 on 64-bit systems and u32 on 32-bit ARM"
)]
fn has_a_lock_limit() -> bool {
    lock_limit() != u64::from(libc::RLIM_INFINITY)
}

/// Whether a thread with this /proc status locks memory without limit, as the kernel decides
/// it: `CAP_IPC_LOCK`, bit 14 of its `CapEff`, lifts the limit in the first user namespace
/// alone. `None` where what was read does not tell.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn locks_without_limit(status: Option<&str>, first_namespace: Option<bool>) -> Option<bool> {
    let capable = status.and_then(|status| crate::support::capability_in(status, 14));
    match (capable, first_namespace) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}

/// Whether no limit holds what this thread locks; `None` where /proc does not tell.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn no_lock_limit() -> Option<bool> {
    let status = crate::support::proc_text("/proc/thread-self/status").ok();
    locks_without_limit(status.as_deref(), crate::support::in_first_user_namespace())
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ops::Range;
    use std::process::{Command, Output};
    use std::time::{Duration, Instant};

    use secret_protection_core::{
        self as protect, ClosedSecret, Secret, SecretError, SecretVec, WorkArea,
    };

    use super::secret_pages::{SecretPages, gives};
    use super::{locks_without_limit, no_lock_limit};
    use crate::estimate::{LITTLE, room_told};

    /// The variable that starts this program as the child of the lock-limit test.
    pub(super) const ROLE: &str = "SECRET_PROTECTION_CORE_TEST_LOCK_LIMITS";

    /// The highest resident memory of the process since the last reset, in KiB.
    fn peak_kib() -> u64 {
        let status = crate::support::proc_text("/proc/self/status").unwrap();
        let line = status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .unwrap();
        line.trim().trim_end_matches("kB").trim().parse().unwrap()
    }

    /// How much the peak of resident memory grew while `work` ran.
    fn peak_growth_kib(work: impl FnOnce()) -> u64 {
        // 5 resets the peak to what the process holds now (proc(5), clear_refs).
        if let Err(error) = std::fs::write("/proc/self/clear_refs", "5") {
            use std::io::ErrorKind::{NotFound, PermissionDenied, ReadOnlyFilesystem};
            let none_here = [NotFound, PermissionDenied, ReadOnlyFilesystem];
            assert!(none_here.contains(&error.kind()), "clear_refs: {error}");
            crate::support::skip_role(&format!("/proc/self/clear_refs, written: {error}"));
        }
        let before = peak_kib();
        work();
        peak_kib() - before
    }

    /// Ends the role where no limit holds what this thread locks, and, as a reason of its own,
    /// where /proc does not tell whether one does.
    pub(super) fn need_a_lock_limit() {
        match no_lock_limit() {
            Some(false) => {}
            Some(true) => crate::support::skip_role(
                "the thread may lock memory without limit (CAP_IPC_LOCK in the first user \
                 namespace)",
            ),
            None => crate::support::skip_role(
                "/proc does not tell whether a limit holds what the thread locks",
            ),
        }
    }

    /// Sets the lock limit, soft and hard, to `most` bytes, or to the hard limit where that is
    /// lower already, as a process may lower its hard limit, not raise it; gives what it is now.
    #[allow(
        clippy::useless_conversion,
        reason = "rlim_t is u64 on 64-bit systems and u32 on 32-bit ARM"
    )]
    pub(super) fn lower_lock_limit(most: u64) -> u64 {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes the struct, which lives for the call.
        let read = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) };
        assert_eq!(read, 0);
        let lowered = u64::from(limit.rlim_max).min(most);
        limit.rlim_cur = lowered.try_into().unwrap();
        limit.rlim_max = lowered.try_into().unwrap();
        // SAFETY: setrlimit reads the struct, which lives for the call.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) }, 0);
        lowered
    }

    /// The capability lifts the limit in the first user namespace alone; a thread without it, or
    /// in another namespace, has a limit whatever else is unknown.
    pub(super) fn the_lock_capability_counts_in_the_first_user_namespace_alone() {
        let with = Some("Name:\tx\nCapEff:\t0000000000004000\n");
        let without = Some("CapPrm:\t0000000000004000\nCapEff:\t0000000000003fff\n");
        for (status, namespace, expected) in [
            (with, Some(true), Some(true)),
            (with, Some(false), Some(false)),
            (with, None, None),
            (without, Some(true), Some(false)),
            (without, Some(false), Some(false)),
            (without, None, Some(false)),
            (None, Some(true), None),
            (None, Some(false), Some(false)),
            (None, None, None),
            (Some("CapEff:\tzz\n"), Some(true), None),
            (Some("Name:\tx\n"), Some(true), None),
        ] {
            assert_eq!(
                locks_without_limit(status, namespace),
                expected,
                "{status:?} {namespace:?}"
            );
        }
    }

    /// The `unwritten` role, under the lock limit it inherits, lowered to 8 MiB where it is
    /// higher: a buffer let go with no byte written leaves its pages as the system gave them, as a
    /// wipe would first make all of them resident, on a failure that drops a buffer too large to
    /// lock too. Secret memory is charged page by page when it is made, at most the lock limit; a
    /// process that may lock without limit locks every page when it makes it, and so cannot show
    /// this.
    pub(super) fn buffers_let_go_unwritten() {
        const BYTES: usize = 256 << 20;
        need_a_lock_limit();
        let lowered = lower_lock_limit(HIGHEST_LOCK_LIMIT);
        // Twice what the limit lets secret memory charge, and 4 MiB for the rest of the process.
        let allowed = 2 * (lowered >> 10) + 4096;
        let grown = [
            (
                "zeroed",
                peak_growth_kib(|| drop(Secret::try_zeroed(BYTES).unwrap())),
            ),
            (
                "empty",
                peak_growth_kib(|| drop(Secret::try_with_capacity(BYTES).unwrap())),
            ),
            (
                "closed",
                peak_growth_kib(|| drop(ClosedSecret::with_capacity(BYTES))),
            ),
            (
                "values",
                peak_growth_kib(|| drop(SecretVec::<u64>::try_with_capacity(BYTES / 8).unwrap())),
            ),
        ];
        for (name, grew) in grown {
            assert!(grew < allowed, "{name}: the peak grew by {grew} KiB");
        }
    }

    /// The `unwound` role, with no lock allowed: a reading that ends at its input's end counts
    /// nothing among the buffers held unlocked, nor does an unwind that comes later; a reader that
    /// unwinds, or fails, may have written part of what it read, and counts its buffer once. Each
    /// unwind throws [`Thrown`], so that another panic fails the check. A sanitizer whose `mlock`
    /// locks nothing cannot run it: it is left out by name there (docs/audits/TARGETS.md).
    pub(super) fn only_the_readers_own_unwind_counts() {
        /// What the reader and the later unwind throw.
        struct Thrown;
        struct Unwinding;
        impl std::io::Read for Unwinding {
            fn read(&mut self, room: &mut [u8]) -> std::io::Result<usize> {
                if let Some(first) = room.first_mut() {
                    *first = 1;
                }
                std::panic::resume_unwind(Box::new(Thrown))
            }
        }
        struct Failing;
        impl std::io::Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
        }
        need_a_lock_limit();
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: setrlimit reads the struct, which lives for the call.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &none) }, 0);
        let thrown = |unwound: Result<(), Box<dyn std::any::Any + Send>>| {
            unwound.is_err_and(|payload| payload.is::<Thrown>())
        };
        let buffers = || protect::unlocked_counts().buffers;
        let before = buffers();
        let empty = Secret::read_from(std::io::empty(), 8, &[]).unwrap();
        assert!(!empty.is_locked() && empty.as_bytes().is_empty());
        assert_eq!(buffers(), before, "an end of input");
        let later = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = empty;
            std::panic::resume_unwind(Box::new(Thrown));
        }));
        assert!(thrown(later), "the later unwind");
        assert_eq!(buffers(), before, "an end of input and a later unwind");
        let unwound = std::panic::catch_unwind(|| Secret::read_from(Unwinding, 8, &[]).map(drop));
        assert!(thrown(unwound.map(drop)), "the reader's unwind");
        assert_eq!(buffers(), before + 1, "a reader that unwinds");
        let failed = Secret::read_from(Failing, 8, &[]).map(drop);
        assert_eq!(
            failed.map_err(|error| error.kind()),
            Err(std::io::ErrorKind::PermissionDenied)
        );
        assert_eq!(buffers(), before + 2, "a reader that fails");
    }

    /// More secrets in secret memory than the 256 this crate once kept track of: none of them is
    /// named a shared mapping, which would make `OpenChannels::only` refuse.
    pub(super) fn many_secrets_stay_out_of_the_channel_check() {
        // Asked apart from the crate, which would else decide by itself whether this is checked,
        // and again below: other processes of this user may hold the room for a while.
        let room = gives(600);
        let secrets: Vec<Secret> = (0..600)
            .map(|_| {
                let mut secret = Secret::with_capacity(1);
                secret.push(b"x").unwrap();
                secret
            })
            .collect();
        let in_secret_memory = mappings()
            .iter()
            .filter(|mapping| mapping.name.starts_with("/secretmem"))
            .count();
        if in_secret_memory <= 256 {
            drop(secrets);
            assert!(
                !(room && gives(600)),
                "the kernel gives 600 pages, and {in_secret_memory} were taken"
            );
            crate::support::skip(&format!(
                "only {in_secret_memory} of the 600 secrets lie in secret memory"
            ));
            return;
        }
        let named = |channels: &secret_protection_core::OpenChannels| {
            (channels.shared_mappings.iter())
                .filter(|mapping| mapping.name == "/secretmem (deleted)")
                .count()
        };
        let channels = secret_protection_core::open_channels().unwrap();
        drop(secrets);
        // The look above read the whole list of mappings, and this one is to have read it too: a
        // look that broke off names none either.
        assert!(channels.complete, "a look that broke off: {channels:?}");
        assert_eq!(named(&channels), 0, "secret memory named a shared mapping");
    }

    /// The highest lock limit tried, Linux's default: a higher one, or none, only makes the way
    /// down longer.
    const HIGHEST_LOCK_LIMIT: u64 = 8 << 20;

    /// One mapping of /proc/self/smaps: its addresses, its name and its VmFlags.
    pub(super) struct Mapping {
        range: Range<usize>,
        name: String,
        flags: Vec<String>,
    }

    impl Mapping {
        fn has(&self, flag: &str) -> bool {
            self.flags.iter().any(|own| own == flag)
        }

        pub(super) fn range(&self) -> Range<usize> {
            self.range.clone()
        }

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        pub(super) fn is_secret_memory(&self) -> bool {
            self.name.starts_with("/secretmem")
        }

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        pub(super) fn refuses_every_access(&self) -> bool {
            !["rd", "wr", "ex"].iter().any(|access| self.has(access))
        }
    }

    pub(super) fn mappings() -> Vec<Mapping> {
        let smaps = crate::support::proc_text("/proc/self/smaps").unwrap();
        let mut mappings: Vec<Mapping> = Vec::new();
        for line in smaps.lines() {
            if let Some(flags) = line.strip_prefix("VmFlags:") {
                let mapping = mappings.last_mut().unwrap();
                mapping.flags = flags.split_whitespace().map(str::to_owned).collect();
                continue;
            }
            let mut fields = line.split_whitespace();
            let range = fields.next().and_then(|range| range.split_once('-'));
            let Some((Ok(start), Ok(end))) = range.map(|(start, end)| {
                (
                    usize::from_str_radix(start, 16),
                    usize::from_str_radix(end, 16),
                )
            }) else {
                continue;
            };
            // After the range: permissions, offset, device and inode, then the name, which may
            // hold a space.
            let name = fields.skip(4).collect::<Vec<_>>().join(" ");
            mappings.push(Mapping {
                range: start..end,
                name,
                flags: Vec::new(),
            });
        }
        mappings
    }

    /// Out of core dumps (`dd`) on pages of either kind. Anonymous pages report their lock
    /// (`lo`) and whether a child process gets zeros (`wf`). Secret memory is shared, so a child
    /// gets none of it (`dc`),
    /// and its kind is what keeps it out of swap: since Linux commit 97d34aa65c29 its folios are
    /// unevictable and the mapping has no `lo`, which an older kernel's has.
    pub(super) fn secret_pages_are_marked(secret: &Secret) {
        let mapping = mapping_of(secret);
        let flags: &[&str] = if mapping.name.starts_with("/secretmem") {
            &["dd", "dc"]
        } else {
            assert_eq!(mapping.has("lo"), secret.is_locked(), "{:?}", mapping.flags);
            assert_eq!(
                mapping.has("wf"),
                wipe_on_fork_available(),
                "{:?}",
                mapping.flags
            );
            assert_eq!(
                mapping.has("wf"),
                secret.is_out_of_children(),
                "{:?}",
                mapping.flags
            );
            &["dd"]
        };
        assert!(
            flags.iter().all(|flag| mapping.has(flag)),
            "{} {:?}",
            mapping.name,
            mapping.flags
        );
    }

    /// The pages of `secret` are kept out of swap: secret memory, or anonymous pages marked
    /// locked (`lo`).
    pub(super) fn is_out_of_swap(secret: &Secret) {
        let mapping = mapping_of(secret);
        assert!(
            mapping.name.starts_with("/secretmem") || mapping.has("lo"),
            "{} {:?}",
            mapping.name,
            mapping.flags
        );
    }

    /// The new area mapping covers the requested bytes rounded to the system page size.
    pub(super) fn work_area_is_marked(before: &[Mapping], area: &WorkArea) {
        let address = area.as_slice().as_ptr() as usize;
        let mappings = mappings();
        let mapping = mappings
            .iter()
            .find(|mapping| mapping.range.contains(&address))
            .unwrap();
        assert!(before.iter().all(|old| old.range != mapping.range));
        assert_eq!(
            mapping.range.len(),
            area.as_slice().len().next_multiple_of(super::page_size())
        );
        assert!(mapping.has("dd"), "{:?}", mapping.flags);
        assert_eq!(
            mapping.has("wf"),
            wipe_on_fork_available(),
            "{:?}",
            mapping.flags
        );
        assert_eq!(
            mapping.has("wf"),
            area.is_out_of_children(),
            "{:?}",
            mapping.flags
        );
        assert_eq!(mapping.has("lo"), area.is_locked(), "{:?}", mapping.flags);
        // It keeps the huge pages the system gives: only a secret refuses them.
        assert!(!mapping.has("nh"), "{:?}", mapping.flags);
    }

    /// With no memory to lock, work that requires a locked stack does not run, and work that
    /// requires nothing runs on a stack that says it is not locked.
    fn a_stack_that_must_be_locked_is_refused() {
        use secret_protection_core::{StackError, StackProperties, run_on_protected_stack};
        let locked = StackProperties {
            locked: true,
            ..StackProperties::default()
        };
        let mut ran = false;
        let before = protect::unlocked_counts().stacks;
        let refused = run_on_protected_stack(64 << 10, locked, || ran = true);
        assert!(
            matches!(refused, Err(StackError::NotProtected(has)) if !has.locked && has.out_of_dumps),
            "{refused:?}"
        );
        assert!(!ran);
        assert_eq!(protect::unlocked_counts().stacks, before);
        let run = run_on_protected_stack(64 << 10, StackProperties::default(), || 7).unwrap();
        assert_eq!((run.value, run.properties.locked), (7, false));
        assert_eq!(protect::unlocked_counts().stacks, before + 1);
    }

    /// Where nothing may be locked, each kind of buffer counts once from its first write, and not
    /// before: a closed secret, a vector of values and a work area.
    fn every_kind_written_unlocked_counts_once() {
        let before = protect::unlocked_counts();
        let mut closed = ClosedSecret::with_capacity(16);
        let mut values = SecretVec::<u64>::with_capacity(4);
        let mut area = WorkArea::new(4096).unwrap();
        assert_eq!(protect::unlocked_counts(), before);
        closed.push(&[]).unwrap();
        closed.write(|room| assert!(room.is_empty()));
        assert!(closed.push(&[1; 17]).is_err());
        let mut empty = Secret::read_from(std::io::empty(), 4, &[]).unwrap();
        empty.push(&[]).unwrap();
        assert!(empty.as_mut_bytes().is_empty());
        #[cfg(feature = "nfkd")]
        assert!(protect::Nfkd::of("").write().unwrap().as_bytes().is_empty());
        assert_eq!(protect::unlocked_counts(), before);
        empty.push(b"x").unwrap();
        assert_eq!(protect::unlocked_counts().buffers, before.buffers + 1);
        closed.push(b"one").unwrap();
        closed.push(b"two").unwrap();
        closed.write(|bytes| bytes[0] = b'0');
        values.push(1).unwrap();
        values.push(2).unwrap();
        area.as_mut_slice()[0] = 1;
        area.as_mut_slice()[1] = 2;
        // One made from values counts as one filled later does; one made from none does not.
        let from = |values| drop(SecretVec::<u64>::from_vec(values));
        from(Vec::with_capacity(4));
        assert_eq!(protect::unlocked_counts().buffers - before.buffers, 3);
        from(vec![1, 2]);
        let after = protect::unlocked_counts();
        assert_eq!(after.buffers - before.buffers, 4);
        assert_eq!(after.work_areas - before.work_areas, 1);
        assert_eq!(after.stacks, before.stacks);
    }

    /// Where nothing may be locked, a reading that asks for locked pages is refused before it reads
    /// a byte.
    fn a_reading_that_must_be_locked_reads_nothing() {
        use secret_protection_core::Guarantee;
        let mut input: &[u8] = b"abandon ability able";
        let refused = Secret::read_from(&mut input, 64, &[Guarantee::Locked]).unwrap_err();
        let carried = refused
            .get_ref()
            .and_then(|error| error.downcast_ref::<SecretError>());
        assert_eq!(
            carried,
            Some(&SecretError::NotGuaranteed(Guarantee::Locked))
        );
        assert_eq!(input, b"abandon ability able");
        let taken = Secret::read_from(&mut input, 64, &[]).unwrap();
        assert!(!taken.is_locked());
        assert_eq!(taken.as_bytes(), b"abandon ability able");
    }

    /// In a child process, which forks: the test itself keeps to one thread.
    pub(super) fn no_forked_child_inherits_secret_memory() {
        role_ends_well("forks");
    }

    /// The variable that marks the role's program as started again.
    const NO_SWAP_MARKER: &str = "SECRET_PROTECTION_CORE_TEST_NO_SWAP";
    /// An argument that systemd-run would change if it expanded it.
    const LITERAL: &str = "archive-${HOME}-$$-$X";
    /// The argument the role had before its restart, for the restarted role to compare.
    const BEFORE: &str = "SECRET_PROTECTION_CORE_TEST_ARGUMENT";

    /// Says what `restart_without_swap` found, and whether the program was started again; started
    /// again, its argument must be the one it had before.
    pub(super) fn restarted_without_swap() {
        let argument = std::env::args_os().nth(1);
        if std::env::var_os(NO_SWAP_MARKER).is_some() {
            assert_eq!(
                argument,
                std::env::var_os(BEFORE),
                "the restart changed the argument"
            );
        } else if let Some(argument) = &argument {
            // SAFETY: the role runs on the main thread alone, before any other starts.
            unsafe { std::env::set_var(BEFORE, argument) };
        }
        let found = secret_protection_core::restart_without_swap(NO_SWAP_MARKER);
        let again = std::env::var_os(NO_SWAP_MARKER).is_some();
        if again {
            describes_no_command_line();
        }
        eprintln!("{found:?} {again}");
    }

    /// The scope of the process, as the restart made it, is described without the program and its
    /// arguments: systemd writes the description to the journal.
    fn describes_no_command_line() {
        let groups = crate::support::proc_text("/proc/self/cgroup").unwrap();
        let unit = groups.trim_end().rsplit('/').next().unwrap();
        let output = Command::new("/usr/bin/systemctl")
            .args(["--user", "show", "--property=Description", "--value", unit])
            .output()
            .unwrap();
        assert!(unit.starts_with("no-swap-"), "{unit}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "A program without swap"
        );
    }

    /// Where its group already forbids swap the role finds that; elsewhere it starts again in a
    /// scope without swap or says why not. In a scope of the user's that allows swap, where the
    /// user's systemd makes one, it starts again, and swap is forbidden there; in one that limits
    /// its memory, itself or by a group above, it goes on, as the new scope would not limit it. What
    /// the groups above the scope set already is read first and decides the answer to expect. The
    /// role runs from a folder with `$` in its name, which the restart must pass as it is too.
    pub(super) fn a_program_starts_again_without_swap() {
        let own = std::env::current_exe().unwrap();
        let folder = own
            .parent()
            .unwrap()
            .join(format!("restart-$HOME-$${}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let program = folder.join("role");
        if std::fs::hard_link(&own, &program).is_err() {
            std::fs::copy(&own, &program).unwrap();
        }
        a_program_in_a_dollar_folder_starts_again(&program);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    fn a_program_in_a_dollar_folder_starts_again(program: &std::path::Path) {
        let said = |mut command: Command| {
            let output = command.env(ROLE, "no-swap").output().unwrap();
            let said = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            assert!(output.status.success(), "{said}");
            said
        };
        let mut direct = Command::new(program);
        direct.arg(LITERAL);
        let direct = said(direct);
        if secret_protection_core::swap_forbidden() {
            assert_eq!(direct, "Forbidden false");
        } else {
            assert!(
                [
                    "Forbidden true",
                    "NotTaken true",
                    "NoScope false",
                    "MemoryLimited false"
                ]
                .contains(&direct.as_str()),
                "{direct}"
            );
        }
        // This scope keeps the argument as the library's own does, so that the role gets the
        // literal one and its restart is what is tested.
        let scope = |literal: bool, limits: [&str; 2]| {
            let mut command = Command::new("/usr/bin/systemd-run");
            command
                .args(["--user", "--scope", "--quiet", "-p", limits[0]])
                .args(["-p", limits[1], "-p", "Delegate=yes"])
                .args(literal.then_some("--expand-environment=no"))
                .arg("--");
            command
        };
        const FREE: [&str; 2] = ["MemoryMax=infinity", "MemorySwapMax=infinity"];
        let echo = |literal| scope(literal, FREE).args(["/bin/echo", "$$"]).output();
        let mut tried = echo(true);
        // systemd before 254, which leaves the arguments of a scope alone.
        let literal = !tried.as_ref().is_ok_and(|output| {
            let said = String::from_utf8_lossy(&output.stderr);
            crate::systemd::knows_not(output.status, &said, "--expand-environment")
        });
        if !literal {
            tried = echo(false);
        }
        let echoed = tried
            .as_ref()
            .map_or(Vec::new(), |output| output.stdout.clone());
        if let Some(reason) = no_scope(tried).unwrap() {
            crate::support::not_checked(&format!("the start without swap: {reason}"));
            return;
        }
        assert_eq!(echoed, b"$$\n", "with the option: {literal}");
        let output = scope(literal, FREE)
            .args(["/bin/cat", "/proc/self/cgroup"])
            .output()
            .unwrap();
        // A scope was just made the same way: a command that fails in it now fails the check.
        let group = unified_group(&output).unwrap();
        let Some(above) = group.as_deref().and_then(Above::the_scope) else {
            crate::support::not_checked("no groups of cgroup v2 to read: the start without swap");
            return;
        };
        let limited = "MemoryLimited false";
        for (limits, answer) in [
            (
                FREE,
                if above.limited {
                    limited
                } else {
                    "Forbidden true"
                },
            ),
            (["MemoryMax=256M", FREE[1]], limited),
            (["MemoryHigh=256M", FREE[1]], limited),
            ([FREE[0], "MemorySwapMax=0"], "Forbidden false"),
        ] {
            let answer = if above.without_swap {
                "Forbidden false"
            } else {
                answer
            };
            let mut in_scope = scope(literal, limits);
            in_scope.arg(program).arg(LITERAL);
            assert_eq!(said(in_scope), answer, "{limits:?} {above:?}");
            // In a group inside the scope's, which has no limit of its own and inherits these.
            let mut inside = scope(literal, limits);
            inside
                .args(["/bin/sh", "-c", INTO_A_GROUP_INSIDE])
                .arg(program)
                .arg(LITERAL);
            assert_eq!(said(inside), answer, "inside {limits:?} {above:?}");
        }
    }

    /// Goes into a new group inside its own and becomes the program its arguments name.
    const INTO_A_GROUP_INSIDE: &str = r#"set -eu
IFS=: read -r _ _ group < /proc/self/cgroup
group="/sys/fs/cgroup$group/inside"
mkdir "$group"
echo $$ > "$group/cgroup.procs"
exec "$0" "$@""#;

    /// The group that `/proc/self/cgroup`, as a command wrote it out, names under cgroup v2 alone,
    /// without its first `/`; `None` where the system has groups of v1. A command that failed tells
    /// neither: how it ended and what it said.
    fn unified_group(output: &Output) -> Result<Option<std::path::PathBuf>, String> {
        if !output.status.success() {
            let said = String::from_utf8_lossy(&output.stderr);
            return Err(format!("{}: {}", output.status, said.trim()));
        }
        Ok(group_in(&output.stdout).map(std::path::Path::to_owned))
    }

    /// The group that `/proc/self/cgroup` names, as [`unified_group`] tells it: byte for byte, as a
    /// name may end with a space or a carriage return, or be no UTF-8, and another group have the
    /// name without that.
    fn group_in(membership: &[u8]) -> Option<&std::path::Path> {
        use std::os::unix::ffi::OsStrExt;
        let line = membership.strip_suffix(b"\n").unwrap_or(membership);
        let group = line.strip_prefix(b"0::/")?;
        (!group.contains(&b'\n')).then(|| std::ffi::OsStr::from_bytes(group).as_ref())
    }

    /// What the groups above a scope of the user's say about its memory, read by this test itself.
    #[derive(Debug)]
    struct Above {
        /// One of them limits it, or a namespace may hide one that does.
        limited: bool,
        /// One of them forbids swap.
        without_swap: bool,
    }

    /// What a file that limits a group says.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Limit {
        /// The group has no such file, as the root of the groups.
        Missing,
        /// "max": none.
        Unlimited,
        Bytes(u64),
        /// It is there and cannot be read, or says neither: it may limit the group.
        Unread,
    }

    impl Limit {
        /// What the reading `read` of such a file tells.
        fn of(read: std::io::Result<Vec<u8>>) -> Self {
            match read {
                Ok(text) => match text.trim_ascii() {
                    b"max" => Self::Unlimited,
                    number => std::str::from_utf8(number)
                        .ok()
                        .and_then(|number| number.parse().ok())
                        .map_or(Self::Unread, Self::Bytes),
                },
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self::Missing,
                Err(_) => Self::Unread,
            }
        }
    }

    impl Above {
        /// `group` is the scope's, from the root of cgroup v2 down.
        fn the_scope(group: &std::path::Path) -> Option<Self> {
            let root = std::path::Path::new("/sys/fs/cgroup");
            if !crate::there::is_there(root.join("cgroup.controllers")) {
                return None;
            }
            // The number the kernel gives the first namespace of groups.
            let first = crate::support::if_there(std::fs::read_link("/proc/self/ns/cgroup"))
                .is_some_and(|name| name == std::path::Path::new("cgroup:[4026531835]"));
            Some(Self::read(group, !first, |file| {
                std::fs::read(root.join(file))
            }))
        }

        /// [`Above::the_scope`] with `read` reading the files of the groups, whose paths start at
        /// the root of cgroup v2; `hidden` where a namespace may hide a group that limits it.
        fn read(
            group: &std::path::Path,
            hidden: bool,
            read: impl Fn(&std::path::Path) -> std::io::Result<Vec<u8>>,
        ) -> Self {
            let mut above = Self {
                limited: hidden,
                without_swap: false,
            };
            for group in group.ancestors().skip(1) {
                let limit = |name: &str| Limit::of(read(&group.join(name)));
                above.limited |= ["memory.max", "memory.high"]
                    .into_iter()
                    .any(|name| !matches!(limit(name), Limit::Missing | Limit::Unlimited));
                above.without_swap |= limit("memory.swap.max") == Limit::Bytes(0);
            }
            above
        }
    }

    /// The limits that the test itself reads above a scope, from made-up files: `memory.max` and
    /// `memory.high` of every group above count, and one of them that is there and cannot be read
    /// counts too, as the library has to take it for a limit; one that is missing, or says "max",
    /// is none. Swap is forbidden by a `0` that was read, and by nothing else.
    pub(super) fn a_limit_above_a_scope_that_cannot_be_read_counts() {
        use std::io::{Error, ErrorKind};
        let scope = std::path::Path::new("user.slice/user-1000.slice/run.scope");
        let above = |file: &str, answer: Result<&str, ErrorKind>| {
            Above::read(scope, false, |path| {
                if path != std::path::Path::new(file) {
                    return Err(ErrorKind::NotFound.into());
                }
                answer
                    .map(|text| text.as_bytes().to_vec())
                    .map_err(Error::from)
            })
        };
        for group in ["", "user.slice/", "user.slice/user-1000.slice/"] {
            for (answer, limited) in [
                (Err(ErrorKind::NotFound), false),
                (Ok("max\n"), false),
                (Ok("0\n"), true),
                (Ok("1073741824\n"), true),
                (Err(ErrorKind::PermissionDenied), true),
                (Err(ErrorKind::Other), true),
                (Ok("\n"), true),
            ] {
                for name in ["memory.max", "memory.high"] {
                    let found = above(&format!("{group}{name}"), answer);
                    assert_eq!(found.limited, limited, "{group}{name} {answer:?}");
                    assert!(!found.without_swap, "{group}{name} {answer:?}");
                }
                let found = above(&format!("{group}memory.swap.max"), answer);
                assert!(!found.limited, "{group} {answer:?}");
                assert_eq!(
                    found.without_swap,
                    answer == Ok("0\n"),
                    "{group} {answer:?}"
                );
            }
        }
        // The scope's own limits are what the check sets, and no part of what lies above it.
        let own = above(
            "user.slice/user-1000.slice/run.scope/memory.max",
            Ok("4096\n"),
        );
        assert!(!own.limited);
    }

    /// The value of the field `name` in `text` of /proc, "Name:   1234 kB", in bytes.
    fn kib_in(text: &str, name: &str) -> Option<u64> {
        let line = text.lines().find_map(|line| line.strip_prefix(name))?;
        let value = line.trim().strip_suffix(" kB")?.parse::<u64>().ok()?;
        value.checked_mul(1024)
    }

    /// The limit that leaves the process's groups the least, of its own and those above it, as
    /// cgroup v2 shows them, whether the kernel ends a program past it or swaps the group's memory
    /// out, and how much is used of it without the file cache that is told, which
    /// goes before the memory runs out; `None` where no group shows a limit, and for a use that
    /// cannot be read.
    fn group_limit() -> Option<(u64, Option<u64>)> {
        let membership = crate::support::if_there(std::fs::read("/proc/self/cgroup"))?;
        limit_beneath(std::path::Path::new("/sys/fs/cgroup"), &membership)
    }

    /// [`group_limit`] of a process whose `/proc/self/cgroup` is `membership`, with the groups
    /// shown at `root`.
    fn limit_beneath(root: &std::path::Path, membership: &[u8]) -> Option<(u64, Option<u64>)> {
        let own = root.join(group_in(membership)?);
        let limits = own.ancestors().take_while(|group| group.starts_with(root));
        let limits = limits.filter_map(|group| {
            let text = |name| std::fs::read_to_string(group.join(name)).ok();
            let number = |name| text(name)?.trim().parse::<u64>().ok();
            let cache = text("memory.stat").and_then(|stat| {
                let mut lines = stat.lines();
                lines.find_map(|line| line.strip_prefix("inactive_file ")?.parse::<u64>().ok())
            });
            let used = number("memory.current").map(|used| used.saturating_sub(cache.unwrap_or(0)));
            let limits = ["memory.max", "memory.high"].into_iter();
            Some((limits.filter_map(number).min()?, used))
        });
        limits.min_by_key(|&(limit, used)| used.map_or(0, |used| limit.saturating_sub(used)))
    }

    /// The process's limits of data and of addresses, as /proc/self/limits names them, each with
    /// the field of /proc/self/status that tells its use.
    const DATA: (&str, &str) = ("Max data size", "VmData:");
    const ADDRESSES: (&str, &str) = ("Max address space", "VmSize:");

    /// The settings of how much memory the system promises, and of what it then keeps back for the
    /// administrator and for the user's other programs.
    const OVERCOMMIT: [&str; 3] = [
        "/proc/sys/vm/overcommit_memory",
        "/proc/sys/vm/admin_reserve_kbytes",
        "/proc/sys/vm/user_reserve_kbytes",
    ];

    /// What is surely left where the system promises no more memory than it has, its setting
    /// vm.overcommit_memory at 2: its limit in `meminfo`, less what it has promised and all that
    /// vm.admin_reserve_kbytes and vm.user_reserve_kbytes may keep back, of which it takes less
    /// from a small process. Nothing where less than [`LITTLE`] is, which other programs take
    /// between two looks, or where a part of it is not told; `None` in the other modes.
    fn promises_left(meminfo: &str, [mode, admin, user]: [&str; 3]) -> Option<u64> {
        if mode.trim() != "2" {
            return None;
        }
        let kept = |text: &str| text.trim().parse::<u64>().ok()?.checked_mul(1024);
        let left = || {
            let promised = kib_in(meminfo, "Committed_AS:")?;
            let taken = (promised.checked_add(kept(admin)?)?).checked_add(kept(user)?)?;
            kib_in(meminfo, "CommitLimit:")?.checked_sub(taken)
        };
        Some(left().filter(|&left| left >= LITTLE).unwrap_or(0))
    }

    /// The least that is left of the system's free memory in `meminfo`, of what it still promises
    /// under its `overcommit` settings, and of the process's soft `counted` limits in `limits`,
    /// whose use `status` tells: nothing of one whose use it does not tell. `None` where none of
    /// them is shown.
    fn least_left(
        [meminfo, limits, status]: [&str; 3],
        overcommit: [&str; 3],
        counted: &[(&str, &str)],
    ) -> Option<u64> {
        let left = counted.iter().filter_map(|&(name, field)| {
            let line = limits.lines().find_map(|line| line.strip_prefix(name))?;
            // No number stands for no limit.
            let soft: u64 = line.split_ascii_whitespace().next()?.parse().ok()?;
            Some(soft.saturating_sub(kib_in(status, field).unwrap_or(soft)))
        });
        let system = [
            kib_in(meminfo, "MemAvailable:"),
            promises_left(meminfo, overcommit),
        ];
        left.chain(system.into_iter().flatten()).min()
    }

    /// As [`least_left`], of this process now. A sandbox may hide the system's figure, as systemd's
    /// `ProcSubset=pid` does, and then the library knows none either; the process's own are read.
    fn left_now(counted: &[(&str, &str)]) -> Option<u64> {
        let shown = |file: &str| {
            crate::support::if_there(crate::support::proc_text(file)).unwrap_or_default()
        };
        let meminfo = shown("/proc/meminfo");
        let overcommit = OVERCOMMIT.map(shown);
        let overcommit = overcommit.each_ref().map(String::as_str);
        let files = ["/proc/self/limits", "/proc/self/status"];
        let [limits, status] = files.map(|file| crate::support::proc_text(file).unwrap());
        least_left([&meminfo, &limits, &status], overcommit, counted)
    }

    /// Says how much memory `available_memory` finds in this process's groups, and what the test
    /// itself reads: the least that is left of anything else that bounds the figure, just before
    /// and after, the least group's limit and its use.
    pub(super) fn tells_available_memory() {
        let others = left_now(&[DATA, ADDRESSES]);
        let under = secret_protection_core::available_memory();
        let (limit, used) = group_limit().unzip();
        let others = others.into_iter().chain(left_now(&[DATA, ADDRESSES])).min();
        eprintln!("{others:?} {under:?} {limit:?} {:?}", used.flatten());
    }

    /// The data limit of [`available_memory_counts_the_data_limit`], where the hard one is no
    /// lower.
    const DATA_LIMIT: u64 = 128 << 20;

    /// Gives the process a name that the kernel cut inside a character, as it cuts the name of a
    /// program at 15 bytes: a reader of its /proc/self/status as UTF-8 text gets nothing.
    pub(super) fn takes_a_name_cut_inside_a_character() {
        // SAFETY: PR_SET_NAME reads the NUL-terminated name, of 16 bytes at most.
        let named = unsafe { libc::prctl(libc::PR_SET_NAME, c"public words, \xC3".as_ptr()) };
        assert_eq!(named, 0);
        let read = std::fs::read_to_string("/proc/self/status");
        assert_eq!(read.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    /// Says how much memory `available_memory` finds under a soft `RLIMIT_DATA` of [`DATA_LIMIT`],
    /// and what the test itself reads: the least that is left of anything else that bounds the
    /// figure, just before and after, the limit then in force and how much data the process has. Where cgroup
    /// v1 has a part in the process's groups, which the test does not read, the library's own
    /// figure without that limit stands for them.
    pub(super) fn tells_available_memory_under_a_data_limit() {
        let without = secret_protection_core::available_memory();
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let most = libc::rlim_t::try_from(DATA_LIMIT).unwrap();
        // SAFETY: getrlimit writes and setrlimit reads the struct, which lives for the calls.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_DATA, &mut limit), 0);
            limit.rlim_cur = most.min(limit.rlim_max);
            assert_eq!(libc::setrlimit(libc::RLIMIT_DATA, &limit), 0);
            assert_eq!(libc::getrlimit(libc::RLIMIT_DATA, &mut limit), 0);
        }
        assert!(limit.rlim_cur <= most);
        let before = left_now(&[ADDRESSES]);
        let under = secret_protection_core::available_memory();
        let status = crate::support::proc_text("/proc/self/status").unwrap();
        let data = kib_in(&status, "VmData:");
        let membership = crate::support::if_there(std::fs::read("/proc/self/cgroup"));
        let membership = membership.unwrap_or_default();
        let group = match group_in(&membership) {
            Some(_) => {
                group_limit().map(|(limit, used)| limit.saturating_sub(used.unwrap_or(limit)))
            }
            None => without,
        };
        let others = [before, left_now(&[ADDRESSES]), group];
        let others = others.into_iter().flatten().min();
        eprintln!("{others:?} {under:?} {:?} {data:?}", Some(limit.rlim_cur));
    }

    /// Under a data limit the figure is no more than that, less what the process holds already,
    /// and more than nothing where the system tells that the limit leaves room and none of the
    /// others is spent; whatever name the program has.
    pub(super) fn available_memory_counts_the_data_limit() {
        for role in ["memory-data", "memory-data-renamed"] {
            let output = Command::new(std::env::current_exe().unwrap())
                .env(ROLE, role)
                .output()
                .unwrap();
            if !room_under_a_limit(&output, DATA_LIMIT, LITTLE).unwrap() {
                crate::support::not_checked(
                    "the room a data limit leaves: none that can be told here",
                );
            }
        }
    }

    /// Whether a measuring role found room under the limit it tells ([`room_told`]), as it must
    /// where one can be told. `most` is the limit the role was started under: another that leaves
    /// less may be the one it tells. What the role wrote where it failed or told another figure.
    fn room_under_a_limit(output: &Output, most: u64, between: u64) -> Result<bool, String> {
        let said = String::from_utf8_lossy(&output.stderr);
        let figures = || {
            let mut words = said.trim().split(' ').map(|word| match word {
                "None" => Some(None),
                word => Some(Some(
                    word.strip_prefix("Some(")?
                        .strip_suffix(')')?
                        .parse::<u64>()
                        .ok()?,
                )),
            });
            let figures = [
                words.next()??,
                words.next()??,
                words.next()??,
                words.next()??,
            ];
            words.next().is_none().then_some(figures)
        };
        let told = output.status.success().then(figures).flatten();
        let told = told.and_then(|[others, under, limit, used]| {
            room_told(under?, [most, limit?], used, others, between)
        });
        told.ok_or_else(|| format!("{}: {said}", output.status))
    }

    /// Why this system makes no scope of the user's, from how a try at one ended with a program
    /// that only succeeds; `None` where it makes one, so that a role that then fails in a scope
    /// fails the check. It makes none where it has no systemd-run, or that says of its own request
    /// that it reaches no systemd of the user's or is denied the scope, in the words that systemd
    /// has for it, or the session bus that cannot start one. A try that ended in another way, as by
    /// a signal, or did not start, is an error.
    fn no_scope(tried: std::io::Result<Output>) -> Result<Option<String>, String> {
        let refusal = |line: &str| {
            let failed = "Failed to start transient scope unit: ";
            crate::systemd::is_unavailable(line, failed, "org.freedesktop.systemd1")
        };
        match tried {
            Ok(output) if output.status.success() => Ok(None),
            Ok(output) => {
                let said = String::from_utf8_lossy(&output.stderr);
                let told = format!("no scope of the user's: {} {}", output.status, said.trim());
                match output.status.code() {
                    Some(_) if said.lines().any(refusal) => Ok(Some(told)),
                    _ => Err(told),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(Some("no systemd-run on this system".to_owned()))
            }
            Err(error) => Err(format!("systemd-run did not start: {error}")),
        }
    }

    /// Whether the groups of cgroup v2 count memory, from the list of what they can control: not on
    /// a system started without that controller. An error where the list was not read.
    fn counts_memory(controllers: std::io::Result<String>) -> Result<bool, String> {
        let all = controllers.map_err(|error| format!("cgroup.controllers: {error}"))?;
        Ok(all.split_whitespace().any(|one| one == "memory"))
    }

    /// Only a scope the system does not make leaves the measure out: a role that fails, or tells
    /// no figure within the limit, fails the check. The same goes for the groups: only a system
    /// without cgroup v2 leaves them out, not a command that failed.
    pub(super) fn a_failed_measure_is_not_taken_for_a_missing_scope() {
        use std::os::unix::process::ExitStatusExt;
        let ended = |code: i32, said: &str| Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: Vec::new(),
            stderr: said.as_bytes().to_vec(),
        };
        assert_eq!(no_scope(Ok(ended(0, ""))), Ok(None));
        for said in [
            "Failed to connect to bus: No medium found",
            "Failed to connect to user scope bus via local transport: Connection refused",
            "Failed to start transient scope unit: Access denied",
            "Failed to start transient scope unit: Interactive authentication required.",
            "Failed to start transient scope unit: Process org.freedesktop.systemd1 exited with \
             status 1",
            "Failed to start transient scope unit: The name org.freedesktop.systemd1 was not \
             provided by any .service files",
            "Failed to start transient scope unit: Could not activate remote peer \
             'org.freedesktop.systemd1': startup job failed",
        ] {
            let denied = no_scope(Ok(ended(1, &format!("{said}\n"))))
                .unwrap()
                .unwrap();
            assert!(denied.ends_with(said), "{denied}");
        }
        let missing = no_scope(Err(std::io::ErrorKind::NotFound.into()));
        let missing = missing.unwrap().unwrap();
        assert!(missing.contains("systemd-run"), "{missing}");
        let signalled = |said: &str| Output {
            status: std::process::ExitStatus::from_raw(libc::SIGTERM),
            ..ended(0, said)
        };
        for tried in [
            Ok(signalled("")),
            Ok(signalled("Failed to connect to bus: No medium found\n")),
            Ok(ended(1, "")),
            Ok(ended(
                1,
                "Failed to start transient scope unit: Unknown property\n",
            )),
            Ok(ended(
                1,
                "Failed to start transient scope unit: Unknown property \
                 org.freedesktop.systemd1.Scope.X\n",
            )),
            Ok(ended(1, "Failed to parse memory limit\n")),
            Err(std::io::ErrorKind::PermissionDenied.into()),
        ] {
            let shown = format!("{tried:?}");
            assert!(no_scope(tried).is_err(), "{shown}");
        }
        assert_eq!(
            counts_memory(Ok("cpu io memory pids\n".to_owned())),
            Ok(true)
        );
        assert_eq!(counts_memory(Ok("cpu memory.x\n".to_owned())), Ok(false));
        let unread = std::io::Error::from_raw_os_error(libc::EIO);
        assert!(counts_memory(Err(unread)).is_err());
        // What is left of anything else, the figure, the limit and its use, in MiB; `x` for one
        // not told.
        let role = |figures: &str| {
            let told = figures
                .split(' ')
                .map(|figure| match figure.parse::<u64>() {
                    Ok(figure) => format!("Some({})", figure << 20),
                    Err(_) => "None".to_owned(),
                });
            ended(0, &(told.collect::<Vec<_>>().join(" ") + "\n"))
        };
        for (figures, told) in [
            ("900 100 128 28", Some(true)),
            ("x 100 128 28", Some(true)),
            // Less than the limit leaves, as other limits do, and a hard limit below the test's.
            ("40 40 128 28", Some(true)),
            ("900 36 64 28", Some(true)),
            // A larger limit that leaves less, as of a group above the test's.
            ("900 95 300 205", Some(true)),
            ("900 129 300 105", None),
            // What the role took before it looked itself, and no more.
            ("900 101 128 28", Some(true)),
            ("900 102 128 28", None),
            // The whole of a hard limit below the test's, and never more, whatever was taken.
            ("900 64 64 0", Some(true)),
            ("900 65 64 0", None),
            // The use is not told, the limit is spent, or something else is.
            ("900 0 128 x", Some(false)),
            ("900 0 128 200", Some(false)),
            ("900 0 128 128", Some(false)),
            ("0 0 128 28", Some(false)),
            // Room that is there and not told, or told and not there.
            ("1 0 128 28", None),
            ("x 0 128 28", None),
            ("900 0 128 28", None),
            ("900 0 128 127", None),
            ("900 128 128 28", None),
            ("900 100 128 200", None),
            ("900 100 64 28", None),
            ("900 100 128 x", None),
            ("900 x 128 28", None),
            // No limit in force.
            ("900 100 x x", None),
            ("900 0 x x", None),
            // Another number of figures.
            ("900 100 128", None),
            ("900 100 128 28 9", None),
        ] {
            let found = room_under_a_limit(&role(figures), 128 << 20, 1 << 20);
            assert_eq!(found.clone().ok(), told, "{figures}: {found:?}");
        }
        for (code, said) in [
            (101, "Some(9) Some(9) Some(9) Some(0)\n"),
            (1, "Failed to start the role\n"),
            (0, "Some(9) Some(x) Some(9) Some(0)\n"),
            (0, "None\n"),
            (0, ""),
            // One byte more than the limit, and than the test's.
            (0, "Some(900) Some(65) Some(64) Some(0)\n"),
            (0, "Some(900) Some(101) Some(200) Some(0)\n"),
            // One byte that is left of anything else is no zero.
            (0, "Some(1) Some(0) Some(9000000) Some(0)\n"),
        ] {
            let told = room_under_a_limit(&ended(code, said), 100, 9);
            assert!(told.is_err(), "{code} {said:?}: {told:?}");
        }
        let wrote = |membership: &[u8]| Output {
            stdout: membership.to_vec(),
            ..ended(0, "")
        };
        let scope = Some("user.slice/run-1.scope".into());
        assert_eq!(
            unified_group(&wrote(b"0::/user.slice/run-1.scope\n")),
            Ok(scope)
        );
        assert_eq!(unified_group(&wrote(b"0::/\n")), Ok(Some("".into())));
        for v1 in [
            &b"4:memory:/user\n0::/user\n"[..],
            b"0::/user\n4:memory:/user\n",
            b"0::/user\n\n",
            b"",
        ] {
            assert_eq!(unified_group(&wrote(v1)), Ok(None), "{v1:?}");
        }
        let failed = unified_group(&ended(1, "cat: no such file\n")).unwrap_err();
        assert!(failed.ends_with("cat: no such file"), "{failed}");
        a_group_with_another_name_has_its_own_limit();
    }

    /// The limit read is that of the group named, to the last byte of its name, and not that of one
    /// whose name is the same but for a space, a tab, a carriage return or a byte that is no UTF-8.
    fn a_group_with_another_name_has_its_own_limit() {
        use std::os::unix::ffi::OsStrExt;
        let name = format!("spc-group-names-{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        std::fs::create_dir(&root).unwrap();
        let names = [
            &b"app"[..],
            b"app ",
            b"app\t",
            b"app\r",
            b"app\xff",
            b"app\xef\xbf\xbd",
        ];
        let limits = (1_u64..).map(|limit| limit << 20);
        for (name, limit) in names.into_iter().zip(limits.clone()) {
            let group = root.join(std::ffi::OsStr::from_bytes(name));
            std::fs::create_dir(&group).unwrap();
            std::fs::write(group.join("memory.max"), format!("{limit}\n")).unwrap();
            std::fs::write(group.join("memory.current"), "4096\n").unwrap();
        }
        let found = names.map(|name| {
            let membership = [b"0::/", name, b"\n"].concat();
            limit_beneath(&root, &membership)
        });
        std::fs::remove_dir_all(&root).unwrap();
        for ((name, found), limit) in names.into_iter().zip(found).zip(limits) {
            let name = name.escape_ascii();
            assert_eq!(found, Some((limit, Some(4096))), "{name}");
        }
    }

    /// What else bounds the figure is the least that is left of the free memory and of each limit
    /// asked for: nothing of a limit that is spent, or whose use is not told.
    pub(super) fn a_spent_limit_of_the_process_leaves_nothing() {
        let meminfo = "MemTotal: 900 kB\nMemAvailable:   512 kB\n";
        let limits = |data: &str, addresses: &str| {
            format!(
                "Limit                     Soft Limit           Hard Limit           Units     \n\
                 Max data size             {data:<20} unlimited            bytes     \n\
                 Max address space         {addresses:<20} unlimited            bytes     \n"
            )
        };
        let status = "VmSize:\t      64 kB\nVmData:\t      32 kB\n";
        let both = [DATA, ADDRESSES];
        for (data, addresses, status, counted, left) in [
            ("unlimited", "unlimited", status, &both[..], 512),
            ("65536", "unlimited", status, &both, 32),
            ("65536", "81920", status, &both, 16),
            // Spent, to the last byte and past it.
            ("32768", "unlimited", status, &both, 0),
            ("unlimited", "65536", status, &both, 0),
            ("unlimited", "4096", status, &both, 0),
            // A use that is not told.
            ("65536", "unlimited", "", &both, 0),
            // A limit that is not asked for.
            ("32768", "unlimited", status, &both[1..], 512),
        ] {
            let files = [meminfo, &limits(data, addresses), status];
            let found = least_left(files, ["0\n", "", ""], counted);
            assert_eq!(found, Some(left << 10), "{data} {addresses} {status:?}");
        }
        assert_eq!(least_left(["", "", status], [""; 3], &both), None);
        // What the system still promises, where it promises no more than it has: 64 MiB in all,
        // of which it keeps 8 and 16 back.
        let promises = |limit: &str, promised: &str| {
            format!("MemAvailable: 524288 kB\nCommitLimit: {limit}\nCommitted_AS: {promised}\n")
        };
        let kept = ["2\n", "8192\n", "16384\n"];
        for (promised, settings, left) in [
            ("8192 kB", kept, 32 << 20),
            // Spent, all but a little of it, and past the limit.
            ("40960 kB", kept, 0),
            ("40000 kB", kept, 0),
            ("80000 kB", kept, 0),
            // A part that is not told.
            ("?", kept, 0),
            ("8192 kB", ["2\n", "", "16384\n"], 0),
            ("8192 kB", ["2\n", "8192\n", ""], 0),
            // The modes that set no such limit.
            ("80000 kB", ["0\n", "8192\n", "16384\n"], 512 << 20),
            ("80000 kB", ["1\n", "8192\n", "16384\n"], 512 << 20),
            ("80000 kB", ["", "", ""], 512 << 20),
        ] {
            let files = [&promises("65536 kB", promised), "", status];
            let found = least_left(files, settings, &both);
            assert_eq!(found, Some(left), "{promised} {settings:?}");
        }
        let untold = least_left([&promises("?", "8192 kB"), "", status], kept, &both);
        assert_eq!(untold, Some(0));
        // The names are the kernel's own.
        let shown = crate::support::proc_text("/proc/self/limits").unwrap();
        let system = crate::support::if_there(crate::support::proc_text("/proc/meminfo"));
        for name in ["CommitLimit:", "Committed_AS:"] {
            assert!(
                system
                    .as_ref()
                    .is_none_or(|text| kib_in(text, name).is_some())
            );
        }
        for (name, _) in both {
            assert!(shown.lines().any(|line| line.starts_with(name)), "{shown}");
        }
    }

    /// In a scope of the user's limited to 256 MiB, by either of a group's two limits, the figure is
    /// no more than that leaves, and more than nothing where the groups show room.
    pub(super) fn available_memory_counts_the_group() {
        for limit in ["MemoryMax", "MemoryHigh"] {
            available_memory_counts(limit);
        }
    }

    fn available_memory_counts(limit: &str) {
        const LIMIT: u64 = 256 << 20;
        /// How far the kernel's own counts of a group may be apart at two looks: each processor
        /// takes memory for it in batches, and the counts of its kinds follow late.
        const BETWEEN: u64 = 8 << 20;
        let in_scope = |command: &[&std::ffi::OsStr]| {
            Command::new("/usr/bin/systemd-run")
                .args(["--user", "--scope", "--quiet", "--collect", "-p"])
                .arg(format!("{limit}={LIMIT}"))
                .args(["-p", "MemorySwapMax=0", "--"])
                .args(command)
                .env(ROLE, "memory")
                .output()
        };
        if let Some(reason) = no_scope(in_scope(&["/bin/true".as_ref()])).unwrap() {
            return crate::support::skip(&reason);
        }
        let output = in_scope(&["/bin/cat".as_ref(), "/proc/self/cgroup".as_ref()]).unwrap();
        let group = unified_group(&output).unwrap();
        let left_out = |why: &str| {
            crate::support::not_checked(&format!("the room a group leaves: {why}"));
        };
        if group.as_deref().and_then(Above::the_scope).is_none() {
            return left_out("no groups of cgroup v2 alone");
        }
        let controllers = std::fs::read_to_string("/sys/fs/cgroup/cgroup.controllers");
        if !counts_memory(controllers).unwrap() {
            return left_out("the groups count no memory");
        }
        let program = std::env::current_exe().unwrap();
        let output = in_scope(&[program.as_os_str()]).unwrap();
        if !room_under_a_limit(&output, LIMIT, BETWEEN).unwrap() {
            crate::support::not_checked("the room a group leaves: none that can be told here");
        }
    }

    /// Starts this program again in `role` and expects it to end well within two minutes of the
    /// time this test runs: a role that hangs is ended, and what it wrote is shown. The time is
    /// counted in polls of 5 ms, which stop while the whole test is paused, as a thermal guard
    /// freezes it, so a pause is not taken for a hang.
    pub(super) fn role_ends_well(role: &str) {
        const POLL: std::time::Duration = std::time::Duration::from_millis(5);
        const POLLS: u32 = 24_000;
        let mut process = Command::new(std::env::current_exe().unwrap())
            .env(ROLE, role)
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut polls = 0;
        let status = loop {
            if let Some(status) = process.try_wait().unwrap() {
                break Some(status);
            }
            if polls == POLLS {
                process.kill().unwrap();
                process.wait().unwrap();
                break None;
            }
            polls += 1;
            std::thread::sleep(POLL);
        };
        // The messages of a role are a few lines, which the pipe holds until it is read.
        let mut said = Vec::new();
        std::io::Read::read_to_end(&mut process.stderr.take().unwrap(), &mut said).unwrap();
        assert!(
            status.is_some(),
            "{role}: not done within two minutes of running time; it wrote: {}",
            String::from_utf8_lossy(&said)
        );
        if let Some(status) = status {
            crate::support::role_ended(role, status, &said);
        }
    }

    /// Whether the byte at `address` lies in secret memory.
    pub(super) fn in_secret_memory(address: usize) -> bool {
        mappings().iter().any(|mapping| {
            mapping.range.contains(&address) && mapping.name.starts_with("/secretmem")
        })
    }

    /// The `cache` role: [`super::small_secrets_take_kept_pages`] in a process whose own secrets
    /// alone tell whether it has had secret memory.
    pub(super) fn small_secrets_take_kept_pages() {
        super::cache_filled(super::small_secrets_take_kept_pages());
    }

    /// The `cache-mixed` role: under a lock limit of four pages, or the hard limit where it is
    /// lower, which a kernel that charges secret memory apart from locked pages fills with both,
    /// the cache keeps the pages of secret memory and gives the ordinary locked ones back.
    pub(super) fn the_cache_keeps_no_lesser_page() {
        need_a_lock_limit();
        let limit = lower_lock_limit(u64::try_from(4 * super::page_size()).unwrap());
        // Asked apart from the crate, which would else decide by itself whether this is checked: a
        // kernel that charges both to one limit does not lock so much beside secret memory.
        let apart =
            SecretPages::new(1).is_some_and(|_held| super::kernel_locks(limit.try_into().unwrap()));
        let counts = super::small_secrets_take_kept_pages();
        if let Some(counts) = counts.filter(|counts| counts.locked == counts.taken) {
            // That the crate takes the secret memory there is, the `given` role checks.
            assert!(
                !(apart && counts.given),
                "the kernel locks {limit} bytes beside secret memory, and of the secrets none lies \
                 on such a page: {counts:?}"
            );
            eprintln!(
                "{}a locked page the cache gives back: this kernel gives no secret memory, charges \
                 it and locked pages to one limit, or other processes of this user hold it",
                crate::support::NOT_CHECKED
            );
        }
    }

    /// The first secret of this process, which lies in secret memory. The role ends where it got
    /// none, as `what` is then not checked: the kernel must give none either, asked apart from the
    /// crate, which would else decide that by itself.
    pub(super) fn first_in_secret_memory(what: &str) -> Secret {
        let room = gives(1);
        let first = Secret::with_capacity(16);
        if !in_secret_memory(first.as_bytes().as_ptr().addr()) {
            assert!(
                !(room && gives(1)),
                "the kernel gives secret memory, and the first secret got none"
            );
            crate::support::skip_role(&format!(
                "the kernel gives this process no secret memory: {what} is not checked"
            ));
        }
        first
    }

    /// The `kept-ordinary` role: a process whose first secret comes after a thread gets no secret
    /// memory, and under a lock limit of 16 pages its cache keeps the 16 locked ordinary pages of
    /// small secrets let go. It needs no refusal of the kernel's, so it runs under a sanitizer too.
    pub(super) fn ordinary_pages_are_kept() {
        kept_pages_and_refusals(false);
    }

    /// The `lock-retry` role: the same, and with the limit full of kept pages, a lock the system
    /// refuses, a work area's or a protected stack's, gives them back and holds on its second
    /// attempt; with the limit full of live secrets and nothing kept, it is refused; and strict
    /// work that requires a lock under a limit of nothing does not run.
    pub(super) fn a_refused_lock_takes_the_room_kept_pages_held() {
        kept_pages_and_refusals(true);
    }

    #[allow(
        clippy::useless_conversion,
        reason = "rlim_t is u64 on 64-bit systems and u32 on 32-bit ARM"
    )]
    fn kept_pages_and_refusals(refusals: bool) {
        use std::sync::atomic::{AtomicBool, Ordering};
        need_a_lock_limit();
        let page = super::page_size();
        // The least protected stack, a page multiple of the system's least, and the limit that
        // holds it or 16 pages, whichever is more.
        let stack = libc::PTHREAD_STACK_MIN.max(4 * page).next_multiple_of(page);
        let sixteen = u64::try_from(16 * page).unwrap();
        let most = sixteen.max(u64::try_from(stack).unwrap());
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes the struct, which lives for the call.
        let read = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) };
        assert_eq!(read, 0);
        if u64::from(limit.rlim_max) < most {
            crate::support::skip_role(&format!(
                "the hard lock limit holds fewer than {} pages",
                most / u64::try_from(page).unwrap()
            ));
        }
        // The hard limit once, then the soft one, which the crate raised once before its first
        // lock, so that it stays as set.
        let set_limit = |soft: u64, hard: u64| {
            let limit = libc::rlimit {
                rlim_cur: soft.try_into().unwrap(),
                rlim_max: hard.try_into().unwrap(),
            };
            // SAFETY: setrlimit reads the struct, which lives for the call.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) }, 0);
        };
        // A thread before the first secret: the process takes no secret memory.
        let (stop, parked) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let _ = parked.recv();
        });
        set_limit(most, most);
        // The crate raises the soft limit to the hard one once, here, as before its first lock.
        let _raised = protect::lockable_bytes();
        set_limit(sixteen, most);
        let small = || {
            let mut secret = Secret::with_capacity(8);
            secret.push(b"public").unwrap();
            secret
        };
        // Sixteen secrets let go, whose pages the cache keeps.
        let filled = || {
            let secrets: Vec<Secret> = (0..16).map(|_| small()).collect();
            assert!(secrets.iter().all(Secret::is_locked));
            assert!(
                secrets
                    .iter()
                    .all(|secret| !mapping_of(secret).name.starts_with("/secretmem"))
            );
            secrets
                .iter()
                .map(|secret| mapping_of(secret).range)
                .collect::<Vec<Range<usize>>>()
        };
        let left = |ranges: &[Range<usize>]| {
            mappings()
                .iter()
                .filter(|mapping| ranges.contains(&mapping.range))
                .count()
        };
        let ranges = filled();
        assert_eq!(left(&ranges), 16, "the cache keeps the 16 pages, locked");
        if !refusals {
            drop(stop);
            thread.join().unwrap();
            return;
        }
        let area = WorkArea::locked(page).unwrap();
        assert!(area.is_locked());
        assert_eq!(
            left(&ranges),
            0,
            "the refused lock gave the kept pages back"
        );
        drop(area);
        // With the limit at the stack's size or 16 pages, the kept pages leave the stack no room
        // until they go back.
        set_limit(most, most);
        let ranges = filled();
        assert_eq!(left(&ranges), 16);
        let locked = protect::StackProperties {
            locked: true,
            ..protect::StackProperties::default()
        };
        let run = protect::run_on_protected_stack(stack, locked, || {}).unwrap();
        assert!(run.properties.locked);
        assert_eq!(
            left(&ranges),
            0,
            "the stack's refused lock gave the kept pages back"
        );
        set_limit(sixteen, most);
        let live: Vec<Secret> = (0..16).map(|_| small()).collect();
        assert!(live.iter().all(Secret::is_locked));
        assert_eq!(WorkArea::locked(page).err(), Some(SecretError::NotLocked));
        let unlocked = protect::unlocked_counts().stacks;
        let refused = protect::run_on_protected_stack(stack, locked, || {});
        assert!(
            matches!(refused, Err(protect::StackError::NotProtected(has)) if !has.locked),
            "{refused:?}"
        );
        assert_eq!(protect::unlocked_counts().stacks, unlocked);
        drop(live);
        set_limit(0, 0);
        let ran = AtomicBool::new(false);
        let refused = protect::strict(&[protect::Guarantee::Locked], 64 << 10, || {
            ran.store(true, Ordering::Release);
        });
        assert!(
            matches!(
                refused,
                Err(protect::StrictError::NotGuaranteed(
                    protect::Guarantee::Locked
                ))
            ),
            "{refused:?}"
        );
        assert!(!ran.load(Ordering::Acquire));
        drop(stop);
        thread.join().unwrap();
    }

    /// The mapping a secret lies in; its name is `/secretmem` for secret memory.
    fn mapping_of(secret: &Secret) -> Mapping {
        let address = secret.as_bytes().as_ptr() as usize;
        let mut mappings = mappings();
        let place = mappings
            .iter()
            .position(|mapping| mapping.range.contains(&address))
            .unwrap();
        mappings.swap_remove(place)
    }

    /// Whether this kernel joins small pages into huge ones at all.
    fn has_huge_pages() -> bool {
        crate::there::is_there(std::path::Path::new(
            "/sys/kernel/mm/transparent_hugepage/enabled",
        ))
    }

    /// Tests the kernel operation on an independent anonymous page.
    fn wipe_on_fork_available() -> bool {
        let bytes = super::page_size();
        // SAFETY: reserves one private anonymous page with no file or requested address.
        let page = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(page, libc::MAP_FAILED);
        // SAFETY: both operations use the exact extent just reserved. The second gives it back.
        unsafe {
            let available = libc::madvise(page, bytes, libc::MADV_WIPEONFORK) == 0;
            assert_eq!(libc::munmap(page, bytes), 0);
            available
        }
    }

    /// Checks the anonymous fallback when another thread exists at the first allocation,
    /// including its dump, fork and page-size properties.
    pub(super) fn first_secret_among_threads() {
        let other = std::thread::spawn(std::thread::park);
        let first = Secret::with_capacity(16);
        let mapping = mapping_of(&first);
        assert!(!mapping.name.starts_with("/secretmem"));
        assert!(first.is_out_of_dumps());
        assert_eq!(mapping.has("wf"), wipe_on_fork_available());
        assert_eq!(mapping.has("wf"), first.is_out_of_children());
        // Small pages only (`nh`): joining them into a huge one would copy the secret.
        assert!(!has_huge_pages() || mapping.has("nh"));
        other.thread().unpark();
        other.join().unwrap();
        let later = Secret::with_capacity(16);
        assert!(!mapping_of(&later).name.starts_with("/secretmem"));
    }

    /// The `gated` role. The program has a fork handler of its own that waits for a lock. A
    /// thread forks: the fork takes the gate of secret memory, then waits in that handler. The
    /// thread that holds the lock makes a secret meanwhile. It must not wait for the gate for
    /// ever: past the least patience it takes anonymous pages, and the fork goes on once the lock
    /// is free. With the patience raised past the time the lock is held, the secret waits for the
    /// fork and takes secret memory.
    pub(super) fn a_secret_under_a_fork_handlers_lock() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static LOCKED: AtomicBool = AtomicBool::new(false);
        static WAITING: AtomicBool = AtomicBool::new(false);
        unsafe extern "C" fn wait_for_the_lock() {
            WAITING.store(true, Ordering::Release);
            while LOCKED.load(Ordering::Acquire) {
                // SAFETY: sched_yield takes nothing and touches no memory.
                unsafe { libc::sched_yield() };
            }
        }
        unsafe extern "C" {
            fn pthread_atfork(
                prepare: Option<unsafe extern "C" fn()>,
                parent: Option<unsafe extern "C" fn()>,
                child: Option<unsafe extern "C" fn()>,
            ) -> libc::c_int;
        }
        // SAFETY: registers a function that lives as long as the program.
        let registered = unsafe { pthread_atfork(Some(wait_for_the_lock), None, None) };
        assert_eq!(registered, 0);
        // The first secret, made alone: from now on a fork takes the gate, and takes it before
        // it runs the handler above, which was registered earlier.
        // Kept to the end: a page let go would serve the next secret without the gate.
        let _first = first_in_secret_memory("the gate");
        // The first and the last secret lie in secret memory, which the lock limit holds; the first
        // raised the soft limit to the hard one.
        if super::lock_limit() < u64::try_from(2 * super::page_size()).unwrap() {
            crate::support::skip_role(
                "the lock limit holds fewer than two pages: the gate is not checked",
            );
        }
        let fork = || {
            LOCKED.store(true, Ordering::Release);
            WAITING.store(false, Ordering::Release);
            let forking = std::thread::spawn(|| {
                // SAFETY: the child ends at once; the parent waits for it and reads its status.
                unsafe {
                    let child = libc::fork();
                    assert!(child >= 0, "fork failed");
                    if child == 0 {
                        libc::_exit(0);
                    }
                    let mut status = -1;
                    assert_eq!(libc::waitpid(child, &mut status, 0), child);
                    status
                }
            });
            while !WAITING.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            forking
        };
        let forking = fork();
        let start = Instant::now();
        let secret = Secret::with_capacity(16);
        let waited = start.elapsed();
        LOCKED.store(false, Ordering::Release);
        assert_eq!(forking.join().unwrap(), 0);
        assert!(waited >= protect::LEAST_FORK_PATIENCE, "{waited:?}");
        assert!(!mapping_of(&secret).name.starts_with("/secretmem"));
        let held = Duration::from_millis(300);
        let patience = protect::raise_fork_patience(Duration::from_secs(30));
        assert_eq!(patience, Duration::from_secs(30));
        // Newer kernels charge secret memory to the user, so another process of theirs may hold the
        // room of the second page: whether it was there is asked before the secret and after it.
        let room = gives(1);
        let forking = fork();
        let start = Instant::now();
        let unlocking = std::thread::spawn(move || {
            std::thread::sleep(held);
            LOCKED.store(false, Ordering::Release);
        });
        let secret = Secret::with_capacity(16);
        let waited = start.elapsed();
        unlocking.join().unwrap();
        assert_eq!(forking.join().unwrap(), 0);
        assert!(waited >= held, "{waited:?}");
        if !mapping_of(&secret).name.starts_with("/secretmem") {
            assert!(
                !(room && gives(1)),
                "a secret that waited for the fork took no secret memory, which had room"
            );
            crate::support::not_checked(
                "a second page of secret memory after the wait: the kernel had none left, before \
                 it or after it",
            );
        }
    }

    /// The `forks` role: one thread makes and drops secrets, each of which holds a descriptor of
    /// secret memory open for a moment, while this thread forks two thousand times. No child may
    /// find such a descriptor among those it inherited: it could map the pages of a later secret.
    pub(super) fn secrets_made_during_forks() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static DONE: AtomicBool = AtomicBool::new(false);
        drop(first_in_secret_memory("the race with fork"));
        let maker = std::thread::spawn(|| {
            let mut made = 0_u64;
            // Two pages, so that each is new secret memory: a single page let go is kept.
            while !DONE.load(Ordering::Relaxed) {
                drop(Secret::with_capacity(super::page_size() + 1));
                made += 1;
            }
            made
        });
        // A descriptor every child must find by the same listing, as its positive control.
        let known = std::fs::File::open("/dev/null").unwrap();
        let known = std::os::fd::AsRawFd::as_raw_fd(&known);
        let mut inherited = 0;
        for round in 1..=2000 {
            // How far it got, for a failure's message: a slow run from a hung one.
            if round % 250 == 0 {
                eprintln!("forks: {round} of 2000");
            }
            // SAFETY: the child makes only calls that a signal handler may make.
            let child = unsafe { libc::fork() };
            assert!(child >= 0, "fork failed");
            if child == 0 {
                let found = holds_secret_memory(known, link_of);
                // SAFETY: ends the child at once.
                unsafe { libc::_exit(found) };
            }
            let mut status = -1;
            // SAFETY: waits for the child just made and writes its status.
            assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
            assert!(libc::WIFEXITED(status), "a child ended by a signal");
            assert_ne!(
                libc::WEXITSTATUS(status),
                2,
                "a child could not list its descriptors"
            );
            inherited += i32::from(libc::WEXITSTATUS(status) != 0);
        }
        DONE.store(true, Ordering::Relaxed);
        let made = maker.join().unwrap();
        assert!(made > 1000, "only {made} secrets were made meanwhile");
        assert_eq!(
            inherited, 0,
            "children inherited a descriptor of secret memory"
        );
    }

    /// What a child of `fork` finds among its descriptors, listed from /proc/self/fd with
    /// getdents64 and read with `link`, as [`link_of`] does, without any allocation: 1 a
    /// descriptor of secret memory; else 0 none, or 2 no answer, where the listing failed or did
    /// not show `known`, which links to /dev/null, or a descriptor in it could not be read.
    fn holds_secret_memory(
        known: libc::c_int,
        link: impl Fn(libc::c_int, &mut [u8; 64]) -> Option<&[u8]>,
    ) -> i32 {
        // SAFETY: opens the folder of the process's descriptors by a NUL-terminated name.
        let listing = unsafe {
            libc::open(
                c"/proc/self/fd".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if listing < 0 {
            return 2;
        }
        let (mut found, mut seen, mut unread) = (false, false, false);
        let mut entries = [0_u8; 4096];
        loop {
            // SAFETY: getdents64 writes at most the buffer's length of entries into it.
            let read = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    listing,
                    entries.as_mut_ptr(),
                    entries.len(),
                )
            };
            let Ok(read) = usize::try_from(read) else {
                // SAFETY: closes the listing opened above.
                unsafe { libc::close(listing) };
                return 2;
            };
            if read == 0 {
                break;
            }
            let mut at = 0;
            while at + 19 < read {
                // linux_dirent64: inode and offset, 8 bytes each, the record's length, 2, the
                // type, 1, then the name, NUL-terminated.
                let length = usize::from(u16::from_ne_bytes([entries[at + 16], entries[at + 17]]));
                let name = &entries[at + 19..at + length];
                let mut digits = name.iter().take_while(|&&byte| byte != 0);
                let number = digits.try_fold(0_i32, |sum, &digit| {
                    digit
                        .is_ascii_digit()
                        .then(|| sum.checked_mul(10)?.checked_add(i32::from(digit - b'0')))
                        .flatten()
                });
                if let Some(number) = number.filter(|&number| number > 2 && number != listing) {
                    match link(number, &mut [0; 64]) {
                        Some(target) => {
                            found |= target.starts_with(b"/secretmem");
                            seen |= number == known && target == b"/dev/null";
                        }
                        None => unread = true,
                    }
                }
                at += length.max(1);
            }
        }
        // SAFETY: closes the listing opened above.
        unsafe { libc::close(listing) };
        match (found, seen && !unread) {
            (true, _) => 1,
            (false, true) => 0,
            (false, false) => 2,
        }
    }

    /// A child that could not read where one of its descriptors links to has no answer, also once
    /// it found the one it must find: that descriptor may be secret memory's. Of the others it
    /// tells what it read, and one of secret memory whatever else it could not read.
    pub(super) fn a_descriptor_that_cannot_be_read_leaves_a_child_without_an_answer() {
        let open = |path: &str| std::fs::File::open(path).unwrap();
        let (first, second) = (open("/dev/null"), open("/dev/zero"));
        let [first, second] = [&first, &second].map(std::os::fd::AsRawFd::as_raw_fd);
        let null: &[u8] = b"/dev/null";
        let secret: &[u8] = b"/secretmem (deleted)";
        // What the two answer in place of the system, where a case says so.
        let found = |known: libc::c_int, answers: [Option<Option<&'static [u8]>>; 2]| {
            holds_secret_memory(known, |number, target| {
                let put = [first, second].iter().position(|&one| one == number);
                match put.and_then(|at| answers[at]) {
                    None => link_of(number, target),
                    Some(None) => None,
                    Some(Some(text)) => {
                        target[..text.len()].copy_from_slice(text);
                        Some(&target[..text.len()])
                    }
                }
            })
        };
        assert_eq!(found(first, [None, None]), 0);
        assert_eq!(found(first, [None, Some(None)]), 2, "the last one unread");
        assert_eq!(
            found(second, [Some(None), Some(Some(null))]),
            2,
            "the first"
        );
        assert_eq!(found(first, [Some(None), None]), 2, "the known one unread");
        assert_eq!(found(second, [None, None]), 2, "the known one elsewhere");
        assert_eq!(found(first, [None, Some(Some(secret))]), 1);
        assert_eq!(found(first, [Some(None), Some(Some(secret))]), 1);
        assert_eq!(found(second, [Some(Some(secret)), Some(None)]), 1);
    }

    /// Where /proc/self/fd/`number` links to: as many of its first 64 bytes as the system wrote
    /// into `target`, or `None` where it could not say. Without any allocation.
    fn link_of(number: libc::c_int, target: &mut [u8; 64]) -> Option<&[u8]> {
        let mut path = *b"/proc/self/fd/\0\0\0\0\0\0\0\0\0\0\0";
        let mut digits = [0_u8; 10];
        let mut count = 0;
        let mut left = number.unsigned_abs();
        loop {
            digits[count] = b'0' + u8::try_from(left % 10).unwrap_or(0);
            count += 1;
            left /= 10;
            if left == 0 {
                break;
            }
        }
        for (slot, digit) in path[14..].iter_mut().zip(digits[..count].iter().rev()) {
            *slot = *digit;
        }
        // SAFETY: readlink reads the NUL-terminated path and writes at most the buffer's length.
        let written = unsafe {
            libc::readlink(
                path.as_ptr().cast(),
                target.as_mut_ptr().cast(),
                target.len(),
            )
        };
        target.get(..usize::try_from(written).ok()?)
    }

    /// In a child process: the limit stays its own, and so does a SIGBUS at a write to a page
    /// beyond the limit.
    pub(super) fn a_secret_works_under_every_lock_limit() {
        let output = Command::new(std::env::current_exe().unwrap())
            .env(ROLE, "child")
            .output()
            .unwrap();
        crate::support::role_ended("child", output.status, &output.stderr);
    }

    /// The `raised` role: with the soft lock limit at nothing and the hard one at two pages or more,
    /// the process's first secret raises the soft one to the hard one and is locked, and so is a
    /// work area of a page after it.
    #[allow(
        clippy::useless_conversion,
        reason = "rlim_t is u64 on 64-bit systems and u32 on 32-bit ARM"
    )]
    pub(super) fn the_first_lock_raises_the_soft_limit() {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes the struct, which lives for the call.
        let read = unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) };
        assert_eq!(read, 0);
        if u64::from(limit.rlim_max) < u64::try_from(2 * super::page_size()).unwrap() {
            crate::support::skip_role("the hard lock limit holds fewer than two pages");
        }
        let hard = u64::from(limit.rlim_max);
        limit.rlim_cur = 0;
        // SAFETY: setrlimit reads the struct, which lives for the call.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) }, 0);
        assert_eq!(super::lock_limit(), 0);
        let secret = Secret::with_capacity(16);
        assert!(secret.is_locked());
        assert_eq!(super::lock_limit(), hard);
        assert!(WorkArea::locked(1).is_ok());
    }

    /// Exercises a two-page secret at page-aligned limits from the smaller of the test cap
    /// and the process's hard limit, to which it may raise its own, down to zero, where a limit
    /// holds what the thread locks. A hard limit below four pages leaves out the limit partly used,
    /// and says so.
    #[allow(
        clippy::useless_conversion,
        reason = "rlim_t is u64 on 64-bit systems and u32 on 32-bit ARM"
    )]
    pub(super) fn secrets_under_every_lock_limit() {
        need_a_lock_limit();
        // SAFETY: sysconf takes an integer and touches no memory of this process.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
        let public = vec![0x5a; page as usize + 1];
        let highest = super::lock_limits().1.min(HIGHEST_LOCK_LIMIT) / page;
        if highest < 4 {
            crate::support::not_checked(&format!(
                "a lock limit partly used: the hard limit is {highest} pages of the four it takes"
            ));
        }
        for pages in (0..=highest).rev() {
            let limit = libc::rlimit {
                rlim_cur: (pages * page).try_into().unwrap(),
                rlim_max: (pages * page).try_into().unwrap(),
            };
            // SAFETY: setrlimit reads the struct, which lives for the call.
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) }, 0);
            let before = protect::unlocked_counts().buffers;
            let mut secret = Secret::with_capacity(public.len());
            assert_eq!(protect::unlocked_counts().buffers, before, "{pages} pages");
            secret.push(&public).unwrap();
            secret.push(b"").unwrap();
            assert_eq!(secret.as_bytes(), public, "{pages} pages");
            let holds = u64::from(limit.rlim_cur) >= public.len() as u64;
            assert_eq!(secret.is_locked(), holds, "{pages} pages");
            // A secret in pages not locked counts once, a locked one not at all.
            let counted = protect::unlocked_counts().buffers - before;
            assert_eq!(counted, usize::from(!holds), "{pages} pages");
            drop(secret);
            // The strict constructors refuse what the limit does not hold, before any byte.
            assert_eq!(
                Secret::locked(public.len()).err(),
                (!holds).then_some(SecretError::NotLocked),
                "{pages} pages"
            );
            assert_eq!(
                ClosedSecret::locked(public.len()).is_ok(),
                holds,
                "{pages} pages"
            );
            // One that prefers the lock has it where the limit holds it, and is closed either way.
            let preferring = ClosedSecret::preferring_lock(public.len());
            assert_eq!(preferring.is_locked(), holds, "{pages} pages");
            assert!(preferring.is_closed(), "{pages} pages");
            // What follows counts on the whole limit.
            drop(preferring);
            if pages == 0 {
                assert_eq!(WorkArea::locked(1).err(), Some(SecretError::NotLocked));
                a_stack_that_must_be_locked_is_refused();
                a_reading_that_must_be_locked_reads_nothing();
                every_kind_written_unlocked_counts_once();
            }
            if pages == 4 {
                super::quota_partly_used(page as usize);
            }
        }
        a_stack_without_a_thread_is_an_error();
    }

    /// When the system gives no thread, the work does not run and the call says why, and no
    /// stack counts as one that held work. The limit is on the user's processes, and holds neither
    /// root nor a thread with `CAP_SYS_RESOURCE` or `CAP_SYS_ADMIN` in the first user namespace: a
    /// plain thread, asked for first, shows whether it holds this one.
    fn a_stack_without_a_thread_is_an_error() {
        use secret_protection_core::{
            StackError, StackProperties, run_on_protected_stack, unlocked_counts,
        };
        let mut ran = false;
        let on_a_stack = |ran: &mut bool| {
            run_on_protected_stack(64 << 10, StackProperties::default(), || *ran = true)
        };
        on_a_stack(&mut ran).unwrap();
        assert!(ran);
        // One process or thread for this user, who has that many already.
        let limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: setrlimit reads the struct, which lives for the call.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NPROC, &limit) }, 0);
        match std::thread::Builder::new().spawn(|| {}) {
            Ok(thread) => {
                thread.join().unwrap();
                crate::support::not_checked(
                    "a stack without a thread: the limit on the user's processes holds no thread \
                     of this one",
                );
                return;
            }
            Err(error) => assert_eq!(error.raw_os_error(), Some(libc::EAGAIN), "{error}"),
        }
        ran = false;
        let before = unlocked_counts();
        let refused = on_a_stack(&mut ran);
        assert!(
            matches!(&refused, Err(StackError::System(error)) if error.raw_os_error() == Some(libc::EAGAIN)),
            "{refused:?}"
        );
        assert!(!ran);
        assert_eq!(unlocked_counts(), before);
    }
}

/// With three of four lockable pages already taken, every secret the strict constructor still gives
/// must really be locked, and at least one request must be refused. Secret memory and `mlock` are
/// counted separately, so which requests fail depends on the kernel.
#[cfg(target_os = "linux")]
fn quota_partly_used(page: usize) {
    use secret_protection_core::{Secret, SecretError, lockable_bytes};
    // Asked for the room, the crate gives back the pages it keeps for new secrets; with none of its
    // own locked, all of the limit is there.
    let limit = lock_limit();
    assert_eq!(
        lockable_bytes(),
        Some(limit),
        "the test holds locked memory itself"
    );
    let Ok(held) = Secret::locked(3 * page) else {
        // Asked apart from the crate, which would else decide by itself whether this is checked.
        let locked = kernel_locks(3 * page);
        assert!(
            !locked,
            "the kernel locks three pages, and a secret of them is refused"
        );
        return crate::support::not_checked(
            "a lock limit partly used: this process holds nothing locked, and yet the kernel gave \
             it no three of the four pages its limit allows",
        );
    };
    let (mut given, mut refused) = (Vec::new(), 0);
    for pages in 1..=4 {
        match Secret::locked(pages * page) {
            Ok(secret) => {
                linux::is_out_of_swap(&secret);
                given.push(secret);
            }
            Err(error) => {
                assert_eq!(error, SecretError::NotLocked);
                refused += 1;
            }
        }
    }
    assert!(refused > 0);
    drop((held, given));
}

#[cfg(windows)]
mod windows {
    use std::mem::size_of;

    use windows_sys::Win32::System::ProcessStatus::{
        K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    /// Valid (bit 0) and Locked (bit 22) of PSAPI_WORKING_SET_EX_BLOCK.
    const VALID_AND_LOCKED: usize = 1 | 1 << 22;

    /// Whether the page that holds `address` lies in the working set, locked there.
    pub(super) fn locked(address: *const u8) -> bool {
        told(address, |page, bytes| {
            // SAFETY: the query fills the attributes of the one page that `page` names, `bytes`
            // long; the pseudo handle of this process needs no closing.
            unsafe { K32QueryWorkingSetEx(GetCurrentProcess(), (&raw mut *page).cast(), bytes) }
        })
    }

    /// [`locked`] with `query` asking, which answers as `K32QueryWorkingSetEx` does. One that
    /// fails says nothing of the page, neither that it is locked nor that it is not.
    fn told(
        address: *const u8,
        query: impl FnOnce(&mut PSAPI_WORKING_SET_EX_INFORMATION, u32) -> i32,
    ) -> bool {
        let mut page = PSAPI_WORKING_SET_EX_INFORMATION {
            VirtualAddress: address.cast_mut().cast(),
            ..Default::default()
        };
        let read = query(
            &mut page,
            size_of::<PSAPI_WORKING_SET_EX_INFORMATION>() as u32,
        );
        let error = std::io::Error::last_os_error();
        assert_ne!(read, 0, "K32QueryWorkingSetEx: {error}");
        // SAFETY: the attributes are one word, which the query wrote.
        let flags = unsafe { page.VirtualAttributes.Flags };
        flags & VALID_AND_LOCKED == VALID_AND_LOCKED
    }

    /// The query tells a locked page from one that is not, and one that fails ends the check that
    /// asked, which may hope for either.
    pub(super) fn a_failed_query_is_no_answer_about_a_page() {
        let secret = secret_protection_core::Secret::locked(16).unwrap();
        let locked_page = secret.as_bytes().as_ptr();
        let plain = vec![1_u8; 2 * super::page_size()];
        let plain_page = std::hint::black_box(&plain)[super::page_size()..].as_ptr();
        assert!(locked(locked_page) && !locked(plain_page));
        for page in [locked_page, plain_page] {
            let failed = crate::panics::panic_of(|| told(page, |_, _| 0));
            let its_own = |said: &str| said.contains("K32QueryWorkingSetEx: ");
            assert!(failed.as_deref().is_some_and(its_own), "{failed:?}");
        }
    }
}
