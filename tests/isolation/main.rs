// long: the dispatch of every role and the run list of the suite, which read best in one place.
//! The protections of `protect::Isolation::enter` and the secret writer, checked from outside the
//! code that applies them. The program has a `main` of its own (`harness = false`): a process of
//! one thread, which a test harness never has, is a child process that it starts again in a role,
//! and so are the processes the checks look at from outside.
#![allow(
    unsafe_code,
    reason = "the checks make the system calls that a program inside the isolation could make"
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

#[cfg(windows)]
#[path = "../support/estimate.rs"]
mod estimate;
#[path = "../support/patience.rs"]
mod patience;
#[cfg(unix)]
#[path = "../support/pty.rs"]
mod pty;
#[cfg(any(unix, windows))]
#[path = "../support/saves.rs"]
mod saves;
#[cfg(unix)]
#[path = "../support/screens.rs"]
mod screens;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
#[path = "../support/secret_pages.rs"]
mod secret_pages;
#[cfg(any(windows, target_os = "linux"))]
#[path = "../support/snapshot.rs"]
mod snapshot;
#[path = "../support/run.rs"]
mod support;
#[cfg(target_os = "linux")]
#[path = "../support/systemd.rs"]
mod systemd;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "../support/there.rs"]
mod there;
#[cfg(unix)]
#[path = "../support/waiting.rs"]
mod waiting;
use support::run;

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};

#[cfg(not(target_arch = "wasm32"))]
use secret_protection_core as protect;
use secret_protection_core::Isolation;
#[cfg(any(unix, windows))]
use secret_protection_core::PublishError;

/// The variable that gives a child process its role.
const ROLE: &str = "SECRET_PROTECTION_CORE_TEST_ROLE";
/// The variable that gives a child process the IPC namespace of the test (Linux).
#[cfg(target_os = "linux")]
const PARENT_IPC: &str = "SECRET_PROTECTION_CORE_TEST_PARENT_IPC";
/// The variable that gives a child process the numbers of a user and a group that have none in a
/// user namespace, as it may read no file once it is in one (Linux).
#[cfg(target_os = "linux")]
const OF_NONE: &str = "SECRET_PROTECTION_CORE_TEST_OF_NONE";

/// AddressSanitizer asks the program for its options. Its leak check needs ptrace, which an
/// isolated process refuses, and a worker gets no environment to turn it off in.
#[cfg(target_os = "linux")]
#[unsafe(no_mangle)]
pub extern "C" fn __asan_default_options() -> *const std::ffi::c_char {
    c"detect_leaks=0".as_ptr()
}

/// Whether a user ID of this process was root's when it started, before any isolation could put
/// it in a user namespace whose IDs read as those of nobody.
#[cfg(unix)]
static ROOT_AT_START: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

fn main() {
    support::first_steps();
    #[cfg(unix)]
    ROOT_AT_START.get_or_init(root);
    let role = std::env::var(ROLE);
    #[cfg(unix)]
    if let (Err(_), Ok(seconds)) = (&role, std::env::var("MEASURE_RACE")) {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(seconds.parse().unwrap());
        while std::time::Instant::now() < end {
            support::run("the race alone", suspending::no_stop_finds_the_terminal_hidden);
        }
        return support::finish();
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_endian = "little"
    ))]
    if run_filter_role(role.as_deref().unwrap_or_default()) {
        return;
    }
    #[cfg(windows)]
    if run_windows_role(role.as_deref().unwrap_or_default()) {
        return;
    }
    match role.as_deref() {
        Ok("isolated") => isolated(),
        #[cfg(target_os = "linux")]
        Ok("isolated-thread") => linux::isolated_thread_role(),
        #[cfg(any(
            all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64"),
                target_endian = "little"
            ),
            target_os = "macos"
        ))]
        Ok(role) if folders::ROLES.contains(&role) => folders::role(role),
        Ok("idle") => idle(),
        #[cfg(any(unix, windows))]
        Ok(support::PART_LEFT_OUT) => support::part_left_out_role(),
        #[cfg(any(unix, windows))]
        Ok(support::FAILING) => support::failing_role(),
        #[cfg(any(unix, windows))]
        Ok(role) if support::STALLED.contains(&role) => support::stalled_role(role),
        #[cfg(any(unix, windows))]
        Ok("window") => window::window_role(),
        #[cfg(any(windows, target_os = "macos"))]
        Ok("capture") => capture::capture_role(),
        #[cfg(any(unix, windows))]
        Ok(role) if whole_input::ROLES.contains(&role) => whole_input::role(role),
        #[cfg(any(unix, windows))]
        Ok("first-failure") => saving::first_failure_role(),
        #[cfg(unix)]
        Ok(role @ ("stop-signals" | "stop-waiter" | "stop-blocked")) => stopping::role(role),
        #[cfg(unix)]
        Ok(role) if suspending::ROLES.contains(&role) => suspending::role(role),
        #[cfg(target_os = "linux")]
        Ok("traced") => linux::traced_role(false),
        #[cfg(target_os = "linux")]
        Ok("traced-sibling") => linux::traced_role(true),
        #[cfg(target_os = "linux")]
        Ok("locked") => linux::locked_role(),
        #[cfg(target_os = "linux")]
        Ok("limited") => linux::limited_role(),
        #[cfg(target_os = "linux")]
        Ok("wide-limited") => linux::wide_limited_role(),
        #[cfg(target_os = "linux")]
        Ok("awake") => linux::awake_role(),
        #[cfg(target_os = "linux")]
        Ok("mapped-root") => linux::mapped_root_role(),
        #[cfg(target_os = "linux")]
        Ok("mapped-to-0") => linux::mapped_to_0_role(1000),
        #[cfg(target_os = "linux")]
        Ok("0-mapped-to-0") => linux::mapped_to_0_role(0),
        #[cfg(target_os = "linux")]
        Ok("none-mapped-to-0") => linux::mapped_to_0_role(linux::of_none().0),
        #[cfg(target_os = "linux")]
        Ok("in-user-namespace") => linux::in_user_namespace_role(),
        #[cfg(target_os = "linux")]
        Ok("in-mapped-namespace") => linux::in_mapped_namespace_role(),
        #[cfg(target_os = "linux")]
        Ok(role) if role.starts_with(linux::IN_A_NAMESPACE) => {
            linux::into_a_user_namespace_role(&role[linux::IN_A_NAMESPACE.len()..]);
        }
        #[cfg(not(target_arch = "wasm32"))]
        Ok("writer") => writer(),
        #[cfg(unix)]
        Ok("unread-writer") => unread_writer(),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Ok(role) if streams::ROLES.contains(&role) => streams::closed_streams_role(role),
        #[cfg(unix)]
        Ok("inherited") => inherited::inherited_role(),
        #[cfg(unix)]
        Ok(role) if role.starts_with("secret-line") => terminal::secret_line_roles(role),
        #[cfg(unix)]
        Ok("terminal-signal") => terminal::terminal_signal_role(),
        #[cfg(unix)]
        Ok(role) if role.starts_with(background::ROLES) => background::role(role),
        #[cfg(unix)]
        Ok("hidden-reach") => terminal::hidden_reach_role(),
        #[cfg(target_os = "linux")]
        Ok("screen-tables") => screen::screen_tables_role(),
        #[cfg(unix)]
        Ok("fork-guards") => terminal::fork_guards_role(),
        #[cfg(unix)]
        Ok("screen-session") => screen::screen_session_role(),
        #[cfg(unix)]
        Ok("screen-dumb") => screen::screen_dumb_role(),
        #[cfg(target_os = "linux")]
        Ok("screen-isolated") => screen::screen_isolated_role(),
        #[cfg(target_os = "linux")]
        Ok("screen-namespace") => screen::screen_namespace_role(),
        #[cfg(target_os = "linux")]
        Ok("screen-held") => screen::screen_held_role(),
        #[cfg(target_os = "linux")]
        Ok("screen-ctrl-c") => terminal::screen_ctrl_c_role(),
        #[cfg(target_os = "linux")]
        Ok("screen-lent") => screen::screen_lent_role(),
        #[cfg(target_os = "linux")]
        Ok("screen-prepared") => screen::screen_prepared_role(),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Ok(role) if screen::CHANNELS.contains(&role) => screen::screen_channel_role(role),
        #[cfg(target_os = "linux")]
        Ok("screen-up") => giving_way::screen_up_role(),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Ok("screen-controlling") => screen::screen_controlling_role(),
        #[cfg(unix)]
        Ok(role) if role.starts_with(aborting::ROLES) => aborting::screen_abort_role(role),
        #[cfg(unix)]
        Ok(role) if role.starts_with(aborting::EXITS) => aborting::screen_exit_role(role),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Ok("terminal-leader") => leaving::terminal_leader_role(),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Ok("terminal-none") => leaving::terminal_none_role(),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Ok("terminal-member") => leaving::terminal_member_role(),
        #[cfg(not(target_arch = "wasm32"))]
        Ok("deep-clearing") => leaving::deep_clearing_role(),
        #[cfg(target_os = "linux")]
        Ok("thread-fork-clearing") => leaving::thread_fork_clearing_role(),
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Ok("stack-marks") => leaving::stack_marks_role(),
        _ if cfg!(target_family = "wasm") => {
            run(
                "WebAssembly applies nothing and says so",
                webassembly_applies_nothing_and_says_so,
            );
            support::finish();
        }
        _ => checks(),
    }
}

/// Dispatches the roles of Windows alone.
#[cfg(windows)]
fn run_windows_role(role: &str) -> bool {
    match role {
        "impersonating-sibling" => windows::an_impersonating_sibling_keeps_its_own_integrity(),
        "limited-windows" => windows::limited_role(),
        "census" => windows::census_role(),
        "late-handles" => windows::late_handles_role(),
        _ if windows::FOLDER_ROLES.iter().any(|&(name, _)| name == role) => {
            windows::folder_role(windows::FOLDER_ROLES.contains(&(role, true)));
        }
        _ if windows::POLICY_ROLES.contains(&role) => windows::policies_role(role),
        "inherited-windows" => windows::inherited_windows_role(),
        "limited-later-windows" => windows::limited_later_role(),
        "wide-limited-windows" => windows::wide_limited_role(),
        "session-end" => windows::session_end_role(),
        "console-keys" => console::console_keys_role(),
        "console-modes" => console::modes::console_modes_role(),
        "console-orders" => console::modes::console_orders_role(),
        "console-whole" => console::console_whole_role(),
        "console-stop" => console::console_stop_role(),
        "console-closing" => console::console_closing_role(),
        "console-unlockable" => console::console_unlockable_role(),
        _ => return false,
    }
    true
}

/// Dispatches the Linux roles that require the generated seccomp filter.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
fn run_filter_role(role: &str) -> bool {
    match role {
        "folders-then-threads" => folders::folders_then_threads_role(),
        "sibling-then-folders" => folders::sibling_then_folders_role(),
        "foreign" => under_a_foreign_filter(),
        "forked" => linux::forked_role(),
        "unlayered" => linux::unlayered_role(),
        "unlisted" => linux::unlisted_role(),
        "no-namespaces" => linux::no_namespaces_role(),
        "nothing-applied" => linux::nothing_applied_role(),
        "old-marks" => linux::old_marks_role(),
        "all-threads" => linux::threads_role(true),
        "one-thread-only" => linux::threads_role(false),
        "foreign-sibling" => linux::foreign_sibling_role(),
        "repeated" => linux::repeated_role(),
        "asked-again" => linux::asked_again_role(None),
        "asked-again-unspeculated" | "asked-again-unlayered" | "asked-again-unfiltered" => {
            linux::asked_again_lacking_role(role)
        }
        "forked-threads" => linux::forked_threads_role(),
        "policed" => linux::policed_role(),
        "undumpable-refused" => linux::undumpable_refused_role(),
        "own-pids" => linux::own_pids_role(),
        "window-secrets" => linux::window_secrets_role(),
        "relayered" => linux::relayered_role(),
        "unmasked" => linux::unmasked_role(),
        "speculating" => linux::speculation_role(true),
        "unspeculated" => linux::speculation_role(false),
        "refused" => refused_filter_role(),
        "signal-option" => linux::the_signal_option_alone_refuses_owners_and_async(),
        "options-filter" => linux::options_add_one_filter_at_most(),
        "sibling-filters" => linux::sibling_threads_get_one_filter_each(),
        _ => return false,
    }
    true
}

/// The checks that each run a Linux role in a child of its own.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
fn linux_role_checks() {
    run(
        "a forked child does not take its parent's signal rule or memory lock for its own",
        || linux::role_ends_well("forked"),
    );
    run(
        "a refused dumpable change keeps the process out of a user namespace",
        || linux::role_ends_well("undumpable-refused"),
    );
    run(
        "the signal option alone refuses owners and O_ASYNC and leaves locks and flags",
        || role_ends_well("signal-option"),
    );
    run(
        "a refusal by someone else's policy confirms no protection of this crate's",
        || linux::role_ends_well("policed"),
    );
    run(
        "a PID namespace of its own leaves the reading of memory unknown",
        || linux::role_ends_well("own-pids"),
    );
    run(
        "a Landlock layer the kernel refused once is tried again",
        || linux::role_ends_well("relayered"),
    );
    run(
        "with all_threads the filter and the layer reach a thread that was there before",
        || linux::role_ends_well("all-threads"),
    );
    run(
        "without all_threads a thread that was there before keeps what isolation takes",
        || linux::role_ends_well("one-thread-only"),
    );
    run(
        "a thread with a filter of its own keeps the filter on the calling thread alone",
        || linux::role_ends_well("foreign-sibling"),
    );
    run(
        "repeated calls with all_threads add no filter and keep the whole process",
        || linux::role_ends_well("repeated"),
    );
    run(
        "a call made once the program has threads says what the first one said",
        || {
            for lacking in ["", "-unspeculated", "-unlayered", "-unfiltered"] {
                linux::role_ends_well(&format!("asked-again{lacking}"));
            }
        },
    );
    run(
        "a child of fork does not take its parent's record of a filter on every thread",
        || linux::role_ends_well("forked-threads"),
    );
    run(
        "a secret made where signals cannot be blocked takes no secret memory",
        || linux::role_ends_well("unmasked"),
    );
    run(
        "a program with a window may make its first secret once it has threads",
        || linux::role_ends_well("window-secrets"),
    );
    run(
        "a refused Landlock layer is not reported as a signal scope",
        || linux::role_ends_well("unlayered"),
    );
    run(
        "threads that cannot be listed leave the reading of memory unknown",
        || linux::role_ends_well("unlisted"),
    );
    run(
        "where neither the filter nor the layer goes in, the report claims neither for a thread",
        || linux::role_ends_well("nothing-applied"),
    );
    run(
        "a refusal of the three namespaces in one call leaves no empty network, and is named",
        || linux::role_ends_well("no-namespaces"),
    );
    run(
        "a filter with the marks of the 0.1 line does not keep this version's out",
        || linux::role_ends_well("old-marks"),
    );
    run(
        "speculation the kernel does not limit or report is not called limited",
        || {
            linux::role_ends_well("speculating");
            linux::role_ends_well("unspeculated");
        },
    );
}

/// The checks of the filter on the calling thread, beside others and with more of its own.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
fn filter_checks() {
    run(
        "a filter installed by someone else does not keep this crate's out",
        a_foreign_filter_does_not_keep_this_crates_out,
    );
    run(
        "a filter the system refuses is reported missing and tried again",
        a_refused_filter_is_reported_missing,
    );
    run(
        "options refuse file locks and sendmsg, with one more filter at most",
        || role_ends_well("options-filter"),
    );
    run(
        "two threads that isolate themselves get one filter each",
        || role_ends_well("sibling-filters"),
    );
}

/// The checks of how the checks of Windows count threads and keys, on Linux too, where they are
/// run most.
#[cfg(any(windows, target_os = "linux"))]
fn the_counts_of_the_windows_checks() {
    run(
        "a list of the system's threads is read whole or fails",
        snapshot::a_list_is_whole_or_an_error,
    );
    run(
        "records are seen to come during a look only where it takes some before and after",
        coming::only_a_put_within_the_look_shows_that_records_came,
    );
}

/// The roles of what 0.4.0 took into the crate: a save, with the ways to make one that came later,
/// the stop signals, and the Windows census.
fn roles_of_0_4_0() {
    #[cfg(any(unix, windows))]
    run(
        "a save tells the first of what goes wrong, and leaves nothing of what was written",
        || {
            let output = child("first-failure").wait_with_output().unwrap();
            support::role_ended("first-failure", output.status, &output.stderr);
        },
    );
    #[cfg(windows)]
    run(
        "the handles a process inherited are closed, those to read kept where asked",
        windows::inherited_handles_are_closed,
    );
    #[cfg(unix)]
    run(
        "the stop signals are recorded, handed to their thread and passed on to a command",
        || {
            let output = child("stop-signals").wait_with_output().unwrap();
            support::role_ended("stop-signals", output.status, &output.stderr);
        },
    );
    #[cfg(unix)]
    run(
        "signals a launcher left blocked are let through where asked",
        || {
            let output = child("stop-blocked").wait_with_output().unwrap();
            support::role_ended("stop-blocked", output.status, &output.stderr);
        },
    );
    #[cfg(unix)]
    run(
        "Ctrl+Z is taken only while the terminal is switched, where asked",
        suspending::ctrl_z_is_taken_only_while_the_terminal_is_switched,
    );
    #[cfg(unix)]
    run(
        "no Ctrl+Z between two readings finds the terminal hidden",
        suspending::no_stop_finds_the_terminal_hidden,
    );
    #[cfg(unix)]
    run(
        "one Ctrl+Z during a command stops the job once at most",
        suspending::one_ctrl_z_during_a_command_stops_the_job_once_at_most,
    );
    #[cfg(unix)]
    run(
        "a script stopped with its program is left to the shell",
        suspending::a_script_stopped_with_its_program_is_left_to_the_shell,
    );
    #[cfg(windows)]
    run("the census of a process of one thread is whole", || {
        let output = child("census").wait_with_output().unwrap();
        support::role_ended("census", output.status, &output.stderr);
    });
    #[cfg(windows)]
    run(
        "what a program calls before a secret leaves no handle open",
        || {
            let output = child("late-handles").wait_with_output().unwrap();
            support::role_ended("late-handles", output.status, &output.stderr);
        },
    );
}

/// The roles of what 0.5.0 adds: IDs in a user namespace, a memory limit past 64 GiB, a program
/// with a window, a window left out of captures, and the end of a Windows session.
fn roles_of_0_5_0() {
    #[cfg(target_os = "linux")]
    run(
        "a user and a group without a number are each told theirs",
        linux::two_numbers_of_none,
    );
    #[cfg(windows)]
    run(
        "the end of the session is a stop signal the program cleans up after",
        windows::the_end_of_the_session_is_a_stop_signal,
    );
    #[cfg(any(windows, target_os = "macos"))]
    run(
        "a window is left out of captures, and what is no window of the main thread is refused",
        capture::a_window_is_left_out_of_captures,
    );
    #[cfg(any(unix, windows))]
    run(
        "a program with a window keeps its protections and its reach",
        window::a_program_with_a_window_keeps_its_protections_and_its_reach,
    );
    #[cfg(target_os = "linux")]
    run(
        "IDs that map to root's only inside a user namespace are no root's",
        linux::ids_mapped_to_roots_are_no_roots,
    );
    #[cfg(any(target_os = "linux", windows))]
    run(
        "a memory limit past 64 GiB reaches the system whole",
        a_memory_limit_past_64_gib_reaches_the_system_whole,
    );
    #[cfg(windows)]
    run(
        "a folder is granted as it was made, takes a new file, and not once it holds something",
        windows::folders_are_granted_only_as_they_were_made,
    );
    #[cfg(windows)]
    run(
        "no executable page and no DLL but Microsoft's where a program asks for that",
        windows::only_signed_code_runs_where_asked,
    );
    #[cfg(windows)]
    run(
        "the console's modes come back after control sequences, a hidden echo and an exit",
        console::modes::the_modes_of_a_console_come_back,
    );
    #[cfg(windows)]
    run(
        "every order of what this crate switches on a console leaves the mode it had",
        console::modes::no_order_leaves_a_console_changed,
    );
    #[cfg(any(unix, windows))]
    run(
        "a stop ends a reading of the whole input, which goes on after it",
        whole_input::a_stop_ends_a_reading_which_goes_on_after,
    );
    #[cfg(any(unix, windows))]
    run(
        "a stop comes before the input that came after it, which the next reading gives",
        whole_input::a_stop_comes_before_input_that_came_after_it,
    );
    #[cfg(any(unix, windows))]
    run(
        "a file and an empty input are read whole to their end",
        whole_input::a_file_and_an_empty_input_are_read_to_their_end,
    );
    #[cfg(windows)]
    run(
        "a console is read whole as UTF-8, and Ctrl+C ends the reading",
        console::a_console_is_read_whole,
    );
    #[cfg(windows)]
    run(
        "a stop comes before the line typed at a console after it, which the next reading gives",
        console::a_stop_comes_before_a_line_typed_after_it,
    );
    #[cfg(windows)]
    run(
        "a console closing while the private screen writes to it ends the writing soon",
        console::a_console_closing_during_a_write_ends_it,
    );
    #[cfg(windows)]
    run(
        "strict work on a stack Windows does not lock writes nothing to a console",
        console::strict_work_without_a_lock_writes_nothing,
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    run(
        "a save with a standard stream closed keeps it closed, its writer's failure and unwind too",
        || streams::ROLES.into_iter().for_each(role_ends_well),
    );
}

/// In a child process, which may limit its memory to 1 TiB, on Linux to 16 TiB.
#[cfg(any(target_os = "linux", windows))]
fn a_memory_limit_past_64_gib_reaches_the_system_whole() {
    let role = if cfg!(windows) {
        "wide-limited-windows"
    } else {
        "wide-limited"
    };
    let output = child(role).wait_with_output().unwrap();
    support::role_ended(role, output.status, &output.stderr);
}

/// What the checks below rely on: a part a role leaves out, and its failure, reach its parent.
#[cfg(any(unix, windows))]
fn a_role_tells_its_parent() {
    run(
        "a role tells the check that started it what it left out, and that it failed",
        || {
            let start = |role: &str| {
                let mut role = child(role);
                // Closing its standard input ends the idle one.
                role.stdin = None;
                role.wait_with_output().unwrap()
            };
            support::a_role_tells_what_it_left_out(start, "idle");
        },
    );
    #[cfg(target_os = "linux")]
    run(
        "a /proc of another PID namespace is told by the numbers it gives this process",
        support::numbers_of_another_namespace_are_told,
    );
    run(
        "a role that stalls is ended, and its check names the step",
        || {
            support::a_role_that_stalls_is_ended(|role| {
                let mut command = Command::new(std::env::current_exe().unwrap());
                command.env(ROLE, role).stdin(Stdio::null());
                command
            });
        },
    );
}

/// Every check, in a process that plays no role.
fn checks() {
    #[cfg(target_os = "linux")]
    let limits_at_start = support::core_limits();
    #[cfg(target_os = "linux")]
    let dumps_off_at_start = secret_protection_core::core_dumps_off();
    #[cfg(any(unix, windows))]
    a_role_tells_its_parent();
    #[cfg(any(windows, target_os = "linux"))]
    the_counts_of_the_windows_checks();
    roles_of_0_4_0();
    roles_of_0_5_0();
    #[cfg(windows)]
    run("low integrity includes impersonating threads", || {
        let output = child("impersonating-sibling").wait_with_output().unwrap();
        support::role_ended("impersonating-sibling", output.status, &output.stderr);
    });
    #[cfg(windows)]
    run(
        "the memory limit is given as asked, in a job of its own",
        || {
            let output = child("limited-windows").wait_with_output().unwrap();
            support::role_ended("limited-windows", output.status, &output.stderr);
        },
    );
    #[cfg(windows)]
    run(
        "hidden readings take the keys typed on a console, which shows none of them",
        console::hidden_readings_take_the_keys_typed_on_a_console,
    );
    #[cfg(windows)]
    run(
        "the memory limit asked after a first isolation nests in its job",
        || {
            let output = child("limited-later-windows").wait_with_output().unwrap();
            support::role_ended("limited-later-windows", output.status, &output.stderr);
        },
    );
    #[cfg(target_os = "linux")]
    run(
        if support::LINUX_SECCOMP {
            "an isolated thread is refused what the filter names and keeps what it needs"
        } else {
            "an isolated Linux thread without seccomp reports its available protections"
        },
        || role_ends_well("isolated-thread"),
    );
    run(
        "a process is isolated, and as a whole where its system can tell",
        a_process_of_one_thread_is_isolated_as_a_whole,
    );
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_endian = "little"
    ))]
    filter_checks();
    #[cfg(target_os = "linux")]
    run(
        "no count of seccomp filters is told from a right one, and a wrong one refused",
        a_count_of_filters_that_is_not_told_is_no_right_one,
    );
    #[cfg(target_os = "linux")]
    run(
        "only a refusal of the isolation's is taken for one, no other error",
        linux::only_a_refusal_of_the_isolation_is_one,
    );
    #[cfg(target_os = "linux")]
    run(
        "locking all memory is reported as the kernel answered",
        linux::locking_all_memory_is_reported,
    );
    #[cfg(target_os = "linux")]
    run(
        "the memory limit and the controlling terminal are given up as asked",
        linux::the_memory_limit_and_the_terminal_are_reported,
    );
    #[cfg(target_os = "linux")]
    run(
        "the hold of the system awake outlasts a Ctrl+C that the program takes",
        || role_ends_well("awake"),
    );
    #[cfg(target_os = "linux")]
    run(
        "a program started in a user namespace reads its memory unknown and starts no worker",
        linux::a_program_in_a_user_namespace_is_open_to_its_user,
    );
    #[cfg(target_os = "linux")]
    run(
        "a report made again in a user namespace that maps the user says the same",
        linux::a_report_in_a_mapped_namespace_is_read_once,
    );
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_endian = "little"
    ))]
    linux_role_checks();
    #[cfg(any(
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64"),
            target_endian = "little"
        ),
        target_os = "macos"
    ))]
    folders::checks();
    #[cfg(target_os = "macos")]
    run(
        "a temporary folder that does not exist leaves the file probe its other place",
        a_missing_temporary_folder_leaves_the_file_probe_its_other_place,
    );
    #[cfg(target_os = "linux")]
    run(
        "a process with a tracer attached to any thread is not reported unreadable",
        linux::a_process_with_any_thread_traced_is_not_reported_unreadable,
    );
    #[cfg(not(target_arch = "wasm32"))]
    run(
        "a secret is written after the buffered public output",
        a_secret_is_written_after_the_buffered_public_output,
    );
    #[cfg(unix)]
    run(
        "a secret written where nobody reads fails, and says so",
        || role_ends_well("unread-writer"),
    );
    #[cfg(unix)]
    run(
        "the channels a process holds are listed by kind",
        the_channels_a_process_holds_are_listed_by_kind,
    );
    started_and_terminal_checks();
    // A check that enters isolation on even one thread can change every later test.
    #[cfg(target_os = "linux")]
    run("no check isolates the program that runs them all", || {
        let limits = support::core_limits();
        assert_eq!(limits.rlim_max, limits_at_start.rlim_max);
        assert_eq!(limits.rlim_cur, limits_at_start.rlim_cur);
        if dumps_off_at_start {
            support::not_checked_off_ci("core dumps were already disabled at startup");
        } else {
            assert!(!secret_protection_core::core_dumps_off());
        }
    });
    support::finish();
}

/// The checks of what a program meets at its start and on its terminal: inherited descriptors,
/// the lines of a script, a signal's way out, the controlling terminal and the main stack.
fn started_and_terminal_checks() {
    #[cfg(unix)]
    run(
        "descriptors a program was started with are closed but those that only read",
        inherited::inherited_descriptors_are_closed_but_those_kept,
    );
    #[cfg(unix)]
    run(
        "secret lines come from standard input one at a time, nothing read past them",
        terminal::secret_lines_come_from_standard_input_one_at_a_time,
    );
    #[cfg(unix)]
    run(
        "secret lines come from a socket and a file, isolated too, and none from /dev/null",
        terminal::secret_lines_come_from_a_socket_and_a_file,
    );
    #[cfg(unix)]
    run(
        "a signal handler puts the terminal and the private screen back",
        terminal::a_signal_handler_puts_the_terminal_and_the_screen_back,
    );
    #[cfg(unix)]
    run(
        "a program behind another on its terminal is ended by a signal, or goes on in front",
        background::a_program_behind_another_is_ended_or_brought_to_the_front,
    );
    #[cfg(unix)]
    run(
        "a hidden reading pselect could not wait on is refused, the terminal untouched",
        terminal::a_reading_pselect_cannot_wait_on_is_refused,
    );
    #[cfg(target_os = "linux")]
    run(
        "a thread with a descriptor table of its own moves no write off the screen's terminal",
        screen::another_descriptor_table_moves_no_write,
    );
    #[cfg(unix)]
    run(
        "a child of fork leaves its parent's terminal and private screen alone",
        terminal::a_child_of_fork_leaves_its_parents_terminal_alone,
    );
    #[cfg(unix)]
    run(
        "a dumb terminal shows no private screen",
        screen::a_dumb_terminal_shows_no_private_screen,
    );
    #[cfg(unix)]
    run(
        "a private screen writes to its own session only",
        screen::a_private_screen_writes_to_its_own_session_only,
    );
    #[cfg(target_os = "linux")]
    run(
        "a private screen not prepared is refused after isolation",
        screen::a_private_screen_not_prepared_is_refused_after_isolation,
    );
    #[cfg(target_os = "linux")]
    run(
        "a screen left in a PID namespace of its own leaves one thread",
        screen::a_left_screen_leaves_one_thread_in_a_pid_namespace_of_its_own,
    );
    #[cfg(target_os = "linux")]
    run(
        "a stopped screen stays up, its writes refused, until its leave clears it",
        screen::a_clearing_the_handler_could_not_write_is_written_by_the_leave,
    );
    #[cfg(target_os = "linux")]
    run(
        "Ctrl+C on a stopped terminal is handled by a thread of its own, the main one busy",
        terminal::ctrl_c_on_a_stopped_terminal_is_handled_by_another_thread,
    );
    #[cfg(target_os = "linux")]
    run(
        "a prepared descriptor's copy is used only as it was opened",
        screen::a_prepared_copy_is_used_only_as_it_was_opened,
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    run(
        "a terminal whose name is refused, as after su, opens as the controlling one",
        screen::a_terminal_whose_name_is_refused_opens_as_the_controlling_one,
    );
    #[cfg(target_os = "linux")]
    run(
        "a build that aborts on a panic puts the terminal back and leaves the screen",
        screen::a_build_that_aborts_on_a_panic_puts_the_terminal_back,
    );
    #[cfg(unix)]
    run(
        "an abort that is no panic leaves the private screen before the process ends",
        aborting::an_abort_leaves_the_private_screen,
    );
    #[cfg(unix)]
    run(
        "an exit from one thread puts the terminal back while others use it",
        aborting::an_exit_puts_the_terminal_back,
    );
    #[cfg(target_os = "linux")]
    run(
        "a screen prepared before isolation writes without waiting after it",
        screen::a_screen_prepared_before_isolation_writes_without_waiting,
    );
    #[cfg(target_os = "linux")]
    run(
        "a screen up gives way to isolation, which reaches the whole process",
        giving_way::a_screen_up_gives_way_to_isolation,
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    run(
        "a screen up through isolation tells the number the inventory lists it under",
        screen::a_screen_up_tells_its_channel,
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    run(
        "a session leader keeps the terminal it has, and a member of its session gives it up",
        leaving::a_session_leader_keeps_its_terminal_and_a_member_gives_it_up,
    );
    #[cfg(unix)]
    run(
        "a check asks for no more stack than the system allows",
        leaving::a_role_asks_no_more_stack_than_the_system_allows,
    );
    #[cfg(not(target_arch = "wasm32"))]
    run(
        "a clearing of the main thread deeper than its stack stops above its end",
        leaving::a_clearing_of_the_main_stack_stops_above_its_end,
    );
    #[cfg(any(target_os = "linux", target_os = "android"))]
    run(
        "a clearing of the main stack leaves none of its work",
        leaving::a_clearing_of_the_main_stack_leaves_none_of_its_work,
    );
    #[cfg(target_os = "linux")]
    run(
        "a child of fork made by another thread clears that thread's stack",
        leaving::a_child_forked_by_a_thread_clears_that_threads_stack,
    );
}

/// Starts this program again in `role` and expects it to end well.
#[cfg(unix)]
fn role_ends_well(role: &str) {
    let output = child(role).wait_with_output().unwrap();
    support::role_ended(role, output.status, &output.stderr);
}

/// The `unread-writer` role: standard output is a pipe whose reader is gone, so writing a secret
/// fails; the error says so, instead of the secret seeming written.
#[cfg(unix)]
fn unread_writer() {
    let mut ends = [0; 2];
    // SAFETY: pipe writes two new descriptors into the array; close and dup2 take integers.
    unsafe {
        assert_eq!(libc::pipe(ends.as_mut_ptr()), 0);
        libc::close(ends[0]);
        assert_eq!(libc::dup2(ends[1], 1), 1);
    }
    let refused = protect::write_secret("test words").map_err(|error| error.kind());
    assert_eq!(refused, Err(std::io::ErrorKind::BrokenPipe));
}

/// What a process holds open, by kind: a host looks at it after the isolation, before it reads a
/// secret.
#[cfg(unix)]
fn the_channels_a_process_holds_are_listed_by_kind() {
    use protect::ChannelKind;
    use std::os::fd::AsRawFd;
    let directory = std::fs::File::open("/").unwrap();
    let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
    let device = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .unwrap();
    let (socket, _other) = std::os::unix::net::UnixStream::pair().unwrap();
    let (reader, _writer) = std::io::pipe().unwrap();
    let open = protect::open_channels().unwrap();
    // Shared memory is counted on Linux, Android and macOS; elsewhere the inventory says it is
    // incomplete.
    let counted = cfg!(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos"
    ));
    assert_eq!(open.complete, counted, "{open:?}");
    let kind = |descriptor: i32| {
        let found = open
            .channels
            .iter()
            .find(|channel| channel.descriptor == descriptor);
        found.map(|channel| (channel.kind, channel.writable))
    };
    assert_eq!(
        kind(directory.as_raw_fd()),
        Some((ChannelKind::Directory, Some(false)))
    );
    assert_eq!(
        kind(file.as_raw_fd()),
        Some((ChannelKind::File, Some(false)))
    );
    assert_eq!(
        kind(device.as_raw_fd()),
        Some((ChannelKind::Device, Some(true)))
    );
    assert_eq!(
        kind(socket.as_raw_fd()),
        Some((ChannelKind::Socket, Some(true)))
    );
    assert_eq!(
        kind(reader.as_raw_fd()),
        Some((ChannelKind::Pipe, Some(false)))
    );
}

/// Starts this program again in `role`, its standard streams piped.
fn child(role: &str) -> Child {
    let mut command = Command::new(std::env::current_exe().unwrap());
    #[cfg(target_os = "linux")]
    {
        let (user, group) = linux::of_none();
        command
            .env(PARENT_IPC, std::fs::read_link("/proc/self/ns/ipc").unwrap())
            .env(OF_NONE, format!("{user} {group}"));
    }
    command
        .env(ROLE, role)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// The `isolated` role: enters the isolation, on Unix while it has one thread, checks the report,
/// says so and waits until its standard input closes, so that the test can look at it from
/// outside. On Windows, where the isolation holds for every thread, it starts a thread before the
/// call and one after, which wait with it, and after the call fills a work area, has other threads
/// work out sums and reads the area back.
fn isolated() {
    #[cfg(windows)]
    waiting_thread();
    #[cfg(target_os = "macos")]
    let (_controller, other) = another_terminal();
    // The start refused further on goes through before the isolation.
    #[cfg(any(windows, target_os = "macos"))]
    {
        let mut started = this_program_again().unwrap();
        started.kill().unwrap();
        started.wait().unwrap();
    }
    let isolation = Isolation::enter();
    expect_whole_process(isolation);
    #[cfg(target_os = "macos")]
    other_terminals_are_out_of_reach(&other);
    // The rule for every thread holds in a process of one thread.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use secret_protection_core::{Options, Protection};
        let required = [Protection::NoNewSockets, Protection::NoFileChanges];
        let wide = Isolation::enter_requiring_process_wide(Options::new(), &required);
        if support::LINUX_SECCOMP || cfg!(target_os = "macos") {
            assert!(wide.is_ok(), "{wide:?}");
        } else {
            assert_eq!(wide.unwrap_err().missing, required);
        }
    }
    // Linux reads back the earlier setup. On Windows a repeated standalone check can lose
    // visibility of the threads needed to confirm access control and integrity.
    #[cfg(target_os = "linux")]
    linux::says_the_same(Isolation::enter(), isolation);
    #[cfg(windows)]
    {
        use secret_protection_core::{Outcome, Protection};
        let again = Isolation::enter();
        for measure in isolation.measures() {
            let p = measure.protection;
            if matches!(p, Protection::LowIntegrity | Protection::NoMemoryReading)
                && again.outcome(p) == Outcome::Unknown
            {
                assert!(again.require(&[p]).is_err());
            } else {
                assert_eq!(again.outcome(p), measure.outcome, "{p:?}");
            }
        }
    }
    // Further calls add no filter: the kernel counts the seccomp filters of the thread, and a
    // layer each time would soon use up its limits.
    #[cfg(target_os = "linux")]
    {
        let before = seccomp_filters();
        for _ in 0..20 {
            linux::says_the_same(Isolation::enter(), isolation);
        }
        holds_more_filters(before, 0);
    }
    #[cfg(windows)]
    {
        waiting_thread();
        threads_and_a_work_area_still_work();
    }
    println!("entered");
    idle();
}

/// A new pseudo-terminal, which is none of the process's own standard streams.
#[cfg(target_os = "macos")]
fn another_terminal() -> (std::os::fd::OwnedFd, std::ffi::CString) {
    use std::os::fd::FromRawFd;
    // SAFETY: posix_openpt opens a new controller, owned once below; grantpt and unlockpt take its
    // descriptor; ptsname gives a NUL-terminated name, copied at once.
    unsafe {
        let controller = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(controller >= 0);
        assert_eq!(libc::grantpt(controller), 0);
        assert_eq!(libc::unlockpt(controller), 0);
        let name = libc::ptsname(controller);
        assert!(!name.is_null());
        (
            std::os::fd::OwnedFd::from_raw_fd(controller),
            std::ffi::CStr::from_ptr(name).to_owned(),
        )
    }
}

/// The sandbox refuses to read, write or change a terminal that is not the process's own.
#[cfg(target_os = "macos")]
fn other_terminals_are_out_of_reach(name: &std::ffi::CStr) {
    for flags in [libc::O_RDONLY, libc::O_WRONLY] {
        // SAFETY: open reads the NUL-terminated name; a descriptor it gives is closed at once.
        let (opened, error) = unsafe {
            let opened = libc::open(name.as_ptr(), flags | libc::O_NOCTTY);
            let error = std::io::Error::last_os_error().raw_os_error();
            if opened >= 0 {
                libc::close(opened);
            }
            (opened, error)
        };
        assert_eq!((opened, error), (-1, Some(libc::EPERM)), "{flags}");
    }
    // SAFETY: chmod reads the NUL-terminated name.
    let changed = unsafe { libc::chmod(name.as_ptr(), 0o666) };
    let error = std::io::Error::last_os_error().raw_os_error();
    assert_eq!((changed, error), (-1, Some(libc::EPERM)));
}

/// The seccomp filters of the calling thread, as `/proc/thread-self/status` counts them (Linux
/// 5.9 and later; `None` before). `/proc/self` would show the first thread of the process.
#[cfg(target_os = "linux")]
fn seccomp_filters() -> Option<u32> {
    filters_in(&crate::support::proc_text("/proc/thread-self/status").unwrap())
}

/// [`seccomp_filters`] from the text of a thread's status.
#[cfg(target_os = "linux")]
fn filters_in(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Seccomp_filters:"))
        .map(|count| count.trim().parse().unwrap())
}

/// Asserts that the calling thread holds `more` seccomp filters than [`seccomp_filters`] counted
/// `before`, or says that it was not checked, where the kernel counts none.
#[cfg(target_os = "linux")]
#[track_caller]
fn holds_more_filters(before: Option<u32>, more: u32) {
    if !counts_more(before, seccomp_filters(), more).unwrap() {
        filters_not_counted();
    }
}

/// Says that a check of the number of seccomp filters was not made.
#[cfg(target_os = "linux")]
fn filters_not_counted() {
    support::not_checked("how many seccomp filters a thread holds: this kernel counts none");
}

/// Whether the count of filters went from `before` up to `now` by `more`; `false` where neither
/// look told one, and what was told where that is something else.
#[cfg(target_os = "linux")]
fn counts_more(before: Option<u32>, now: Option<u32>, more: u32) -> Result<bool, String> {
    match (before, now) {
        (None, None) => Ok(false),
        (Some(before), Some(now)) if before + more == now => Ok(true),
        _ => Err(format!("{before:?} filters, {more} more wanted: {now:?}")),
    }
}

/// A kernel that counts no filters leaves the check of their number out by name; a count that is
/// told must be right, and told at both looks.
#[cfg(target_os = "linux")]
fn a_count_of_filters_that_is_not_told_is_no_right_one() {
    let told = "Name:\tpublic\nSeccomp:\t2\nSeccomp_filters:\t3\nThreads:\t1\n";
    assert_eq!(filters_in(told), Some(3));
    assert_eq!(
        filters_in("Name:\tpublic\nSeccomp:\t2\nThreads:\t1\n"),
        None
    );
    assert_eq!(counts_more(Some(3), Some(3), 0), Ok(true));
    assert_eq!(counts_more(Some(3), Some(5), 2), Ok(true));
    assert_eq!(counts_more(None, None, 1), Ok(false));
    for (before, now, more) in [
        (Some(3), Some(3), 1),
        (Some(3), Some(4), 0),
        (Some(3), Some(2), 0),
        (Some(3), None, 0),
        (None, Some(3), 0),
    ] {
        let wrong = counts_more(before, now, more);
        assert!(wrong.is_err(), "{before:?} {now:?} {more}");
    }
}

/// A process that starts under a filter of someone else's, as every Android app and many
/// containers do, still gets this crate's filter, and only once.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
fn a_foreign_filter_does_not_keep_this_crates_out() {
    role_ends_well("foreign");
}

/// The `foreign` role: installs a filter that allows every call, then enters the isolation twice.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
fn under_a_foreign_filter() {
    linux::install_a_foreign_filter();
    let before = seccomp_filters();
    let isolation = Isolation::enter();
    assert!(
        isolation.no_new_sockets && isolation.no_file_changes,
        "{isolation:?}"
    );
    holds_more_filters(before, 1);
    linux::says_the_same(Isolation::enter(), isolation);
    holds_more_filters(before, 1);
}

/// When the system refuses the filter, the report says so, and a further call tries again
/// instead of taking the refusal for a filter in place.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
fn a_refused_filter_is_reported_missing() {
    role_ends_well("refused");
}

/// The `refused` role: a filter of someone else's refuses to install another one, as a stricter
/// sandbox might; Landlock and the dump settings still apply.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_endian = "little"
))]
fn refused_filter_role() {
    linux::install_a_filter_refusing_filters();
    let before = seccomp_filters();
    for _ in 0..3 {
        let isolation = Isolation::enter();
        crate::support::check_memory_reading(isolation);
        assert!(isolation.no_core_dumps, "{isolation:?}");
        // Without the filter none of these holds, though Landlock refuses opening a file for
        // writing.
        assert!(
            !isolation.no_new_sockets && !isolation.no_file_changes && !isolation.no_new_programs,
            "{isolation:?}"
        );
        holds_more_filters(before, 0);
    }
}

/// Starts a thread that waits until the process ends.
#[cfg(windows)]
fn waiting_thread() {
    std::thread::spawn(|| {
        loop {
            std::thread::park();
        }
    });
}

/// Starts this program again, as a role that only waits.
#[cfg(any(windows, target_os = "macos"))]
fn this_program_again() -> std::io::Result<Child> {
    Command::new(std::env::current_exe().unwrap())
        .env(ROLE, "idle")
        .spawn()
}

/// The `idle` role: waits until its standard input closes.
fn idle() {
    std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
}

/// The `writer` role: public output that the standard library buffers, then a secret.
#[cfg(not(target_arch = "wasm32"))]
fn writer() {
    print!("public ");
    protect::write_secret("test words").unwrap();
    protect::write_secret("\n").unwrap();
    protect::write_secret_to_stderr("error words\n").unwrap();
}

fn webassembly_applies_nothing_and_says_so() {
    assert_eq!(Isolation::enter(), Isolation::default());
}

/// A temporary folder that does not exist leaves the file probe its other place: file changes
/// still read as refused.
#[cfg(target_os = "macos")]
fn a_missing_temporary_folder_leaves_the_file_probe_its_other_place() {
    let output = Command::new(std::env::current_exe().unwrap())
        .env(ROLE, "isolated")
        .env("TMPDIR", "/secret-protection-core-test-no-such-folder")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.starts_with(b"entered\n"));
}

fn a_process_of_one_thread_is_isolated_as_a_whole() {
    let mut process = child("isolated");
    let mut line = String::new();
    BufReader::new(process.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    if line == "entered\n" {
        cannot_be_read_from_outside(process.id());
    }
    // Closing its standard input ends the child.
    process.stdin = None;
    let output = process.wait_with_output().unwrap();
    support::role_ended("isolated", output.status, &output.stderr);
    assert_eq!(line, "entered\n");
}

#[cfg(not(target_arch = "wasm32"))]
fn a_secret_is_written_after_the_buffered_public_output() {
    let output = child("writer").wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"public test words\n");
    assert_eq!(output.stderr, b"error words\n");
}

/// Work started after the isolation, as a password hash starts its lanes and maps its memory:
/// threads start and a work area is mapped, written and read.
#[cfg(any(target_os = "linux", windows))]
fn threads_and_a_work_area_still_work() {
    let mut area = secret_protection_core::WorkArea::new(1 << 20).unwrap();
    area.as_mut_slice().fill(7);
    let lanes: Vec<_> = (0..4_u64)
        .map(|lane| std::thread::spawn(move || (0..1000_u64).map(|i| i * lane).sum::<u64>()))
        .collect();
    let sums: Vec<u64> = lanes.into_iter().map(|lane| lane.join().unwrap()).collect();
    assert_eq!(sums, [0, 499_500, 999_000, 1_498_500]);
    assert!(area.as_slice().iter().all(|&byte| byte == 7));
}

/// Whether a real, effective or saved ID belongs to system root. Linux can give that
/// user a different number in a nested namespace.
#[cfg(unix)]
fn root() -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let (mut real, mut effective, mut saved) = (0, 0, 0);
        // SAFETY: getresuid writes the three IDs, which live for the call.
        let read = unsafe { libc::getresuid(&mut real, &mut effective, &mut saved) };
        assert_eq!(read, 0);
        let ids = [real, effective, saved];
        #[cfg(target_os = "linux")]
        if !support::first_user_namespace() {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            // A map tells only the parent's IDs. Even its zero can belong to an ordinary user.
            let file = "/proc/sys/kernel/ostype";
            let owner = std::fs::metadata(file).unwrap().uid();
            if !ids.contains(&owner) || owner != linux::of_none().0 {
                return ids.contains(&owner);
            }
            // The unmapped owner and the caller may both appear as nobody. Only the real
            // owner can open this file without updating its access time in this namespace.
            return match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOATIME)
                .open(file)
            {
                Ok(_) => true,
                Err(error) if error.raw_os_error() == Some(libc::EPERM) => false,
                Err(error) => panic!("could not check the owner of {file}: {error}"),
            };
        }
        ids.contains(&0)
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: proc_bsdinfo holds integers, for which zero bytes are a value; the call writes
        // at most the size given.
        let ids = unsafe {
            let mut info: libc::proc_bsdinfo = std::mem::zeroed();
            let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
            let got = libc::proc_pidinfo(
                libc::getpid(),
                libc::PROC_PIDTBSDINFO,
                0,
                (&raw mut info).cast(),
                size,
            );
            assert_eq!(got, size);
            [info.pbi_ruid, info.pbi_uid, info.pbi_svuid]
        };
        ids.contains(&0)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    // SAFETY: getuid and geteuid take nothing and cannot fail.
    unsafe {
        libc::getuid() == 0 || libc::geteuid() == 0
    }
}

/// `not_administrator` reads as the process started: on Unix whether a user ID was root's, as the
/// test read them before any isolation; on Windows refused where the token is elevated, as on the CI
/// runners, whose user is an administrator without UAC, or the administrators' group is enabled,
/// as the test asks Windows itself, else confirmed; never unknown.
pub(crate) fn expect_no_administrator(isolation: Isolation) {
    use secret_protection_core::{Outcome, Protection};
    let outcome = isolation.outcome(Protection::NotAdministrator);
    // Where the process started in a user namespace that gives its IDs no number, or shows IDs that
    // differ as one, nothing tells root's from another's.
    #[cfg(target_os = "linux")]
    if !support::first_user_namespace() && outcome == Outcome::Unknown {
        return;
    }
    #[cfg(unix)]
    {
        let root = *ROOT_AT_START.get().unwrap();
        let expected = if root {
            Outcome::Refused
        } else {
            Outcome::Confirmed
        };
        assert_eq!(outcome, expected, "{isolation:?}");
    }
    #[cfg(windows)]
    {
        let expected = if windows::elevated() || windows::administrators_enabled() {
            Outcome::Refused
        } else {
            Outcome::Confirmed
        };
        assert_eq!(outcome, expected, "{isolation:?}");
    }
    #[cfg(not(any(unix, windows)))]
    assert_eq!(outcome, Outcome::Unsupported);
}

/// `protected_returns` reads what the process started with: on Windows on x86-64 and ARM64 its
/// policy, as the test reads it apart from the library, audit mode counting as no guard; on Linux
/// on x86-64 the thread's shadow stack, where the kernel lists it, as the bytes of
/// `/proc/thread-self/status` say, whatever the encoding of the thread's name; elsewhere not
/// offered.
pub(crate) fn expect_protected_returns(isolation: Isolation) {
    #[allow(unused_imports, reason = "Windows compares with a reading of its own")]
    use secret_protection_core::{Outcome, Protection};
    let outcome = isolation.outcome(Protection::ProtectedReturns);
    // Windows 11 on ARM64 turns pointer authentication on for every process on some machines and
    // for none on others, and an x86-64 program has shadow stacks only where it is linked with
    // /CETCOMPAT; a Windows older than the policy does not answer.
    #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let expected = match crate::support::windows_returns_flags() {
            None => Outcome::Unknown,
            Some(flags) if crate::support::windows_returns_guarded(flags) => Outcome::Confirmed,
            Some(_) => Outcome::Refused,
        };
        assert_eq!(outcome, expected, "{isolation:?}");
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_arch = "x86_64"
    ))]
    {
        let status = std::fs::read("/proc/thread-self/status").unwrap();
        let features = status
            .split(|&byte| byte == b'\n')
            .find_map(|line| line.strip_prefix(b"x86_Thread_features:"));
        let expected = match features {
            Some(features)
                if features
                    .split(u8::is_ascii_whitespace)
                    .any(|name| name == b"shstk") =>
            {
                Outcome::Confirmed
            }
            Some(_) => Outcome::Refused,
            None => Outcome::Unknown,
        };
        assert_eq!(outcome, expected, "{isolation:?}");
    }
    #[cfg(not(any(
        all(windows, any(target_arch = "x86_64", target_arch = "aarch64")),
        all(
            any(target_os = "linux", target_os = "android"),
            target_arch = "x86_64"
        )
    )))]
    assert_eq!(outcome, Outcome::Unsupported, "{isolation:?}");
}

/// What a process of one thread reports.
fn expect_whole_process(isolation: Isolation) {
    // The live answer agrees with what isolation found.
    assert_eq!(
        secret_protection_core::core_dumps_off(),
        isolation.no_core_dumps,
        "{isolation:?}"
    );
    // An Android app is never a process of one thread.
    assert_eq!(
        isolation.whole_process,
        cfg!(any(unix, windows)) && cfg!(not(target_os = "android")),
        "{isolation:?}"
    );
    #[cfg(target_os = "linux")]
    linux::expect_whole_process(isolation);
    expect_no_administrator(isolation);
    expect_protected_returns(isolation);
    #[cfg(target_os = "macos")]
    assert!(
        isolation.no_core_dumps
            && isolation.no_memory_reading == support::hardened()
            && isolation.no_new_sockets
            && isolation.no_file_changes,
        "{isolation:?}"
    );
    // Error reports keep stacks and registers, and low integrity still writes where a low label
    // allows: both stay false on Windows. The heap is left out of the reports, as read back.
    #[cfg(windows)]
    assert!(
        isolation.no_memory_reading
            && !isolation.no_core_dumps
            && !isolation.no_file_changes
            && isolation.no_heap_in_reports,
        "{isolation:?}"
    );
    // What Windows applies besides, each read back; and no program starts any more.
    #[cfg(windows)]
    {
        assert!(
            isolation.no_new_programs
                && isolation.no_planted_libraries
                && isolation.desktop_restricted,
            "{isolation:?}"
        );
        use secret_protection_core::{Outcome, Protection};
        assert!(windows::primary_is_low());
        // Both readings of the level confirm in a process of its own, its threads walked through
        // their handles where the kernel's inventory is refused.
        assert_eq!(
            isolation.outcome(Protection::PrimaryLowIntegrity),
            Outcome::Confirmed
        );
        assert_eq!(
            isolation.outcome(Protection::LowIntegrity),
            Outcome::Confirmed,
            "{isolation:?}"
        );
        starts_no_program();
    }
    // The sandbox answers that it allows no new program, and none starts.
    #[cfg(target_os = "macos")]
    {
        assert_eq!(
            isolation.outcome(secret_protection_core::Protection::NoNewPrograms),
            secret_protection_core::Outcome::Confirmed,
            "{}",
            sandbox_answers()
        );
        starts_no_program();
    }
}

/// No program starts after the isolation, and the system refuses it for what the isolation set: on
/// macOS by the sandbox, on Windows by the policy on child processes or the job's limit of one
/// process. A start that fails for another reason does not show it.
#[cfg(any(windows, target_os = "macos"))]
fn starts_no_program() {
    #[cfg(target_os = "macos")]
    let refusals = [libc::EPERM];
    #[cfg(windows)]
    let refusals = {
        use windows_sys::Win32::Foundation::{
            ERROR_ACCESS_DENIED, ERROR_CHILD_PROCESS_BLOCKED, ERROR_NOT_ENOUGH_QUOTA,
        };
        [
            ERROR_CHILD_PROCESS_BLOCKED,
            ERROR_ACCESS_DENIED,
            ERROR_NOT_ENOUGH_QUOTA,
        ]
        .map(u32::cast_signed)
    };
    let refused = this_program_again().map(|mut started| {
        let _ = started.kill();
        let _ = started.wait();
    });
    let refused = refused.expect_err("a program started after the isolation");
    let number = refused.raw_os_error();
    assert!(number.is_some_and(|it| refusals.contains(&it)), "{refused}");
}

/// What the sandbox answers to each check behind `NoNewPrograms`, with the error of a check that
/// failed, for the message of a failed test: the start of a program by each name the system may know it by, and
/// a fork.
#[cfg(target_os = "macos")]
fn sandbox_answers() -> String {
    unsafe extern "C" {
        fn sandbox_check(
            pid: libc::pid_t,
            operation: *const libc::c_char,
            filter: libc::c_int,
            ...
        ) -> libc::c_int;
        static SANDBOX_CHECK_NO_REPORT: libc::c_int;
    }
    // SAFETY: the library sets the flag before any code of the program runs.
    let no_report = unsafe { SANDBOX_CHECK_NO_REPORT };
    let ask = |operation: &std::ffi::CStr, path: bool| {
        // SAFETY: __error gives this thread's errno, cleared here; getpid takes nothing; each check
        // reads its NUL-terminated names, and the filter, 1 for a path or 0 for none, says how many
        // arguments follow.
        let answer = unsafe {
            *libc::__error() = 0;
            if path {
                sandbox_check(
                    libc::getpid(),
                    operation.as_ptr(),
                    1 | no_report,
                    c"/bin/sh".as_ptr(),
                )
            } else {
                sandbox_check(libc::getpid(), operation.as_ptr(), no_report)
            }
        };
        let operation = operation.to_string_lossy();
        if answer == -1 {
            format!("{operation}: -1 ({})", std::io::Error::last_os_error())
        } else {
            format!("{operation}: {answer}")
        }
    };
    format!(
        "sandbox_check, with the flag {no_report:#x}: {}; {}; {}",
        ask(c"process-exec*", true),
        ask(c"process-exec", true),
        ask(c"process-fork", false)
    )
}

/// Another program of the same user cannot read the memory of the isolated process.
fn cannot_be_read_from_outside(pid: u32) {
    #[cfg(target_os = "linux")]
    match support::proc_of(pid) {
        _ if support::holds_capability(19) != Some(false) => support::not_checked(
            "the memory of an isolated process, read from outside: this user holds CAP_SYS_PTRACE",
        ),
        Some(process) => assert_eq!(
            std::fs::File::open(process.join("mem"))
                .err()
                .map(|error| error.kind()),
            Some(std::io::ErrorKind::PermissionDenied)
        ),
        None => support::not_checked(
            "the memory of an isolated process, read from outside: /proc shows the numbers of \
             another PID namespace",
        ),
    }
    #[cfg(windows)]
    windows::cannot_be_opened(pid);
    #[cfg(not(any(target_os = "linux", windows)))]
    let _ = pid;
}

#[cfg(unix)]
mod aborting;
#[cfg(unix)]
mod background;
#[cfg(any(windows, target_os = "macos"))]
mod capture;
#[cfg(any(windows, target_os = "linux"))]
mod coming;
#[cfg(windows)]
mod console;
#[cfg(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_endian = "little"
    ),
    target_os = "macos"
))]
mod folders;
#[cfg(target_os = "linux")]
mod giving_way;
#[cfg(unix)]
mod inherited;
#[cfg(not(target_arch = "wasm32"))]
mod leaving;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(unix, windows))]
mod saving;
#[cfg(unix)]
mod screen;
#[cfg(unix)]
mod stopping;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod streams;
#[cfg(unix)]
mod suspending;
#[cfg(unix)]
mod terminal;

#[cfg(any(unix, windows))]
mod whole_input;
#[cfg(any(unix, windows))]
mod window;
#[cfg(windows)]
mod windows;
