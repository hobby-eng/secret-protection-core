//! Memory buffers and process restrictions for applications that handle secrets.
//!
//! [`Secret`] and [`WorkArea`] report the protection granted to their allocations. [`Isolation`]
//! reports process and thread restrictions, and [`Worker`] runs operations in a separate process.
//! Platform guarantees and usage limits are described in `docs/TECHNICAL.md`.

mod awake;
mod channels;
#[cfg(any(unix, windows))]
mod command;
mod compare;
mod display;
#[cfg(all(feature = "fault-injection", any(unix, windows)))]
pub mod fault_injection;
mod files;
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing;
mod input;
mod memory;
#[cfg(feature = "nfkd")]
mod nfkd;
mod os;
mod protect;
#[cfg(any(unix, windows))]
mod screen;
mod session;
mod signals;
mod stack;
mod swap;
mod terminal_filter;
mod window;
mod worker;

/// The examples of docs/API.md, which a run of the documentation's tests with every feature
/// builds, so that none shows a call that the crate does not have. Built only: they read a
/// terminal, start programs and write files. None of them has a function marked `#[test]`, whose
/// body rustdoc would leave out unchecked. The one marked `ignore` calls what only a fuzz build has,
/// and is built and run by such a one, which is asked for the ignored ones.
#[cfg(all(
    doctest,
    target_os = "linux",
    feature = "fault-injection",
    feature = "nfkd"
))]
#[doc = include_str!("../docs/API.md")]
mod guide {}

pub use awake::KeepAwake;
pub use channels::{
    Channel, ChannelKind, InheritedError, Keep, OpenChannels, SharedMapping, close_inherited,
    open_channels,
};
#[cfg(any(unix, windows))]
pub use command::{CommandEnd, own_program, run_passing_stop_signals};
pub use compare::equal_bytes;
pub use display::{displayable, displayable_os, undisplayable};
pub use files::{
    OpenFileError, PathPlace, PublishError, ReservedFile, SaveOptions, Saved, StagedFolder,
    new_private_file, new_private_folder, open_regular_file, path_place, publish_new_file,
    publish_new_folder, remove_left, rename_new,
};
#[cfg(any(unix, windows))]
pub use input::{
    ControlKeys, CtrlC, HiddenEcho, HiddenInput, LineEnd, Reading, StandardInput, TerminalState,
    read_hidden_line, read_hidden_line_with, read_secret_line, read_secret_line_with,
};
pub use input::{Keystroke, KeystrokeBytes, SecretLine};
pub use memory::{UnlockedCounts, available_memory, lockable_bytes, unlocked_counts};
#[cfg(feature = "nfkd")]
pub use nfkd::Nfkd;
pub use os::ZeroingAllocator;
#[cfg(any(unix, windows))]
pub use protect::WritableFolder;
pub use protect::{
    ClosedSecret, Guarantee, Isolation, LEAST_FORK_PATIENCE, Measure, Missing, Options, Outcome,
    Protection, Reach, Secret, SecretError, SecretText, SecretVec, StrictError, WorkArea,
    core_dumps_off, hardened_signature, raise_fork_patience, strict, strict_active, strict_refused,
    strict_required,
};
#[cfg(not(target_arch = "wasm32"))]
pub use protect::{write_secret, write_secret_to_stderr};
#[cfg(any(unix, windows))]
pub use screen::{
    ControlSequences, PrivateScreen, restore_terminal_before_exit, restore_terminal_on_signal,
    terminal_acts_on_sequences, terminal_size,
};
#[cfg(any(unix, windows))]
pub use session::detach_from_terminal;
pub use session::{TerminalKept, give_up_terminal, leads_session};
pub use signals::{
    StopHandling, StopSignal, Suspend, cleanup_done, forget_cancel, on_stop_signal, record_cancel,
    repeated_stop_signal, stop_signal, suspend_now, suspend_requested,
};
pub use stack::{
    CLEARED_STACK_BYTES, CLEARING_CUSHION_BYTES, ProtectedThread, STACK_END_MARGIN_BYTES,
    StackError, StackProperties, StackRun, Step, Step1K, Step2K, Step4K, Step8K, Step16K,
    clear_stack, clear_stack_bytes, clear_stack_steps, run_on_protected_stack,
    run_on_protected_stack_with, spawn_on_protected_stack, with_cleared_stack,
    with_cleared_stack_once, with_cleared_stack_steps,
};
pub use swap::{
    NoSwap, SwapError, SwapState, hibernation_possible, restart_without_swap, swap_forbidden,
    swap_state, unencrypted_swap,
};
pub use terminal_filter::{TerminalFilter, TerminalStream};
pub use window::{CaptureExclusion, exclude_from_capture};
pub use worker::{CallEnd, Worker, WorkerError, serve};

#[cfg(all(test, target_os = "linux"))]
use fixtures::fixture_in;
#[cfg(test)]
use fixtures::fixture_root;

/// By what the tests know the panic they wait for, those of the test programs too.
#[cfg(test)]
#[path = "../tests/support/panics.rs"]
mod panics;

/// By what the tests know how a private screen was left, those of the test programs too.
#[cfg(test)]
#[cfg(unix)]
#[path = "../tests/support/screens.rs"]
mod screens;

/// By what the tests know what a system without systemd's services says, those of the test programs
/// too.
#[cfg(test)]
#[cfg(target_os = "linux")]
#[path = "../tests/support/systemd.rs"]
mod systemd;

/// How long the tests wait, those of the test programs too.
#[cfg(test)]
#[path = "../tests/support/patience.rs"]
mod patience;

/// By what the tests know that nothing lies at a path, those of the test programs too.
#[cfg(test)]
#[cfg(any(unix, windows))]
#[path = "../tests/support/there.rs"]
mod there;

/// By what the tests of saves know an answer, those of the test programs too.
#[cfg(test)]
#[path = "../tests/support/saves.rs"]
mod saves;

#[cfg(test)]
mod fixtures {
    /// Make a new fixture root. A collision never authorizes using or cleaning the old tree. No
    /// name is given twice in a process, so that a test which looks for what is open beneath its
    /// own, removed by then, finds nothing of another test.
    pub(super) fn fixture_root(name: &str) -> std::path::PathBuf {
        fixture_in(&std::env::temp_dir(), name).unwrap()
    }

    /// As [`fixture_root`], in `folder`.
    pub(super) fn fixture_in(
        folder: &std::path::Path,
        name: &str,
    ) -> std::io::Result<std::path::PathBuf> {
        static GIVEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        for _ in 0..100 {
            let number = GIVEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = folder.join(format!("spc-{name}-{}-{number}", std::process::id()));
            let builder = &mut std::fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(builder, 0o700);
            match builder.create(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                made => return made.map(|()| path),
            }
        }
        Err(std::io::ErrorKind::AlreadyExists.into())
    }

    #[test]
    fn a_fixture_collision_preserves_the_other_tree() {
        let first = fixture_root("collision");
        let sentinel = first.join("public");
        std::fs::write(&sentinel, b"untouched").unwrap();
        let second = fixture_root("collision");
        assert_ne!(first, second);
        std::fs::remove_dir(second).unwrap();
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"untouched");
        std::fs::remove_file(sentinel).unwrap();
        std::fs::remove_dir(first).unwrap();
    }

    /// A handle that another test opens beneath a root of the same label is not one beneath the
    /// root that was removed before.
    #[test]
    fn a_fixture_root_removed_leaves_its_name_to_no_other() {
        let first = fixture_root("given-once");
        std::fs::remove_dir(&first).unwrap();
        let second = fixture_root("given-once");
        assert_ne!(first, second);
        std::fs::remove_dir(second).unwrap();
    }
}
