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
mod signals;
mod stack;
mod swap;
mod terminal_filter;
mod window;
mod worker;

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
    PublishError, StagedFolder, new_private_file, new_private_folder, publish_new_file,
    publish_new_folder, remove_left, rename_new,
};
#[cfg(any(unix, windows))]
pub use input::{
    ControlKeys, CtrlC, HiddenInput, LineEnd, Reading, TerminalState, read_hidden_line,
    read_hidden_line_with, read_secret_line, read_secret_line_with,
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
    Protection, Reach, Secret, SecretError, SecretVec, StrictError, WorkArea, core_dumps_off,
    raise_fork_patience, strict, strict_refused, strict_required,
};
#[cfg(not(target_arch = "wasm32"))]
pub use protect::{write_secret, write_secret_to_stderr};
#[cfg(any(unix, windows))]
pub use screen::{
    PrivateScreen, restore_terminal_on_signal, terminal_acts_on_sequences, terminal_size,
};
pub use signals::{
    StopHandling, StopSignal, Suspend, cleanup_done, forget_cancel, on_stop_signal, record_cancel,
    stop_signal, suspend_now, suspend_requested,
};
pub use stack::{
    CLEARED_STACK_BYTES, CLEARING_CUSHION_BYTES, STACK_END_MARGIN_BYTES, StackError,
    StackProperties, StackRun, Step, Step1K, Step2K, Step4K, Step8K, Step16K, clear_stack,
    clear_stack_bytes, clear_stack_steps, run_on_protected_stack, with_cleared_stack,
    with_cleared_stack_steps,
};
pub use swap::{NoSwap, SwapError, restart_without_swap, swap_forbidden, unencrypted_swap};
pub use terminal_filter::{TerminalFilter, TerminalStream};
pub use window::{CaptureExclusion, exclude_from_capture};
pub use worker::{CallEnd, Worker, WorkerError, serve};
