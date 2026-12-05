//! Memory buffers and process restrictions for applications that handle secrets.
//!
//! [`Secret`] and [`WorkArea`] report the protection granted to their allocations. [`Isolation`]
//! reports process and thread restrictions, and [`Worker`] runs operations in a separate process.
//! Platform guarantees and usage limits are described in `docs/TECHNICAL.md`.

mod awake;
mod channels;
mod display;
#[cfg(all(feature = "fault-injection", any(unix, windows)))]
pub mod fault_injection;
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
mod stack;
mod swap;
mod worker;

pub use awake::KeepAwake;
pub use channels::{
    Channel, ChannelKind, InheritedError, Keep, OpenChannels, SharedMapping, close_inherited,
    open_channels,
};
pub use display::{displayable, displayable_os, undisplayable};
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
#[cfg(unix)]
pub use protect::WritableFolder;
pub use protect::{
    ClosedSecret, Guarantee, Isolation, LEAST_FORK_PATIENCE, Measure, Missing, Options, Outcome,
    Protection, Reach, Secret, SecretError, SecretVec, WorkArea, core_dumps_off,
    raise_fork_patience,
};
#[cfg(not(target_arch = "wasm32"))]
pub use protect::{write_secret, write_secret_to_stderr};
#[cfg(any(unix, windows))]
pub use screen::{
    PrivateScreen, restore_terminal_on_signal, terminal_acts_on_sequences, terminal_size,
};
pub use stack::{
    CLEARED_STACK_BYTES, CLEARING_CUSHION_BYTES, STACK_END_MARGIN_BYTES, StackError,
    StackProperties, StackRun, Step, Step1K, Step2K, Step4K, Step8K, Step16K, clear_stack,
    clear_stack_bytes, clear_stack_steps, run_on_protected_stack, with_cleared_stack,
    with_cleared_stack_steps,
};
pub use swap::{NoSwap, SwapError, restart_without_swap, swap_forbidden, unencrypted_swap};
pub use worker::{Worker, WorkerError, serve};
