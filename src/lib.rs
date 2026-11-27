//! Memory buffers and process restrictions for applications that handle secrets.
//!
//! [`Secret`] and [`WorkArea`] report the protection granted to their allocations. [`Isolation`]
//! reports process and thread restrictions, and [`Worker`] runs operations in a separate process.
//! Platform guarantees and usage limits are described in `docs/TECHNICAL.md`.

mod channels;
mod display;
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing;
mod input;
mod os;
mod protect;
#[cfg(any(unix, windows))]
mod screen;
mod stack;
mod swap;
mod worker;

pub use channels::{
    Channel, ChannelKind, InheritedError, Keep, OpenChannels, SharedMapping, close_inherited,
    open_channels,
};
pub use display::displayable;
#[cfg(any(unix, windows))]
pub use input::{CtrlC, HiddenInput, LineEnd, read_hidden_line, read_secret_line};
pub use input::{Keystroke, KeystrokeBytes, SecretLine};
pub use os::ZeroingAllocator;
#[cfg(unix)]
pub use protect::WritableFolder;
#[cfg(not(target_arch = "wasm32"))]
pub use protect::write_secret;
pub use protect::{
    ClosedSecret, Guarantee, Isolation, Measure, Missing, Options, Outcome, Protection, Reach,
    Secret, SecretError, SecretVec, WorkArea,
};
#[cfg(any(unix, windows))]
pub use screen::{PrivateScreen, restore_terminal_on_signal};
pub use stack::{
    CLEARED_STACK_BYTES, StackError, StackProperties, StackRun, clear_stack, clear_stack_bytes,
    run_on_protected_stack, with_cleared_stack,
};
pub use swap::{SwapError, swap_forbidden, unencrypted_swap};
pub use worker::{Worker, WorkerError, serve};
