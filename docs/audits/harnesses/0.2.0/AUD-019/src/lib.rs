//! Public worker-start probes for AUD-019 on wasm32-unknown-unknown.

use secret_protection_core::{Options, Worker, WorkerError};
use std::io::ErrorKind;
use std::time::Duration;

fn unsupported(result: Result<Worker, WorkerError>) -> u32 {
    u32::from(
        matches!(result, Err(WorkerError::Start(error)) if error.kind() == ErrorKind::Unsupported),
    )
}

/// Returns one when the ordinary start reports an unsupported target.
#[allow(
    unsafe_code,
    reason = "the audit runner locates this WebAssembly export by name"
)]
#[unsafe(no_mangle)]
pub extern "C" fn ordinary_start() -> u32 {
    unsupported(Worker::start(Options::new(), &[]))
}

/// Returns one when a timed start reports an unsupported target without trapping.
#[allow(
    unsafe_code,
    reason = "the audit runner locates this WebAssembly export by name"
)]
#[unsafe(no_mangle)]
pub extern "C" fn timed_start() -> u32 {
    unsupported(Worker::start_within(Options::new(), &[], Duration::ZERO))
}

/// Returns one when ordinary terminal startup reports an unsupported target.
#[allow(
    unsafe_code,
    reason = "the audit runner locates this WebAssembly export by name"
)]
#[unsafe(no_mangle)]
pub extern "C" fn terminal_start() -> u32 {
    unsupported(Worker::start_on_terminal(Options::new(), &[]))
}
