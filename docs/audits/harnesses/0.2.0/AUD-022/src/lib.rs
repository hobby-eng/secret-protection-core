//! Public synthetic checks of SPC's WebAssembly operations and fallbacks.

use std::{io::ErrorKind, time::Duration};

use secret_protection_core::{
    ClosedSecret, Isolation, Keystroke, Options, Secret, SecretLine, StackError, StackProperties,
    WorkArea, Worker, WorkerError, open_channels, run_on_protected_stack, with_cleared_stack,
};

/// Counts successful checks of the heap-backed buffer operations.
#[allow(unsafe_code, reason = "this test module owns its export name")]
#[unsafe(no_mangle)]
pub extern "C" fn audit_buffers() -> u32 {
    let mut secret = Secret::with_capacity(8);
    let stored = secret.push(b"public").is_ok() && secret.as_bytes() == b"public";
    let overflow = secret.push(b"xab").is_err() && secret.as_bytes() == b"public";
    secret.truncate(3);
    let truncated = secret.as_bytes() == b"pub" && !secret.is_locked() && !secret.is_out_of_dumps();
    let work_area = WorkArea::new(4).is_some_and(|mut area| {
        area.as_mut_slice().copy_from_slice(b"test");
        area.as_slice() == b"test" && !area.is_locked()
    });
    let mut closed = ClosedSecret::with_capacity(4);
    let closure = closed.push(b"word").is_ok()
        && closed.read(|bytes| bytes == b"word")
        && !closed.is_closed()
        && !closed.is_locked();
    let strict = Secret::locked(4).is_err() && WorkArea::locked(4).is_err();

    [stored, overflow, truncated, work_area, closure, strict]
        .into_iter()
        .map(u32::from)
        .sum()
}

/// Counts successful checks of UTF-8 editing and input frames.
#[allow(unsafe_code, reason = "this test module owns its export name")]
#[unsafe(no_mangle)]
pub extern "C" fn audit_input() -> u32 {
    let mut line = SecretLine::with_capacity(4);
    let key = Keystroke::Char('é');
    let bytes = key.to_bytes();
    let codec = Keystroke::from_bytes(bytes.as_bytes()) == Some(key);
    let accepted = line.apply(key).is_ok() && line.as_str() == "é" && line.characters() == 1;
    let refused = line.apply(Keystroke::Char('🔍')).is_err() && line.as_str() == "é";
    let removed = line.apply(Keystroke::RemoveLast).is_ok() && line.as_str().is_empty();

    [codec, accepted, refused, removed]
        .into_iter()
        .map(u32::from)
        .sum()
}

/// Counts successful checks of deliberately unsupported facilities.
#[allow(unsafe_code, reason = "this test module owns its export name")]
#[unsafe(no_mangle)]
pub extern "C" fn audit_fallbacks() -> u32 {
    let options = Options::new();
    let unsupported = |result| matches!(result, Err(WorkerError::Start(error)) if error.kind() == ErrorKind::Unsupported);
    let ordinary = unsupported(Worker::start(options, &[]));
    let zero = unsupported(Worker::start_within(options, &[], Duration::ZERO));
    let maximum = unsupported(Worker::start_within(options, &[], Duration::MAX));
    let terminal = unsupported(Worker::start_on_terminal(options, &[]));
    let stack = matches!(
        run_on_protected_stack(32 * 1024, StackProperties::default(), || ()),
        Err(StackError::Unsupported)
    );
    let channels = open_channels()
        .err()
        .is_some_and(|error| error.kind() == ErrorKind::Unsupported);
    let cleared = with_cleared_stack(|| 42_u32) == 42;
    let isolation = Isolation::enter() == Isolation::default();

    [
        ordinary, zero, maximum, terminal, stack, channels, cleared, isolation,
    ]
    .into_iter()
    .map(u32::from)
    .sum()
}
