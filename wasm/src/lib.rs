//! The crate's checks on `wasm32-unknown-unknown`, which has no test runner of its own: each
//! export runs a group of checks and returns how many passed, and `run.mjs` compares the counts.
#![allow(
    unsafe_code,
    reason = "each check is an export with a name of its own, and `fallbacks` calls the crate's two \
              unsafe functions, `close_inherited` and `exclude_from_capture`"
)]

use std::{io::ErrorKind, time::Duration};

use secret_protection_core::{
    CaptureExclusion, ClosedSecret, InheritedError, Isolation, Keep, Keystroke, Options,
    STACK_END_MARGIN_BYTES, Secret, SecretLine, SecretVec, StackError, StackProperties, Step1K,
    Step2K, Step4K, Step8K, Step16K, SwapError, WorkArea, Worker, WorkerError, clear_stack_bytes,
    clear_stack_steps, close_inherited, equal_bytes, exclude_from_capture, open_channels,
    run_on_protected_stack, unencrypted_swap, unlocked_counts, with_cleared_stack,
};

/// The heap buffers: storing, refusing an overflow, truncating, work areas, closed secrets, the
/// strict constructors, which refuse where nothing can be locked, typed values, a work area's
/// start at a page, and the count of each buffer written, as nothing is locked. Nine checks.
#[unsafe(no_mangle)]
pub extern "C" fn buffers() -> u32 {
    let before = unlocked_counts();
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
    let mut values = SecretVec::with_capacity(2);
    let typed = values.push(17_u16).is_ok()
        && values.push(23).is_ok()
        && values.push(31).is_err()
        && *values == [17, 23]
        && !values.is_locked()
        && SecretVec::<u16>::locked(2).is_err();
    let aligned = [1, 100, 70_000].into_iter().all(|bytes| {
        WorkArea::new(bytes).is_some_and(|area| area.as_slice().as_ptr().addr() % 4096 == 0)
    });
    let after = unlocked_counts();
    let counted = after.buffers == before.buffers + 3
        && after.work_areas == before.work_areas + 1
        && after.stacks == before.stacks;
    count(&[
        stored, overflow, truncated, work_area, closure, strict, typed, aligned, counted,
    ])
}

/// UTF-8 editing and the keystroke frames. Four checks.
#[unsafe(no_mangle)]
pub extern "C" fn input() -> u32 {
    let mut line = SecretLine::with_capacity(4);
    let key = Keystroke::Char('é');
    let codec = Keystroke::from_bytes(key.to_bytes().as_bytes()) == Some(key);
    let accepted = line.apply(key).is_ok() && line.as_str() == "é" && line.characters() == 1;
    let refused = line.apply(Keystroke::Char('🔍')).is_err() && line.as_str() == "é";
    let removed = line.apply(Keystroke::RemoveLast).is_ok() && line.as_str().is_empty();
    count(&[codec, accepted, refused, removed])
}

/// What needs processes, stacks, channels or windows answers `Unsupported` without trapping: every
/// worker start, timed ones with a zero and the longest deadline too, protected stacks, channels,
/// the closing of inherited descriptors, the swap check and a window's exclusion from captures.
/// Isolation reports nothing, for a program with a window too, a cleared stack still runs its
/// closure, and the comparison of secret bytes tells equal from unequal. Thirteen checks.
#[unsafe(no_mangle)]
pub extern "C" fn fallbacks() -> u32 {
    let options = Options::new();
    let ordinary = unsupported(Worker::start(options, &[]));
    let zero = unsupported(Worker::start_within(options, &[], Duration::ZERO));
    let longest = unsupported(Worker::start_within(options, &[], Duration::MAX));
    let terminal = unsupported(Worker::start_on_terminal(options, &[]));
    let stack = matches!(
        run_on_protected_stack(32 * 1024, StackProperties::default(), || ()),
        Err(StackError::Unsupported)
    );
    let channels = open_channels().is_err_and(|error| error.kind() == ErrorKind::Unsupported);
    // SAFETY: WebAssembly closes nothing.
    let inherited = unsafe { close_inherited(Keep::Nothing) } == Err(InheritedError::Unsupported);
    let swap = unencrypted_swap() == Err(SwapError::Unsupported);
    let cleared = with_cleared_stack(|| 42_u32) == 42;
    let isolation = Isolation::enter() == Isolation::default();
    let for_window = Isolation::enter_for_window() == Isolation::default();
    let mut nothing = 0_u8;
    // SAFETY: WebAssembly has no such setting and reads nothing at the pointer.
    let capture = unsafe { exclude_from_capture(std::ptr::NonNull::from(&mut nothing).cast()) }
        == CaptureExclusion::Unsupported;
    let compared = equal_bytes(b"code", b"code") && !equal_bytes(b"code", b"cod3");
    count(&[
        ordinary, zero, longest, terminal, stack, channels, inherited, swap, cleared, isolation,
        for_window, capture, compared,
    ])
}

/// The clearing of the stack, which the linker's end of the stack bounds: a depth within the stack
/// is cleared whole, rounded up to whole steps, one past it is cut short above its end, without a
/// trap. Three checks.
#[unsafe(no_mangle)]
pub extern "C" fn stack() -> u32 {
    let within = clear_stack_bytes(8 << 10) == 8 << 10;
    let rounded = clear_stack_bytes(10 << 10) == 12 << 10;
    let past = clear_stack_bytes(usize::MAX);
    count(&[within, rounded, past > 0 && past < usize::MAX])
}

/// An address in the caller's frame, about the stack pointer: `run.mjs` paints the stack below it.
#[unsafe(no_mangle)]
pub extern "C" fn stack_here() -> u32 {
    let here = 0_u8;
    std::hint::black_box(&raw const here) as u32
}

/// The least margin a clearing keeps above the stack's start.
#[unsafe(no_mangle)]
pub extern "C" fn least_margin() -> u32 {
    STACK_END_MARGIN_BYTES as u32
}

/// Clears as deep as the stack goes in steps of `kib` KiB with the least margin, from `levels`
/// frames of 16 bytes below this one: `run.mjs` walks the depth, so that the clearing's frames
/// stop at every offset from the floor.
#[unsafe(no_mangle)]
pub extern "C" fn clear_below(kib: u32, levels: u32) -> u32 {
    if levels == 0 {
        return clear_in_steps(kib, u32::MAX, least_margin());
    }
    // With the pointer `black_box` stores this makes a frame of 16 bytes, which `run.mjs` checks.
    let pad = [0_u8; 8];
    std::hint::black_box(&pad);
    let cleared = clear_below(kib, levels - 1);
    std::hint::black_box(&pad);
    cleared
}

/// Clears `bytes` in steps of `kib` KiB, 1 to 16, with `margin` above the stack's start, and
/// returns the depth covered; 0 for another size. `run.mjs` looks at what the clearing leaves.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn clear_in_steps(kib: u32, bytes: u32, margin: u32) -> u32 {
    let (bytes, margin) = (bytes as usize, margin as usize);
    let cleared = match kib {
        1 => clear_stack_steps::<Step1K>(bytes, margin),
        2 => clear_stack_steps::<Step2K>(bytes, margin),
        4 => clear_stack_steps::<Step4K>(bytes, margin),
        8 => clear_stack_steps::<Step8K>(bytes, margin),
        16 => clear_stack_steps::<Step16K>(bytes, margin),
        _ => 0,
    };
    cleared as u32
}

/// The same frames without clearing, to check that the host can see their contents.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn uncleared_work(mark: u32) -> u32 {
    deep(mark, 10)
}

/// Work that fills frames some 40 KiB deep with `mark`, run by `with_cleared_stack`; `run.mjs`
/// looks for the mark and for anything else left below.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn cleared_work(mark: u32) -> u32 {
    with_cleared_stack(|| deep(mark, 10))
}

/// Work whose result, 256 bytes of `mark`, comes back through `with_cleared_stack` into this frame,
/// the one place where `run.mjs` may find it.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn cleared_result(mark: u32) -> u32 {
    let given = with_cleared_stack(|| std::hint::black_box([mark; 64]));
    std::hint::black_box(&given);
    given[7] & 1
}

/// Work that captures 256 bytes of `mark` by value, which this frame holds, the one place where
/// `run.mjs` may find them.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn cleared_capture(mark: u32) -> u32 {
    let mut captured = [mark; 64];
    std::hint::black_box(&mut captured);
    with_cleared_stack(move || std::hint::black_box(&captured)[7] & 1)
}

#[inline(never)]
fn deep(mark: u32, level: u32) -> u32 {
    let mut room = [mark; 1024];
    std::hint::black_box(&mut room);
    let below = if level > 0 { deep(mark, level - 1) } else { 0 };
    std::hint::black_box(&room);
    below.wrapping_add(room[7] & 1)
}

fn unsupported(started: Result<Worker, WorkerError>) -> bool {
    match started {
        Err(WorkerError::Start(error)) => error.kind() == ErrorKind::Unsupported,
        _ => false,
    }
}

fn count(checks: &[bool]) -> u32 {
    checks.iter().map(|&passed| u32::from(passed)).sum()
}
