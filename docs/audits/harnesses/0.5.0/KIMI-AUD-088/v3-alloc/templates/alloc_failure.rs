//! Allocation failure on every public path: CHECK-API-008 of the workspace's audit guide, version 3.
//!
//! Copy this file into the audit's harness crate (`docs/audits/harnesses/<version>/AUD-NNN/`) and make it a
//! test target with `harness = false` whose `main` returns [`run`] with the public operations to
//! check. Each operation runs once to count its allocations, then once for each of them in a child
//! process of this program, in which that allocation fails, and the child's end tells how the
//! operation ended. An operation whose contract promises an error must return for every failed
//! allocation: a panic or an abort there is a finding, unless its documentation says the process
//! ends, which the operation's entry then allows. Wiping on the error path is checked by the
//! operation itself, which calls [`violated`] when a secret it can observe was left behind.
//!
//! Unix only: an abort is told apart by its signal.
#![allow(unsafe_code, reason = "a global allocator implements an unsafe trait")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};

/// The allocation that fails, counted from 1 while armed; 0 while unarmed.
static FAIL_AT: AtomicU64 = AtomicU64::new(0);
/// The allocations made since the counter was armed.
static MADE: AtomicU64 = AtomicU64::new(0);
/// Armed to count without failing.
const COUNT_ONLY: u64 = u64::MAX;

/// The environment variable that makes this program a child: `<operation>:<allocation>`.
const CHILD: &str = "DEEP_CHECKS_FAIL_ALLOCATION";
/// The exit code of a child whose operation found a secret left behind.
const VIOLATED: i32 = 3;
/// The exit code of a Rust program whose main thread panicked.
const PANICKED: i32 = 101;
/// The signal `abort` raises.
const SIGABRT: i32 = 6;

/// The system allocator, which fails the armed allocation.
pub struct FailingAllocator;

// SAFETY: every method hands its arguments to the system allocator unchanged or, for the armed
// allocation, returns null, which `GlobalAlloc` allows for an allocation that failed.
unsafe impl GlobalAlloc for FailingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if fails_now() {
            return std::ptr::null_mut();
        }
        // SAFETY: the caller's layout, under `GlobalAlloc::alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if fails_now() {
            return std::ptr::null_mut();
        }
        // SAFETY: the caller's layout, under `GlobalAlloc::alloc_zeroed`'s contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if fails_now() {
            return std::ptr::null_mut();
        }
        // SAFETY: a block this allocator gave, with its layout, under `realloc`'s contract.
        unsafe { System.realloc(block, layout, new_size) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: a block this allocator gave, with its layout, under `dealloc`'s contract.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

fn fails_now() -> bool {
    let at = FAIL_AT.load(Ordering::Relaxed);
    at != 0 && MADE.fetch_add(1, Ordering::Relaxed) + 1 == at
}

/// How an operation ended when one of its allocations failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ending {
    /// It returned, with its result or its error.
    Returned,
    /// It panicked.
    Panicked,
    /// The process aborted, as `handle_alloc_error` does.
    Aborted,
    /// Its own check found a secret left behind.
    Violated,
    /// Another end, as the system reported it.
    Other(String),
}

/// A public operation to check, and the endings besides `Returned` that its contract allows.
pub struct Operation {
    pub name: &'static str,
    pub run: fn(),
    pub allowed: &'static [Ending],
}

/// In a child, runs its operation and ends the process; in the parent, prints how each operation
/// ended for each of its allocations and fails when an ending is not allowed.
pub fn run(operations: &[Operation]) -> ExitCode {
    let mut refused = 0_usize;
    for (operation, endings) in operations.iter().zip(endings(operations)) {
        println!("{}: {} allocations", operation.name, endings.len());
        for (at, ending) in endings.iter().enumerate() {
            let allowed = *ending == Ending::Returned || operation.allowed.contains(ending);
            if !allowed {
                refused += 1;
            }
            let mark = if allowed { "" } else { "  <- not allowed" };
            println!("  allocation {} fails: {ending:?}{mark}", at + 1);
        }
    }
    if refused == 0 {
        ExitCode::SUCCESS
    } else {
        println!("{refused} endings are not allowed");
        ExitCode::FAILURE
    }
}

/// How each operation ended for each of its allocations; a child never returns from here.
pub fn endings(operations: &[Operation]) -> Vec<Vec<Ending>> {
    if let Ok(spec) = std::env::var(CHILD) {
        child(operations, &spec);
    }
    operations
        .iter()
        .enumerate()
        .map(|(index, operation)| {
            (1..=count(operation.run))
                .map(|at| in_child(index, at))
                .collect()
        })
        .collect()
}

/// Ends a child whose operation found a secret left behind on its error path.
pub fn violated(what: &str) -> ! {
    eprintln!("left behind: {what}");
    std::process::exit(VIOLATED)
}

fn count(operation: fn()) -> u64 {
    MADE.store(0, Ordering::Relaxed);
    FAIL_AT.store(COUNT_ONLY, Ordering::Relaxed);
    operation();
    FAIL_AT.store(0, Ordering::Relaxed);
    MADE.load(Ordering::Relaxed)
}

fn child(operations: &[Operation], spec: &str) -> ! {
    let parsed = spec
        .split_once(':')
        .and_then(|(index, at)| Some((index.parse::<usize>().ok()?, at.parse::<u64>().ok()?)));
    let Some((operation, at)) = parsed.and_then(|(index, at)| Some((operations.get(index)?, at)))
    else {
        eprintln!("{CHILD}={spec} names no operation");
        std::process::exit(2)
    };
    MADE.store(0, Ordering::Relaxed);
    FAIL_AT.store(at, Ordering::Relaxed);
    (operation.run)();
    FAIL_AT.store(0, Ordering::Relaxed);
    std::process::exit(0)
}

fn in_child(index: usize, at: u64) -> Ending {
    let program = match std::env::current_exe() {
        Ok(program) => program,
        Err(error) => return Ending::Other(format!("cannot find this program: {error}")),
    };
    let status = match Command::new(program)
        .env(CHILD, format!("{index}:{at}"))
        .output()
    {
        Ok(output) => output.status,
        Err(error) => return Ending::Other(format!("cannot start a child: {error}")),
    };
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(0), _) => Ending::Returned,
        (Some(VIOLATED), _) => Ending::Violated,
        (Some(PANICKED), _) => Ending::Panicked,
        (_, Some(SIGABRT)) => Ending::Aborted,
        _ => Ending::Other(status.to_string()),
    }
}
