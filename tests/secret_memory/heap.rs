//! A heap that gives nothing: a call that promises an error where memory is missing comes back all
//! the same, for whatever it asks the heap. Each is made in a child process, as the first of that
//! process, which alone reads what the system tells once.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::ErrorKind;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use secret_protection_core::{
    ClosedSecret, Secret, SecretError, SecretText, SecretVec, WorkArea, with_cleared_stack,
};

/// The variable that starts this program again to make one call: which, and the allocation refused.
const CALL: &str = "SECRET_PROTECTION_CORE_TEST_HEAP_CALL";
/// How a child ends whose call made fewer allocations than that: a code no abort ends with.
const NOT_REACHED: i32 = 42;

/// The system's heap, which refuses the allocation that this number counts down to; at 0, none.
struct Heap;
static REFUSED: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static HEAP: Heap = Heap;

// SAFETY: the system's allocator, whose answers it passes on, but for a null, which any allocation
// may answer.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let count = |left: usize| left.checked_sub(1);
        if REFUSED.try_update(Ordering::Relaxed, Ordering::Relaxed, count) == Ok(1) {
            return std::ptr::null_mut();
        }
        // SAFETY: as the caller promises.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: a block of `alloc`, which is the system's.
        unsafe { System.dealloc(block, layout) }
    }
}

/// What a call answered: whether it is an error, and one that names another reason than memory.
fn other_reason<T>(answer: Result<T, SecretError>) -> bool {
    answer.is_err_and(|error| error != SecretError::NoMemory)
}

/// A call by its name, and whether it answered an error of another reason than memory.
type Call = (&'static str, fn() -> bool);

/// The calls. That of a cleared stack promises no error, yet it is part of others that do.
const CALLS: &[Call] = &[
    ("Secret::try_with_capacity", || {
        other_reason(Secret::try_with_capacity(64))
    }),
    ("Secret::try_zeroed", || {
        other_reason(Secret::try_zeroed(64))
    }),
    ("SecretText::try_with_capacity", || {
        other_reason(SecretText::try_with_capacity(64))
    }),
    ("SecretVec::try_with_capacity", || {
        other_reason(SecretVec::<u64>::try_with_capacity(8))
    }),
    ("ClosedSecret::try_with_capacity", || {
        other_reason(ClosedSecret::try_with_capacity(64))
    }),
    ("ClosedSecret::try_preferring_lock", || {
        other_reason(ClosedSecret::try_preferring_lock(64))
    }),
    ("Secret::read_from", || {
        Secret::read_from(&b"public"[..], 64, &[])
            .is_err_and(|error| error.kind() != ErrorKind::OutOfMemory)
    }),
    ("WorkArea::locked", || {
        WorkArea::locked(64)
            .is_err_and(|error| !matches!(error, SecretError::NoMemory | SecretError::NotLocked))
    }),
    ("with_cleared_stack", || with_cleared_stack(|| false)),
    // On Windows the standard library starts the thread, which asks the heap as any Rust does.
    #[cfg(unix)]
    ("run_on_protected_stack", || {
        let required = secret_protection_core::StackProperties::default();
        secret_protection_core::run_on_protected_stack(64 << 10, required, || ()).is_err()
    }),
];

/// Makes the call that the variable asks of this process, if it does, and tells how to end.
pub(super) fn call_asked() -> Option<i32> {
    let asked = std::env::var(CALL).ok()?;
    let (call, refused) = asked.split_once(' ').unwrap();
    let (_, call) = CALLS[call.parse::<usize>().unwrap()];
    // The heap does refuse: a request that may be refused says so.
    REFUSED.store(1, Ordering::Relaxed);
    let mut block = Vec::<u8>::new();
    assert!(std::hint::black_box(&mut block).try_reserve(64).is_err());
    REFUSED.store(refused.parse().unwrap(), Ordering::Relaxed);
    let other = call();
    let reached = REFUSED.swap(0, Ordering::Relaxed) == 0;
    assert!(!other, "an error of another reason");
    Some(if reached { 0 } else { NOT_REACHED })
}

/// Refuses each allocation of each call, one in each child, until a call makes no more.
pub(super) fn every_call_comes_back() {
    let program = std::env::current_exe().unwrap();
    for (index, (name, _)) in CALLS.iter().enumerate() {
        let mut refused = 1;
        loop {
            let asked = format!("{index} {refused}");
            let ended = Command::new(&program).env(CALL, asked).output().unwrap();
            if ended.status.code() == Some(NOT_REACHED) {
                break;
            }
            assert!(
                ended.status.success(),
                "{name}, allocation {refused} refused: {ended:?}"
            );
            refused += 1;
        }
    }
}
