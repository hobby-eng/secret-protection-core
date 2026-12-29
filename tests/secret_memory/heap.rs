//! A heap that gives nothing: a call that promises an error where memory is missing comes back all
//! the same, for whatever it asks the heap. Each is made in a child process, as the first of that
//! process, which alone reads what the system tells once.
//!
//! What it refuses is what goes through Rust's allocator, and on Android all that this program asks
//! `malloc` for. On Windows with the GNU tools the standard library takes a thread-local value past
//! that allocator, and on Apple's systems the loader does: a `thread_local!` in the library would go
//! unseen there, and is seen on Android.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::ErrorKind;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[cfg(feature = "nfkd")]
use secret_protection_core::Nfkd;
use secret_protection_core::{
    ClosedSecret, Guarantee, Secret, SecretError, SecretText, SecretVec, StackError,
    StackProperties, StrictError, WorkArea, run_on_protected_stack, spawn_on_protected_stack,
    strict, strict_active, with_cleared_stack, with_cleared_stack_once,
};

/// The variable that starts this program again to make one call: which, the allocation refused, and
/// `on` where every later one is refused too, `once` where not.
const CALL: &str = "SECRET_PROTECTION_CORE_TEST_HEAP_CALL";
/// How a child ends whose call made fewer allocations than that: a code no abort ends with.
const NOT_REACHED: i32 = 42;
/// What the variable asks instead: a second secret after a first one made on a full heap, or on one
/// with room; and how a child ends whose second secret lies outside secret memory.
#[cfg(target_os = "linux")]
const FULL_AT_FIRST: &str = "full at first";
#[cfg(target_os = "linux")]
const ROOM_AT_FIRST: &str = "room at first";
#[cfg(target_os = "linux")]
const ORDINARY_MEMORY: i32 = 43;

/// What the variable asks instead: protected work in a process that has no key left for a word of a
/// thread, where the library keeps its words under keys; and how a child ends in which some ran.
#[cfg(any(
    target_os = "android",
    target_vendor = "apple",
    all(windows, target_env = "gnu")
))]
const NO_KEY: &str = "no key";
#[cfg(any(
    target_os = "android",
    target_vendor = "apple",
    all(windows, target_env = "gnu")
))]
const RAN: i32 = 44;

/// The system's heap, which refuses the allocation that this number counts down to; at 0, none.
struct Heap;
static REFUSED: AtomicUsize = AtomicUsize::new(0);
/// Whether it refuses every one after that too, as a heap that stays full does.
static FROM_THEN_ON: AtomicBool = AtomicBool::new(false);
/// Whether it refused one.
static MET: AtomicBool = AtomicBool::new(false);

#[global_allocator]
static HEAP: Heap = Heap;

/// Counts one allocation, and says whether it is to be refused.
fn refused_now() -> bool {
    let on = FROM_THEN_ON.load(Ordering::Relaxed);
    let count = |left: usize| {
        if on && left == 1 {
            Some(1)
        } else {
            left.checked_sub(1)
        }
    };
    let refused = REFUSED.try_update(Ordering::Relaxed, Ordering::Relaxed, count) == Ok(1);
    if refused {
        MET.store(true, Ordering::Relaxed);
    }
    refused
}

/// Android's own heap, which the standard library asks past the allocator of a program for each
/// thread-local value: `malloc` as this program calls it, counted here and passed on.
#[cfg(target_os = "android")]
mod system {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicPtr, Ordering};

    type Malloc = unsafe extern "C" fn(usize) -> *mut c_void;

    #[unsafe(no_mangle)]
    unsafe extern "C" fn malloc(bytes: usize) -> *mut c_void {
        static NEXT: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
        if super::refused_now() {
            return std::ptr::null_mut();
        }
        let mut next = NEXT.load(Ordering::Relaxed);
        if next.is_null() {
            // SAFETY: looks a C string up in the libraries after this program.
            next = unsafe { libc::dlsym(libc::RTLD_NEXT, c"malloc".as_ptr()) };
            if next.is_null() {
                // A panic would ask for memory.
                std::process::abort();
            }
            NEXT.store(next, Ordering::Relaxed);
        }
        // SAFETY: the C library's function of that name, which has this type.
        unsafe { std::mem::transmute::<*mut c_void, Malloc>(next)(bytes) }
    }
}

// SAFETY: the system's allocator, whose answers it passes on, but for a null, which any allocation
// may answer.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // On Android its `malloc` counts.
        if !cfg!(target_os = "android") && refused_now() {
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

/// Whether a protected stack was refused for another reason than memory.
fn other_stack_reason(error: &StackError) -> bool {
    !matches!(error, StackError::System(error) if error.kind() == ErrorKind::OutOfMemory)
}

/// The same for strict work.
fn other_strict_reason<T>(answer: Result<T, StrictError>) -> bool {
    match answer {
        Ok(_) => false,
        Err(StrictError::Stack(error)) => other_stack_reason(&error),
        Err(_) => true,
    }
}

/// Room for the work of these calls, in a build without optimization too.
const STACK: usize = 256 << 10;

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
    ("Secret::read_exact_from", || {
        Secret::read_exact_from(&b"public"[..], 6, &[])
            .is_err_and(|error| error.kind() != ErrorKind::OutOfMemory)
    }),
    // The marks of this text come out of order, which takes a second buffer.
    #[cfg(feature = "nfkd")]
    ("Nfkd::write", || {
        other_reason(Nfkd::of("e\u{301}\u{323}").write())
    }),
    // It gives no reason.
    ("WorkArea::new", || {
        drop(WorkArea::new(64));
        false
    }),
    ("WorkArea::locked", || {
        WorkArea::locked(64)
            .is_err_and(|error| !matches!(error, SecretError::NoMemory | SecretError::NotLocked))
    }),
    ("with_cleared_stack", || with_cleared_stack(|| false)),
    ("with_cleared_stack_once", || {
        with_cleared_stack_once(|| with_cleared_stack_once(strict_active))
    }),
    ("run_on_protected_stack", || {
        run_on_protected_stack(STACK, StackProperties::default(), || ())
            .is_err_and(|error| other_stack_reason(&error))
    }),
    ("spawn_on_protected_stack", || {
        // Work that captures nothing would take no room of its own.
        let seven = std::hint::black_box(7);
        match spawn_on_protected_stack(STACK, StackProperties::default(), move |_| seven) {
            Ok(thread) => !matches!(thread.join(), Ok(7)),
            Err(error) => other_stack_reason(&error),
        }
    }),
    // The buffer of the work and the clearing in it are the first of their thread.
    ("strict", || {
        other_strict_reason(strict(&[], STACK, || {
            with_cleared_stack(|| ());
            assert!(with_cleared_stack_once(strict_active));
            assert!(!other_reason(Secret::try_with_capacity(64)));
        }))
    }),
    // The inner work asks more than the outer one, so that it takes a stack of its own.
    ("strict in strict", || {
        other_strict_reason(strict(&[], STACK, || {
            let inner = strict(&[Guarantee::OutOfChildren], STACK, || ());
            assert!(!other_strict_reason(inner));
        }))
    }),
];

/// Makes the call that the variable asks of this process, if it does, and tells how to end.
pub(super) fn call_asked() -> Option<i32> {
    let asked = std::env::var(CALL).ok()?;
    #[cfg(target_os = "linux")]
    if [FULL_AT_FIRST, ROOM_AT_FIRST].contains(&asked.as_str()) {
        FROM_THEN_ON.store(true, Ordering::Relaxed);
        REFUSED.store(usize::from(asked == FULL_AT_FIRST), Ordering::Relaxed);
        drop(Secret::try_with_capacity(64));
        REFUSED.store(0, Ordering::Relaxed);
        let second = Secret::zeroed(64);
        let secret_memory = super::linux::in_secret_memory(second.as_bytes().as_ptr().addr());
        return Some(if secret_memory { 0 } else { ORDINARY_MEMORY });
    }
    #[cfg(any(
        target_os = "android",
        target_vendor = "apple",
        all(windows, target_env = "gnu")
    ))]
    if asked == NO_KEY {
        return Some(if works_without_a_key() { RAN } else { 0 });
    }
    let mut asked = asked.split(' ');
    let (_, call) = CALLS[asked.next().unwrap().parse::<usize>().unwrap()];
    let refused = asked.next().unwrap().parse().unwrap();
    let on = asked.next() == Some("on");
    // The heap does refuse: a request that may be refused says so.
    REFUSED.store(1, Ordering::Relaxed);
    let mut block = Vec::<u8>::new();
    assert!(std::hint::black_box(&mut block).try_reserve(64).is_err());
    MET.store(false, Ordering::Relaxed);
    FROM_THEN_ON.store(on, Ordering::Relaxed);
    REFUSED.store(refused, Ordering::Relaxed);
    let other = call();
    REFUSED.store(0, Ordering::Relaxed);
    assert!(!other, "an error of another reason");
    let met = MET.load(Ordering::Relaxed);
    Some(if met { 0 } else { NOT_REACHED })
}

/// A process whose heap was full at its first secret has its later ones in the same kind of memory
/// as any other: whether it may have secret memory is found out once, at the first. Where the
/// kernel had none for one of the two processes, that shows nothing, and the check says so.
#[cfg(target_os = "linux")]
pub(super) fn a_full_heap_costs_no_later_secret_its_memory() {
    // Asked apart from the crate, which would else decide by itself whether this is checked, and
    // again below: other processes of this user may hold the room for a while.
    let room = crate::secret_pages::gives(1);
    let program = std::env::current_exe().unwrap();
    let lay_there = [FULL_AT_FIRST, ROOM_AT_FIRST].map(|first| {
        let ended = Command::new(&program).env(CALL, first).output().unwrap();
        let code = ended.status.code();
        assert!(
            matches!(code, Some(0 | ORDINARY_MEMORY)),
            "{first}: {ended:?}"
        );
        code == Some(0)
    });
    if lay_there != [true; 2] {
        assert!(
            !(room && crate::secret_pages::gives(1)),
            "the kernel gives secret memory; whether the second secret lay in it: {lay_there:?}"
        );
        crate::support::not_checked(
            "secret memory after a full heap: the kernel gives none, or not all the time",
        );
    }
}

/// Takes every key the system gives this process, and tells whether protected work that needs one
/// ran all the same, or was refused for another reason than room.
#[cfg(any(
    target_os = "android",
    target_vendor = "apple",
    all(windows, target_env = "gnu")
))]
#[allow(
    unsafe_code,
    reason = "the keys for thread-local values are foreign functions"
)]
fn works_without_a_key() -> bool {
    #[cfg(unix)]
    let another = || {
        let mut key = 0;
        // SAFETY: writes a new key without a destructor into `key`.
        unsafe { libc::pthread_key_create(&raw mut key, None) == 0 }
    };
    #[cfg(windows)]
    let another = || {
        use windows_sys::Win32::System::Threading::{TLS_OUT_OF_INDEXES, TlsAlloc};
        // SAFETY: takes nothing and returns a new index, or that it has none.
        unsafe { TlsAlloc() != TLS_OUT_OF_INDEXES }
    };
    while another() {}
    let ran = AtomicBool::new(false);
    let work = || ran.store(true, Ordering::Relaxed);
    let strict_told = matches!(
        strict(&[], STACK, work),
        Err(StrictError::Stack(StackError::System(error))) if error.kind() == ErrorKind::OutOfMemory
    );
    // On Unix the caller wipes such a stack whole, without a word of the thread's; on Windows the
    // thread itself clears it, which needs one.
    #[cfg(windows)]
    let strict_told = strict_told
        && matches!(
            run_on_protected_stack(STACK, StackProperties::default(), work),
            Err(StackError::System(error)) if error.kind() == ErrorKind::OutOfMemory
        );
    // Nor is there a word for a clearing: the calls that ask for one do their work all the same.
    let cleared = with_cleared_stack_once(|| {
        with_cleared_stack_once(|| secret_protection_core::clear_stack_bytes(4096))
    });
    ran.into_inner() || !strict_told || cleared != 0
}

/// Work whose protection needs a word of its thread's does not run where the system keeps none.
#[cfg(any(
    target_os = "android",
    target_vendor = "apple",
    all(windows, target_env = "gnu")
))]
pub(super) fn work_without_a_word_for_its_thread_is_refused() {
    let program = std::env::current_exe().unwrap();
    let ended = Command::new(&program).env(CALL, NO_KEY).output().unwrap();
    assert!(ended.status.success(), "{ended:?}");
}

/// Refuses each allocation of each call, one in each child, alone and with all after it, until a
/// call makes no more.
pub(super) fn every_call_comes_back() {
    let program = std::env::current_exe().unwrap();
    for (index, (name, _)) in CALLS.iter().enumerate() {
        for on in ["once", "on"] {
            for refused in 1.. {
                let asked = format!("{index} {refused} {on}");
                let ended = Command::new(&program).env(CALL, asked).output().unwrap();
                if ended.status.code() == Some(NOT_REACHED) {
                    break;
                }
                assert!(
                    ended.status.success(),
                    "{name}, allocation {refused} refused {on}: {ended:?}"
                );
            }
        }
    }
}
