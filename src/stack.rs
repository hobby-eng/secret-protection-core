//! [`run_on_protected_stack`]: secret work on a thread whose stack lives in protected pages.
//! [`with_cleared_stack`], [`clear_stack`] and [`clear_stack_bytes`]: what secret work left on the
//! calling thread's own stack, overwritten after it, never past the stack's end where the system
//! names it.

use std::fmt;
use std::io;

/// What protects the pages of a stack.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StackProperties {
    /// Locked against swap.
    pub locked: bool,
    /// Left out of core dumps, on Windows out of the reports of Windows Error Reporting. Never on
    /// macOS and iOS, where no call does that for single pages: there only
    /// [`crate::Isolation::no_core_dumps`] keeps a stack out of a dump.
    pub out_of_dumps: bool,
    /// Not given to a child process: it gets zeros, or no pages.
    pub out_of_children: bool,
}

impl StackProperties {
    /// Whether every property that `required` names is there.
    #[cfg(any(unix, windows))]
    pub(crate) fn covers(self, required: Self) -> bool {
        (self.locked || !required.locked)
            && (self.out_of_dumps || !required.out_of_dumps)
            && (self.out_of_children || !required.out_of_children)
    }
}

/// Why work did not run on a protected stack. It did not start.
#[derive(Debug)]
pub enum StackError {
    /// WebAssembly gives a thread no stack of the program's choosing.
    Unsupported,
    /// The size asked for cannot be rounded up to whole pages. A size the system cannot reserve,
    /// such as one past `isize::MAX`, gives `System`: `OutOfMemory` on Unix, the system's own error
    /// on Windows.
    Size,
    /// The stack lacks a required property; these are the ones it has.
    NotProtected(StackProperties),
    /// The system gave no pages or no thread.
    System(io::Error),
}

impl fmt::Display for StackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => f.write_str("this system offers no protected stack"),
            Self::Size => f.write_str("the stack size asked for is too large"),
            Self::NotProtected(has) => write!(f, "the stack is not protected as required: {has:?}"),
            Self::System(error) => write!(f, "no protected stack: {error}"),
        }
    }
}

impl std::error::Error for StackError {}

/// What [`run_on_protected_stack`] returns: the work's result, and what protected its stack.
#[derive(Debug)]
pub struct StackRun<R> {
    /// What the work returned.
    pub value: R,
    /// What protected the stack while the work ran.
    pub properties: StackProperties,
}

/// Runs `work` on a new thread only when its stack, of `stack_bytes` at least, has every property
/// in `required`. On Unix the stack is pages of the crate's own, wiped after the thread exits. On
/// Windows, which makes every stack itself, the thread commits, locks and keeps its own out of
/// error reports before the work, and overwrites it after, but for the margin a clearing leaves
/// above its end. With unwinding enabled, a panic propagates to the caller. A panic-abort build
/// exits immediately. Avoid `fork` anywhere in the process while this stack is active. Registers
/// and heap copies have separate lifetimes.
pub fn run_on_protected_stack<R: Send>(
    stack_bytes: usize,
    required: StackProperties,
    work: impl FnOnce() -> R + Send,
) -> Result<StackRun<R>, StackError> {
    crate::os::run_on_stack(stack_bytes, required, work)
        .map(|(value, properties)| StackRun { value, properties })
}

/// How much of the stack below the caller's frame [`clear_stack`] and [`with_cleared_stack`]
/// overwrite: a margin over what a secret computation writes there, which nothing measures.
pub const CLEARED_STACK_BYTES: usize = 128 * 1024;

/// The least margin a clearing leaves free between the stack's end that the system names and the
/// deepest frame it enters, less that frame's own bytes, and the one the short forms keep: room
/// for the guard page and what the system itself writes there, such as a signal's frame, which
/// state such as AMX or SME makes larger. A larger margin passed to a clearing is kept; a smaller
/// one is raised to this. The last array a clearing writes lies a step above the margin, as the
/// frame that stops is entered a step lower: 20 KiB above the end for steps of 4 KiB.
pub const STACK_END_MARGIN_BYTES: usize = 16 << 10;

/// The least stack that [`with_cleared_stack_steps`] keeps free between its own frame and the
/// work's, and the one [`with_cleared_stack`] keeps: more than the frames of the clearing take
/// before the cleared bytes start, in an instrumented build too, so that the clearing reaches the
/// top of the work's frames. A smaller one does not build.
pub const CLEARING_CUSHION_BYTES: usize = 2 << 10;

/// The size of the steps a clearing writes its zeros in, a frame each: [`Step1K`] to
/// [`Step16K`]. The margin above the stack's end stays free whatever the step, as the last array
/// lies a step above it; a smaller step stops closer to the end and takes more frames, a larger
/// one fewer. [`Step4K`], one page of most systems, is what the short forms take.
pub trait Step: step::Sealed {
    /// The bytes of a step.
    const BYTES: usize;
}

/// The arrays a step's frames hold, which only this crate can name: a size known when the crate
/// is built, as an array on the stack needs.
mod step {
    use std::mem::MaybeUninit;

    pub trait Sealed {
        type Full: AsMut<[MaybeUninit<u8>]>;
        type Half: AsMut<[MaybeUninit<u8>]>;
        fn full() -> Self::Full;
        fn half() -> Self::Half;
    }
}

/// Defines the steps, each a type with its arrays.
macro_rules! steps {
    ($($name:ident: $bytes:literal, $what:literal;)*) => {$(
        #[doc = concat!("Steps of ", $what, ".")]
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct $name;

        impl Step for $name {
            const BYTES: usize = $bytes;
        }

        impl step::Sealed for $name {
            type Full = [std::mem::MaybeUninit<u8>; $bytes];
            type Half = [std::mem::MaybeUninit<u8>; $bytes / 2];
            #[inline(always)]
            fn full() -> Self::Full {
                [const { std::mem::MaybeUninit::uninit() }; $bytes]
            }
            #[inline(always)]
            fn half() -> Self::Half {
                [const { std::mem::MaybeUninit::uninit() }; $bytes / 2]
            }
        }
    )*};
}

steps! {
    Step1K: 1024, "1 KiB";
    Step2K: 2048, "2 KiB";
    Step4K: 4096, "4 KiB";
    Step8K: 8192, "8 KiB";
    Step16K: 16384, "16 KiB";
}

/// Runs `work` in a frame of its own, then overwrites [`CLEARED_STACK_BYTES`] of the calling
/// thread's stack below the caller's frame, where `work` and what it called kept their locals,
/// also when `work` panics, as the panic is caught and resumed after the clearing, and zeroes the
/// registers a call may change, but AArch64's x18. Best effort: what `work` captures and returns,
/// heap copies and other threads' stacks stay as they are. It stays above the stack's end, as
/// [`clear_stack_bytes`] does; more in docs/API.md.
/// [`with_cleared_stack_steps`] with [`Step4K`], [`CLEARING_CUSHION_BYTES`] and
/// [`STACK_END_MARGIN_BYTES`].
#[inline(never)]
pub fn with_cleared_stack<T>(work: impl FnOnce() -> T) -> T {
    with_cleared_stack_steps::<Step4K, CLEARING_CUSHION_BYTES, T>(
        CLEARED_STACK_BYTES,
        STACK_END_MARGIN_BYTES,
        work,
    )
}

/// [`with_cleared_stack`] with `bytes` overwritten, `margin` above the stack's end, for this
/// crate's own shallow work.
#[cfg(any(unix, windows))]
#[inline(always)]
pub(crate) fn with_cleared<T>(bytes: usize, margin: usize, work: impl FnOnce() -> T) -> T {
    with_cleared_stack_steps::<Step4K, CLEARING_CUSHION_BYTES, T>(bytes, margin, work)
}

/// As [`with_cleared_stack`], with every size the program's: `work` runs `CUSHION` bytes below
/// this frame, at least [`CLEARING_CUSHION_BYTES`] or the build fails, and then
/// [`clear_stack_steps`] overwrites `bytes` and the cushion's excess over the least, so that a
/// larger cushion clears as much of the work, in steps of `S`, with `margin` above the stack's
/// end. A panic is caught, and raised again once the stack is cleared: the MSVC toolchain runs
/// the drops of an unwinding panic below the frames that panicked, where a clearing would miss
/// them.
///
/// ```compile_fail
/// // A cushion under the least does not build.
/// secret_protection_core::with_cleared_stack_steps::<secret_protection_core::Step4K, 1024, _>(
///     4096, 16384, || (),
/// );
/// ```
#[inline(never)]
pub fn with_cleared_stack_steps<S: Step, const CUSHION: usize, T>(
    bytes: usize,
    margin: usize,
    work: impl FnOnce() -> T,
) -> T {
    const {
        assert!(
            CUSHION >= CLEARING_CUSHION_BYTES,
            "the cushion is under CLEARING_CUSHION_BYTES"
        );
    };
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        below_cushion::<CUSHION, T>(work)
    }));
    clear_stack_steps::<S>(
        bytes.saturating_add(CUSHION - CLEARING_CUSHION_BYTES),
        margin,
    );
    done.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// Runs `work` below `CUSHION` bytes of this frame, never written: a clearing that starts in this
/// frame's caller overwrites all the work's frames, its locals among them.
#[inline(never)]
pub(crate) fn below_cushion<const CUSHION: usize, T>(work: impl FnOnce() -> T) -> T {
    let cushion = [const { std::mem::MaybeUninit::<u8>::uninit() }; CUSHION];
    std::hint::black_box(&cushion);
    run(work)
}

#[inline(never)]
fn run<T>(work: impl FnOnce() -> T) -> T {
    work()
}

/// Overwrites [`CLEARED_STACK_BYTES`] of the calling thread's stack below the caller's frame: on
/// each thread of a pool after secret work it ran, such as the lanes of a password hash.
/// [`clear_stack_steps`] with [`Step4K`] and [`STACK_END_MARGIN_BYTES`].
#[inline(always)]
pub fn clear_stack() {
    clear_stack_steps::<Step4K>(CLEARED_STACK_BYTES, STACK_END_MARGIN_BYTES);
}

/// [`clear_stack_steps`] of `bytes` with [`Step4K`] and [`STACK_END_MARGIN_BYTES`]: at least
/// `bytes`, in steps of 4 KiB, the last of them 20 KiB above the stack's end.
#[inline(always)]
pub fn clear_stack_bytes(bytes: usize) -> usize {
    clear_stack_steps::<Step4K>(bytes, STACK_END_MARGIN_BYTES)
}

/// Overwrites at least `bytes` of the calling thread's stack below the caller's frame, in whole
/// steps of `S` (`bytes` rounded up to them), and returns the depth it covered, steps times their
/// size. Where the system names the stack's end (Linux, Android, Apple's systems, Windows,
/// WebAssembly) it leaves `margin` free above it, at least [`STACK_END_MARGIN_BYTES`], below its
/// deepest frame, the last array a step higher, and clears nothing where that lookup fails;
/// elsewhere a depth past the stack ends the program at its guard page. On the first thread of
/// Linux and Android it also stops below the lowest page the stack has reached, whatever the
/// margin. A program passes the depth its secret work reaches. The zeros go into frames of the
/// clearing's own, each below the one before, in two passes, the second half a step lower. The
/// depth returned counts the zeros' arrays; the stack the clearing takes runs past it by the half
/// step and each frame's own bytes, about 3 KiB for 128 KiB in steps of 4 KiB in an optimized
/// x86-64 build and more without optimization, and a frame that stops at the floor is entered
/// before it looks.
#[inline(always)]
pub fn clear_stack_steps<S: Step>(bytes: usize, margin: usize) -> usize {
    // What the work left in a register a call may change, a call that saves it would put back
    // on the stack: before the passes, whose calls could save it under them, and after.
    crate::os::clear_registers();
    // Each pass is called from the caller's own frame, after the one before has returned: the
    // first pass's frames, the one that plans it included, lie dead under the second's arrays,
    // and what the second leaves unwritten the first has zeroed already.
    let cleared = first_pass::<S>(bytes, margin);
    if cleared > 0 {
        half_a_step_lower::<S>(cleared / S::BYTES);
    }
    crate::os::clear_registers();
    cleared
}

/// The first pass, which finds the floor, keeps it for the second, and returns the depth it
/// covered.
#[inline(never)]
fn first_pass<S: Step>(bytes: usize, margin: usize) -> usize {
    // Written whole, so that this frame keeps none of what lay where it is.
    let here = [0_u64; 4];
    let here = std::hint::black_box(&raw const here) as usize;
    let floor = floor_below(here, S::BYTES, margin);
    let steps = bytes.div_ceil(S::BYTES);
    // Where the first step's array cannot lie above the floor, no frame is entered, as it could
    // write nothing; one that is entered stays a step and its own bytes above the margin.
    if steps == 0 || here.saturating_sub(floor) < S::BYTES {
        return 0;
    }
    FLOOR.set(floor);
    clear_steps::<S>(steps) * S::BYTES
}

/// The lowest address a clearing below `here` in steps of `step` lets an array start at, 0 where
/// nothing bounds it. The frame that stops at the floor is entered a step lower before it looks,
/// so the floor lies a step above the margin, which stays free for every step.
pub(crate) fn floor_below(here: usize, step: usize, margin: usize) -> usize {
    let margin = margin.max(STACK_END_MARGIN_BYTES);
    crate::os::stack_end(here, step).map_or(0, |at| {
        at.end
            .saturating_add(margin)
            .saturating_add(step)
            .max(at.reached)
    })
}

/// The second pass of a clearing, the frames of [`clear_steps`] half a step lower than the first
/// pass's, under the floor the first one kept: a compiled frame leaves a few bytes it never
/// writes, such as the 8 that Apple's AArch64 stack probe only reads, the padding of 32-bit x86
/// and the space Windows keeps below a call for its arguments, and each such byte of one pass lies
/// in an array of the other.
#[inline(never)]
fn half_a_step_lower<S: Step>(steps: usize) {
    use zeroize::Zeroize;
    let mut half = S::half();
    if ((&raw const half) as usize) < FLOOR.get() {
        return;
    }
    half.as_mut().zeroize();
    #[cfg(not(target_arch = "wasm32"))]
    std::hint::black_box(&half);
    clear_steps::<S>(steps);
    #[cfg(not(target_arch = "wasm32"))]
    std::hint::black_box(&half);
    #[cfg(target_arch = "wasm32")]
    half.as_mut().zeroize();
}

/// The lowest address a step of this thread's clearing may start at, 0 where nothing bounds it.
/// Each frame reads it here rather than taking it as an argument, so that a frame keeps no more
/// across its call than its 4 KiB and the registers it saves: a slot of its own that it never
/// wrote keeps what lay there until the second pass writes over it, which the tests below check.
/// AddressSanitizer's redzones around the array are such bytes, which no write of the program
/// reaches.
#[cfg_attr(
    target_os = "android",
    allow(
        clippy::missing_const_for_thread_local,
        reason = "the initializer is const; clippy reports Android's thread_local! expansion \
                  in one installation and not in another, so no expectation can hold"
    )
)]
mod floor {
    thread_local! {
        pub(super) static FLOOR: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
}
use floor::FLOOR;

/// Overwrites up to `steps` frames of a step of `S`, each below the one before, and returns how
/// many it overwrote. A frame whose bytes would start below the floor writes nothing and goes no
/// deeper: each frame looks where its own bytes lie, as a frame takes more than its bytes, more in
/// a build without optimization or under AddressSanitizer, and a count made in advance would pass
/// it.
#[inline(never)]
fn clear_steps<S: Step>(steps: usize) -> usize {
    use zeroize::Zeroize;
    if steps == 0 {
        return 0;
    }
    let mut step = S::full();
    if ((&raw const step) as usize) < FLOOR.get() {
        return 0;
    }
    // Zeros written once in place into bytes never set before (a slice, as zeroize writes a whole
    // `MaybeUninit` value through a zeroed copy); `black_box` keeps the array, and so the writes,
    // where the frames were. On WebAssembly `black_box` stores the array's address in the frame, a
    // word each frame would leave behind, so there the frame writes its zeros again instead.
    step.as_mut().zeroize();
    #[cfg(not(target_arch = "wasm32"))]
    std::hint::black_box(&step);
    let deeper = clear_steps::<S>(steps - 1);
    // Used after the next step, this frame stays under it: no tail call reuses its bytes.
    #[cfg(not(target_arch = "wasm32"))]
    std::hint::black_box(&step);
    #[cfg(target_arch = "wasm32")]
    step.as_mut().zeroize();
    deeper + 1
}

#[cfg(test)]
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[allow(
    unsafe_code,
    reason = "mach_vm_read_overwrite and ReadProcessMemory are foreign functions"
)]
mod clearing {
    use super::*;
    use std::hint::black_box;

    /// After the clearing the stack below the caller holds none of the work. Work left uncleared
    /// shows that the reading finds what is there; it has a mark of its own, as the clearing
    /// starts below the frames of `with_cleared_stack` and not where that work was. A clearing
    /// first makes the pages read exist: Windows commits a page of a stack when it is first used.
    #[test]
    fn a_cleared_stack_holds_none_of_the_work() {
        /// "SPC_STK!" and "SPC_SEE!", which nothing else on the stack holds.
        const MARK: u64 = 0x5350_435f_5354_4b21;
        const SEEN: u64 = 0x5350_435f_5345_4521;
        clear_stack();
        assert_eq!(work(SEEN), returned(SEEN));
        assert!(stack_holds(!SEEN));
        assert_eq!(with_cleared_stack(|| work(MARK)), returned(MARK));
        assert!(!stack_holds(!MARK));
    }

    /// Fills a frame with `mark` and returns its complement, so that only that frame holds it.
    #[inline(never)]
    fn work(mark: u64) -> u64 {
        let mut words = [black_box(inside(mark)); 1024];
        black_box(&mut words);
        WORDS.with(|words_at| words_at.set(words.as_ptr().addr()));
        !words[17]
    }

    /// The word a work writes for `mark`: never made by the frame that checks the stack, which
    /// holds `mark` itself, and whose registers the calls of a check save below it.
    fn inside(mark: u64) -> u64 {
        mark.rotate_left(29) ^ 0x6b5f_3c1d_9e2a_7f40
    }

    /// What a work returns for `mark`, its word's complement, made on another thread, so that
    /// the checking frame never holds the word.
    fn returned(mark: u64) -> u64 {
        std::thread::spawn(move || !inside(mark)).join().unwrap()
    }

    thread_local! {
        /// Where the last `work` of this thread put its words, for a failed check's report.
        static WORDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// On Windows a protected stack is the thread's own, which Windows gives back when the thread
    /// ends: the work's bytes are gone from it when the work ends, before the thread does.
    #[cfg(windows)]
    #[test]
    fn a_held_stack_holds_none_of_the_work_after_it() {
        /// "SPC_HLD!" and "SPC_SEE!".
        const MARK: u64 = 0x5350_435f_484c_4421;
        const SEEN: u64 = 0x5350_435f_5345_4521;
        std::thread::Builder::new()
            .stack_size(512 << 10)
            .spawn(|| {
                // Commits the pages that the checks read.
                clear_stack();
                assert_eq!(work(SEEN), returned(SEEN));
                assert!(stack_holds(!SEEN));
                let none = StackProperties::default();
                let (value, _) = crate::os::on_held_stack(256 << 10, none, || work(MARK)).unwrap();
                assert_eq!(value, returned(MARK));
                assert!(!stack_holds(!MARK));
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// The locals of a closure that an optimized build runs in place are cleared on a held stack
    /// too, when it returns and when it panics.
    #[cfg(windows)]
    #[test]
    fn a_held_stack_clears_the_locals_of_the_closure_itself() {
        /// "SPC_HCL!" and "SPC_HPN!".
        const MARK: u64 = 0x5350_435f_4843_4c21;
        const PANIC: u64 = 0x5350_435f_4850_4e21;
        std::thread::Builder::new()
            .stack_size(512 << 10)
            .spawn(|| {
                clear_stack();
                let none = StackProperties::default();
                let (value, _) = crate::os::on_held_stack(256 << 10, none, || {
                    let mut words = [black_box(inside(MARK)); 1024];
                    black_box(&mut words);
                    !words[5]
                })
                .unwrap();
                assert_eq!(value, returned(MARK));
                assert!(!stack_holds(!MARK));
                let caught = std::panic::catch_unwind(|| {
                    crate::os::on_held_stack(256 << 10, none, || {
                        let mut words = [black_box(inside(PANIC)); 1024];
                        black_box(&mut words);
                        std::panic::panic_any(!words[3]);
                    })
                });
                assert_eq!(
                    caught.unwrap_err().downcast_ref::<u64>(),
                    Some(&returned(PANIC))
                );
                assert!(!stack_holds(!PANIC));
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// A depth past the thread's stack is cut short above its end, not taken past it; a depth
    /// within it is taken whole, in its steps.
    #[test]
    fn a_clearing_deeper_than_the_stack_stops_above_its_end() {
        let cleared = std::thread::Builder::new()
            .stack_size(256 << 10)
            .spawn(|| clear_stack_bytes(usize::MAX))
            .unwrap()
            .join()
            .unwrap();
        assert!(cleared > 0 && cleared < 256 << 10, "{cleared}");
        assert_eq!(clear_stack_bytes(8 << 10), 8 << 10);
        assert_eq!(clear_stack_bytes(0), 0);
    }

    /// A depth is rounded up to whole steps of the size asked for, so that all of it is covered.
    #[test]
    fn a_depth_is_rounded_up_to_whole_steps() {
        assert_eq!(clear_stack_bytes(Step4K::BYTES - 1), Step4K::BYTES);
        assert_eq!(clear_stack_bytes(10 << 10), 12 << 10);
        assert_eq!(clear_stack_steps::<Step1K>(1, 0), 1 << 10);
        assert_eq!(clear_stack_steps::<Step16K>(1, 0), 16 << 10);
        assert_eq!(clear_stack_steps::<Step8K>(17 << 10, 0), 24 << 10);
    }

    /// Steps of every size clear what the work left, through both forms.
    #[test]
    fn steps_of_every_size_clear_the_work() {
        const MARK: u64 = 0x5350_435f_5354_5021; // "SPC_STP!"
        clear_stack();
        fn cleared<S: Step>(mark: u64) {
            let caller = 0_u8;
            let caller = black_box(&raw const caller) as usize;
            let result = with_cleared_stack_steps::<S, CLEARING_CUSHION_BYTES, u64>(
                CLEARED_STACK_BYTES,
                STACK_END_MARGIN_BYTES,
                || work(mark),
            );
            assert_eq!(result, returned(mark));
            let left = held_at(!mark);
            assert!(left.is_empty(), "{}", left_over::<S>(&left, caller));
            assert_eq!(work(mark), returned(mark));
            assert!(stack_holds(!mark), "{} bytes", S::BYTES);
            clear_stack_steps::<S>(CLEARED_STACK_BYTES, STACK_END_MARGIN_BYTES);
            let left = held_at(!mark);
            assert!(left.is_empty(), "{}", left_over::<S>(&left, caller));
        }
        cleared::<Step1K>(MARK ^ 1);
        cleared::<Step2K>(MARK ^ 2);
        cleared::<Step4K>(MARK ^ 4);
        cleared::<Step8K>(MARK ^ 8);
        cleared::<Step16K>(MARK ^ 16);
    }

    /// A margin under the least is raised to it, and a larger one keeps the clearing further from
    /// the stack's end: on Linux the room it leaves untouched is the margin, less a frame's own
    /// bytes. The depth it returns counts steps, while each frame takes more than its step, more
    /// under a sanitizer, so the depth falls by most of the difference, not all of it.
    #[test]
    fn a_margin_is_at_least_the_least_and_a_larger_one_stops_higher() {
        let on_a_small_stack = |margin: usize| {
            std::thread::Builder::new()
                .stack_size(256 << 10)
                .spawn(move || {
                    let cleared = clear_stack_steps::<Step4K>(usize::MAX, margin);
                    #[cfg(target_os = "linux")]
                    {
                        let (room, page) = untouched_above_the_end();
                        let kept = margin.max(STACK_END_MARGIN_BYTES);
                        assert!(room + page > kept - (2 << 10), "{margin}: {room}");
                    }
                    cleared
                })
                .unwrap()
                .join()
                .unwrap()
        };
        // The same floor for the same frame; across threads the depth may differ by a step, as
        // a new thread's stack need not start at the same place in its page.
        let here = 0_u8;
        let here = black_box(&raw const here) as usize;
        let floor = |margin| floor_below(here, Step4K::BYTES, margin);
        assert_eq!(floor(0), floor(STACK_END_MARGIN_BYTES));
        let least = on_a_small_stack(STACK_END_MARGIN_BYTES);
        let raised = on_a_small_stack(0);
        assert!(raised.abs_diff(least) <= Step4K::BYTES, "{raised} {least}");
        let wider = on_a_small_stack(STACK_END_MARGIN_BYTES + (64 << 10));
        assert!(
            wider < least && wider + (32 << 10) <= least,
            "{wider} {least}"
        );
    }

    /// A caller close to the stack's end, under the floor or within two steps of it, enters a
    /// frame only where its step fits above the floor: one entered from under the floor would
    /// reach a step and more below the caller, past the end and its guard, and end this test
    /// program. Where two steps and a frame fit, the clearing writes.
    #[test]
    fn a_caller_near_the_floor_enters_a_frame_only_where_a_step_fits() {
        std::thread::Builder::new()
            .stack_size(256 << 10)
            .spawn(|| {
                let two_steps = STACK_END_MARGIN_BYTES + 2 * Step16K::BYTES;
                let mut height = 6 << 10;
                while height < two_steps + (8 << 10) {
                    let cleared = near_the_end(height, &|| {
                        clear_stack_steps::<Step16K>(usize::MAX, STACK_END_MARGIN_BYTES)
                    });
                    if height + (1 << 10) < two_steps {
                        assert_eq!(cleared, 0, "{height}");
                    }
                    if height > two_steps + (3 << 10) {
                        assert!(cleared > 0, "{height}");
                    }
                    height += 256;
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// Calls `clearing` from a frame about `height` bytes above the calling thread's stack end,
    /// as the clearing reads it, and returns what it cleared.
    #[inline(never)]
    fn near_the_end(height: usize, clearing: &dyn Fn() -> usize) -> usize {
        let pad = [0_u8; 256];
        let here = black_box(&raw const pad) as usize;
        let end = crate::os::stack_end(here, Step16K::BYTES).unwrap().end;
        let cleared = if here - end > height + 512 {
            near_the_end(height, clearing)
        } else {
            clearing()
        };
        black_box(&pad);
        cleared
    }

    /// A cushion larger than the least runs the work that much deeper, and a depth smaller than
    /// the cushion still clears it: the cushion's excess is added to the depth.
    #[test]
    fn a_larger_cushion_runs_the_work_deeper_and_clears_it_too() {
        const MARK: u64 = 0x5350_435f_4355_5321; // "SPC_CUS!"
        const CUSHION: usize = 56 << 10;
        clear_stack();
        let caller = 0_u8;
        let caller = black_box(&raw const caller) as usize;
        let (result, depth) = with_cleared_stack_steps::<Step4K, CUSHION, _>(
            16 << 10,
            STACK_END_MARGIN_BYTES,
            || {
                let here = 0_u8;
                let depth = caller - black_box(&raw const here) as usize;
                (work(MARK), depth)
            },
        );
        assert!(depth >= CUSHION, "{depth}");
        assert_eq!(result, returned(MARK));
        assert!(!stack_holds(!MARK));
    }

    /// A clearing as deep as the stack goes leaves the least margin free below its deepest frame
    /// at every offset of its frames from the floor, for every step: the margin walks a step and
    /// 4 KiB more in 16 bytes, which moves the floor over every place a frame can stop at. A frame
    /// past the stack's end would end this test program at the guard page; on Linux the lowest
    /// page the clearings touched shows the room they left, less a frame's own bytes.
    #[test]
    fn a_clearing_at_every_offset_from_the_floor_keeps_the_margin_free() {
        fn walk<S: Step>() {
            std::thread::Builder::new()
                .stack_size(256 << 10)
                .spawn(|| {
                    let mut margin = STACK_END_MARGIN_BYTES;
                    while margin < STACK_END_MARGIN_BYTES + S::BYTES + (4 << 10) {
                        let cleared = clear_stack_steps::<S>(usize::MAX, margin);
                        assert!(cleared > 0, "{} bytes, margin {margin}", S::BYTES);
                        margin += 16;
                    }
                    #[cfg(target_os = "linux")]
                    {
                        let (room, page) = untouched_above_the_end();
                        assert!(
                            room + page > STACK_END_MARGIN_BYTES - (2 << 10),
                            "{} bytes: {room} untouched",
                            S::BYTES
                        );
                    }
                })
                .unwrap()
                .join()
                .unwrap();
        }
        walk::<Step1K>();
        walk::<Step2K>();
        walk::<Step4K>();
        walk::<Step8K>();
        walk::<Step16K>();
    }

    /// How many bytes above the calling thread's stack end, as the clearing reads it, nothing has
    /// touched, in whole pages that mincore does not find resident, and the page's size.
    #[cfg(target_os = "linux")]
    fn untouched_above_the_end() -> (usize, usize) {
        let here = 0_u8;
        let here = black_box(&raw const here) as usize;
        let end = crate::os::stack_end(here, Step4K::BYTES).unwrap().end;
        // SAFETY: sysconf reads a setting of the system.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
        let start = end.next_multiple_of(page);
        let pages = (here - start) / page;
        let mut resident = vec![0_u8; pages];
        // SAFETY: mincore looks the pages from `start` up and writes a byte for each into
        // `resident`, which holds one for each; it touches none of the pages.
        let answer = unsafe {
            libc::mincore(
                std::ptr::without_provenance_mut(start),
                pages * page,
                resident.as_mut_ptr(),
            )
        };
        assert_eq!(answer, 0, "{}", io::Error::last_os_error());
        let untouched = resident.iter().position(|&state| state & 1 != 0);
        (start - end + untouched.unwrap_or(pages) * page, page)
    }

    /// On a large stack, where each frame's surplus over its 4 KiB adds up past the margin, the
    /// clearing still stops above the end: each frame looks where it lies. Most of the stack is
    /// cleared, less where AddressSanitizer makes the frames larger.
    #[test]
    fn a_clearing_of_a_large_stack_stops_above_its_end_too() {
        let cleared = std::thread::Builder::new()
            .stack_size(16 << 20)
            .spawn(|| clear_stack_bytes(usize::MAX))
            .unwrap()
            .join()
            .unwrap();
        assert!(cleared > 12 << 20 && cleared < 16 << 20, "{cleared}");
    }

    /// A clearing of 16 KiB covers that depth and stops well short of 40 KiB: work within the
    /// depth leaves nothing, and work about 40 KiB down stays. The half step and each frame's own
    /// bytes take it a little past 16 KiB, which this test does not measure.
    #[test]
    fn a_clearing_covers_its_depth_and_little_more() {
        const NEAR: u64 = 0x5350_435f_4e45_4121; // "SPC_NEA!"
        const FAR: u64 = 0x5350_435f_4641_5221; // "SPC_FAR!"
        clear_stack();
        assert_eq!(below(10, FAR), returned(FAR));
        assert_eq!(work(NEAR), returned(NEAR));
        assert_eq!(clear_stack_bytes(16 << 10), 16 << 10);
        assert!(!stack_holds(!NEAR));
        assert!(stack_holds(!FAR));
    }

    /// Runs `work(mark)` `levels` frames of 4 KiB below this one.
    #[inline(never)]
    fn below(levels: usize, mark: u64) -> u64 {
        if levels == 0 {
            return work(mark);
        }
        let frame = [black_box(0_u8); Step4K::BYTES];
        black_box(&frame);
        let done = below(levels - 1, mark);
        black_box(&frame);
        done
    }

    /// `clear_stack` alone, as a thread of a pool calls it after the work it ran, clears what that
    /// work left below the caller's frame.
    #[test]
    fn clear_stack_alone_clears_what_the_work_left() {
        const MARK: u64 = 0x5350_435f_504f_4f21; // "SPC_POO!"
        assert_eq!(work(MARK), returned(MARK));
        clear_stack();
        assert!(!stack_holds(!MARK));
    }

    /// Locals of the closure itself, which an optimized build keeps in the frame that runs it,
    /// are cleared too.
    #[test]
    fn locals_of_the_closure_itself_are_cleared_too() {
        const MARK: u64 = 0x5350_435f_434c_4f21; // "SPC_CLO!"
        let result = with_cleared_stack(|| {
            let mut words = [black_box(inside(MARK)); 1024];
            black_box(&mut words);
            !words[5]
        });
        assert_eq!(result, returned(MARK));
        assert!(!stack_holds(!MARK));
    }

    /// Work that panics leaves the stack cleared all the same, once the panic is caught.
    #[test]
    fn a_panic_unwinding_out_of_the_work_clears_the_stack_too() {
        const MARK: u64 = 0x5350_435f_504e_4321; // "SPC_PNC!"
        #[inline(never)]
        fn failing() -> u64 {
            let mut words = [black_box(inside(MARK)); 1024];
            black_box(&mut words);
            std::panic::panic_any(!words[3]);
        }
        let caught = std::panic::catch_unwind(|| with_cleared_stack(failing));
        assert_eq!(
            caught.unwrap_err().downcast_ref::<u64>(),
            Some(&returned(MARK))
        );
        assert!(!stack_holds(!MARK));
    }

    /// Whether the cleared window below this frame holds the word whose complement is given:
    /// what is cleared, less a margin for the frames of the clearing itself, as an instrumented
    /// build makes every frame larger. The word itself is made only after the reading, so that
    /// neither an argument saved on the stack nor a register saved by a callee puts it in the
    /// window. It is read through the system, since Rust may not read memory no value was
    /// written to.
    #[inline(never)]
    fn stack_holds(complement: u64) -> bool {
        !held_at(complement).is_empty()
    }

    /// The addresses of the copies of the word whose complement is `complement` in the window
    /// below this check's frame. The word is made on another thread and kept on the heap, so that
    /// no frame of the check holds a copy of it in the window.
    #[inline(never)]
    fn held_at(complement: u64) -> Vec<usize> {
        let word = std::thread::spawn(move || Box::new(inside(!complement).to_ne_bytes()))
            .join()
            .unwrap();
        let frame = 0u64;
        let end = black_box(&raw const frame) as usize;
        let mut below = vec![0u8; CLEARED_STACK_BYTES - (16 << 10)];
        let start = end - below.len();
        read_own(start, &mut below);
        // At every byte: 32-bit x86 aligns a `u64` to 4 bytes only, so the frames' words need not
        // start where 8-byte steps from the window's start would look.
        let found = below.windows(word.len()).enumerate();
        found
            .filter(|(_, bytes)| *bytes == &word[..])
            .map(|(at, _)| start + at)
            .collect()
    }

    /// Where a clearing in steps of `S` left the copies at `held`, for a failed check: how far
    /// each lies below `caller`, a local of the frame that called the clearing, where the last
    /// work's words began, and where the stack's end and the floor lie.
    #[inline(never)]
    fn left_over<S: Step>(held: &[usize], caller: usize) -> String {
        let below: Vec<isize> = held
            .iter()
            .take(16)
            .map(|at| caller.wrapping_sub(*at).cast_signed())
            .collect();
        let words = caller
            .wrapping_sub(WORDS.with(std::cell::Cell::get))
            .cast_signed();
        format!(
            "{} bytes: {} copies left, {below:?} bytes below the caller's local; the work's words \
             began {words} bytes below it; stack end {:?}, floor {} bytes below",
            S::BYTES,
            held.len(),
            crate::os::stack_end(caller, S::BYTES),
            caller.saturating_sub(floor_below(caller, S::BYTES, STACK_END_MARGIN_BYTES)),
        )
    }

    /// Reads `into.len()` bytes of this process's memory from `start`, through the system.
    #[cfg(target_os = "linux")]
    fn read_own(start: usize, into: &mut [u8]) {
        use std::os::unix::fs::FileExt;
        let memory = std::fs::File::open("/proc/self/mem").unwrap();
        memory.read_exact_at(into, start as u64).unwrap();
    }

    #[cfg(target_os = "macos")]
    fn read_own(start: usize, into: &mut [u8]) {
        // The task port of the process, which libc declares only as deprecated.
        unsafe extern "C" {
            static mach_task_self_: libc::mach_port_t;
            fn mach_vm_read_overwrite(
                task: libc::mach_port_t,
                address: u64,
                size: u64,
                data: u64,
                read: *mut u64,
            ) -> libc::kern_return_t;
        }
        let mut read = 0;
        // SAFETY: the call writes at most `into.len()` bytes, into `into`, and the count into
        // `read`; the task port is the process's own, which the C library set up.
        let status = unsafe {
            mach_vm_read_overwrite(
                mach_task_self_,
                start as u64,
                into.len() as u64,
                into.as_mut_ptr() as u64,
                &raw mut read,
            )
        };
        assert_eq!((status, read), (0, into.len() as u64));
    }

    #[cfg(windows)]
    fn read_own(start: usize, into: &mut [u8]) {
        use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let mut read = 0;
        // SAFETY: the call writes at most `into.len()` bytes, into `into`, and the count into
        // `read`; the handle is the constant that names the process itself.
        let done = unsafe {
            ReadProcessMemory(
                GetCurrentProcess(),
                start as *const _,
                into.as_mut_ptr().cast(),
                into.len(),
                &raw mut read,
            )
        };
        assert!(
            done != 0 && read == into.len(),
            "{}",
            io::Error::last_os_error()
        );
    }
}

/// The protected stack, which only Linux reads back here.
#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use super::*;

    /// A refused protected stack says which refusal it was.
    #[test]
    fn a_refused_stack_says_why() {
        let texts = [
            StackError::Unsupported.to_string(),
            StackError::Size.to_string(),
            StackError::NotProtected(StackProperties::default()).to_string(),
            StackError::System(io::Error::from_raw_os_error(11)).to_string(),
        ];
        let unique: std::collections::BTreeSet<&String> = texts.iter().collect();
        assert_eq!(unique.len(), texts.len(), "{texts:?}");
    }

    /// The VmFlags of the mapping that holds `address`, and the permissions of the bytes just
    /// below and just above that mapping. Read as bytes, as a mapped file's path need not be UTF-8.
    fn around(address: usize) -> (String, String, String) {
        let smaps =
            String::from_utf8_lossy(&std::fs::read("/proc/self/smaps").unwrap()).into_owned();
        let mut ranges = Vec::new();
        for line in smaps.lines() {
            if let Some(flags) = line.strip_prefix("VmFlags:") {
                if let Some(last) = ranges.last_mut() {
                    let (_, _, _, own): &mut (usize, usize, String, String) = last;
                    *own = flags.trim().to_owned();
                }
            } else if let Some((range, rest)) = line.split_once(' ')
                && let Some((start, end)) = range.split_once('-')
                && let (Ok(start), Ok(end)) = (
                    usize::from_str_radix(start, 16),
                    usize::from_str_radix(end, 16),
                )
            {
                ranges.push((start, end, rest[..4].to_owned(), String::new()));
            }
        }
        let permissions = |at: usize| {
            ranges
                .iter()
                .find(|(start, end, _, _)| (*start..*end).contains(&at))
                .map(|(_, _, permissions, _)| permissions.clone())
                .unwrap_or_default()
        };
        let (start, end, _, flags) = ranges
            .iter()
            .find(|(start, end, _, _)| (*start..*end).contains(&address))
            .unwrap();
        (flags.clone(), permissions(start - 1), permissions(*end))
    }

    #[test]
    fn work_runs_on_a_protected_stack_and_panics_come_back() {
        let none = StackProperties::default();
        let run = run_on_protected_stack(256 << 10, none, || {
            let secret = [0x5a_u8; 64];
            around(std::hint::black_box(&secret).as_ptr() as usize)
        })
        .unwrap();
        let (flags, below, above) = run.value;
        assert!(run.properties.out_of_dumps && run.properties.out_of_children);
        assert!(flags.contains("dd") && flags.contains("wf"), "{flags}");
        assert_eq!(flags.contains("lo"), run.properties.locked, "{flags}");
        assert!(below.starts_with("---") && above.starts_with("---"));
        let panicked = std::panic::catch_unwind(|| {
            let _ = run_on_protected_stack(64 << 10, none, || panic!("work that fails"));
        });
        assert!(panicked.is_err());
    }

    /// A size that cannot be rounded up to whole pages is refused, and the work does not run.
    #[test]
    fn a_size_beyond_every_stack_is_refused() {
        let mut ran = false;
        let refused = run_on_protected_stack(usize::MAX, StackProperties::default(), || ran = true);
        assert!(matches!(refused, Err(StackError::Size)));
        assert!(!ran);
        let all = StackProperties {
            locked: true,
            out_of_dumps: true,
            out_of_children: true,
        };
        assert!(all.covers(StackProperties::default()) && all.covers(all));
        assert!(!StackProperties::default().covers(all));
    }
}
