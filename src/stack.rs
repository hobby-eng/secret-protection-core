//! [`run_on_protected_stack`]: secret work on a thread whose stack lives in protected pages, and
//! [`spawn_on_protected_stack`], which does not wait for it.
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
/// in `required`; it asks the system for the others all the same, and [`StackRun::properties`]
/// tells which it gave. On Unix the stack is pages of the crate's own, wiped after the thread
/// exits. On Windows, which makes every stack itself, the thread commits, locks and keeps its own
/// out of error reports before the work, and overwrites it after, but for the margin a clearing
/// leaves above its end. Ask for room enough: on Unix an overflow of the stack ends the process by
/// SIGSEGV, on macOS and iOS by SIGBUS, for which no hook and no handler puts the terminal back.
/// With unwinding enabled, a panic propagates to the caller. A panic-abort build exits immediately.
/// Avoid `fork` on every thread of the process while this stack is in use, also that of
/// [`std::process::Command`], always on Android and elsewhere on Unix with `pre_exec`, which
/// `detach_from_terminal` sets: the child is not given the stack and can end by a memory fault
/// before it runs anything. Registers and heap copies have separate lifetimes.
pub fn run_on_protected_stack<R: Send>(
    stack_bytes: usize,
    required: StackProperties,
    work: impl FnOnce() -> R + Send,
) -> Result<StackRun<R>, StackError> {
    run_on_protected_stack_with(stack_bytes, required, |_| work())
}

/// As [`run_on_protected_stack`], with `work` told what protects its stack before it starts: the
/// best the system gives, never less than `least`.
pub fn run_on_protected_stack_with<R: Send>(
    stack_bytes: usize,
    least: StackProperties,
    work: impl FnOnce(StackProperties) -> R + Send,
) -> Result<StackRun<R>, StackError> {
    crate::os::run_on_stack(stack_bytes, least, work)
        .map(|(value, properties)| StackRun { value, properties })
}

/// As [`run_on_protected_stack_with`], without waiting: the thread goes on beside the caller, and
/// the handle ends it, waiting for the work, where it is joined or dropped. The work and what it
/// captures pass through the heap: hand it a secret in a buffer such as a [`crate::Secret`].
pub fn spawn_on_protected_stack<R: Send + 'static>(
    stack_bytes: usize,
    least: StackProperties,
    work: impl FnOnce(StackProperties) -> R + Send + 'static,
) -> Result<ProtectedThread<R>, StackError> {
    crate::os::spawn_on_stack(stack_bytes, least, work).map(ProtectedThread)
}

/// A thread that [`spawn_on_protected_stack`] started. Joined or dropped, it waits until the work
/// has ended and its stack is wiped: a stack is never given back with what the work left on it.
/// Work that never ends keeps a drop waiting: tell it to end first. On its own thread, as where the
/// handle was sent into its own work, it would wait for itself: the process aborts there, or never
/// goes on.
#[must_use = "dropped, it waits for the work to end"]
pub struct ProtectedThread<R>(crate::os::StackThread<R>);

impl<R> ProtectedThread<R> {
    /// What protects the thread's stack.
    pub fn properties(&self) -> StackProperties {
        self.0.properties()
    }

    /// Whether the work has ended, so that a join waits for the thread's own end alone.
    pub fn is_finished(&self) -> bool {
        self.0.is_finished()
    }

    /// Waits for the work, then gives what it returned, or the panic it ended with, once the
    /// stack is wiped, as [`run_on_protected_stack`] wipes it.
    pub fn join(self) -> std::thread::Result<R> {
        self.0.join()
    }
}

impl<R> fmt::Debug for ProtectedThread<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtectedThread")
            .field("properties", &self.properties())
            .field("finished", &self.is_finished())
            .finish()
    }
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

/// Runs `work` in a frame of its own, then overwrites up to [`CLEARED_STACK_BYTES`] of the calling
/// thread's stack below the caller's frame, where `work` and what it called kept their locals; the
/// stack's end can cut that short. An unwinding panic resumes after the clearing. An abort skips
/// it. On x86, x86-64 and AArch64 it also zeroes the registers a call may change, but AArch64's
/// x18, APX's r16 to r31 and AMX's tiles. What `work` captures and returns leaves no second
/// copy in this call's frames in an optimized build; without optimization the compiler copies a
/// value captured by move between them, and those copies stay, as does what the caller's own frames
/// hold, so capture secrets by reference. Best effort: heap copies and other threads' stacks stay
/// as they are. It stays above the stack's end, as [`clear_stack_bytes`] does; more in docs/API.md.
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
/// [`clear_stack_steps`] requests `bytes` plus the excess cushion, in steps of `S`. The
/// available stack and `margin` can limit the actual depth. With unwinding enabled, the
/// call catches a panic and resumes it after the clearing attempt. An abort skips it.
/// MSVC runs destructors below the frames that panicked, so clearing during unwinding
/// would miss those frames.
///
/// ```compile_fail
/// // A cushion under the least does not build.
/// secret_protection_core::with_cleared_stack_steps::<secret_protection_core::Step4K, 1024, _>(
///     4096, 16384, || (),
/// );
/// ```
#[inline(never)]
#[expect(
    unsafe_code,
    reason = "taking a value out of its slot is this function's promise that it was filled"
)]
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
    // The work is taken from its slot and writes its result into one itself, both below the
    // cushion: moved into the catch and returned through it, what it captures and its result would
    // leave copies in this frame, which the clearing starts below.
    let mut held = crate::os::Slot::new();
    held.fill(work);
    let mut slot = crate::os::Slot::new();
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        below_cushion::<CUSHION, ()>(|| {
            // SAFETY: filled above, and taken once, as this runs once.
            slot.fill(unsafe { held.take() }());
        });
    }));
    clear_stack_steps::<S>(
        bytes.saturating_add(CUSHION - CLEARING_CUSHION_BYTES),
        margin,
    );
    if let Err(panic) = done {
        std::panic::resume_unwind(panic);
    }
    // SAFETY: the work returned, so the slot was filled, and it is taken once.
    unsafe { slot.take() }
}

crate::os::thread_word! {
    /// 1 on a thread while a [`with_cleared_stack_once`] on it runs work that it clears up after.
    static ONCE;
}

/// As [`with_cleared_stack`], for a call made of others that clear the stack themselves: of such
/// calls one inside another on a thread, the outermost alone clears it, once, at its end. In strict
/// work ([`crate::strict`]) none does, as the whole stack is wiped after it, on Windows down to the
/// margin a clearing leaves above its end. A library puts it around each of its calls on secrets,
/// and a program around many small ones. Until the end what the calls left stays on the stack, and
/// what lies deeper than [`CLEARED_STACK_BYTES`] then stays after it. The other calls that clear
/// the stack do so inside it too. Where the system cannot keep the mark that tells a call it is
/// inside another, each call asks for a clearing of its own. The same shortage can stop a thread's
/// first clearing, which then clears nothing; a thread that has cleared its stack before can go on
/// doing so. The mark takes no heap memory whose lack could end the process, but in a library that
/// a program for Linux loads while it runs.
#[inline(always)]
pub fn with_cleared_stack_once<T>(work: impl FnOnce() -> T) -> T {
    /// Takes the mark back, also where the work panics.
    struct Inside;
    impl Drop for Inside {
        fn drop(&mut self) {
            // Where the mark could not be set there is none to take back.
            let _kept = ONCE.set(0);
        }
    }
    if ONCE.get() != 0 || crate::strict_active() {
        return work();
    }
    with_cleared_stack(|| {
        let _inside = Inside;
        // Where the system cannot keep the mark, each call inside asks for its own clearing.
        let _kept = ONCE.set(1);
        work()
    })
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

/// Overwrites up to [`CLEARED_STACK_BYTES`] of the calling thread's stack below the caller's frame
/// with zeros, as [`clear_stack_steps`] does with [`Step4K`] and [`STACK_END_MARGIN_BYTES`].
/// In a pool, call it on each thread that handled secrets.
#[inline(always)]
pub fn clear_stack() {
    clear_stack_steps::<Step4K>(CLEARED_STACK_BYTES, STACK_END_MARGIN_BYTES);
}

/// Overwrites `bytes` of the calling thread's stack with zeros, rounded up to steps of 4 KiB, as
/// [`clear_stack_steps`] does with [`STACK_END_MARGIN_BYTES`], and returns the depth it covered,
/// possibly zero.
#[inline(always)]
pub fn clear_stack_bytes(bytes: usize) -> usize {
    clear_stack_steps::<Step4K>(bytes, STACK_END_MARGIN_BYTES)
}

/// Overwrites `bytes` of the calling thread's stack below the caller's frame with zeros, rounded
/// up to whole steps of `S`, and returns the depth it covered. The stack's end can cut that short,
/// down to zero. Where the system names the stack's end (Linux, Android, Apple's systems, Windows,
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
    // Without a floor the frames would run past the stack's end.
    if !FLOOR.set(floor) {
        return 0;
    }
    clear_steps::<S>(steps) * S::BYTES
}

/// Whether the system can keep the floor of a clearing on this thread: without it none runs. Once it
/// could, it can again ([`crate::os::ThreadWord`]).
#[cfg(windows)]
pub(crate) fn floor_can_be_kept() -> bool {
    FLOOR.set(0)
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

crate::os::thread_word! {
    /// The lowest address a step of this thread's clearing may start at, 0 where nothing bounds it.
    /// Each frame reads it here rather than taking it as an argument, so that a frame keeps no more
    /// across its call than its 4 KiB and the registers it saves: a slot of its own that it never
    /// wrote keeps what lay there until the second pass writes over it, which the tests below check.
    /// AddressSanitizer's redzones around the array are such bytes, which no write of the program
    /// reaches.
    static FLOOR;
}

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
    reason = "mach_vm_read_overwrite, ReadProcessMemory, mmap, munmap, close, signal, raise and \
              the pthread calls that make a thread on a stack given to it are foreign functions"
)]
mod clearing {
    use super::*;
    use crate::panics::panic_of;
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

    /// What a work returns lies where the caller puts it, above what the check reads, and in no
    /// frame of the clearing: 4 KiB, so that a copy there reaches below the check's own frames.
    #[test]
    fn a_result_stays_in_no_frame_of_the_clearing() {
        /// "SPC_RES!" and "SPC_SEE!".
        const MARK: u64 = 0x5350_435f_5245_5321;
        const SEEN: u64 = 0x5350_435f_5345_4521;
        #[inline(never)]
        fn given(mark: u64) -> [u64; 512] {
            [black_box(inside(mark)); 512]
        }
        /// As a call that returns through a frame of its own leaves its copy there.
        #[inline(never)]
        fn passed_on(mark: u64) -> u64 {
            let mut copy = given(mark);
            black_box(&mut copy);
            !copy[17]
        }
        clear_stack();
        assert_eq!(passed_on(SEEN), returned(SEEN));
        assert!(stack_holds(!SEEN));
        let result = with_cleared_stack(|| given(MARK));
        assert!(!stack_holds(!MARK));
        assert_eq!(!black_box(&result)[511], returned(MARK));
    }

    /// What a work captures by value lies in the frame of its caller, above what the check reads,
    /// and in no frame of the clearing, which it goes through on its way.
    #[test]
    fn captures_stay_in_no_frame_of_the_clearing() {
        /// "SPC_CAP!" and "SPC_CPY!".
        const MARK: u64 = 0x5350_435f_4341_5021;
        const SEEN: u64 = 0x5350_435f_4350_5921;
        #[inline(never)]
        fn words(mark: u64) -> [u64; 512] {
            [black_box(inside(mark)); 512]
        }
        /// As a call that hands its work on through a frame of its own leaves the captures there.
        #[inline(never)]
        fn handed_on(work: impl FnOnce() -> u64) -> u64 {
            let mut copy = std::mem::MaybeUninit::new(work);
            black_box(&mut copy);
            // SAFETY: just written, and read once.
            let work = unsafe { copy.assume_init_read() };
            work()
        }
        let seen = words(SEEN);
        clear_stack();
        assert_eq!(handed_on(move || !black_box(&seen)[17]), returned(SEEN));
        assert!(stack_holds(!SEEN));
        let captured = words(MARK);
        let given = with_cleared_stack(move || !black_box(&captured)[17]);
        assert!(!stack_holds(!MARK));
        assert_eq!(given, returned(MARK));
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

    /// Runs `work` on this thread's stack, held as that of a thread for protected work.
    #[cfg(windows)]
    fn held<R>(
        work: impl FnOnce(StackProperties) -> R,
    ) -> Result<(R, StackProperties), super::StackError> {
        crate::os::on_held_stack(
            256 << 10,
            StackProperties::default(),
            |_| {},
            &mut Some(work),
        )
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
                let (value, _) = held(|_| work(MARK)).unwrap();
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
                let (value, _) = held(|_| {
                    let mut words = [black_box(inside(MARK)); 1024];
                    black_box(&mut words);
                    !words[5]
                })
                .unwrap();
                assert_eq!(value, returned(MARK));
                assert!(!stack_holds(!MARK));
                let caught = std::panic::catch_unwind(|| {
                    held(|_| {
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
            let clearing = move || clear_stack_steps::<Step4K>(usize::MAX, margin);
            #[cfg(target_os = "linux")]
            {
                let (room, cleared) = on_a_painted_stack(0, &clearing);
                let kept = margin.max(STACK_END_MARGIN_BYTES);
                assert!(room > kept - (2 << 10), "{margin}: {room}");
                cleared
            }
            #[cfg(not(target_os = "linux"))]
            std::thread::Builder::new()
                .stack_size(256 << 10)
                .spawn(clearing)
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
    /// byte the clearings wrote shows the room they left, less a frame's own bytes, above pages
    /// too that are closed though the C library names them as stack: Android counts its guard so,
    /// a page of it, or four since Android 15, and its Java runtime closes one more above that.
    #[test]
    fn a_clearing_at_every_offset_from_the_floor_keeps_the_margin_free() {
        fn walk<S: Step>() -> usize {
            let mut margin = STACK_END_MARGIN_BYTES;
            while margin < STACK_END_MARGIN_BYTES + S::BYTES + (4 << 10) {
                let cleared = clear_stack_steps::<S>(usize::MAX, margin);
                assert!(cleared > 0, "{} bytes, margin {margin}", S::BYTES);
                margin += 16;
            }
            margin
        }
        fn on_small_stacks<S: Step + 'static>() {
            #[cfg(target_os = "linux")]
            for closed in [0, 1, 4, 5] {
                let (room, _) = on_a_painted_stack(closed, &walk::<S>);
                assert!(
                    room > STACK_END_MARGIN_BYTES - (2 << 10),
                    "{} bytes, {closed} pages closed: {room} untouched",
                    S::BYTES
                );
            }
            #[cfg(not(target_os = "linux"))]
            std::thread::Builder::new()
                .stack_size(256 << 10)
                .spawn(walk::<S>)
                .unwrap()
                .join()
                .unwrap();
        }
        on_small_stacks::<Step1K>();
        on_small_stacks::<Step2K>();
        on_small_stacks::<Step4K>();
        on_small_stacks::<Step8K>();
        on_small_stacks::<Step16K>();
    }

    /// Runs `work` on a thread with 256 KiB of stack above `closed` pages that refuse every access,
    /// all of it what the C library names as the thread's stack, and returns how many bytes above
    /// those pages nothing wrote, with what the work returned. The pages are closed once the thread
    /// has cleared a first step, as a Java runtime closes its own on a thread that it meets later.
    #[cfg(target_os = "linux")]
    fn on_a_painted_stack(closed: usize, work: &(dyn Fn() -> usize + Sync)) -> (usize, usize) {
        const PAINT: u8 = 0xa5;
        struct Job<'a> {
            stack: *mut libc::c_void,
            closed: usize,
            work: &'a (dyn Fn() -> usize + Sync),
            returned: Option<usize>,
        }
        extern "C" fn run(job: *mut libc::c_void) -> *mut libc::c_void {
            // SAFETY: the job that the caller below made and keeps until this thread has ended.
            let job = unsafe { &mut *job.cast::<Job<'_>>() };
            let (stack, closed, work) = (job.stack, job.closed, job.work);
            job.returned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                assert_eq!(clear_stack_bytes(1), Step4K::BYTES);
                // SAFETY: the lowest pages of this thread's stack, which nothing has used.
                assert_eq!(unsafe { libc::mprotect(stack, closed, libc::PROT_NONE) }, 0);
                work()
            }))
            .ok();
            std::ptr::null_mut()
        }
        // SAFETY: sysconf reads a setting of the system.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
        let closed = closed * page;
        let size = closed + (256 << 10);
        // SAFETY: a new private mapping, owned here, given back below.
        let stack = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(stack, libc::MAP_FAILED, "{}", io::Error::last_os_error());
        // SAFETY: the mapping just made, all of it.
        unsafe { stack.cast::<u8>().write_bytes(PAINT, size) };
        let mut job = Job {
            stack,
            closed,
            work,
            returned: None,
        };
        let mut attributes = std::mem::MaybeUninit::<libc::pthread_attr_t>::uninit();
        let mut thread = std::mem::MaybeUninit::<libc::pthread_t>::uninit();
        // SAFETY: attributes made and destroyed here; the stack is this mapping, and the thread is
        // joined before the job and the mapping go.
        unsafe {
            assert_eq!(libc::pthread_attr_init(attributes.as_mut_ptr()), 0);
            let attributes = attributes.assume_init_mut();
            assert_eq!(libc::pthread_attr_setstack(attributes, stack, size), 0);
            let made = libc::pthread_create(
                thread.as_mut_ptr(),
                attributes,
                run,
                (&raw mut job).cast::<libc::c_void>(),
            );
            assert_eq!(made, 0);
            assert_eq!(
                libc::pthread_join(thread.assume_init(), std::ptr::null_mut()),
                0
            );
            assert_eq!(libc::pthread_attr_destroy(attributes), 0);
        }
        // SAFETY: the part of the mapping above its closed pages, which no thread uses any more.
        let open = unsafe {
            std::slice::from_raw_parts(stack.cast::<u8>().wrapping_add(closed), size - closed)
        };
        let room = open.iter().take_while(|&&byte| byte == PAINT).count();
        // SAFETY: the mapping made above, given back once.
        assert_eq!(unsafe { libc::munmap(stack, size) }, 0);
        (room, job.returned.expect("the work panicked"))
    }

    /// A clearing leaves `errno` as it finds it, whatever it asks the system on its way: a caller
    /// may read it after the work, for a call that failed there.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_clearing_leaves_errno_as_it_was() {
        let failed = with_cleared_stack(|| {
            // SAFETY: a descriptor that is none, which close refuses.
            unsafe { libc::close(-1) }
        });
        let error = io::Error::last_os_error();
        assert_eq!((failed, error.raw_os_error()), (-1, Some(libc::EBADF)));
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

    /// Of such calls one inside another the outermost alone clears, at its end; also after a panic
    /// that ended one before, and on each thread for itself.
    #[test]
    fn of_calls_inside_each_other_the_outermost_clears_once() {
        const INNER: u64 = 0x5350_435f_4f4e_4321; // "SPC_ONC!"
        const AFTER: u64 = 0x5350_435f_4146_5421; // "SPC_AFT!"
        const OTHER: u64 = 0x5350_435f_4f54_4821; // "SPC_OTH!"
        clear_stack();
        with_cleared_stack_once(|| {
            assert_eq!(with_cleared_stack_once(|| work(INNER)), returned(INNER));
            assert!(stack_holds(!INNER), "the inner call cleared");
            let other = std::thread::spawn(|| {
                assert_eq!(with_cleared_stack_once(|| work(OTHER)), returned(OTHER));
                stack_holds(!OTHER)
            });
            assert!(!other.join().unwrap(), "another thread was not cleared");
        });
        assert!(!stack_holds(!INNER));
        let said = panic_of(|| with_cleared_stack_once(|| panic!("the work's own")));
        assert_eq!(said.as_deref(), Some("the work's own"));
        assert_eq!(with_cleared_stack_once(|| work(AFTER)), returned(AFTER));
        assert!(!stack_holds(!AFTER));
    }

    /// In strict work such a call leaves the clearing to the wiping of the whole stack.
    #[test]
    fn in_strict_work_a_call_made_of_others_clears_nothing() {
        const MARK: u64 = 0x5350_435f_5354_5221; // "SPC_STR!"
        let held = crate::strict(&[], 512 << 10, || {
            clear_stack();
            let done = with_cleared_stack_once(|| work(MARK));
            (stack_holds(!MARK), done)
        });
        assert_eq!(held.unwrap(), (true, returned(MARK)));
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

    /// The values of a vector go into pages of their own past no frame of the move: none of them
    /// stays on the stack, nor in a register that a later call or a signal saves there. One taken
    /// by value on the way shows that the reading finds it.
    #[test]
    fn values_moved_into_pages_of_their_own_leave_no_copy_on_the_stack() {
        const SEEN: u64 = 0x5350_435f_5645_4321; // "SPC_VEC!"
        const MARK: u64 = 0x5350_435f_4d4f_5621; // "SPC_MOV!"
        type Rows<const N: usize> = Vec<[u64; N]>;
        type Kept<const N: usize> = crate::SecretVec<[u64; N]>;

        /// Rows of the word of `mark`, put on the heap a word at a time.
        #[inline(never)]
        fn rows<const N: usize>(mark: u64) -> Rows<N> {
            let mut rows = vec![[0; N]; 4];
            rows.iter_mut()
                .flatten()
                .for_each(|word| *word = black_box(inside(mark)));
            rows
        }
        /// Has the system save every register on this thread's stack, as any signal with a
        /// handler does on Unix, and any exception on Windows.
        #[cfg(any(
            all(target_arch = "x86", unix),
            target_arch = "x86_64",
            target_arch = "aarch64"
        ))]
        fn save_registers() {
            #[cfg(unix)]
            // SAFETY: a signal that nothing else here uses, for this thread alone.
            assert_eq!(unsafe { libc::raise(libc::SIGWINCH) }, 0);
            #[cfg(windows)]
            {
                use windows_sys::Win32::System::Diagnostics::Debug::{CONTEXT, RtlCaptureContext};
                /// Aligned as the call writes the vector registers.
                #[repr(align(16))]
                struct Saved(std::mem::MaybeUninit<CONTEXT>);
                let mut saved = Saved(std::mem::MaybeUninit::uninit());
                // SAFETY: the call writes one CONTEXT, into `saved`, which nothing reads as one.
                unsafe { RtlCaptureContext(saved.0.as_mut_ptr()) };
                black_box(&mut saved);
            }
        }
        /// Runs `work`, then `after`, 8 KiB down, so that the reading's own frames write over
        /// nothing they left.
        #[inline(never)]
        fn deeper<const N: usize>(
            work: fn(Rows<N>) -> Kept<N>,
            rows: Rows<N>,
            after: fn(),
        ) -> Kept<N> {
            let mut frame = [0_u8; 8 << 10];
            black_box(&mut frame);
            let kept = black_box(work)(rows);
            after();
            black_box(&mut frame);
            kept
        }
        #[inline(never)]
        fn by_value<const N: usize>(rows: Rows<N>) -> Kept<N> {
            let mut kept = crate::SecretVec::with_capacity(rows.len());
            for mut row in zeroize::Zeroizing::new(rows).drain(..) {
                black_box(&mut row);
                kept.push(row).unwrap();
            }
            kept
        }
        /// Whether every word is that of `mark`. In a frame of its own, as a check that compared
        /// them itself would keep one in a register, which its next calls save on the stack.
        #[inline(never)]
        fn all_of<const N: usize>(kept: &Kept<N>, mark: u64) -> bool {
            let word = returned(mark);
            kept.iter().flatten().all(|&kept| !kept == word)
        }
        /// Moves `rows`, then loads their first word into a vector register that a call may change:
        /// on AArch64 one that no copy of memory uses, as moving what this returns may be one.
        #[cfg(any(
            all(target_arch = "x86", unix),
            target_arch = "x86_64",
            target_arch = "aarch64"
        ))]
        #[inline(never)]
        fn in_a_register<const N: usize>(rows: Rows<N>) -> Kept<N> {
            let kept = crate::SecretVec::from_vec(rows);
            let from = kept.as_ptr();
            // SAFETY: reads the first word, which `kept` holds, into a register named as changed.
            unsafe {
                #[cfg(not(target_arch = "aarch64"))]
                std::arch::asm!("movsd xmm5, [{}]", in(reg) from, out("xmm5") _,
                    options(nostack, readonly));
                #[cfg(target_arch = "aarch64")]
                std::arch::asm!("ldr d29, [{}]", in(reg) from, out("v29") _,
                    options(nostack, readonly));
            }
            kept
        }
        fn check<const N: usize>() {
            let seen = rows::<N>(SEEN);
            clear_stack();
            let kept = deeper(by_value, seen, || {});
            assert!(stack_holds(!SEEN), "rows of {N}: the control left nothing");
            drop(kept);
            // Elsewhere no register is cleared, or, in a 32-bit program of Windows, the call that
            // saves them leaves the vector registers out.
            #[cfg(any(
                all(target_arch = "x86", unix),
                target_arch = "x86_64",
                target_arch = "aarch64"
            ))]
            {
                let seen = rows::<N>(SEEN);
                clear_stack();
                let kept = deeper(in_a_register, seen, save_registers);
                assert!(stack_holds(!SEEN), "rows of {N}: no register was saved");
                drop(kept);
            }
            let ways: &[(fn(), &str)] = &[
                (|| {}, "moved"),
                #[cfg(any(
                    all(target_arch = "x86", unix),
                    target_arch = "x86_64",
                    target_arch = "aarch64"
                ))]
                (save_registers, "and saved"),
            ];
            for &(after, then) in ways {
                let moved = rows::<N>(MARK);
                clear_stack();
                let kept = deeper(crate::SecretVec::from_vec, moved, after);
                let held = held_at(!MARK);
                let first = &held[..held.len().min(16)];
                assert!(
                    held.is_empty(),
                    "rows of {N}, {then}: {}, at {first:x?}",
                    held.len()
                );
                assert!(kept.len() == 4 && all_of(&kept, MARK));
            }
        }
        #[cfg(unix)]
        extern "C" fn nothing(_: libc::c_int) {}
        #[cfg(unix)]
        let _through = crate::os::LetThrough::new(libc::SIGWINCH);
        // Before the checks, as the call itself uses registers.
        #[cfg(unix)]
        // SAFETY: a handler that does nothing, for a signal that nothing else here uses.
        let before = unsafe {
            let nothing = nothing as extern "C" fn(libc::c_int);
            libc::signal(libc::SIGWINCH, nothing as libc::sighandler_t)
        };
        check::<4>();
        check::<32>();
        check::<128>();
        #[cfg(unix)]
        // SAFETY: the action that the call above found.
        unsafe {
            libc::signal(libc::SIGWINCH, before)
        };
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
    use crate::panics::panic_of;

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
        let said = panic_of(|| {
            run_on_protected_stack(64 << 10, none, || panic!("the work's own")).is_ok()
        });
        assert_eq!(said.as_deref(), Some("the work's own"));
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

#[cfg(test)]
#[cfg(any(unix, windows))]
mod threads {
    use super::*;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    const ROOM: usize = 256 << 10;
    const NONE: StackProperties = StackProperties {
        locked: false,
        out_of_dumps: false,
        out_of_children: false,
    };
    const EVERY: StackProperties = StackProperties {
        locked: true,
        out_of_dumps: true,
        out_of_children: true,
    };

    /// The work knows what protects its stack before it does anything, and it is what the caller
    /// is told; a stack that lacks what is asked for runs none of it.
    #[test]
    fn work_is_told_what_protects_its_stack() {
        let run = run_on_protected_stack_with(ROOM, NONE, |has| has).unwrap();
        assert_eq!(run.value, run.properties);
        let mut told = Vec::new();
        match run_on_protected_stack_with(ROOM, EVERY, |has| told.push(has)) {
            Ok(run) => assert_eq!((run.properties, told), (EVERY, vec![EVERY])),
            Err(StackError::NotProtected(has)) => {
                assert_ne!(has, EVERY);
                assert!(told.is_empty(), "the work ran, told {told:?}");
            }
            Err(error) => panic!("{error}"),
        }
    }

    /// The caller goes on beside the thread, which is told the properties its handle tells, and a
    /// join gives what the work returned.
    #[test]
    fn a_spawned_thread_runs_beside_its_caller() {
        let (ask, asked) = mpsc::channel::<u32>();
        let (tell, told) = mpsc::channel();
        let thread = spawn_on_protected_stack(ROOM, NONE, move |has| {
            tell.send(has).unwrap();
            asked.recv().unwrap() + 1
        })
        .unwrap();
        let (told, finished) = (told.recv(), thread.is_finished());
        // Asked before anything is asserted: the handle, dropped by a failed check, waits for the
        // work, which would wait for the question.
        ask.send(41).unwrap();
        assert_eq!(told.unwrap(), thread.properties());
        assert!(!finished, "it waits for the caller");
        let since = Instant::now();
        while !thread.is_finished() {
            assert!(since.elapsed() < crate::patience::COMING);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(thread.join().unwrap(), 42);
    }

    /// Another thread than the one that started it may join it, and a panic of the work comes back
    /// from the join and not into the caller.
    #[test]
    fn a_join_gives_the_panic_of_the_work() {
        let thread = spawn_on_protected_stack(ROOM, NONE, |_| -> u8 {
            std::panic::resume_unwind(Box::new("public"))
        })
        .unwrap();
        let joined = std::thread::spawn(move || thread.join()).join().unwrap();
        assert_eq!(joined.unwrap_err().downcast_ref(), Some(&"public"));
    }

    /// A handle dropped waits until the work has ended, also work that panics.
    #[test]
    fn a_dropped_handle_waits_for_the_work() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        for panics in [false, true] {
            let ended = Arc::new(AtomicBool::new(false));
            let marks = Arc::clone(&ended);
            let thread = spawn_on_protected_stack(ROOM, NONE, move |_| {
                std::thread::sleep(Duration::from_millis(50));
                marks.store(true, Ordering::SeqCst);
                if panics {
                    std::panic::resume_unwind(Box::new(()));
                }
            })
            .unwrap();
            drop(thread);
            assert!(ended.load(Ordering::SeqCst));
        }
    }

    /// If the stack cannot be made or lacks a required property, the work never runs and its
    /// captures are dropped. Windows checks the properties on the new thread.
    #[test]
    fn a_refused_stack_never_runs_the_work() {
        // The work says what it was told, so nothing comes from one that did not run, and the
        // channel ends once what it captured is gone.
        let (say, said) = mpsc::channel();
        let work = say.clone();
        let size = spawn_on_protected_stack(usize::MAX, NONE, move |has| work.send(has).unwrap());
        assert!(matches!(size, Err(StackError::Size)), "{size:?}");
        let ran = match spawn_on_protected_stack(ROOM, EVERY, move |has| say.send(has).unwrap()) {
            Ok(thread) => {
                thread.join().unwrap();
                vec![EVERY]
            }
            Err(StackError::NotProtected(has)) => {
                assert_ne!(has, EVERY);
                Vec::new()
            }
            Err(error) => panic!("{error}"),
        };
        assert_eq!(said.iter().collect::<Vec<_>>(), ran);
    }
}
