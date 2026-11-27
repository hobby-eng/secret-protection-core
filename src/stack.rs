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
    /// Left out of core dumps. Never on macOS and iOS, where no call does that for single pages:
    /// there only [`crate::Isolation::no_core_dumps`] keeps a stack out of a dump.
    pub out_of_dumps: bool,
    /// Not given to a child process: it gets zeros, or no pages.
    pub out_of_children: bool,
}

impl StackProperties {
    /// Whether every property that `required` names is there.
    #[cfg(unix)]
    pub(crate) fn covers(self, required: Self) -> bool {
        (self.locked || !required.locked)
            && (self.out_of_dumps || !required.out_of_dumps)
            && (self.out_of_children || !required.out_of_children)
    }
}

/// Why work did not run on a protected stack. It did not start.
#[derive(Debug)]
pub enum StackError {
    /// Windows and WebAssembly give a thread no stack of the program's choosing.
    Unsupported,
    /// The size asked for cannot be rounded up to whole pages. A size the system cannot reserve,
    /// such as one past `isize::MAX`, gives `System` with `OutOfMemory`.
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

/// Runs `work` on a new thread only when its stack has every property in `required`.
/// After the thread exits the library wipes the supplied stack. With unwinding enabled,
/// a panic propagates to the caller. A panic-abort build exits immediately. Avoid `fork`
/// anywhere in the process while this stack is active. Registers and heap copies have
/// separate lifetimes.
pub fn run_on_protected_stack<R: Send>(
    stack_bytes: usize,
    required: StackProperties,
    work: impl FnOnce() -> R + Send,
) -> Result<StackRun<R>, StackError> {
    crate::os::run_on_stack(stack_bytes, required, work)
        .map(|(value, properties)| StackRun { value, properties })
}

/// How much of the stack below the caller's frame [`clear_stack`] overwrites: a margin over what
/// a secret computation writes there, which nothing measures.
pub const CLEARED_STACK_BYTES: usize = 128 * 1024;

/// Runs `work` in a frame of its own, then overwrites [`CLEARED_STACK_BYTES`] of the calling
/// thread's stack below the caller's frame, where `work` and what it called kept their locals,
/// also when `work` panics, as the panic is caught and resumed after the clearing. Best effort:
/// what `work` captures and returns, registers, heap copies and other threads' stacks stay as
/// they are. It stays above the stack's end, as [`clear_stack_bytes`] does; more in docs/API.md.
#[inline(never)]
pub fn with_cleared_stack<T>(work: impl FnOnce() -> T) -> T {
    with_cleared(CLEARED_STACK_BYTES, work)
}

/// As [`with_cleared_stack`], with `bytes` overwritten: for shallow work on a thread that may
/// have less stack to spare. A panic is caught, and raised again once the stack is cleared: the
/// MSVC toolchain runs the drops of an unwinding panic below the frames that panicked, where a
/// clearing would miss them.
#[inline(never)]
pub(crate) fn with_cleared<T>(bytes: usize, work: impl FnOnce() -> T) -> T {
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| below_cushion(work)));
    clear_stack_bytes(bytes);
    done.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// Stack the work's frames keep free below the frame that clears: more than the frames of the
/// clearing take before the cleared bytes start, in an instrumented build too, so that the
/// clearing reaches the top of the work's frames.
const CUSHION_BYTES: usize = 2 << 10;

/// Runs `work` below [`CUSHION_BYTES`] of this frame, never written.
#[inline(never)]
fn below_cushion<T>(work: impl FnOnce() -> T) -> T {
    let cushion = [const { std::mem::MaybeUninit::<u8>::uninit() }; CUSHION_BYTES];
    std::hint::black_box(&cushion);
    run(work)
}

#[inline(never)]
fn run<T>(work: impl FnOnce() -> T) -> T {
    work()
}

/// Overwrites [`CLEARED_STACK_BYTES`] of the calling thread's stack below the caller's frame: on
/// each thread of a pool after secret work it ran, such as the lanes of a password hash.
#[inline(always)]
pub fn clear_stack() {
    clear_stack_bytes(CLEARED_STACK_BYTES);
}

/// The stack a clearing overwrites in each of its steps: a clearing is a number of them.
pub(crate) const STEP_BYTES: usize = 4 << 10;
/// What a clearing leaves unwritten above the stack's end that the system names: its guard and what
/// the system itself writes there, such as a signal's frame.
pub(crate) const END_MARGIN_BYTES: usize = 16 << 10;

/// Overwrites `bytes` of the calling thread's stack below the caller's frame in whole steps of
/// 4 KiB, and returns the depth it covered, steps times 4 KiB. It stops 16 KiB above the stack's
/// end where the system names it (Linux, Android, Apple's systems, Windows, WebAssembly), and
/// clears nothing where that lookup fails; elsewhere a depth past the stack ends the program at its
/// guard page. A program passes the depth its secret work reaches. The zeros go into frames of the
/// clearing's own, each below the one before, in two passes, the second half a step lower. The
/// depth returned counts the zeros' arrays; the stack the clearing takes runs past it by the half
/// step and each frame's own bytes, about 3 KiB for 128 KiB in an optimized x86-64 build and more
/// without optimization, and a frame that stops at the floor is entered before it looks.
#[inline(always)]
pub fn clear_stack_bytes(bytes: usize) -> usize {
    // Each pass is called from the caller's own frame, after the one before has returned: the
    // first pass's frames, the one that plans it included, lie dead under the second's arrays,
    // and what the second leaves unwritten the first has zeroed already.
    let cleared = first_pass(bytes);
    if cleared > 0 {
        half_a_step_lower(cleared / STEP_BYTES);
    }
    cleared
}

/// The first pass, which finds the floor, keeps it for the second, and returns the depth it
/// covered.
#[inline(never)]
fn first_pass(bytes: usize) -> usize {
    // Written whole, so that this frame keeps none of what lay where it is.
    let here = [0_u64; 4];
    let here = std::hint::black_box(&raw const here) as usize;
    let floor = crate::os::stack_end(here).map_or(0, |end| end.saturating_add(END_MARGIN_BYTES));
    let steps = bytes / STEP_BYTES;
    // Where not even the first step's frame fits above the floor, none is entered: entering it
    // would touch its page before it looks.
    if steps == 0 || here.saturating_sub(floor) < 2 * STEP_BYTES {
        return 0;
    }
    FLOOR.set(floor);
    clear_steps(steps) * STEP_BYTES
}

/// The second pass of a clearing, the frames of [`clear_steps`] half a step lower than the first
/// pass's, under the floor the first one kept: a compiled frame leaves a few bytes it never
/// writes, such as the 8 that Apple's AArch64 stack probe only reads, the padding of 32-bit x86
/// and the space Windows keeps below a call for its arguments, and each such byte of one pass lies
/// in an array of the other.
#[inline(never)]
fn half_a_step_lower(steps: usize) {
    use zeroize::Zeroize;
    let mut half = [const { std::mem::MaybeUninit::<u8>::uninit() }; STEP_BYTES / 2];
    if ((&raw const half) as usize) < FLOOR.get() {
        return;
    }
    half.as_mut_slice().zeroize();
    std::hint::black_box(&half);
    clear_steps(steps);
    std::hint::black_box(&half);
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
        reason = "the initializer is const; clippy 1.99 reports Android's thread_local! expansion \
                  in one installation and not in another, so no expectation can hold"
    )
)]
mod floor {
    thread_local! {
        pub(super) static FLOOR: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
}
use floor::FLOOR;

/// Overwrites up to `steps` frames of [`STEP_BYTES`], each below the one before, and returns how
/// many it overwrote. A frame whose bytes would start below the floor writes nothing and goes no
/// deeper: each frame looks where its own bytes lie, as a frame takes more than its bytes, more in
/// a build without optimization or under AddressSanitizer, and a count made in advance would pass
/// it.
#[inline(never)]
fn clear_steps(steps: usize) -> usize {
    use zeroize::Zeroize;
    if steps == 0 {
        return 0;
    }
    let mut step = [const { std::mem::MaybeUninit::<u8>::uninit() }; STEP_BYTES];
    if ((&raw const step) as usize) < FLOOR.get() {
        return 0;
    }
    // Zeros written once in place into bytes never set before (a slice, as zeroize writes a whole
    // `MaybeUninit` value through a zeroed copy); `black_box` keeps the array, and so the writes,
    // where the frames were.
    step.as_mut_slice().zeroize();
    std::hint::black_box(&step);
    let deeper = clear_steps(steps - 1);
    // Read after the next step, this frame stays under it: no tail call reuses its bytes.
    std::hint::black_box(&step);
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
        assert_eq!(work(SEEN), !SEEN);
        assert!(stack_holds(!SEEN));
        assert_eq!(with_cleared_stack(|| work(MARK)), !MARK);
        assert!(!stack_holds(!MARK));
    }

    /// Fills a frame with `mark` and returns its complement, so that only that frame holds it.
    #[inline(never)]
    fn work(mark: u64) -> u64 {
        let mut words = [black_box(mark); 1024];
        black_box(&mut words);
        !words[17]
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
        assert_eq!(clear_stack_bytes(STEP_BYTES - 1), 0);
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
        assert_eq!(below(10, FAR), !FAR);
        assert_eq!(work(NEAR), !NEAR);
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
        let frame = [black_box(0_u8); STEP_BYTES];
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
        assert_eq!(work(MARK), !MARK);
        clear_stack();
        assert!(!stack_holds(!MARK));
    }

    /// Locals of the closure itself, which an optimized build keeps in the frame that runs it,
    /// are cleared too.
    #[test]
    fn locals_of_the_closure_itself_are_cleared_too() {
        const MARK: u64 = 0x5350_435f_434c_4f21; // "SPC_CLO!"
        let result = with_cleared_stack(|| {
            let mut words = [black_box(MARK); 1024];
            black_box(&mut words);
            !words[5]
        });
        assert_eq!(result, !MARK);
        assert!(!stack_holds(!MARK));
    }

    /// Work that panics leaves the stack cleared all the same, once the panic is caught.
    #[test]
    fn a_panic_unwinding_out_of_the_work_clears_the_stack_too() {
        const MARK: u64 = 0x5350_435f_504e_4321; // "SPC_PNC!"
        #[inline(never)]
        fn failing() -> u64 {
            let mut words = [black_box(MARK); 1024];
            black_box(&mut words);
            std::panic::panic_any(!words[3]);
        }
        let caught = std::panic::catch_unwind(|| with_cleared_stack(failing));
        assert_eq!(caught.unwrap_err().downcast_ref::<u64>(), Some(&!MARK));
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
        let frame = 0u64;
        let end = black_box(&raw const frame) as usize;
        let mut below = vec![0u8; CLEARED_STACK_BYTES - (16 << 10)];
        read_own(end - below.len(), &mut below);
        let word = (!black_box(complement)).to_ne_bytes();
        // At every byte: 32-bit x86 aligns a `u64` to 4 bytes only, so the frames' words need not
        // start where 8-byte steps from the window's start would look.
        below.windows(word.len()).any(|bytes| bytes == word)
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
    /// below and just above that mapping.
    fn around(address: usize) -> (String, String, String) {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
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
