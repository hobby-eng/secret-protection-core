//! [`strict`]: work in which every buffer this crate makes for a secret has the guarantees asked,
//! or none is made, on a protected stack of its own.

use std::any::Any;
#[cfg(test)]
use std::cell::Cell;
use std::fmt;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use super::{Guarantee, SecretError};
use crate::stack::{StackError, StackProperties, run_on_protected_stack};

#[cfg(test)]
thread_local! {
    /// Guarantees a test makes every buffer of this thread lack, as bits.
    #[cfg_attr(
        target_os = "android",
        allow(
            clippy::missing_const_for_thread_local,
            reason = "the initializer is const; clippy reports Android's thread_local! \
                      expansion in some builds and not in others"
        )
    )]
    static LACKING: Cell<u8> = const { Cell::new(0) };
}

/// The bit of [`Now::required`] that marks strict work, also one that requires nothing.
const ACTIVE: u8 = 0x80;

crate::os::thread_word! {
    /// The strict work on this thread, a [`Now`] in one word; 0 outside it.
    static NOW;
}

/// The strict work on a thread.
#[derive(Clone, Copy)]
struct Now {
    /// The guarantees it requires, as bits, with [`ACTIVE`]; none outside it.
    required: u8,
    /// The first guarantee a buffer lacked in it.
    refused: Option<Guarantee>,
}

impl Now {
    /// That of this thread.
    fn get() -> Self {
        let [required, refused, ..] = NOW.get().to_le_bytes();
        Self {
            required,
            refused: ALL.into_iter().find(|&guarantee| bit(guarantee) == refused),
        }
    }

    /// Makes it that of this thread, and returns whether the system could keep it. Once a thread
    /// has kept one, it can keep another ([`crate::os::ThreadWord`]).
    #[must_use]
    fn set(self) -> bool {
        let refused = self.refused.map_or(0, bit);
        NOW.set(usize::from(self.required) | usize::from(refused) << 8)
    }
}

/// The guarantees in the order a refusal names the first one lacking.
const ALL: [Guarantee; 3] = [
    Guarantee::Locked,
    Guarantee::OutOfDumps,
    Guarantee::OutOfChildren,
];

fn bit(guarantee: Guarantee) -> u8 {
    match guarantee {
        Guarantee::Locked => 1,
        Guarantee::OutOfDumps => 2,
        Guarantee::OutOfChildren => 4,
    }
}

/// Why strict work gave no value.
#[non_exhaustive]
#[derive(Debug)]
pub enum StrictError {
    /// A buffer the work asked for, or the stack, lacked this guarantee: no secret went into it.
    NotGuaranteed(Guarantee),
    /// The system gave no protected stack, or none of that size; `Unsupported` on WebAssembly.
    Stack(StackError),
}

impl fmt::Display for StrictError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotGuaranteed(guarantee) => write!(
                f,
                "strict work was refused: its stack or a buffer is not {guarantee:?}"
            ),
            Self::Stack(error) => write!(f, "strict work got no protected stack: {error}"),
        }
    }
}

impl std::error::Error for StrictError {}

/// The unwind by which a constructor that answers no error ends strict work it cannot serve.
struct Refusal;

/// Runs `work` on a protected stack of `stack_bytes` that has every guarantee in `required`, as
/// [`run_on_protected_stack`] does, and requires each of them of every buffer this crate makes
/// meanwhile on that thread: [`crate::Secret`], [`crate::ClosedSecret`], [`crate::SecretVec`],
/// [`crate::WorkArea`] and the buffers the crate makes for itself. A buffer that lacks one is
/// never handed out: a constructor that answers an error answers
/// `SecretError::NotGuaranteed`, `WorkArea::new` `None`, and one that cannot, such as
/// `Secret::with_capacity`, ends the work by an unwind, or the process in a build that aborts on a
/// panic. The first refusal is the answer, whatever the work made of it. A `Drop` that may run in
/// strict work makes its buffers by a constructor that answers an error: beside an unwind under
/// way a second one ends the process, as any panic of a `Drop` then does. Strict work inside strict
/// work requires both: it runs where it is when the outer work's stack was checked for all it
/// asks, else on a protected stack of its own that has every guarantee of both, refused before the
/// work where none has. Its [`StrictError::NotGuaranteed`] is the outer work's answer too, whatever
/// the outer work made of it; its [`StrictError::Stack`], where the system made no such stack, is
/// told to its caller alone. A thread the work starts is not strict until it calls this itself,
/// with [`strict_required`].
pub fn strict<R: Send>(
    required: &[Guarantee],
    stack_bytes: usize,
    work: impl FnOnce() -> R + Send,
) -> Result<R, StrictError> {
    let bits = required
        .iter()
        .fold(0, |bits, &guarantee| bits | bit(guarantee));
    let outer = Now::get().required;
    let all = outer | bits | ACTIVE;
    // The outer work's stack was checked for every guarantee it required, and only for those.
    if outer & ACTIVE != 0 && bits & !outer == 0 {
        return within(all, work);
    }
    let stack = StackProperties {
        locked: all & bit(Guarantee::Locked) != 0,
        out_of_dumps: all & bit(Guarantee::OutOfDumps) != 0,
        out_of_children: all & bit(Guarantee::OutOfChildren) != 0,
    };
    let answer = match run_on_protected_stack(stack_bytes, stack, move || within(all, work)) {
        Ok(run) => run.value,
        Err(StackError::NotProtected(has)) => Err(StrictError::NotGuaranteed(
            lacking(all, has.locked, has.out_of_dumps, has.out_of_children)
                .unwrap_or(Guarantee::Locked),
        )),
        Err(error) => Err(StrictError::Stack(error)),
    };
    // A refusal on the inner work's own thread is the outer work's too.
    if outer & ACTIVE != 0
        && let Err(StrictError::NotGuaranteed(guarantee)) = &answer
    {
        record(*guarantee);
    }
    answer
}

/// Records `guarantee` as the first refusal of the strict work on this thread, unless one came
/// before. The work's scope has set the word on this thread, so that it can be set again.
fn record(guarantee: Guarantee) {
    let mut now = Now::get();
    if now.refused.is_none() {
        now.refused = Some(guarantee);
        let _kept = now.set();
    }
}

/// Whether the strict work on this thread requires `guarantee`.
pub(crate) fn requires(guarantee: Guarantee) -> bool {
    Now::get().required & bit(guarantee) != 0
}

/// Whether strict work runs on this thread, also one that requires nothing: its stack is a
/// protected one, wiped after the work. Unlike [`strict_required`] it takes nothing from the heap,
/// but in a library that a program for Linux loads while it runs: docs/API.md, "Strict work", says
/// what glibc does there.
pub fn strict_active() -> bool {
    Now::get().required & ACTIVE != 0
}

/// The guarantees the strict work on this thread requires; none outside strict work. A thread it
/// starts passes them to [`strict`], so that its buffers are held to them too. The list is on the
/// heap, and a full heap ends the process: to learn only whether strict work runs, ask
/// [`strict_active`].
pub fn strict_required() -> Vec<Guarantee> {
    let bits = Now::get().required;
    ALL.into_iter()
        .filter(|&guarantee| bits & bit(guarantee) != 0)
        .collect()
}

/// The first missing guarantee recorded in this strict scope, including a nested call's
/// stack or buffer refusal. Long work can check here before continuing. Returns `None`
/// outside strict work or while no refusal has been recorded.
pub fn strict_refused() -> Option<Guarantee> {
    Now::get().refused
}

/// Runs `work` strict with `bits` on this thread, and answers its value, or the first refusal,
/// which the scope also leaves for strict work around it.
fn within<R>(bits: u8, work: impl FnOnce() -> R) -> Result<R, StrictError> {
    let Some(scope) = Scope::enter(bits | ACTIVE) else {
        // Without the mark no buffer of the work would be held to anything.
        let none = StackError::System(io::ErrorKind::OutOfMemory.into());
        return Err(StrictError::Stack(none));
    };
    let done = catch_unwind(AssertUnwindSafe(work));
    let answer = match Now::get().refused {
        // What the refusal keeps from the caller goes while the scope still holds its buffers to
        // the guarantees: its `Drop` may make one too. A refusal met there unwinds by itself.
        Some(guarantee) => {
            drop(catch_unwind(AssertUnwindSafe(|| drop(done))));
            Err(StrictError::NotGuaranteed(guarantee))
        }
        None => Ok(done),
    };
    drop(scope);
    answer?.map_or_else(|panic| resume_unwind(panic), Ok)
}

/// Strict with `bits` while it lives, with no refusal yet; it puts back what was there, with a
/// refusal met inside added for strict work around it.
struct Scope(Now);

impl Scope {
    /// `None` where the system cannot keep the mark on this thread.
    fn enter(bits: u8) -> Option<Self> {
        let before = Now::get();
        let now = Now {
            required: bits,
            refused: None,
        };
        now.set().then_some(Self(before))
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        let Self(mut before) = *self;
        // Outside strict work no refusal stays.
        if before.required & ACTIVE != 0 {
            before.refused = before.refused.or(Now::get().refused);
        }
        // `enter` has set the word on this thread, so that it can be set again.
        let _kept = before.set();
    }
}

/// The first guarantee in `bits` that pages with these properties lack.
fn lacking(bits: u8, locked: bool, out_of_dumps: bool, out_of_children: bool) -> Option<Guarantee> {
    ALL.into_iter()
        .zip([locked, out_of_dumps, out_of_children])
        .find(|&(guarantee, has)| bits & bit(guarantee) != 0 && !has)
        .map(|(guarantee, _)| guarantee)
}

/// Whether strict work on this thread may put a secret in pages with these properties: else the
/// first guarantee they lack, recorded as the work's answer.
pub(crate) fn admit(
    locked: bool,
    out_of_dumps: bool,
    out_of_children: bool,
) -> Result<(), SecretError> {
    let bits = Now::get().required;
    #[cfg(test)]
    let (locked, out_of_dumps, out_of_children) = {
        let lack = LACKING.with(Cell::get);
        (
            locked && lack & bit(Guarantee::Locked) == 0,
            out_of_dumps && lack & bit(Guarantee::OutOfDumps) == 0,
            out_of_children && lack & bit(Guarantee::OutOfChildren) == 0,
        )
    };
    match lacking(bits, locked, out_of_dumps, out_of_children) {
        None => Ok(()),
        Some(guarantee) => {
            record(guarantee);
            Err(SecretError::NotGuaranteed(guarantee))
        }
    }
}

/// Runs `work` strict with `required`, every buffer of this thread lacking it, for a test.
#[cfg(all(test, any(unix, windows)))]
pub(crate) fn refusing<R>(required: Guarantee, work: impl FnOnce() -> R) -> R {
    LACKING.with(|lack| lack.set(bit(required)));
    let value = {
        let scope = Scope::enter(bit(required) | ACTIVE);
        assert!(scope.is_some());
        work()
    };
    LACKING.with(|lack| lack.set(0));
    value
}

/// [`admit`] for a constructor that answers no error: a refusal ends the strict work by an unwind
/// that no panic hook sees, which [`strict`] turns into its answer.
pub(crate) fn admit_or_end(locked: bool, out_of_dumps: bool, out_of_children: bool) {
    if admit(locked, out_of_dumps, out_of_children).is_err() {
        let refusal: Box<dyn Any + Send> = Box::new(Refusal);
        resume_unwind(refusal);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::panics::panic_of;

    /// The first guarantee lacking is the lock, then the keeping out of dumps, then out of
    /// children, whatever is required and whatever is there. The answers are written out here, not
    /// found the way the library finds them.
    #[test]
    fn the_first_guarantee_lacking_is_the_one_named() {
        use Guarantee::{Locked, OutOfChildren, OutOfDumps};
        assert_eq!([Locked, OutOfDumps, OutOfChildren].map(bit), [1, 2, 4]);
        // By the bits of what is required and not there.
        let named = [
            None,
            Some(Locked),
            Some(OutOfDumps),
            Some(Locked),
            Some(OutOfChildren),
            Some(Locked),
            Some(OutOfDumps),
            Some(Locked),
        ];
        for required in 0..8_u8 {
            for there in 0..8_u8 {
                let first = lacking(required, there & 1 != 0, there & 2 != 0, there & 4 != 0);
                let missing = usize::from(required & !there);
                assert_eq!(first, named[missing], "{required:03b} {there:03b}");
            }
        }
    }

    /// Where a buffer lacks two guarantees, the first of them is the answer of the strict work that
    /// asked for it, and of the one around that too, in whatever order they were required.
    #[test]
    fn a_refusal_for_two_guarantees_names_the_first_to_both() {
        use Guarantee::{Locked, OutOfChildren, OutOfDumps};
        for (lack, required, first) in [
            (1 | 2, [OutOfDumps, Locked], Locked),
            (1 | 4, [OutOfChildren, Locked], Locked),
            (2 | 4, [OutOfChildren, OutOfDumps], OutOfDumps),
        ] {
            LACKING.with(|lacking| lacking.set(lack));
            let mut inner = None;
            let outer = within(1 | 2 | 4, || {
                let refused = strict(&required, 1 << 20, || admit(true, true, true));
                inner = Some((refused, strict_refused()));
            });
            LACKING.with(|lacking| lacking.set(0));
            let Some((Err(StrictError::NotGuaranteed(told)), recorded)) = inner else {
                panic!("{inner:?}");
            };
            assert_eq!((told, recorded), (first, Some(first)), "{required:?}");
            assert!(
                matches!(outer, Err(StrictError::NotGuaranteed(told)) if told == first),
                "{required:?}: {outer:?}"
            );
        }
    }

    /// Outside strict work every buffer is admitted and nothing is required.
    #[test]
    fn outside_strict_work_nothing_is_required() {
        assert_eq!(admit(false, false, false), Ok(()));
        assert!(strict_required().is_empty());
        assert_eq!(strict_refused(), None);
    }

    /// A thread tells whether strict work runs on it, also one that requires nothing, until the
    /// outermost ends, by a panic too; a thread the work starts is not strict.
    #[test]
    fn a_thread_tells_whether_strict_work_runs_on_it() {
        assert!(!strict_active());
        let inside = within(0, || {
            assert!(strict_required().is_empty());
            let nested = within(0, strict_active).unwrap();
            #[cfg(any(unix, windows))]
            assert!(!std::thread::spawn(strict_active).join().unwrap());
            nested && strict_active()
        });
        assert!(inside.unwrap());
        assert!(!strict_active());
        let said = panic_of(|| within::<()>(0, || panic!("the work's own")));
        assert_eq!(said.as_deref(), Some("the work's own"));
        assert!(!strict_active());
    }

    /// The first guarantee a buffer lacks is the answer, from an error or an unwind alike; a
    /// panic of the work's own passes through where nothing was refused.
    #[test]
    fn the_first_refusal_is_the_answer() {
        let locked = bit(Guarantee::Locked) | bit(Guarantee::OutOfChildren);
        let mut seen = None;
        let mut went_on = false;
        let refused = within(locked, || {
            seen = Some((
                strict_required(),
                admit(true, false, true),
                admit(true, true, false),
                strict_refused(),
            ));
            admit_or_end(false, true, true);
            went_on = true;
        });
        assert_eq!(
            seen,
            Some((
                vec![Guarantee::Locked, Guarantee::OutOfChildren],
                Ok(()),
                Err(SecretError::NotGuaranteed(Guarantee::OutOfChildren)),
                Some(Guarantee::OutOfChildren),
            ))
        );
        assert!(!went_on, "the work went on without its buffer");
        assert!(matches!(
            refused,
            Err(StrictError::NotGuaranteed(Guarantee::OutOfChildren))
        ));
        assert_eq!((strict_refused(), strict_required()), (None, Vec::new()));
        let ended = within(locked, || admit_or_end(false, true, true));
        assert!(matches!(
            ended,
            Err(StrictError::NotGuaranteed(Guarantee::Locked))
        ));
        let own = panic_of(|| within::<()>(locked, || panic!("the work's own")));
        assert_eq!(own.as_deref(), Some("the work's own"));
        assert!(matches!(within(locked, || 7), Ok(7)));
    }

    /// What the work gave is dropped where a refusal keeps it from the caller: inside the work still,
    /// so that a buffer its `Drop` makes is held to the guarantees too. So is a panic's payload.
    #[test]
    fn what_a_refusal_keeps_is_dropped_inside_the_work() {
        use std::sync::Mutex;
        static MADE: Mutex<Vec<(bool, Option<SecretError>)>> = Mutex::new(Vec::new());
        struct Last;
        impl Drop for Last {
            fn drop(&mut self) {
                let made = crate::Secret::try_with_capacity(8).err();
                MADE.lock().unwrap().push((strict_active(), made));
            }
        }
        let locked = bit(Guarantee::Locked);
        LACKING.with(|lack| lack.set(locked));
        let value = within(locked, || {
            assert!(admit(false, true, true).is_err());
            Last
        });
        let panic = within::<()>(locked, || {
            assert!(admit(false, true, true).is_err());
            std::panic::resume_unwind(Box::new(Last));
        });
        // One whose own buffer is refused by an unwind, the only one, changes nothing in the answer.
        let ends = within(locked, || {
            assert!(admit(false, true, true).is_err());
            Ends
        });
        LACKING.with(|lack| lack.set(0));
        let refused = SecretError::NotGuaranteed(Guarantee::Locked);
        assert_eq!(*MADE.lock().unwrap(), [(true, Some(refused)); 2]);
        for told in [value.err(), panic.err(), ends.err()] {
            assert!(
                matches!(told, Some(StrictError::NotGuaranteed(Guarantee::Locked))),
                "{told:?}"
            );
        }
        assert!(!strict_active());
    }

    /// Makes a buffer when it is dropped, by a constructor that answers no error.
    struct Ends;

    impl Drop for Ends {
        fn drop(&mut self) {
            drop(crate::Secret::with_capacity(8));
        }
    }

    /// A `Drop` whose own buffer is refused by an unwind beside the unwind of a refusal ends the
    /// process, as the documentation of [`strict`] says: nothing goes on without its guarantee.
    #[cfg(unix)]
    #[test]
    fn a_refusal_in_a_drop_beside_another_ends_the_process() {
        use std::os::unix::process::ExitStatusExt;
        let (_, module) = module_path!().split_once("::").unwrap();
        let ended = std::process::Command::new(crate::own_program().unwrap())
            .arg(format!("{module}::a_drop_refused_beside_a_refusal"))
            .args(["--exact", "--ignored", "--nocapture"])
            .output()
            .unwrap();
        assert_eq!(ended.status.signal(), Some(libc::SIGABRT), "{ended:?}");
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "ends the process; run in one of its own by the check above"]
    fn a_drop_refused_beside_a_refusal() {
        let locked = bit(Guarantee::Locked);
        LACKING.with(|lack| lack.set(locked));
        let _refused = within(locked, || {
            let _ends = Ends;
            drop(crate::Secret::with_capacity(8));
        });
    }

    /// Work whose stack is refused is dropped unrun by the thread it came from, inside the strict
    /// work around it, so that a buffer its `Drop` makes is held to that one's guarantees; also work
    /// for a thread of its own, which its starter drops.
    #[cfg(any(unix, windows))]
    #[test]
    fn work_that_gets_no_stack_is_dropped_where_it_came_from() {
        use crate::os::NEVER_LOCKED;
        use std::sync::{Arc, Mutex};
        use std::thread::{ThreadId, current};
        type Dropped = Arc<Mutex<Vec<(ThreadId, bool)>>>;
        struct Captured(Dropped);
        impl Drop for Captured {
            fn drop(&mut self) {
                let seen = (current().id(), strict_active());
                self.0.lock().unwrap().push(seen);
            }
        }
        let dropped = Dropped::default();
        let captured = || Captured(Arc::clone(&dropped));
        let (first, second) = (captured(), captured());
        let refused = within(bit(Guarantee::OutOfChildren), || {
            strict(&[Guarantee::Locked], NEVER_LOCKED, move || drop(first))
        });
        assert!(
            matches!(refused, Err(StrictError::NotGuaranteed(Guarantee::Locked))),
            "{refused:?}"
        );
        let locked = StackProperties {
            locked: true,
            ..StackProperties::default()
        };
        let refused = within(0, || {
            let started =
                crate::spawn_on_protected_stack(NEVER_LOCKED, locked, move |_| drop(second));
            started.err().map(|error| error.to_string())
        });
        assert!(
            refused
                .unwrap()
                .is_some_and(|said| said.contains("not protected"))
        );
        assert_eq!(*dropped.lock().unwrap(), [(current().id(), true); 2]);
    }

    thread_local! {
        #[cfg_attr(
            target_os = "android",
            allow(
                clippy::missing_const_for_thread_local,
                reason = "the initializer is const; clippy reports Android's thread_local! \
                          expansion in some builds and not in others"
            )
        )]
        static WIPED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// A value that counts its wipes; not of size zero, whose spare room has no end.
    struct Counted(u8);

    impl zeroize::Zeroize for Counted {
        fn zeroize(&mut self) {
            self.0 = 0;
            WIPED.with(|wiped| wiped.set(wiped.get() + 1));
        }
    }

    /// Runs `work` strict with `bits` and gives its value, refused or not.
    fn strictly<R>(bits: u8, work: impl FnOnce() -> R) -> R {
        let _scope = Scope::enter(bits).unwrap();
        work()
    }

    /// Asserts that `call`, in strict work that requires a lock its pages lack, does not come back:
    /// one that only noted the refusal would leave the work the same answer.
    fn ended_by_the_lock(name: &str, call: impl FnOnce()) {
        let mut came_back = false;
        let ended = within(bit(Guarantee::Locked), || {
            call();
            came_back = true;
        });
        assert!(!came_back, "{name} came back");
        assert!(
            matches!(ended, Err(StrictError::NotGuaranteed(Guarantee::Locked))),
            "{name}: {ended:?}"
        );
    }

    /// Every constructor asks: where the pages lack a guarantee required, one that answers an
    /// error answers `NotGuaranteed`, `WorkArea::new` `None`, a reading its error, and one that
    /// cannot answer ends the work with the refusal. With nothing lacking, each gives its buffer.
    #[test]
    fn every_constructor_asks() {
        use crate::{ClosedSecret, Secret, SecretVec, WorkArea};
        let locked = bit(Guarantee::Locked);
        let refusal = Some(SecretError::NotGuaranteed(Guarantee::Locked));
        LACKING.with(|lack| lack.set(locked));
        // The locked constructors answer the refusal before any NotLocked.
        let answers = strictly(locked, || {
            [
                Secret::try_with_capacity(8).err(),
                Secret::try_zeroed(8).err(),
                Secret::locked(8).err(),
                SecretVec::<u8>::try_with_capacity(8).err(),
                SecretVec::<u8>::locked(8).err(),
                ClosedSecret::locked(8).err(),
                WorkArea::locked(8).err(),
            ]
        });
        assert_eq!(answers, [refusal; 7]);
        let (area, read) = strictly(locked, || {
            (
                WorkArea::new(8).is_none(),
                Secret::read_from(&b"public"[..], 64, &[]).err(),
            )
        });
        assert!(area);
        // A reading answers the refusal itself, not memory missing.
        let read = read.unwrap();
        assert_eq!(read.kind(), std::io::ErrorKind::Other);
        let inside = read
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<SecretError>());
        assert_eq!(inside.copied(), refusal);
        let ends: [Box<dyn FnOnce()>; 5] = [
            Box::new(|| drop(Secret::with_capacity(8))),
            Box::new(|| drop(Secret::zeroed(8))),
            Box::new(|| drop(SecretVec::<u8>::with_capacity(8))),
            Box::new(|| drop(ClosedSecret::with_capacity(8))),
            Box::new(|| drop(ClosedSecret::preferring_lock(8))),
        ];
        for (at, end) in ends.into_iter().enumerate() {
            ended_by_the_lock(&format!("constructor {at}"), end);
        }
        // The vector handed to from_vec is wiped when the refusal ends the work.
        WIPED.with(|wiped| wiped.set(0));
        ended_by_the_lock("from_vec", || {
            drop(SecretVec::from_vec(vec![
                Counted(1),
                Counted(2),
                Counted(3),
            ]));
        });
        assert_eq!(WIPED.with(std::cell::Cell::get), 3);
        LACKING.with(|lack| lack.set(0));
        let given = strictly(bit(Guarantee::OutOfChildren), || {
            Secret::try_with_capacity(8).is_ok() && WorkArea::new(8).is_some()
        });
        assert!(given);
    }

    /// Strict work inside strict work that asks nothing new runs where it is; one that asks a
    /// guarantee the outer stack was not checked for runs on a stack of its own that has it.
    #[test]
    fn inner_strict_work_moves_only_for_a_new_guarantee() {
        let here = std::thread::current().id();
        // Each inner work notes its thread itself: a refusal of the second is the outer work's
        // answer too, and takes the first one's with it.
        let (mut nothing_new, mut new) = (None, None);
        let outer = within(bit(Guarantee::Locked), || {
            let first = strict(&[Guarantee::Locked], 1 << 20, || {
                nothing_new = Some(std::thread::current().id());
            });
            let second = strict(&[Guarantee::OutOfChildren], 1 << 20, || {
                new = Some(std::thread::current().id());
            });
            (first, second)
        });
        assert_eq!(nothing_new, Some(here), "{outer:?} {new:?}");
        match outer {
            Ok((first, Ok(()))) => {
                assert!(first.is_ok(), "{first:?}");
                assert!(new.is_some_and(|other| other != here), "{new:?}");
            }
            // A system that gives no such stack refuses before the work, never runs it here.
            Ok((first, Err(error))) => {
                assert!(first.is_ok(), "{first:?}");
                assert!(matches!(error, StrictError::Stack(_)), "{error}");
                assert_eq!(new, None);
            }
            Err(error) => {
                assert!(matches!(error, StrictError::NotGuaranteed(_)), "{error}");
                assert_eq!(new, None);
            }
        }
    }

    /// The first of `Locked` and `OutOfDumps` that a protected stack of 1 MiB lacks now, `None`
    /// where the system gives one with both.
    fn lacked_by_a_stack() -> Option<Guarantee> {
        let required = StackProperties {
            locked: true,
            out_of_dumps: true,
            out_of_children: false,
        };
        match run_on_protected_stack(1 << 20, required, || ()) {
            Ok(_) => None,
            Err(StackError::NotProtected(has)) => match (has.locked, has.out_of_dumps) {
                (false, _) => Some(Guarantee::Locked),
                (true, false) => Some(Guarantee::OutOfDumps),
                (true, true) => panic!("refused with all that was asked: {has:?}"),
            },
            Err(error) => panic!("{error}"),
        }
    }

    /// Strict work that requires `OutOfDumps` inside strict work that requires `Locked`, whose
    /// buffer lacks `OutOfDumps`: the inner work's refusal, which must be the outer work's too,
    /// and whether the inner work ran.
    fn nested_refusal() -> (Guarantee, bool) {
        let mut inside = None;
        let mut seen = None;
        let outer = within(bit(Guarantee::Locked), || {
            let inner = strict(&[Guarantee::OutOfDumps], 1 << 20, || {
                inside = Some(strict_required());
                admit(true, false, true)
            });
            seen = Some((inner, strict_required()));
        });
        let Some((Err(StrictError::NotGuaranteed(refused)), after)) = seen else {
            panic!("{seen:?}");
        };
        assert_eq!(after, [Guarantee::Locked]);
        assert!(
            matches!(outer, Err(StrictError::NotGuaranteed(guarantee)) if guarantee == refused),
            "{outer:?}"
        );
        if let Some(required) = &inside {
            assert_eq!(required, &[Guarantee::Locked, Guarantee::OutOfDumps]);
        }
        (refused, inside.is_some())
    }

    /// Strict work inside strict work requires both, and its refusal is the outer work's too: the
    /// buffer's where the system gives the stack and the work ran, else the stack's, before the
    /// work, for the first guarantee it lacks. macOS and iOS keep no stack out of dumps, and the
    /// Android emulator of CI refused the lock of one this size.
    #[test]
    fn inner_strict_work_requires_both_and_hands_its_refusal_out() {
        // The stacks of the probes and of the work are locked under one limit, which other tests
        // share: where it leaves little room, one may get a lock another is refused, and the
        // attempt is made again, a few times at most.
        for attempt in 1..=5 {
            let before = lacked_by_a_stack();
            let (refused, ran) = nested_refusal();
            let after = lacked_by_a_stack();
            let agrees = if ran {
                refused == Guarantee::OutOfDumps && (before.is_none() || after.is_none())
            } else {
                [before, after].contains(&Some(refused))
            };
            if agrees {
                return;
            }
            assert!(
                attempt < 5,
                "refused {refused:?}, the work ran: {ran}; the stack lacked {before:?}, then {after:?}"
            );
        }
    }

    /// Strict work that requires nothing is strict work all the same: strict work inside it that
    /// asks nothing new runs where it is, and a refusal inside it is its answer too.
    #[test]
    fn strict_work_that_requires_nothing_is_strict_work() {
        let here = std::thread::current().id();
        let mut seen = None;
        let outer = within(0, || {
            let inner = strict(&[], 1 << 20, || std::thread::current().id());
            let required = strict_required();
            let refused = strict(&[Guarantee::OutOfDumps], 1 << 20, || {
                admit(true, false, true)
            });
            seen = Some((inner, required, refused));
        });
        let Some((inner, required, refused)) = seen else {
            panic!("{outer:?}");
        };
        assert!(matches!(inner, Ok(id) if id == here), "{inner:?}");
        assert_eq!(required, []);
        match refused {
            Err(StrictError::NotGuaranteed(Guarantee::OutOfDumps)) => assert!(
                matches!(
                    outer,
                    Err(StrictError::NotGuaranteed(Guarantee::OutOfDumps))
                ),
                "{outer:?}"
            ),
            // A system that gives no such stack refuses before the inner work runs.
            Err(StrictError::Stack(_)) => assert!(outer.is_ok(), "{outer:?}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(strict_refused(), None);
    }

    /// Inner strict work whose stack the system cannot make tells its caller alone: the outer
    /// work's answer is what the outer work makes of it.
    #[test]
    fn a_stack_the_inner_work_did_not_get_is_told_to_its_caller_alone() {
        let outer = within(0, || {
            let inner = strict(&[Guarantee::OutOfDumps], usize::MAX, || ());
            matches!(inner, Err(StrictError::Stack(_)))
        });
        assert!(matches!(outer, Ok(true)), "{outer:?}");
        assert_eq!(strict_refused(), None);
    }
}
