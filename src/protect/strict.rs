//! [`strict`]: work in which every buffer this crate makes for a secret has the guarantees asked,
//! or none is made, on a protected stack of its own.

use std::any::Any;
use std::cell::Cell;
use std::fmt;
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
            reason = "the initializer is const; clippy 1.99 reports Android's thread_local! \
                      expansion in some builds and not in others"
        )
    )]
    static LACKING: Cell<u8> = const { Cell::new(0) };
}

thread_local! {
    /// The guarantees the strict work on this thread requires, as bits; none outside it.
    #[cfg_attr(
        target_os = "android",
        allow(
            clippy::missing_const_for_thread_local,
            reason = "the initializer is const; clippy 1.99 reports Android's thread_local! \
                      expansion in some builds and not in others"
        )
    )]
    static REQUIRED: Cell<u8> = const { Cell::new(0) };
    /// The first guarantee a buffer lacked in the strict work on this thread.
    #[cfg_attr(
        target_os = "android",
        allow(
            clippy::missing_const_for_thread_local,
            reason = "the initializer is const; clippy 1.99 reports Android's thread_local! \
                      expansion in some builds and not in others"
        )
    )]
    static REFUSED: Cell<Option<Guarantee>> = const { Cell::new(None) };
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
                "strict work was refused a buffer that is not {guarantee:?}"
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
/// panic. The first refusal is the answer, whatever the work made of it. Strict work inside strict
/// work runs where it is, requiring both; a thread the work starts is not strict until it calls
/// this itself, with [`strict_required`].
pub fn strict<R: Send>(
    required: &[Guarantee],
    stack_bytes: usize,
    work: impl FnOnce() -> R + Send,
) -> Result<R, StrictError> {
    let bits = required
        .iter()
        .fold(0, |bits, &guarantee| bits | bit(guarantee));
    let outer = REQUIRED.with(Cell::get);
    if outer != 0 {
        return within(outer | bits, work);
    }
    let stack = StackProperties {
        locked: bits & bit(Guarantee::Locked) != 0,
        out_of_dumps: bits & bit(Guarantee::OutOfDumps) != 0,
        out_of_children: bits & bit(Guarantee::OutOfChildren) != 0,
    };
    match run_on_protected_stack(stack_bytes, stack, move || within(bits, work)) {
        Ok(run) => run.value,
        Err(StackError::NotProtected(has)) => Err(StrictError::NotGuaranteed(
            lacking(bits, has.locked, has.out_of_dumps, has.out_of_children)
                .unwrap_or(Guarantee::Locked),
        )),
        Err(error) => Err(StrictError::Stack(error)),
    }
}

/// The guarantees the strict work on this thread requires; none outside strict work. A thread it
/// starts passes them to [`strict`], so that its buffers are held to them too.
pub fn strict_required() -> Vec<Guarantee> {
    let bits = REQUIRED.with(Cell::get);
    ALL.into_iter()
        .filter(|&guarantee| bits & bit(guarantee) != 0)
        .collect()
}

/// The first guarantee a buffer lacked in the strict work on this thread, already its answer:
/// long work can stop at its next checkpoint. `None` outside strict work.
pub fn strict_refused() -> Option<Guarantee> {
    REFUSED.with(Cell::get)
}

/// Runs `work` strict with `bits` on this thread, and answers its value, or the first refusal,
/// which the scope also leaves for strict work around it.
fn within<R>(bits: u8, work: impl FnOnce() -> R) -> Result<R, StrictError> {
    let scope = Scope::enter(bits);
    let done = catch_unwind(AssertUnwindSafe(work));
    let refused = REFUSED.with(Cell::get);
    drop(scope);
    match (done, refused) {
        (_, Some(guarantee)) => Err(StrictError::NotGuaranteed(guarantee)),
        (Ok(value), None) => Ok(value),
        (Err(panic), None) => resume_unwind(panic),
    }
}

/// Strict with `bits` while it lives, with no refusal yet; it puts back what was there, with a
/// refusal met inside added for strict work around it.
struct Scope {
    required: u8,
    refused: Option<Guarantee>,
}

impl Scope {
    fn enter(bits: u8) -> Self {
        Self {
            required: REQUIRED.with(|required| required.replace(bits)),
            refused: REFUSED.with(|refused| refused.replace(None)),
        }
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        REQUIRED.with(|required| required.set(self.required));
        // Outside strict work no refusal stays.
        let outer = self.required != 0;
        REFUSED.with(|refused| {
            let inner = refused.get().filter(|_| outer);
            refused.set(self.refused.or(inner));
        });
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
    let bits = REQUIRED.with(Cell::get);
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
            REFUSED.with(|refused| {
                if refused.get().is_none() {
                    refused.set(Some(guarantee));
                }
            });
            Err(SecretError::NotGuaranteed(guarantee))
        }
    }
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

    /// Outside strict work every buffer is admitted and nothing is required.
    #[test]
    fn outside_strict_work_nothing_is_required() {
        assert_eq!(admit(false, false, false), Ok(()));
        assert!(strict_required().is_empty());
        assert_eq!(strict_refused(), None);
    }

    /// The first guarantee a buffer lacks is the answer, from an error or an unwind alike; a
    /// panic of the work's own passes through where nothing was refused.
    #[test]
    fn the_first_refusal_is_the_answer() {
        let locked = bit(Guarantee::Locked) | bit(Guarantee::OutOfChildren);
        let refused = within(locked, || {
            assert_eq!(
                strict_required(),
                [Guarantee::Locked, Guarantee::OutOfChildren]
            );
            assert_eq!(admit(true, false, true), Ok(()));
            let first = admit(true, true, false);
            assert_eq!(
                first,
                Err(SecretError::NotGuaranteed(Guarantee::OutOfChildren))
            );
            assert_eq!(strict_refused(), Some(Guarantee::OutOfChildren));
            admit_or_end(false, true, true);
        });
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
        let own = catch_unwind(|| within::<()>(locked, || panic!("the work's own")));
        assert!(own.is_err());
        assert!(matches!(within(locked, || 7), Ok(7)));
    }

    /// Runs `work` strict with `bits` and gives its value, refused or not.
    fn strictly<R>(bits: u8, work: impl FnOnce() -> R) -> R {
        let _scope = Scope::enter(bits);
        work()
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
        let answers = strictly(locked, || {
            [
                Secret::try_with_capacity(8).err(),
                Secret::try_zeroed(8).err(),
                SecretVec::<u8>::try_with_capacity(8).err(),
                WorkArea::locked(8).err(),
            ]
        });
        assert_eq!(answers, [refusal; 4]);
        let (area, read) = strictly(locked, || {
            (
                WorkArea::new(8).is_none(),
                Secret::read_from(&b"public"[..], 64, &[]).is_err(),
            )
        });
        assert!(area && read);
        let ends: [Box<dyn FnOnce()>; 5] = [
            Box::new(|| drop(Secret::with_capacity(8))),
            Box::new(|| drop(Secret::zeroed(8))),
            Box::new(|| drop(SecretVec::<u8>::with_capacity(8))),
            Box::new(|| drop(ClosedSecret::with_capacity(8))),
            Box::new(|| drop(ClosedSecret::preferring_lock(8))),
        ];
        for end in ends {
            assert!(matches!(
                within(locked, end),
                Err(StrictError::NotGuaranteed(Guarantee::Locked))
            ));
        }
        LACKING.with(|lack| lack.set(0));
        let given = strictly(bit(Guarantee::OutOfChildren), || {
            Secret::try_with_capacity(8).is_ok() && WorkArea::new(8).is_some()
        });
        assert!(given);
    }

    /// Strict work inside strict work requires both, and its refusal is the outer work's too.
    #[test]
    fn inner_strict_work_requires_both_and_hands_its_refusal_out() {
        let outer = within(bit(Guarantee::Locked), || {
            let inner = strict(&[Guarantee::OutOfDumps], 1 << 20, || {
                assert_eq!(
                    strict_required(),
                    [Guarantee::Locked, Guarantee::OutOfDumps]
                );
                admit(true, false, true)
            });
            assert!(matches!(
                inner,
                Err(StrictError::NotGuaranteed(Guarantee::OutOfDumps))
            ));
            assert_eq!(strict_required(), [Guarantee::Locked]);
            "went on"
        });
        assert!(matches!(
            outer,
            Err(StrictError::NotGuaranteed(Guarantee::OutOfDumps))
        ));
    }
}
