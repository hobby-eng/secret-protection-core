//! Check observable return values and thread-local state through the public API.
#![forbid(unsafe_code)]

use secret_protection_core::{
    strict, strict_active, strict_refused, strict_required, with_cleared_stack_once,
};
use std::{cell::Cell, thread};

const STACK_BYTES: usize = 512 * 1024;
const ROUNDS: usize = 16;

fn outside() {
    assert!(!strict_active());
    assert!(strict_required().is_empty());
    assert!(strict_refused().is_none());
}

fn inside() -> Result<usize, &'static str> {
    assert!(strict_active());
    assert!(strict_required().is_empty());
    assert!(strict_refused().is_none());
    // A thread started inside this call has a separate scope.
    let other = thread::spawn(strict_active);
    let seen = strict(&[], STACK_BYTES, || {
        with_cleared_stack_once(|| with_cleared_stack_once(strict_active))
    })
    .map_err(|_| "nested work was refused")?;
    assert!(seen && strict_active());
    assert!(!other.join().map_err(|_| "sibling failed")?);
    Ok(1)
}

#[cfg(panic = "unwind")]
fn unwind() {
    use std::panic::{catch_unwind, resume_unwind};
    // The caller must recover the same value it sent, including after nested work.
    let result = catch_unwind(|| {
        with_cleared_stack_once(|| {
            strict::<()>(&[], STACK_BYTES, || {
                assert!(strict_active());
                with_cleared_stack_once(|| resume_unwind(Box::new(ROUNDS)));
            })
        })
    });
    let Err(payload) = result else {
        unreachable!("the caller never received the unwind")
    };
    assert_eq!(payload.downcast_ref::<usize>(), Some(&ROUNDS));
    outside();
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    outside();
    let count = Cell::new(0);
    for _ in 0..ROUNDS {
        let value = with_cleared_stack_once(|| {
            // The wrapper accepts local state that cannot be sent to another thread.
            count.set(count.get() + 1);
            outside();
            let result = strict(&[], STACK_BYTES, inside);
            outside();
            result
        })??;
        assert_eq!(value, 1);
    }
    assert_eq!(count.get(), ROUNDS);
    #[cfg(panic = "unwind")]
    unwind();
    assert!(strict(&[], STACK_BYTES, strict_active)?);
    outside();
    println!(
        "{ROUNDS} rounds passed, unwind checked = {}",
        cfg!(panic = "unwind")
    );
    Ok(())
}
