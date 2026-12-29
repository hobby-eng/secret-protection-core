//! What a panic said, for the checks whose work panics on purpose: a panic of the crate's, or of
//! the check's own set-up, is not the one they wait for. The library's unit tests take it too.

use std::panic::{AssertUnwindSafe, catch_unwind};

/// What the panic that ended `work` said; `None` where `work` returned.
pub(crate) fn panic_of<T>(work: impl FnOnce() -> T) -> Option<String> {
    let thrown = catch_unwind(AssertUnwindSafe(work)).err()?;
    let said = thrown
        .downcast_ref::<&'static str>()
        .map(|said| (*said).to_owned())
        .or_else(|| thrown.downcast_ref::<String>().cloned());
    Some(said.unwrap_or_else(|| "a payload that is no text".to_owned()))
}

/// Work that returns has said nothing, and each panic says its own words, whether they were put
/// together or not.
#[test]
fn a_panic_is_told_by_its_own_words() {
    assert_eq!(panic_of(|| 7), None);
    assert_eq!(
        panic_of(|| panic!("the work's own")).as_deref(),
        Some("the work's own")
    );
    let number = std::hint::black_box(7);
    let said = panic_of(|| panic!("number {number}"));
    assert_eq!(said.as_deref(), Some("number 7"));
    let other = panic_of(|| std::panic::panic_any(number));
    assert_eq!(other.as_deref(), Some("a payload that is no text"));
}
