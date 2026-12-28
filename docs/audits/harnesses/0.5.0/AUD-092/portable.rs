//! Additional public calls for the Node run. An assertion failure traps in WebAssembly.
#![deny(unsafe_code)]

use secret_protection_core::{
    KeepAwake, Nfkd, NoSwap, StackError, StrictError, available_memory, lockable_bytes,
    restart_without_swap, strict, strict_active, with_cleared_stack_once,
};

// SAFETY: This standalone module exports just this function under a distinct name.
#[allow(unsafe_code, reason = "Node calls this single export by name")]
#[unsafe(no_mangle)]
pub extern "C" fn audit_092_portable() -> u32 {
    assert!(!strict_active());
    let refused = strict::<()>(&[], 32 * 1024, || panic!("the work must not run"));
    assert!(matches!(
        refused,
        Err(StrictError::Stack(StackError::Unsupported))
    ));
    assert!(!strict_active());
    let mut visits = 0;
    let result = with_cleared_stack_once(|| {
        visits += 1;
        with_cleared_stack_once(|| {
            visits += 1;
            41
        }) + 1
    });
    assert_eq!((visits, result), (2, 42));
    assert!(
        matches!(KeepAwake::new("public test"), Err(e) if e.kind() == std::io::ErrorKind::Unsupported)
    );
    assert_eq!(available_memory(), None);
    assert_eq!(lockable_bytes(), None);
    assert!(matches!(
        restart_without_swap("PUBLIC_092"),
        NoSwap::Unsupported
    ));
    for (input, expected) in [
        ("", ""),
        ("é", "e\u{301}"),
        ("①\u{a0}x", "1 x"),
        ("c\u{301}\u{327}", "c\u{327}\u{301}"),
    ] {
        let normalized = Nfkd::of(input);
        assert_eq!(normalized.bytes(), expected.len());
        assert_eq!(normalized.write().unwrap().as_bytes(), expected.as_bytes());
    }
    42
}
