//! Companion tests for Windows-independent WebAssembly fallbacks and normalization.
#![cfg(target_arch = "wasm32")]

use secret_protection_core as spc;
use std::io::{self, ErrorKind};
use std::path::Path;

fn unavailable<T>(value: io::Result<T>) -> bool {
    value.is_err_and(|error| error.kind() == ErrorKind::Unsupported)
}

/// Returns the number of passed assertions. All calls are import-free.
#[allow(
    unsafe_code,
    reason = "WebAssembly entry point with a unique export name"
)]
#[unsafe(no_mangle)]
pub extern "C" fn extra_checks() -> u32 {
    let path = Path::new("synthetic");
    let rejected = |result: Result<(), spc::PublishError>| matches!(result, Err(spc::PublishError::Io(e)) if e.kind()==ErrorKind::Unsupported);
    let mut entered = false;
    let strict = spc::strict(&[spc::Guarantee::Locked], 65536, || entered = true);
    let mut attempted = false;
    let file = spc::publish_new_file(path, |_| {
        attempted = true;
        Ok(())
    });
    let folder = spc::publish_new_folder(path, |_| {
        attempted = true;
        Ok(())
    });
    let text = spc::Nfkd::of("\u{ac01}\u{fb01}\u{00e9}");
    let expected = "\u{1100}\u{1161}\u{11a8}fie\u{301}";
    let checks = [
        spc::restart_without_swap("PUBLIC") == spc::NoSwap::Unsupported,
        !spc::swap_forbidden(),
        spc::available_memory().is_none(),
        spc::lockable_bytes().is_none(),
        !spc::core_dumps_off(),
        unavailable(spc::KeepAwake::new("public")),
        unavailable(spc::StopHandling::new().install()),
        unavailable(spc::on_stop_signal(|_| {})),
        unavailable(spc::new_private_file(path)),
        unavailable(spc::new_private_folder(path)),
        unavailable(spc::rename_new(path, path)),
        rejected(file),
        rejected(folder),
        !attempted && spc::remove_left().is_empty(),
        matches!(
            strict,
            Err(spc::StrictError::Stack(spc::StackError::Unsupported))
        ) && !entered,
        spc::strict_required().is_empty() && spc::strict_refused().is_none(),
        text.bytes() == expected.len(),
        text.write().is_ok_and(|s| s.as_str() == Some(expected)),
        spc::Secret::try_with_capacity(usize::MAX).is_err(),
        spc::Secret::read_from(&b"abc"[..], 2, &[])
            .is_err_and(|e| e.kind() == ErrorKind::FileTooLarge),
        spc::Secret::read_from(&b"abc"[..], 3, &[spc::Guarantee::Locked])
            .is_err_and(|e| e.kind() == ErrorKind::Other),
        spc::ClosedSecret::locked(1).is_err(),
    ];
    checks.iter().map(|v| u32::from(*v)).sum()
}
