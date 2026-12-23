//! The functions new since `af9e0ff` that the guide gives for "All" and that a program on
//! WebAssembly can reach, each asked for the answer the documents name. 1 for a group whose
//! answers all hold, 0 for one that has another, a trap where a call reaches what is not there.
use std::io::{self, ErrorKind};
use std::path::Path;

use secret_protection_core as spc;
use spc::{
    ClosedSecret, OpenFileError, PathPlace, PublishError, SaveOptions, Secret, SecretText,
    StackError, StackProperties, StopHandling, SwapError, TerminalKept,
};

fn refused(error: &io::Error) -> bool {
    error.kind() == ErrorKind::Unsupported
}

fn publishing_refused(error: &PublishError) -> bool {
    matches!(error, PublishError::Io(error) if refused(error))
}

#[unsafe(no_mangle)]
pub extern "C" fn isolation_and_session() -> u32 {
    u32::from(
        spc::give_up_terminal() == Err(TerminalKept::Unsupported)
            && spc::leads_session().is_none()
            && spc::hardened_signature().is_none(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn files_refuse() -> u32 {
    let path = Path::new("x");
    let opened = spc::open_regular_file(path);
    let saved = SaveOptions::new().publish_file(path, |_| Ok(()));
    let reserved = SaveOptions::new().allow_open_volume().reserve_file(path);
    u32::from(
        matches!(opened, Err(OpenFileError::Io(error)) if refused(&error))
            && saved.is_err_and(|error| publishing_refused(&error))
            && reserved.is_err_and(|error| refused(&error))
            && spc::path_place(path) == PathPlace::Unsupported,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn folders_refuse() -> u32 {
    let path = Path::new("x");
    let options = SaveOptions::new().reserve_name().stage_beside();
    let saved = options.publish_folder(path, |_| Ok(()));
    let made = options.make_folders(path);
    u32::from(
        saved.is_err_and(|error| publishing_refused(&error))
            && made.is_err_and(|error| refused(&error)),
    )
}

/// `SaveOptions::try_folder`, by itself, as it is the one expected to trap.
#[unsafe(no_mangle)]
pub extern "C" fn a_folder_tried() -> u32 {
    let tried = SaveOptions::new().try_folder(Path::new("x"));
    u32::from(tried.is_err_and(|error| publishing_refused(&error)))
}

#[unsafe(no_mangle)]
pub extern "C" fn buffers() -> u32 {
    let whole = Secret::read_exact_from(&b"four"[..], 4, &[]);
    let short = Secret::read_exact_from(&b"four"[..], 5, &[]);
    u32::from(
        whole.is_ok_and(|secret| secret.as_bytes() == b"four")
            && short.is_err()
            && ClosedSecret::try_preferring_lock(16).is_ok()
            && ClosedSecret::try_with_capacity(16).is_ok(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn text() -> u32 {
    let mut text = SecretText::copy_of("four");
    let full = text.push_str("s").is_err();
    let given = text.as_secret().as_bytes() == b"four";
    let back = SecretText::from_secret(text.into_secret());
    let refused = Secret::read_exact_from(&[0xff_u8][..], 1, &[]).map(SecretText::from_secret);
    let mut grown = SecretText::with_capacity(8);
    let pushed = grown.push('\u{e9}').is_ok() && grown.push_str("x").is_ok();
    grown.truncate(1);
    // Nothing is locked, or kept out of dumps and children, on WebAssembly.
    let plain = cfg!(not(target_arch = "wasm32"))
        || !(grown.is_locked() || grown.is_out_of_dumps() || grown.is_out_of_children());
    let locked = SecretText::locked(8).is_err() == cfg!(target_arch = "wasm32");
    u32::from(
        full && given
            && back.is_ok_and(|text| &*text == "four")
            && matches!(refused, Ok(Err(_)))
            && pushed
            && grown.is_empty()
            && grown.capacity() == 8
            && plain
            && locked
            && grown.require(&[]).is_ok()
            && SecretText::try_with_capacity(8).is_ok(),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn stacks_and_swap() -> u32 {
    let least = StackProperties::default();
    let waited = spc::run_on_protected_stack_with(32 * 1024, least, |_| ());
    let beside = spc::spawn_on_protected_stack(32 * 1024, least, |_| ());
    u32::from(
        matches!(waited, Err(StackError::Unsupported))
            && matches!(beside, Err(StackError::Unsupported))
            && spc::swap_state() == Err(SwapError::Unsupported)
            && spc::hibernation_possible() == Err(SwapError::Unsupported),
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn signals() -> u32 {
    let installed = StopHandling::new().unblock_signals().install();
    u32::from(
        installed.is_err_and(|error| refused(&error)) && spc::repeated_stop_signal().is_none(),
    )
}
