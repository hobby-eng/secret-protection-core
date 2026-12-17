//! Public consumer checks for operations with sparse external use in the baseline tests.
use secret_protection_core as spc;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;

#[test]
fn a_private_save_preserves_non_unicode_names_and_existing_files()
-> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::temp_dir().join(format!("spc-aud063-{}", std::process::id()));
    // This exclusive create is the ownership check. Never clean up an existing directory.
    spc::new_private_folder(&root)?;
    assert_eq!(fs::metadata(&root)?.permissions().mode() & 0o077, 0);
    assert_eq!(
        spc::new_private_folder(&root).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    let name = std::ffi::OsStr::from_bytes(b"public  \xff");
    let file = root.join(name);
    let other = root.join("other");
    spc::new_private_file(&file)?.write_all(b"original")?;
    assert_eq!(fs::metadata(&file)?.permissions().mode() & 0o077, 0);
    spc::new_private_file(&other)?.write_all(b"second")?;
    assert_eq!(
        spc::rename_new(&other, &file).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&file)?, b"original");
    assert_eq!(fs::read(&other)?, b"second");

    let folder = root.join("published");
    spc::publish_new_folder(&folder, |held| {
        assert_eq!(
            held.new_folder("..").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        held.new_folder("inside")?
            .new_file(name)?
            .write_all(b"public")
    })?;
    let nested = folder.join("inside").join(name);
    assert_eq!(fs::read(&nested)?, b"public");
    assert!(spc::remove_left().is_empty());
    fs::remove_file(nested)?;
    fs::remove_dir(folder.join("inside"))?;
    fs::remove_dir(folder)?;
    fs::remove_file(other)?;
    fs::remove_file(file)?;
    fs::remove_dir(root)?;
    Ok(())
}

#[test]
fn configured_reading_preserves_limits_and_character_boundaries() {
    for n in [0, 1, usize::MAX] {
        let r = spc::Reading::new()
            .cleared_stack(n)
            .stack_margin(n)
            .dropped(n)
            .control_keys(spc::ControlKeys::Keep);
        assert_eq!(
            r.cleared_stack_bytes(),
            n.max(spc::Reading::LEAST_CLEARED_STACK_BYTES)
        );
        assert_eq!(r.stack_margin_bytes(), n.max(spc::STACK_END_MARGIN_BYTES));
        assert_eq!(r.dropped_bytes(), n.max(spc::Reading::LEAST_DROPPED_BYTES));
        assert_eq!(r.control_key_handling(), spc::ControlKeys::Keep);
    }
    let mut line = spc::SecretLine::with_capacity(5);
    line.push('a').unwrap();
    line.push('\u{1f600}').unwrap();
    assert!(line.push('b').is_err());
    assert_eq!(line.characters(), 2);
    line.remove_last();
    assert_eq!(line.as_secret().as_bytes(), b"a");
    let mut values = spc::SecretVec::from_vec(vec![1_u32, 2, 3]);
    values.truncate(1);
    assert_eq!(&values[..], &[1]);
}

#[test]
fn stop_codes_and_cancel_intent_are_distinct() {
    use spc::StopSignal::{Hangup, Interrupt, Quit, Terminate};
    for (signal, status, cancel) in [
        (Hangup, 129, false),
        (Interrupt, 130, true),
        (Quit, 131, true),
        (Terminate, 143, false),
    ] {
        assert_eq!(signal.exit_status(), status);
        assert_eq!(signal.is_cancel(), cancel);
    }
}

#[test]
fn redirected_streams_offer_no_screen() {
    assert!(
        !io::stdin().is_terminal() && !io::stdout().is_terminal() && !io::stderr().is_terminal()
    );
    assert!(!spc::PrivateScreen::shows_output());
    assert_eq!(spc::terminal_size(), None);
    assert!(!spc::terminal_acts_on_sequences());
}
