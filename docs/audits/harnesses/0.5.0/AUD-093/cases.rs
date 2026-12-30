//! Check ordinary save diagnostics and the visible output of ASCII character set selection.
#![forbid(unsafe_code)]
use secret_protection_core::{
    PublishError, SaveOptions, TerminalFilter, TerminalStream, new_private_file,
};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

fn expect_match(matches: bool) {
    if !matches {
        std::process::exit(1);
    }
}

fn text() {
    let mut mismatches = 0;
    let mut cases = 0;
    for (bytes, expected) in [
        (&b"A\x1b[0mZ"[..], &b"A\x1b[0mZ"[..]),
        (b"A\x1b(B\x1b[0mZ", b"A\x1b[0mZ"),
        (b"A\x1b(0\x1b(BZ", b"AZ"),
    ] {
        let mut bad = 0;
        for split in 0..=bytes.len() {
            let mut got = Vec::new();
            let mut filter = TerminalFilter::new();
            for part in [&bytes[..split], &bytes[split..]] {
                filter.filter(TerminalStream::Output, part, |chunk| {
                    got.extend_from_slice(chunk)
                });
                filter.delivered(TerminalStream::Output, true);
            }
            if got != expected {
                bad += 1;
            }
            if split == 0 {
                println!("input {bytes:?} expected {expected:?} observed {got:?}");
            }
            cases += 1;
        }
        println!("different {bad} of {}", bytes.len() + 1);
        mismatches += bad;
    }
    println!("Compared {cases} chunk boundaries, {mismatches} differences.");
    expect_match(mismatches == 0);
}

fn mask(root: &Path, expected: u32) {
    let plain = root.join("mode");
    let created = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&plain)
        .unwrap();
    let actual = created.metadata().unwrap().permissions().mode() & 0o777;
    println!("same directory, requested 0600, observed {actual:04o}");
    assert_eq!(actual, expected);
    let result = new_private_file(&root.join("public"));
    if actual == 0o600 {
        result.unwrap();
        return;
    }
    let err = result.unwrap_err();
    println!("private file refusal {err}");
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    expect_match(
        !err.to_string()
            .contains("file system keeps no private modes"),
    );
}

fn beside(root: &Path) {
    let options = SaveOptions::new().stage_beside();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    options.try_folder(root).unwrap();
    fs::set_permissions(root, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(root.metadata().unwrap().permissions().mode() & 0o777, 0o755);
    let err = options.try_folder(root).unwrap_err();
    println!("0700 accepted, 0755 refused with {err}");
    expect_match(!err.to_string().contains("others may change"));
}

fn taken(root: &Path) {
    let from = root.join("reserved");
    let to = root.join("moved");
    let options = SaveOptions::new();
    let mut reserved = options.reserve_file(&from).unwrap();
    reserved.fill(|file| file.write_all(b"abc")).unwrap();
    let collision = options
        .publish_file(&from, |_| panic!("unexpected write"))
        .unwrap_err();
    assert!(matches!(collision, PublishError::Taken(_)));
    fs::rename(&from, &to).unwrap();
    let error = reserved.fill(|_| panic!("second write")).unwrap_err();
    assert!(matches!(error, PublishError::Taken(_)));
    assert!(!from.try_exists().unwrap());
    assert_eq!(fs::read(&to).unwrap(), b"abc");
    println!("collision {collision}\nafter rename {error}\nold name absent, moved content intact");
    expect_match(!error.to_string().contains("exists already"));
}

fn main() {
    let root = std::env::current_dir().unwrap();
    match std::env::args().nth(1).as_deref() {
        Some("text") => text(),
        Some("detached") => {
            let session = secret_protection_core::leads_session();
            let outcome = secret_protection_core::give_up_terminal();
            println!("detached session leader {session:?} giving up the terminal {outcome:?}");
            assert_eq!(session, Some(true));
            outcome.unwrap();
        }
        Some("mode") => mask(&root, 0o400),
        Some("control") => mask(&root, 0o600),
        Some("beside") => beside(&root),
        Some("taken") => taken(&root),
        _ => panic!("expected one case name"),
    }
}
