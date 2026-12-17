//! Bounded, isolated public API checks for the Linux candidate. Run one mode per process.
use secret_protection_core as spc;
use spc::{
    Isolation, Keystroke, Options, Outcome, Protection, Secret, TerminalFilter, TerminalStream,
    Worker,
};
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;
mod system;

type Result = std::result::Result<(), Box<dyn std::error::Error>>;
const MARKER: &str = "SPC_AUD062_RESTARTED";
const LITERAL: &str = "archive-${SPC_PUBLIC_TEST}.txt";

fn main() -> Result {
    if spc::serve(64, |data| {
        let mut answer = Secret::with_capacity(64);
        assert!(answer.push(data).is_ok());
        answer
    }) {
        return Ok(());
    }
    let mode = std::env::args().nth(1).ok_or("missing mode")?;
    match mode.as_str() {
        "reader" => {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(io::stdin().read(&mut [0u8]));
            });
            if !matches!(rx.recv_timeout(Duration::from_secs(1)), Ok(Ok(0))) {
                std::process::exit(91);
            }
        }
        "pipes" => {
            let mut command = Command::new(std::env::current_exe()?);
            command.arg("reader").stdin(Stdio::piped());
            let control = command.status()?.code();
            let passed = spc::run_passing_stop_signals(&mut command)?.code();
            println!("Command::status {control:?}, relay {passed}. 91 means no EOF in one second.");
            assert_eq!(control, Some(0));
            assert_eq!(passed, 0);
        }
        "brief" => std::thread::sleep(Duration::from_millis(300)),
        "wait" => system::wait()?,
        "restart" => {
            let found = spc::restart_without_swap(MARKER);
            let arg = std::env::args().nth(2).ok_or("missing argument")?;
            println!("Restart {found:?}, argument {arg:?}");
            if std::env::var_os(MARKER).is_none() {
                return Err("no restart on this host".into());
            }
            assert_eq!(arg, LITERAL);
        }
        "window" => {
            let (tx, rx) = std::sync::mpsc::channel();
            let sibling = std::thread::spawn(move || rx.recv());
            let report = Isolation::enter_for_window();
            let scope = report
                .measures()
                .into_iter()
                .find(|m| m.protection == Protection::WholeProcess)
                .ok_or("no scope")?;
            println!(
                "Live sibling, window {scope:?}, sockets {:?}",
                report.outcome(Protection::NoNewSockets)
            );
            tx.send(())?;
            sibling.join().map_err(|_| "thread failed")??;
            assert_eq!(scope.outcome, Outcome::Confirmed);
            assert_eq!(
                report.outcome(Protection::NoNewSockets),
                Outcome::NotRequested
            );
            assert!(!scope.evidence.contains("TSYNC"));
        }
        "count" => {
            let before = spc::unlocked_counts();
            let mut empty = Secret::read_from(io::empty(), 1, &[])?;
            assert!(empty.as_bytes().is_empty() && !empty.is_locked());
            let at_eof = spc::unlocked_counts();
            empty.push(b"x")?;
            let after = spc::unlocked_counts();
            println!(
                "Buffers before {}, at EOF {}, after first byte {}",
                before.buffers, at_eof.buffers, after.buffers
            );
            assert_eq!(before, at_eof);
            assert_eq!(after.buffers, before.buffers + 1);
        }
        "streams" => system::streams()?,
        "mapping" => system::mapping()?,
        "keys" => system::keys()?,
        "session" => system::session()?,
        "worker" => worker()?,
        "save" => save()?,
        "limits" => system::limits()?,
        "text" => text()?,
        "c1" => {
            let bytes = "a\u{9d}0;title\u{9c}b".as_bytes();
            for split in 0..=bytes.len() {
                let mut f = TerminalFilter::new();
                let mut out = Vec::new();
                for b in [&bytes[..split], &bytes[split..]] {
                    f.filter(TerminalStream::Output, b, |s| out.extend_from_slice(s));
                    f.delivered(TerminalStream::Output, true);
                }
                assert_eq!(out, b"ab");
            }
        }
        "strict" => {
            let nested = spc::strict(&[], 1 << 20, || {
                spc::strict(&[spc::Guarantee::Locked], usize::MAX, || ())
            });
            println!("Nested stack setup {nested:?}");
            assert!(matches!(nested, Ok(Err(spc::StrictError::Stack(_)))));
        }
        _ => return Err("unknown mode".into()),
    }
    Ok(())
}

fn worker() -> Result {
    let mut worker = Worker::start_within(Options::new(), &[], Duration::from_secs(5))?;
    let cancel = std::sync::atomic::AtomicBool::new(true);
    assert!(matches!(
        worker.call_cancellable(b"none", 0, &cancel, None)?,
        spc::CallEnd::Cancelled
    ));
    assert!(!worker.given_up());
    for n in 0..=64 {
        let bytes = vec![u8::try_from(n)?; n];
        assert_eq!(
            worker
                .call_within(&bytes, n, Duration::from_secs(1))?
                .as_bytes(),
            bytes
        );
    }
    assert!(worker.call(b"ab", 1).is_err());
    assert!(worker.given_up());
    assert!(matches!(worker.call(b"a",1),Err(e) if e.kind()==io::ErrorKind::BrokenPipe));
    println!("Pre-cancel, 65 bounded exchanges, rejection and terminal state passed");
    Ok(())
}

fn text() -> Result {
    let mut count = 0;
    for c in (0..=0x10ffff).filter_map(char::from_u32) {
        let encoded = Keystroke::Char(c).to_bytes();
        let mut bytes = [0; 4];
        let utf = c.encode_utf8(&mut bytes);
        assert_eq!(encoded.as_bytes()[0], 1);
        assert_eq!(&encoded.as_bytes()[1..], utf.as_bytes());
        assert!(Keystroke::from_bytes(encoded.as_bytes()) == Some(Keystroke::Char(c)));
        assert!(Keystroke::from_bytes(&encoded.as_bytes()[..utf.len()]).is_none());
        count += 1;
    }
    assert_eq!(count, 1_112_064);
    let input = b"A\xc3\xa9\x1b[?1049h\x1b]0;discard\x07B\x1b[0m";
    for cut in 0..=input.len() {
        let mut filter = TerminalFilter::one_screen();
        let mut output = Vec::new();
        for chunk in [&input[..cut], &input[cut..]] {
            filter.filter(TerminalStream::Output, chunk, |b| {
                output.extend_from_slice(b)
            });
            filter.delivered(TerminalStream::Output, true);
        }
        assert_eq!(output, b"A\xc3\xa9\x1b[?1049hB\x1b[0m");
        assert_eq!(filter.left_up().len(), 1);
        filter.filter(TerminalStream::Error, b"\x1b[?1049l", |_| {});
        filter.delivered(TerminalStream::Error, true);
        assert!(filter.left_up().is_empty());
    }
    for (given, want) in [
        ("\u{fb01}\u{00a0}\u{c5}", "fi A\u{30a}"),
        ("a\u{315}\u{300}", "a\u{300}\u{315}"),
        ("\u{ac01}", "\u{1100}\u{1161}\u{11a8}"),
    ] {
        let plan = spc::Nfkd::of(given);
        assert_eq!(plan.bytes(), want.len());
        assert_eq!(plan.write()?.as_str(), Some(want));
    }
    assert_eq!(spc::Nfkd::of("\u{fdfa}").bytes(), 33);
    println!(
        "{count} scalar encodings, {} stream cuts and 4 normalization cases passed",
        input.len() + 1
    );
    Ok(())
}

fn save() -> Result {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("spc-062-save-{}", std::process::id()));
    spc::new_private_folder(&dir)?;
    let path = dir.join("public");
    let refused = spc::publish_new_file(&path, |file| {
        file.write_all(b"partial")?;
        Err(io::Error::other("synthetic refusal"))
    });
    assert!(matches!(refused, Err(spc::PublishError::Io(_))));
    assert!(std::fs::read_dir(&dir)?.next().is_none());
    spc::publish_new_file(&path, |file| file.write_all(b"published"))?;
    assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o600);
    assert!(matches!(
        spc::publish_new_file(&path, |_| Ok(())),
        Err(spc::PublishError::Taken(_))
    ));
    assert_eq!(std::fs::read(&path)?, b"published");
    let group = dir.join("group");
    spc::publish_new_folder(&group, |folder| {
        for invalid in ["", "..", ".", "x/", "x/y", "x\0y"] {
            assert!(
                matches!(folder.new_file(invalid),Err(e) if e.kind()==io::ErrorKind::InvalidInput)
            );
        }
        folder
            .new_folder("one")?
            .new_file("two")?
            .write_all(b"whole")
    })?;
    assert_eq!(std::fs::read(group.join("one/two"))?, b"whole");
    assert!(spc::remove_left().is_empty());
    std::fs::remove_file(group.join("one/two"))?;
    std::fs::remove_dir(group.join("one"))?;
    std::fs::remove_dir(group)?;
    std::fs::remove_file(path)?;
    std::fs::remove_dir(dir)?;
    println!("Cleanup, mode, no-clobber and nested publication passed");
    Ok(())
}
