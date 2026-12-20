//! Synthetic regression and boundary checks for the Linux audit.
use secret_protection_core::{
    Nfkd, Protection, PublishError, Secret, TerminalFilter, TerminalStream,
    run_passing_stop_signals,
};
use std::io::{self, Cursor};
use std::process::{Command, Stdio};

// timeout bounds the child even if the parent never closes the write end.
#[test]
fn a_relayed_command_receives_eof_like_a_direct_one() -> io::Result<()> {
    let mut child = Command::new("/usr/bin/timeout");
    child
        .args(["2", "/usr/bin/cat"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null());
    assert_eq!(child.status()?.code(), Some(0));
    assert_eq!(run_passing_stop_signals(&mut child)?.code(), 0);
    Ok(())
}

fn pass(filter: &mut TerminalFilter, channel: TerminalStream, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    filter.filter(channel, bytes, |piece| out.extend_from_slice(piece));
    filter.delivered(channel, true);
    out
}

// A terminator may itself be divided across two writes. The other stream stays independent.
fn strings(ending: &str) -> (usize, usize) {
    let mut total = 0;
    let mut wrong = 0;
    for opening in ["\u{90}", "\u{98}", "\u{9d}", "\u{9e}", "\u{9f}", "\x1b]"] {
        let sequence = format!("A{opening}title{ending}B");
        for cut in 0..=sequence.len() {
            let (head, tail) = sequence.as_bytes().split_at(cut);
            let mut filter = TerminalFilter::new();
            let mut output = pass(&mut filter, TerminalStream::Output, head);
            assert_eq!(pass(&mut filter, TerminalStream::Error, b"x"), b"x");
            output.extend(pass(&mut filter, TerminalStream::Output, tail));
            output.extend(pass(&mut filter, TerminalStream::Output, b"C"));
            total += 1;
            wrong += usize::from(output != b"ABC");
        }
    }
    (total, wrong)
}

#[test]
fn the_seven_bit_terminator_restores_text_at_every_split() {
    assert_eq!(strings("\x1b\\"), (72, 0));
}

#[test]
fn the_utf8_terminator_restores_text_at_every_split() {
    assert_eq!(strings("\u{9c}"), (72, 0));
}

#[test]
fn only_the_csi_body_counts_towards_the_drawing_limit() {
    for length in [31, 32, 33] {
        let sequence = format!("\x1b[{}m", "0".repeat(length));
        let got = pass(
            &mut TerminalFilter::new(),
            TerminalStream::Output,
            sequence.as_bytes(),
        );
        if length > 32 {
            assert!(got.is_empty());
        } else {
            assert_eq!(got, sequence.as_bytes());
        }
    }
}

#[test]
fn write_scope_text_allows_for_other_low_integrity_locations() {
    let label = Protection::FolderWrites.to_string();
    assert!(label.contains("folder"));
    assert!(!label.contains("only beneath"), "{label}");
}

#[test]
fn a_failed_identity_check_does_not_prove_the_name_changed() {
    let label = PublishError::Replaced("public.txt".into()).to_string();
    assert!(label.contains("public.txt"));
    assert!(!label.contains("no longer leads"), "{label}");
}

#[test]
fn a_reader_never_consumes_past_the_first_excess_byte() -> io::Result<()> {
    for most in [0, 1, 16383, 16384, 16385, 32768] {
        for len in [most, most + 1, most + 2] {
            let mut input = Cursor::new(vec![7u8; len]);
            let result = Secret::read_from(&mut input, most, &[]);
            if len == most {
                assert_eq!(result?.as_bytes(), input.get_ref());
            } else {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::FileTooLarge);
            }
            assert_eq!(input.position(), len.min(most + 1) as u64);
        }
    }
    Ok(())
}

#[test]
fn one_compatibility_ligature_expands_beyond_a_32_bit_count_when_repeated() {
    // U+FDFA, Unicode compatibility mapping. Use a single scalar and arithmetic only.
    let expected = "\u{635}\u{644}\u{649} \u{627}\u{644}\u{644}\u{647} \u{639}\u{644}\u{64a}\u{647} \u{648}\u{633}\u{644}\u{645}";
    let expansion = Nfkd::of("\u{fdfa}");
    assert_eq!(expansion.bytes(), 33);
    assert_eq!(expansion.write().unwrap().as_str(), Some(expected));
    let repeats = 130_150_525_u64;
    assert!(repeats * 3 < 1 << 31);
    assert_eq!(repeats * expected.len() as u64, u64::from(u32::MAX) + 30);
}
