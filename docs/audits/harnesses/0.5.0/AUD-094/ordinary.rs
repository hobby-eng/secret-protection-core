//! Public callers for the changes between the tag and the audited commit.
#![forbid(unsafe_code)]

use secret_protection_core::{
    SaveOptions, TerminalFilter, TerminalStream, strict, strict_active, strict_required,
    with_cleared_stack_once,
};
use std::path::Path;
use std::thread;

const STACK_BYTES: usize = 1 << 20;

fn nested_work() {
    assert!(!strict_active());
    let result = with_cleared_stack_once(|| {
        strict(&[], STACK_BYTES, || {
            let outer = thread::current().id();
            assert!(strict_active());
            assert!(strict_required().is_empty());
            assert!(!thread::spawn(strict_active).join().unwrap());
            let nested = with_cleared_stack_once(|| {
                strict(&[], STACK_BYTES, || {
                    assert!(strict_active());
                    thread::current().id()
                })
                .unwrap()
            });
            assert_eq!(outer, nested);
            assert!(strict_active());
            String::from("public")
        })
        .unwrap()
    });
    assert_eq!(result, "public");
    assert!(!strict_active());
    assert!(strict_required().is_empty());
}

fn folders(root: &Path) {
    let options = SaveOptions::new();
    let first = root.join("public");
    let second = first.join("café");
    let last = second.join("child");
    assert_eq!(
        options.make_folders(&last).unwrap(),
        [first, second, last.clone()]
    );
    assert!(options.make_folders(&last).unwrap().is_empty());
    let file = last.join("file");
    std::fs::write(&file, b"public").unwrap();
    assert!(options.make_folders(&file.join("another")).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), b"public");
    assert_eq!(std::fs::read_dir(last).unwrap().count(), 1);
}

fn filters() {
    // The error stream carries its own printable character between the two output writes.
    let mut comparisons = 0;
    for make in [TerminalFilter::new, TerminalFilter::one_screen] {
        for (source, expected) in [
            ("café\u{1b}(B🎵", "café🎵"),
            ("A\u{1b}(0B\u{1b}(BC", "ABC"),
            ("X\u{1b}(B\u{1b}[0mY", "X\u{1b}[0mY"),
            ("中文\u{1b}#8Z", "中文Z"),
        ] {
            let bytes = source.as_bytes();
            for left in 0..=bytes.len() {
                for right in left..=bytes.len() {
                    let mut filter = make();
                    let mut output = Vec::new();
                    let mut errors = Vec::new();
                    for part in [&bytes[..left], &bytes[left..right], &bytes[right..]] {
                        filter.filter(TerminalStream::Output, part, |s| {
                            output.extend_from_slice(s)
                        });
                        filter.delivered(TerminalStream::Output, true);
                        filter.filter(TerminalStream::Error, b"E", |s| errors.extend_from_slice(s));
                        filter.delivered(TerminalStream::Error, true);
                    }
                    assert_eq!(output, expected.as_bytes(), "{left} to {right}");
                    assert_eq!(errors, b"EEE");
                    comparisons += 1;
                }
            }
        }
    }
    println!("{comparisons} split and interleaved writes matched.");
}

fn main() {
    nested_work();
    folders(&std::env::current_dir().unwrap());
    filters();
    println!("Nested calls and folder results matched.");
}
