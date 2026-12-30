//! `Nfkd` against the official `NormalizationTest.txt` of Unicode, whose path is the one argument, by
//! the two rules that stand at the file's head: the NFKD of each of a line's five columns is its fifth,
//! and a code point that no line of Part 1 begins with is its own NFKD. Fails at any difference.

use std::process::ExitCode;

use secret_protection_core::Nfkd;

/// Whether the library's NFKD of `text` is `expected`, in the length told first and in every byte.
fn agrees(text: &str, expected: &str) -> bool {
    let counted = Nfkd::of(text);
    counted.bytes() == expected.len()
        && counted.write().is_ok_and(|written| written.as_bytes() == expected.as_bytes())
}

fn text(column: &str) -> String {
    let code = |digits| char::from_u32(u32::from_str_radix(digits, 16).unwrap()).unwrap();
    column.split(' ').map(code).collect()
}

fn main() -> ExitCode {
    // The comparison notices a composed letter and a ligature left as they are, and marks out of order.
    assert!(agrees("\u{e9}\u{fb01}", "e\u{301}fi") && !agrees("\u{e9}", "\u{e9}"));
    assert!(!agrees("\u{fb01}", "\u{fb01}") && !agrees("a\u{301}\u{327}", "a\u{301}\u{327}"));
    let path = std::env::args().nth(1).expect("the path of NormalizationTest.txt");
    let file = std::fs::read_to_string(path).unwrap();
    let (mut part, mut listed) = (String::new(), std::collections::HashSet::new());
    let (mut lines, mut compared, mut off) = (0, 0, 0);
    let mut hold = |text: &str, expected: &str| {
        compared += 1;
        if !agrees(text, expected) {
            off += 1;
            if off <= 20 {
                println!("differs: {:.200}", text.escape_unicode().to_string());
            }
        }
    };
    for line in file.lines().map(|line| line.split('#').next().unwrap().trim()) {
        if line.is_empty() {
            continue;
        }
        if line.starts_with('@') {
            part = line.to_owned();
            continue;
        }
        let columns: Vec<String> = line.trim_end_matches(';').split(';').map(text).collect();
        assert_eq!(columns.len(), 5, "{line}");
        lines += 1;
        if part == "@Part1" {
            let mut only = columns[0].chars();
            listed.insert(only.next().unwrap());
            assert!(only.next().is_none(), "{line}");
        }
        columns.iter().for_each(|column| hold(column, &columns[4]));
    }
    // Each after a letter, past which no mark moves, so that a thousand share one buffer.
    let alone: Vec<char> = ('\0'..=char::MAX).filter(|one| !listed.contains(one)).collect();
    for some in alone.chunks(1000) {
        let text: String = some.iter().flat_map(|&one| ['x', one]).collect();
        hold(&text, &text);
    }
    let (listed, alone) = (listed.len(), alone.len());
    println!("{lines} lines, {listed} code points listed and {alone} not, {compared} comparisons, {off} differ");
    if lines > 18_000 && listed > 0 && off == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
