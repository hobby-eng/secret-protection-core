//! Independent callers with public Unicode data, short keystroke sequences and byte counts.
#![forbid(unsafe_code)]
use secret_protection_core::{
    Keystroke::{self, Char, Clear, RemoveLast},
    Secret, SecretLine, SecretText, displayable, undisplayable,
};
use std::{borrow::Cow, io::Cursor, io::ErrorKind};

fn scalars(expected: &[u8]) {
    assert_eq!(expected.len(), 0x110000);
    let mut count = 0;
    let mut escaped = 0;
    let mut bytes = [0; 4];
    for character in (0..=0x10ffff).filter_map(char::from_u32) {
        let hidden = expected[character as usize] == 1;
        assert_eq!(
            undisplayable(character),
            hidden,
            "U+{:04X}",
            character as u32
        );
        let text = character.encode_utf8(&mut bytes);
        let displayed = displayable(text);
        if hidden {
            assert_eq!(displayed, format!("\\u{{{:x}}}", character as u32));
            escaped += 1;
        } else {
            assert!(matches!(displayed, Cow::Borrowed(_)));
            assert_eq!(displayed.as_bytes(), text.as_bytes());
        }
        let key = Char(character);
        let encoded = key.to_bytes();
        let (tag, body) = encoded.as_bytes().split_first().unwrap();
        assert_eq!(*tag, 1);
        assert_eq!(body, text.as_bytes());
        assert_eq!(Keystroke::from_bytes(encoded.as_bytes()), Some(key));
        count += 1;
    }
    assert_eq!(count, 1_112_064);
    for (key, expected) in [(RemoveLast, 2u8), (Clear, 3)] {
        assert_eq!(key.to_bytes().as_bytes(), &[expected]);
        assert_eq!(Keystroke::from_bytes(&[expected]), Some(key));
    }
    println!(
        "Matched {count} Unicode scalars, {escaped} escaped. All keystroke encodings matched."
    );
}

fn sequences() {
    let keys = [
        Char('a'),
        Char('ù'),
        Char('界'),
        Char('🟠'),
        RemoveLast,
        Clear,
    ];
    let mut runs = 0;
    for capacity in 0..=10 {
        let mut line = SecretLine::with_capacity(capacity);
        let mut expected = String::new();
        for mut number in 0..keys.len().pow(5) {
            line.clear();
            expected.clear();
            for _ in 0..5 {
                let key = keys[number % keys.len()];
                number /= keys.len();
                let success = match key {
                    Char(c) if expected.len() + c.len_utf8() > capacity => false,
                    Char(c) => {
                        expected.push(c);
                        true
                    }
                    RemoveLast => {
                        expected.pop();
                        true
                    }
                    Clear => {
                        expected.clear();
                        true
                    }
                };
                assert_eq!(line.apply(key).is_ok(), success);
                assert_eq!(line.as_str(), expected);
                assert_eq!(line.characters(), expected.chars().count());
                assert_eq!(line.as_secret().as_bytes(), expected.as_bytes());
            }
            runs += 1;
        }
    }
    let sample = "aù界🟠";
    for cut in 0..=sample.len() + 1 {
        let mut holder = SecretText::copy_of(sample);
        let expected: String = sample
            .char_indices()
            .take_while(|(i, c)| i + c.len_utf8() <= cut)
            .map(|(_, c)| c)
            .collect();
        holder.truncate(cut);
        assert_eq!(holder.as_bytes(), expected.as_bytes());
        assert_eq!(
            SecretText::from_secret(holder.into_secret())
                .unwrap()
                .as_bytes(),
            expected.as_bytes()
        );
    }
    println!("{runs} five-key sequences at eleven capacities and twelve text truncations passed.");
}

fn lengths() {
    let input: Vec<u8> = (0..=255).cycle().take(65_540).collect();
    let mut count = 0;
    for bound in [
        0usize, 1, 2, 7, 4095, 4096, 4097, 16383, 16384, 16385, 32767, 32768, 32769, 65536,
    ] {
        for actual in [bound.saturating_sub(1), bound, bound + 1, bound + 3] {
            for exact in [true, false] {
                let mut source = Cursor::new(&input[..actual]);
                let result = if exact {
                    Secret::read_exact_from(&mut source, bound, &[])
                } else {
                    Secret::read_from(&mut source, bound, &[])
                };
                if actual > bound {
                    assert_eq!(result.unwrap_err().kind(), ErrorKind::FileTooLarge);
                } else if exact && actual < bound {
                    assert_eq!(result.unwrap_err().kind(), ErrorKind::UnexpectedEof);
                } else {
                    assert_eq!(result.unwrap().as_bytes(), &input[..actual]);
                }
                assert_eq!(source.position() as usize, actual.min(bound + 1));
                count += 1;
            }
        }
    }
    println!("{count} read limits and cursor positions matched.");
}

fn main() {
    scalars(&std::fs::read(std::env::args_os().nth(1).unwrap()).unwrap());
    sequences();
    lengths();
}
