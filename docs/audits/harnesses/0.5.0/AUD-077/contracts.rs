//! Consumer checks of public data, using only the library and the standard library.
#![forbid(unsafe_code)]
#![deny(warnings)]

use secret_protection_core::{
    Keystroke, PublishError, SaveOptions, SecretError, SecretLine, SecretText, open_regular_file,
    remove_left,
};
use std::{
    fs,
    io::{self, Read, Write},
    path::Path,
};

#[test]
fn every_unicode_scalar_has_the_documented_wire_representation() {
    let mut seen = 0;
    for scalar in (0..=0x10ffff).filter_map(char::from_u32) {
        let key = Keystroke::Char(scalar);
        let packet = key.to_bytes();
        let (tag, utf8) = packet.as_bytes().split_first().unwrap();
        assert_eq!(*tag, 1);
        let mut bytes = [0; 4];
        assert_eq!(utf8, scalar.encode_utf8(&mut bytes).as_bytes());
        assert!(Keystroke::from_bytes(packet.as_bytes()) == Some(key));
        seen += 1;
    }
    assert_eq!(seen, 1_112_064);
    for (tag, key) in [(2, Keystroke::RemoveLast), (3, Keystroke::Clear)] {
        assert_eq!(key.to_bytes().as_bytes(), &[tag]);
        assert!(Keystroke::from_bytes(&[tag]) == Some(key));
    }
}

#[test]
fn line_edits_match_an_independent_string_model_at_every_step() {
    let keys = [
        Keystroke::Char('x'),
        Keystroke::Char('Ω'),
        Keystroke::Char('語'),
        Keystroke::Char('🥭'),
        Keystroke::Char('\u{301}'),
        Keystroke::Clear,
        Keystroke::RemoveLast,
    ];
    let mut line_count = 0;
    for size in 0..=12 {
        let mut line = SecretLine::with_capacity(size);
        for mut state in 0..keys.len().pow(5) {
            let mut model = String::new();
            line.clear();
            for _ in 0..5 {
                let key = keys[state % keys.len()];
                state /= keys.len();
                let expected = match key {
                    Keystroke::Char(c) if model.len() + c.len_utf8() > size => {
                        Err(SecretError::Full { capacity: size })
                    }
                    Keystroke::Char(c) => {
                        model.push(c);
                        Ok(())
                    }
                    Keystroke::RemoveLast => {
                        model.pop();
                        Ok(())
                    }
                    Keystroke::Clear => {
                        model.clear();
                        Ok(())
                    }
                };
                assert_eq!(line.apply(key), expected);
                assert_eq!(line.as_str(), model);
                assert_eq!(line.as_secret().as_bytes(), model.as_bytes());
                assert_eq!(line.characters(), model.chars().count());
            }
            line_count += 1;
        }
    }
    assert_eq!(line_count, 218_491);
}

#[test]
fn truncation_steps_back_to_a_character_boundary_and_conversions_preserve_text() {
    for input in ["", "S", "Ωé", "한글🙂", "e\u{301}Z", "αß😃語X"] {
        for limit in 0..=input.len() + 2 {
            let mut text = SecretText::copy_of(input);
            text.truncate(limit);
            let prefix = &input[..input.floor_char_boundary(limit)];
            assert_eq!(text.as_secret().as_bytes(), prefix.as_bytes());
            let back = SecretText::from_secret(text.into_secret()).unwrap();
            assert_eq!(&*back, prefix);
        }
    }
}

fn trial(dir: &Path, options: SaveOptions) -> Result<(), Box<dyn std::error::Error>> {
    let made = options.make_folders(dir)?;
    assert_eq!(made, [dir]);
    options.try_folder(dir)?;
    assert!(fs::read_dir(dir)?.next().is_none());
    let saved = dir.join("example.txt");
    options.publish_file(&saved, |f| f.write_all(b"one"))?;
    assert!(matches!(
        options.publish_file(&saved, |f| f.write_all(b"two")),
        Err(PublishError::Taken(_))
    ));
    let mut data = String::new();
    open_regular_file(&saved)?.read_to_string(&mut data)?;
    assert_eq!(data, "one");
    let reserved = dir.join("reserved.txt");
    let mut slot = options.reserve_file(&reserved)?;
    assert!(
        slot.fill(|f| {
            f.write_all(b"first")?;
            Err(io::Error::other("cancelled example"))
        })
        .is_err()
    );
    assert_eq!(fs::metadata(&reserved)?.len(), 0);
    slot.fill(|f| f.write_all(b"second"))?;
    drop(slot);
    assert_eq!(fs::read(&reserved)?, b"second");
    let sub = dir.join("bundle");
    let (answer, _) = options.publish_folder(&sub, |f| {
        f.new_file("text")?.write_all(b"third")?;
        Ok(3)
    })?;
    assert_eq!(answer, 3);
    assert_eq!(fs::read(sub.join("text"))?, b"third");
    assert!(remove_left().is_empty());
    assert_eq!(fs::read_dir(dir)?.count(), 3);
    Ok(())
}

#[test]
fn saves_reservations_and_folder_trials_agree_in_each_layout()
-> Result<(), Box<dyn std::error::Error>> {
    let path =
        std::env::var_os("PUBLIC_TRIAL").ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
    let path = Path::new(&path);
    let default = SaveOptions::new();
    for (i, options) in [
        default,
        default.stage_beside(),
        default.reserve_name(),
        default.stage_beside().reserve_name(),
    ]
    .into_iter()
    .enumerate()
    {
        trial(&path.join(i.to_string()), options)?;
    }
    Ok(())
}
