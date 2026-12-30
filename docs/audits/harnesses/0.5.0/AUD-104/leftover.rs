//! Ordinary file IO with public bytes in a private, empty directory.
use secret_protection_core::{
    PublishError, SaveOptions, WritableFolder, publish_new_file, record_cancel, remove_left,
};
use std::{
    env, fs,
    io::{ErrorKind, Write},
    path::PathBuf,
};

fn main() {
    let home = env::current_dir().unwrap();
    let mode = env::args().nth(1).unwrap();
    assert_eq!(fs::read_dir(&home).unwrap().count(), 0);
    let dir = home.join("records");
    let final_name = home.join("final");
    let other = home.join("alternate");
    let words = b"public sample";
    let mut original = PathBuf::new();
    let result = match mode.as_str() {
        "fill" => {
            let mut folder = WritableFolder::create(&dir).unwrap();
            folder.fill(|item| {
                item.new_file("alpha")?.write_all(words)?;
                fs::rename(dir.join("alpha"), dir.join("beta"))?;
                Err::<(), _>(ErrorKind::WriteZero.into())
            })
        }
        "cancel" => {
            let result = publish_new_file(&final_name, |file| {
                file.write_all(words)?;
                assert!(remove_left().is_empty());
                record_cancel();
                Ok(())
            });
            println!("after cleanup and cancellation {result:?}");
            assert!(matches!(result, Err(PublishError::Stopped)));
            assert!(!final_name.try_exists().unwrap());
            return;
        }
        "beside" | "retry" => SaveOptions::new()
            .stage_beside()
            .publish_file(&final_name, |file| {
                file.write_all(words)?;
                let names = fs::read_dir(&home)?.collect::<Result<Vec<_>, _>>()?;
                assert_eq!(names.len(), 1);
                original = names[0].path();
                fs::rename(&original, &other)?;
                Err(ErrorKind::WriteZero.into())
            })
            .map(|_| ()),
        _ => panic!("choose fill, beside, retry or cancel"),
    };
    let after = if mode == "fill" {
        dir.join("beta")
    } else {
        other.clone()
    };
    assert_eq!(fs::read(&after).unwrap(), words);
    assert!(!final_name.try_exists().unwrap());
    println!("sample present, result {result:?}");
    let tracked = remove_left();
    println!("first cleanup {tracked:?}");
    assert!(matches!(result, Err(PublishError::LeftCopy { .. })));
    if mode == "retry" {
        assert_eq!(tracked, [original.clone()]);
        let second = SaveOptions::new()
            .stage_beside()
            .publish_file(&home.join("second"), |file| file.write_all(words));
        println!("second save {second:?}");
        fs::rename(&other, &original).unwrap();
        let mut stale = 0;
        for _ in 0..3 {
            let current = remove_left();
            assert!(!original.try_exists().unwrap());
            println!("entry gone, retry {current:?}");
            stale += usize::from(current.contains(&original));
        }
        assert_eq!(stale, 0);
    }
}
