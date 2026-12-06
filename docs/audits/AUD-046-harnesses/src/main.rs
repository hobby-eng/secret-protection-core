use std::cell::Cell;
use std::fs;
use std::io::{self, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};

use secret_protection_core::{
    TerminalFilter, TerminalStream, publish_new_file, publish_new_folder, remove_left,
};

fn publish_panic() -> bool {
    let root = std::env::temp_dir().join(format!("spc-kimi-aud046-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir(&root).unwrap();
    let file = catch_unwind(AssertUnwindSafe(|| {
        let _ = publish_new_file(&root.join("saved"), |file| {
            file.write_all(b"public synthetic")?;
            panic!("synthetic writer panic");
            #[allow(unreachable_code)]
            Ok(())
        });
    }));
    let file_left = fs::read_dir(&root).unwrap().count() != 0;
    let _ = remove_left();
    let folder = catch_unwind(AssertUnwindSafe(|| {
        let _ = publish_new_folder(&root.join("folder"), |staging| {
            fs::write(staging.join("part"), b"public synthetic")?;
            panic!("synthetic writer panic");
            #[allow(unreachable_code)]
            Ok::<(), io::Error>(())
        });
    }));
    let folder_left = fs::read_dir(&root).unwrap().count() != 0;
    let _ = remove_left();
    let _ = fs::remove_dir_all(&root);
    let failed = file.is_err() && folder.is_err() && (file_left || folder_left);
    if failed {
        println!("FAIL: writer panics left staged data: file={file_left}, folder={folder_left}");
    } else {
        println!("PASS: writer panics left no staged data");
    }
    failed
}

fn filter_panic() -> bool {
    let calls = Cell::new(0);
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let mut filter = TerminalFilter::new();
        filter.filter(TerminalStream::Output, &[b'a'; 257], |_| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                panic!("synthetic consumer panic");
            }
        });
    }));
    let failed = panicked.is_err() && calls.get() != 1;
    if failed {
        println!(
            "FAIL: one consumer panic caused {} callback invocations",
            calls.get()
        );
    } else {
        println!("PASS: one consumer panic caused one callback invocation");
    }
    failed
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let failed = match mode.as_str() {
        "publish-panic" => publish_panic(),
        "filter-panic" => filter_panic(),
        _ => {
            eprintln!("choose publish-panic or filter-panic");
            std::process::exit(2);
        }
    };
    if failed {
        std::process::exit(1);
    }
}
