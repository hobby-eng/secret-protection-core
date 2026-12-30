//! AUD-104-R1. Compare the same two saves with each refusal separately and together.
//! Linux, one process and an empty private directory per trial. Only public data.
use secret_protection_core::{PublishError, SaveOptions, remove_left};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::{env, fs};

const WORDS: &[u8] = b"public sample";
const RETRIES: usize = 3;

fn private(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn saves(restore: bool) {
    let home = env::current_dir().unwrap();
    assert_eq!(fs::read_dir(&home).unwrap().count(), 0);
    let place = home.join("save");
    let renamed = place.join("renamed");
    private(&place);
    let save = SaveOptions::new().stage_beside();
    let outcome = save.publish_file(&place.join("out"), |file| {
        file.write_all(WORDS)?;
        let name = fs::read_dir(&place)?.next().unwrap()?.path();
        fs::rename(name, &renamed)?;
        Err(ErrorKind::WriteZero.into())
    });
    let Err(PublishError::LeftCopy { staging, cause }) = outcome else {
        panic!("first save: {outcome:?}")
    };
    assert!(matches!(*cause, PublishError::Io(ref err) if err.kind()==ErrorKind::WriteZero));
    assert_eq!(fs::read(&renamed).unwrap(), WORDS);
    assert_eq!(remove_left(), [staging.clone()]);
    eprintln!("start second");
    let result = save.publish_file(&place.join("second"), |file| {
        eprintln!("second writer");
        file.write_all(WORDS)
    });
    eprintln!("end second");
    match result {
        Ok(_) => {
            assert_eq!(fs::read(place.join("second")).unwrap(), WORDS);
            println!("saved");
        }
        Err(PublishError::Io(e)) if e.raw_os_error() == Some(5) => {
            assert!(!place.join("second").try_exists().unwrap());
            println!("io");
        }
        other => panic!("second save: {other:?}"),
    }
    let away = home.join("away");
    fs::rename(&renamed, if restore { &staging } else { &away }).unwrap();
    for _ in 0..RETRIES {
        let named = remove_left();
        assert!(named.is_empty() || named == [staging.clone()]);
        assert!(!staging.try_exists().unwrap());
        println!("{}", named.len());
    }
    if !restore {
        assert_eq!(fs::read(away).unwrap(), WORDS);
    }
}

fn trial(root: &Path, label: &str, fail: &[String], restore: bool) -> (String, String) {
    let home = root.join(label);
    private(&home);
    let trace = root.join(format!("{label}.trace"));
    let x = Command::new("strace")
        .current_dir(home)
        .args(["-qq", "-e", "trace=statx,fsync,openat,write", "-o"])
        .arg(&trace)
        .args(fail)
        .arg(env::current_exe().unwrap())
        .arg(if restore { "return" } else { "away" })
        .output()
        .unwrap();
    assert!(
        x.status.success(),
        "{label}: {}",
        String::from_utf8_lossy(&x.stderr)
    );
    let log = fs::read_to_string(trace).unwrap();
    let result = String::from_utf8(x.stdout).unwrap();
    (log, result)
}

fn second(trace: &str) -> &str {
    trace
        .split_once("start second")
        .unwrap()
        .1
        .split_once("end second")
        .unwrap()
        .0
}

fn check(root: &Path) -> bool {
    let (trace, plain) = trial(root, "control", &[], false);
    assert_eq!(plain, "saved\n0\n0\n0\n");
    let part = second(&trace);
    let dir = part
        .lines()
        .find(|s| s.starts_with("openat(") && s.contains("O_DIRECTORY"))
        .unwrap();
    let fd = dir.rsplit_once(" = ").unwrap().1.parse::<i32>().unwrap();
    let lookup = format!("statx({fd}, \"\", AT_STATX_SYNC_AS_STAT|AT_EMPTY_PATH, STATX_ALL");
    let start = trace.split_once("start second").unwrap().0;
    let count = |s: &str| {
        start.matches(s).count() + part.split_once(&lookup).unwrap().0.matches(s).count() + 1
    };
    let first = format!("--inject=statx:error=EIO:when={}", count("statx("));
    let flush = format!("--inject=fsync:error=EIO:when={}", count("fsync("));
    let mut passes = true;
    for (name, meta, sync, restore) in [
        ("metadata", true, false, false),
        ("flush", false, true, false),
        ("both", true, true, false),
        ("restored", true, true, true),
    ] {
        let mut fail = Vec::new();
        if meta {
            fail.push(first.clone());
        }
        if sync {
            fail.push(flush.clone());
        }
        let (log, result) = trial(root, name, &fail, restore);
        let part = second(&log);
        let hit = |op: &str| {
            part.lines().any(|line| {
                line.starts_with(op) && line.contains("= -1 EIO") && line.contains("(INJECTED)")
            })
        };
        assert_eq!(
            log.matches("(INJECTED)").count(),
            part.matches("(INJECTED)").count()
        );
        assert_eq!(hit(&lookup), meta);
        if meta && !part.contains("second writer") {
            assert_eq!(result, "io\n0\n0\n0\n");
            println!("{name}: stopped at the metadata error");
            continue;
        }
        assert!(part.contains("second writer"));
        assert_eq!(hit("fsync("), sync);
        let expected = if !sync {
            "saved\n0\n0\n0\n"
        } else if restore {
            "io\n0\n0\n0\n"
        } else {
            "io\n1\n1\n1\n"
        };
        println!(
            "{name}: {} (expected {})",
            result.split_whitespace().collect::<String>(),
            expected.split_whitespace().collect::<String>()
        );
        passes &= result == expected;
    }
    passes
}

fn main() -> ExitCode {
    if let Some(mode) = env::args().nth(1) {
        assert!(matches!(mode.as_str(), "away" | "return"));
        saves(mode == "return");
        return ExitCode::SUCCESS;
    }
    let work = fs::canonicalize(env::var_os("WORK").expect("set WORK")).unwrap();
    let root = work.join(format!("refusals-{}", std::process::id()));
    private(&root);
    if check(&root) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
