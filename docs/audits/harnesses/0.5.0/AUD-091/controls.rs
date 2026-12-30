// The driver puts this revision's own functions before the checks.
use std::os::unix::process::ExitStatusExt;

fn child(text: String) -> Output {
    Output {
        status: std::process::ExitStatus::from_raw(0),
        stdout: Vec::new(),
        stderr: text.into_bytes(),
    }
}

fn limits() {
    let samples: Vec<_> = std::env::args().skip(1).collect();
    assert_eq!(samples.len(), 3);
    for sample in samples {
        let measured = room_under_a_limit(&child(sample.clone()), DATA_LIMIT, LITTLE).unwrap();
        println!("Data role {sample}, positive comparison = {measured}");
        assert!(
            sample
                .split_whitespace()
                .last()
                .unwrap()
                .starts_with("Some(")
        );
    }
    let mb = 1_u64 << 20;
    for (max, delta) in [(128, 1), (256, 8)] {
        let check = |before: u64, after: u64, limit: u64, used: Option<u64>| {
            let msg = format!("Some({before}) Some({after}) Some({limit}) {used:?}");
            room_under_a_limit(&child(msg), max * mb, delta * mb).ok()
        };
        assert_eq!(check(900000000, 100000000, 128 * mb, Some(200000000)), None);
        assert_eq!(check(1, 0, max * mb, None), Some(false));
        assert_eq!(check(1, 0, max * mb, Some(max * mb)), Some(false));
        assert_eq!(check(1, 0, max * mb, Some(0)), None);
        assert_eq!(check(0, 0, max * mb, Some(0)), Some(false));
        assert_eq!(check(100 * mb, 20 * mb, 60 * mb, Some(40 * mb)), Some(true));
        assert_eq!(check(100 * mb, 40 * mb, 60 * mb, Some(40 * mb)), None);
        assert_eq!(check(100 * mb, 1, max * mb, None), None);
        assert_eq!(check(500 * mb, max * mb + 1, 512 * mb, Some(0)), None);
        let edge = (20 + delta) * mb;
        assert_eq!(check(100 * mb, edge, 60 * mb, Some(40 * mb)), Some(true));
        assert_eq!(check(100 * mb, edge + 1, 60 * mb, Some(40 * mb)), None);
    }
    let mut result = child("Some(200) Some(100) Some(200) Some(100)".to_string());
    result.status = std::process::ExitStatus::from_raw(1 << 8);
    assert!(room_under_a_limit(&result, DATA_LIMIT, LITTLE).is_err());
    assert_eq!(group_in("1:memory:/group\n"), None);
    assert_eq!(group_in("0::/one\n1:memory:/group\n"), None);
    assert_eq!(group_in("0::/one\n"), Some("one"));
    assert_eq!(kib_in("Name:\tX\nVmData:\t7 kB\n", "VmData:"), Some(7168));
    println!("22 limit comparisons, failed child, 3 memberships and KiB conversion passed.");
}

fn registry() {
    let items = [r"C:\0pagefile.sys", r"D:\data 2", r"E:\work\0swap.sys"];
    for sized in [false, true] {
        let mut wide: Vec<u16> = Vec::new();
        let mut display = Vec::new();
        for name in items {
            let value = if sized {
                format!("{name} 16 4096")
            } else {
                format!(r"\??\{name}")
            };
            wide.extend(value.encode_utf16());
            wide.push(0);
            display.push(value);
        }
        wide.push(0);
        let key = if sized {
            "PagingFiles"
        } else {
            "ExistingPageFiles"
        };
        let shown = format!("{key}    REG_MULTI_SZ    {}", display.join("|"));
        let paths = page_files(&wide, sized);
        assert_eq!(paths.len(), items.len());
        for (path, expected) in paths.iter().zip(items) {
            assert_eq!(String::from_utf16(path).unwrap(), expected);
            assert!(shows_whole(&shown, expected));
        }
        for cut in [
            "pagefile.sys",
            "0pagefile.sys",
            "swap.sys",
            r"E:\work",
            r"D:\data",
            "",
        ] {
            assert!(!shows_whole(&shown, cut), "{cut}");
        }
    }
    println!("Both multi-string formats matched all 3 paths and rejected 6 fragments each.");
}

fn main() {
    limits();
    registry();
    for at in [511, 512, 513, 4095, 4096, 4097, 1 << 20] {
        let text = format!("Groups: {}\nThreads:\t3\n", " ".repeat(at - 9));
        assert_eq!(text.find("Threads:"), Some(at));
        assert_eq!(threads_in(text.as_bytes()), Some(3));
    }
    println!("All 7 thread count offsets passed.");
}
