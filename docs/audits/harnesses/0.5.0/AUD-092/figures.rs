// These are synthetic role observations in the format of the four fields in secret_memory.
use std::os::unix::process::ExitStatusExt;

const MIB: u64 = 1 << 20;
const CEILING: u64 = 64 * MIB;

fn observation(others: Option<u64>, figure: u64, limit: u64, used: u64) -> Output {
    let text = format!("{others:?} Some({figure}) Some({limit}) Some({used})");
    Output {
        status: std::process::ExitStatus::from_raw(0),
        stdout: Vec::new(),
        stderr: text.into_bytes(),
    }
}

fn data() {
    for extra in [0, 1, MIB / 2, MIB] {
        let child = observation(Some(512 * MIB), CEILING + extra, CEILING, MIB / 4);
        let answer = room_under_a_limit(&child, DATA_LIMIT, LITTLE).ok();
        // The tolerance covers how much use changed between measurements. The ceiling is exact.
        assert_eq!(answer, (extra == 0).then_some(true));
    }
    println!("Hard limit and three excesses matched.");
}

fn process_limits() {
    let info = "MemAvailable: 524288 kB\n";
    let status = "VmData: 65536 kB\nVmSize: 65536 kB\n";
    let group = 128 * MIB;
    let choices = [None, Some(CEILING - 1), Some(CEILING), Some(CEILING + MIB)];
    let word = |n: Option<u64>| n.map_or_else(|| "unlimited".to_string(), |n| n.to_string());
    for data in choices {
        for address in choices {
            let limits = format!(
                "Max data size   {} unlimited bytes\nMax address space   {} unlimited bytes\n",
                word(data),
                word(address)
            );
            let left = least_left([info, &limits, status], &[DATA, ADDRESSES]);
            let measured = least(linux_figures(
                info.as_bytes(),
                status.as_bytes(),
                Some(group),
                [data, address],
            ));
            let expected = match (data, address) {
                (None, None) => group,
                (Some(a), Some(b)) => a.min(b).saturating_sub(CEILING),
                (Some(a), None) | (None, Some(a)) => a.saturating_sub(CEILING),
            };
            assert_eq!(measured, Some(expected));
            let child = observation(left, expected, 2 * group, group);
            let checked = room_under_a_limit(&child, 2 * group, 8 * MIB);
            assert_eq!(checked, Ok(expected > 0), "{data:?}, {address:?}");
            if expected > 0 {
                let missing = observation(left, 0, 2 * group, group);
                assert!(room_under_a_limit(&missing, 2 * group, 8 * MIB).is_err());
            }
        }
    }
    println!("All 16 data and address combinations agreed, including either limit alone.");
}

fn page_names() {
    let mut total = 0;
    for name in [
        r"C:\pagefile.sys",
        r"D:\dir x\0page.sys",
        r"E:\δ\swap 2.dat",
    ] {
        for prefix in ["", r"\??\"] {
            for sizes in ["", " 0", " 0 0", " 123 456"] {
                let text = format!("{prefix}{name}{sizes}");
                let wide: Vec<_> = text.encode_utf16().chain([0, 0]).collect();
                for sized in [false, true] {
                    let (value, expected) = if sized {
                        ("PagingFiles", name.to_owned())
                    } else {
                        ("ExistingPageFiles", format!("{name}{sizes}"))
                    };
                    let line = format!("    {value}    REG_MULTI_SZ    {text}");
                    let paths = page_files(&wide, sized);
                    assert_eq!(paths, [expected.encode_utf16().collect::<Vec<_>>()]);
                    assert!(shows_whole(&line, &expected));
                    assert!(!shows_whole(&line, &format!("{expected} 0")));
                    assert!(!shows_whole(&line, &expected[1..]));
                    total += 1;
                }
            }
        }
    }
    assert_eq!(total, 48);
    println!("{total} registry rows agreed on the whole name and rejected both alternatives.");
}

fn main() {
    data();
    process_limits();
    page_names();
}
