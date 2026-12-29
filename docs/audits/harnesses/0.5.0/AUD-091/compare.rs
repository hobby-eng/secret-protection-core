// The driver supplies the functions directly from the checkout.
use std::os::unix::process::ExitStatusExt;

fn measured(bytes: u64, ceiling: u64, used: u64, delta: u64, max: u64) -> Option<bool> {
    let text = format!("Some(536870912) Some({bytes}) Some({ceiling}) Some({used})");
    let output = Output {
        status: std::process::ExitStatus::from_raw(0),
        stdout: Vec::new(),
        stderr: text.into_bytes(),
    };
    room_under_a_limit(&output, max, delta).ok()
}

fn main() {
    let mb = 1 << 20;
    let mut differences = 0;
    let mut check = |label: &str, ok: bool| {
        println!("{label} matched expectation = {ok}");
        differences += usize::from(!ok);
    };
    let hard = 64 * mb;
    assert_eq!(measured(hard - mb, hard, mb, mb, DATA_LIMIT), Some(true));
    check(
        "a result above the applied hard limit is rejected",
        measured(hard + mb / 2, hard, mb / 4, mb, DATA_LIMIT).is_none(),
    );
    for limits in [[Some(hard), None], [None, Some(hard)]] {
        let all = linux_figures(
            b"MemAvailable: 524288 kB\n",
            b"VmData: 65536 kB\nVmSize: 65536 kB\n",
            Some(128 * mb),
            limits,
        );
        let room = least(all).unwrap();
        assert_eq!(room, 0);
        println!("limits {limits:?} figures {all:?}");
        check(
            "zero under a separate spent process limit can be reported as partial",
            measured(room, 256 * mb, 128 * mb, 8 * mb, 256 * mb) == Some(false),
        );
    }
    for value in [r"\??\C:\pagefile.sys", r"C:\pagefile.sys 0 0"] {
        let wide: Vec<_> = value.encode_utf16().chain([0, 0]).collect();
        let parsed = page_files(&wide, true);
        let actual = String::from_utf16(&parsed[0]).unwrap();
        assert_eq!(actual, r"C:\pagefile.sys");
        let line = format!("PagingFiles    REG_MULTI_SZ    {value}");
        check(
            "the configured entry agrees with page_files",
            shows_whole(&line, &actual),
        );
        check(
            "a size is not part of the configured name",
            !shows_whole(&line, &(actual + " 0")),
        );
    }
    println!("Total differences = {differences}");
    if differences != 0 {
        std::process::exit(1);
    }
}
