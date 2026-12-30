// The runner prepends the original predicates from the checked source files.
use std::os::unix::process::ExitStatusExt;

fn successful(text: &str) -> Output {
    Output {
        status: std::process::ExitStatus::from_raw(0),
        stdout: Vec::new(),
        stderr: text.as_bytes().to_vec(),
    }
}

fn main() {
    let mut differences = 0;
    let mut check = |case: &str, matched: bool| {
        println!("{case} matched expectation = {matched}");
        differences += usize::from(!matched);
    };
    for size in [511, 512, 513, 4095, 4096, 4097, 1 << 20] {
        let text = format!("Groups: {}\nThreads:\t3\n", " ".repeat(size - 9));
        assert_eq!(text.find("Threads:"), Some(size));
        assert_eq!(threads_in(text.as_bytes()), Some(3));
    }
    println!("All seven thread-field offsets passed.");
    for (case, line) in ["ASCII name", "split final character"]
        .into_iter()
        .zip(std::env::args().skip(1))
    {
        let parsed = room_under_the_data_limit(&successful(&line));
        println!(
            "{case} returned {line}, parser accepted = {}",
            parsed.is_ok()
        );
        check(case, parsed.is_ok());
    }
    for (name, line, expected) in [
        (
            "room",
            "Some(500000000) Some(64000000) Some(32000000)",
            true,
        ),
        ("spent", "Some(500000000) Some(0) Some(200000000)", true),
        ("unknown", "Some(500000000) Some(0) None", true),
        ("malformed", "not a measurement", false),
        (
            "impossible",
            "Some(900000000) Some(100000000) Some(200000000)",
            false,
        ),
    ] {
        check(
            name,
            room_under_the_data_limit(&successful(line)).is_ok() == expected,
        );
    }
    check(
        "zero group estimate",
        figure_up_to(256 << 20, &successful("Some(0)")).is_ok(),
    );
    let prefix = r"ExistingPageFiles    REG_MULTI_SZ    \??\C:";
    let entry = format!(r"{prefix}\pagefile.sys");
    let digit = format!(r"{prefix}\0pagefile.sys");
    check("whole path", shows_whole(&entry, r"C:\pagefile.sys"));
    check("ordinary basename", !shows_whole(&entry, "pagefile.sys"));
    check("digit in basename", !shows_whole(&digit, "pagefile.sys"));
    check(
        "complete digit path",
        shows_whole(&digit, r"C:\0pagefile.sys"),
    );
    println!("Total differences = {differences}");
    if differences != 0 {
        std::process::exit(1);
    }
}
