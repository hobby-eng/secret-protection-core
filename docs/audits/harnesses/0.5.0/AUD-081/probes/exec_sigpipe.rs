// What a failed CommandExt::exec leaves of SIGPIPE, as restart_without_swap calls it.
// Public data only. Arguments: none (outer), or "inner" and a filler.
use std::os::unix::process::CommandExt;
use std::process::Command;

fn ignored() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find_map(|l| l.strip_prefix("SigIgn:")).unwrap();
    u64::from_str_radix(line.trim(), 16).unwrap() >> (13 - 1) & 1 == 1
}

// The mask of blocked signals, and SIGUSR1 blocked, as a parent may leave one.
fn blocked() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    status.lines().find_map(|l| l.strip_prefix("SigBlk:")).unwrap().trim().to_string()
}
unsafe extern "C" {
    fn sigemptyset(set: *mut [u64; 16]) -> i32;
    fn sigaddset(set: *mut [u64; 16], signal: i32) -> i32;
    fn pthread_sigmask(how: i32, set: *const [u64; 16], old: *mut [u64; 16]) -> i32;
}

// The words restart_without_swap puts before the program (src/swap.rs:277-297, 364-370), with
// /bin/true for systemd-run, so that a start that works does nothing.
fn again() -> std::io::Error {
    Command::new("/bin/true")
        .args(["--user", "--scope", "--quiet", "--collect", "-p", "MemorySwapMax=0",
               "--description=A program without swap", "--expand-environment=no"])
        .arg(format!("--unit=no-swap-{}-{}", std::process::id(), 1_766_000_000_000_000_000_u64))
        .arg("--")
        .arg(std::env::current_exe().unwrap())
        .args(std::env::args_os().skip(1))
        .env("MARKER", "1")
        .exec()
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("inner") {
        let mut set = [0_u64; 16];
        // SAFETY: a sigset_t of glibc on x86-64 is 128 bytes; SIG_BLOCK is 0, SIGUSR1 10.
        unsafe {
            sigemptyset(&mut set);
            sigaddset(&mut set, 10);
            pthread_sigmask(0, &set, std::ptr::null_mut());
        }
        let (before, mask) = (ignored(), blocked());
        let error = again();
        println!("mask before {mask}, after {}; MARKER set after: {}", blocked(), std::env::var_os("MARKER").is_some());
        println!("exec failed: {error}; SIGPIPE ignored before: {before}, after: {}", ignored());
        // A pipe whose reader is gone: an error where SIGPIPE is ignored, the end where it is not.
        let (reader, mut writer) = std::io::pipe().unwrap();
        drop(reader);
        let wrote = std::io::Write::write(&mut writer, b"x");
        println!("the write to a closed pipe returned: {wrote:?}");
        return;
    }
    // The largest argument list this program can be started with, by halving the last filler.
    let own = std::env::current_exe().unwrap();
    let run = |last: usize| {
        let mut command = Command::new(&own);
        command.env_clear().arg("inner");
        command.args(std::iter::repeat_n("x".repeat(100_000), 20)).arg("y".repeat(last));
        command.output()
    };
    let (mut fits, mut over) = (0, 131_000);
    assert!(run(over).is_err(), "raise the filler");
    while over - fits > 1 {
        let half = (fits + over) / 2;
        match run(half) {
            Ok(_) => fits = half,
            Err(error) => { assert_eq!(error.raw_os_error(), Some(7), "{error}"); over = half; }
        }
    }
    for less in [0, 200, 400, 600, 1000] {
        let out = run(fits - less).unwrap();
        println!("--- {less} bytes under the limit: {:?}\n{}", out.status,
                 String::from_utf8_lossy(&out.stdout));
    }
}
