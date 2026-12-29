//! What the system's own `systemd-inhibit` answers to the request that `KeepAwake` makes, for the
//! checks that are left out where logind refuses it or answers too late. The library's unit tests
//! take it too.

use std::io::{self, BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The system's program, by the path that the crate starts it by.
pub(crate) const PROGRAM: &str = "/usr/bin/systemd-inhibit";

/// Whether the system has it: where it has not, `KeepAwake` can hold nothing.
pub(crate) fn is_installed() -> bool {
    crate::there::is_there(PROGRAM)
}

/// How long `KeepAwake` waits for logind's answer: named here too, so that a crate which gives up
/// too soon is not taken for a slow logind.
const WAITED: Duration = Duration::from_secs(5);

/// Whether logind is why `KeepAwake` gave no hold but the error `refused`: it refuses the system's
/// program the same hold, or, where the crate had no answer in time, answers that program later
/// than the crate waits.
pub(crate) fn is_loginds(refused: &io::Error) -> bool {
    is_by(|| Command::new(PROGRAM), refused, WAITED)
}

/// As [`is_loginds`], by the program that `inhibit` starts, of a crate that waits for `waited`.
fn is_by(inhibit: impl Fn() -> Command, refused: &io::Error, waited: Duration) -> bool {
    match held_after(inhibit).unwrap() {
        Some(after) => refused.kind() == io::ErrorKind::TimedOut && after > waited,
        None => true,
    }
}

/// How long logind took to give this user a hold that blocks sleep, from when the program that
/// `inhibit` starts ran, as `KeepAwake` counts it, to the first word of the command run under it:
/// neither a start held up nor their end is part of it. `None`
/// where it refuses the hold, or cannot be reached: the program then says so of its own request, in
/// the words that systemd has for it. An error with the program's answer where that is neither, as
/// of a command that could not be run or a request in words that the program does not know: it says
/// nothing of logind.
fn held_after(inhibit: impl Fn() -> Command) -> Result<Option<Duration>, String> {
    let ask = |no_password: Option<&str>| {
        let mut own = inhibit();
        own.args(no_password)
            .args(["--what=sleep", "--mode=block"])
            .args(["/bin/sh", "-c", "echo held"])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut own = own.spawn().unwrap();
        let asked = Instant::now();
        let mut output = BufReader::new(own.stdout.take().unwrap());
        let mut said = Vec::new();
        output.read_until(b'\n', &mut said).unwrap();
        let after = asked.elapsed();
        output.read_to_end(&mut said).unwrap();
        // A few lines, which the pipe held meanwhile.
        let own = own.wait_with_output().unwrap();
        let complaint = String::from_utf8_lossy(&own.stderr).into_owned();
        (own.status, said, complaint, after)
    };
    // Without the option systemd has the person asked for a password from 257 on, the first to know
    // it. The time is that of the request that applies.
    let (mut status, mut said, mut complaint, mut after) = ask(Some("--no-ask-password"));
    if crate::systemd::knows_not(status, &complaint, "--no-ask-password") {
        (status, said, complaint, after) = ask(None);
    }
    let refusal = |line: &str| {
        crate::systemd::is_unavailable(line, "Failed to inhibit: ", "org.freedesktop.login1")
    };
    match status.success() {
        true if said == b"held\n" => Ok(Some(after)),
        false if said.is_empty() && complaint.lines().any(refusal) => Ok(None),
        _ => Err(format!(
            "{status}, {:?}, {complaint:?}",
            said.escape_ascii().to_string()
        )),
    }
}

/// Only logind's own refusal, in the words of a systemd before 257 and of a later one, is told as
/// one, and a late hold only of a crate that had none in time: not one that came in time from a
/// program that ended late, or that was asked twice. What says nothing of logind ends the check.
#[test]
fn a_refusal_is_told_by_the_words_of_loginds_own() {
    let before_257 = r#"[ "$1" != --no-ask-password ] ||
        { echo "$0: unrecognized option '$1'" >&2; exit 1; }
        "#;
    let gives = r#"while [ "${1#--}" != "$1" ]; do shift; done; exec "$@""#;
    let program = |script: &str| {
        let mut program = Command::new("/bin/sh");
        program.args(["-c", script, PROGRAM]);
        program
    };
    let ends = |words: &str| format!("echo '{words}' >&2; exit 1");
    for earlier in [before_257, ""] {
        for (answer, refused) in [
            (gives.to_owned(), Some(false)),
            (ends("Failed to inhibit: Access denied"), Some(true)),
            (
                ends("Failed to inhibit: Interactive authentication required."),
                Some(true),
            ),
            (
                ends("Failed to connect to bus: No such file or directory"),
                Some(true),
            ),
            (
                ends(
                    "Failed to connect to system scope bus via local transport: Connection refused",
                ),
                Some(true),
            ),
            // The command, its name left out as by systemd 259, and what the program knows nothing
            // of; words or an end that it has for neither.
            (ends("Failed to execute : No such file or directory"), None),
            (ends("Failed to execute /bin/sh: Permission denied"), None),
            (ends("unrecognized option '--what=sleep'"), None),
            (ends("Failed to inhibit: Invalid argument"), None),
            (ends(""), None),
            ("exit 0".to_owned(), None),
            (format!("({gives}); exit 1"), None),
        ] {
            let script = format!("{earlier}{answer}");
            let told = held_after(|| program(&script));
            let refuses = told.clone().ok().map(|after| after.is_none());
            assert_eq!(refuses, refused, "{script}: {told:?}");
        }
    }
    // One that a signal ends says nothing of the option, whatever it wrote before.
    let killed = format!(
        r#"[ "$1" != --no-ask-password ] ||
            {{ echo "$0: unrecognized option '$1'" >&2; kill -KILL $$; }}
            {gives}"#
    );
    let told = held_after(|| program(&killed));
    assert!(told.is_err(), "{told:?}");
    let held = r#"while [ "${1#--}" != "$1" ]; do shift; done; "$@""#;
    let late = format!("sleep 0.2; {gives}");
    let slow_before_257 = r#"[ "$1" != --no-ask-password ] ||
        { sleep 1.2; echo "$0: unrecognized option '$1'" >&2; exit 1; }
        "#;
    let [timed_out, other] = [io::ErrorKind::TimedOut, io::ErrorKind::Other].map(io::Error::from);
    let soon = Duration::from_millis(100);
    assert!(is_by(|| program(&late), &timed_out, soon));
    assert!(!is_by(|| program(&late), &other, soon));
    assert!(!is_by(|| program(gives), &timed_out, WAITED));
    // Held up before the program runs, which is no time of logind's.
    let held_up = || {
        use std::os::unix::process::CommandExt;
        let mut program = program(gives);
        // SAFETY: between fork and exec the closure only sleeps, which a signal handler may do.
        unsafe {
            program.pre_exec(|| {
                std::thread::sleep(Duration::from_millis(1200));
                Ok(())
            })
        };
        program
    };
    assert!(!is_by(held_up, &timed_out, Duration::from_secs(1)));
    let in_time = [
        format!("{held}; sleep 1.2"),
        format!("{slow_before_257}{gives}"),
    ];
    std::thread::scope(|scope| {
        for script in &in_time {
            let late = &timed_out;
            scope.spawn(move || {
                let second = Duration::from_secs(1);
                assert!(!is_by(|| program(script), late, second), "{script}");
            });
        }
    });
}
