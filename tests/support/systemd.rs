//! What systemd's programs say where the system gives them nothing, in whole sentences: a check is
//! left out for those alone, so that a request with a mistake in it, which may name the same
//! service or speak of access too, fails the check. The library's unit tests take it too.

use std::process::ExitStatus;

/// Whether `line` of a program of systemd's says that the system gives this user nothing that
/// `service` would, a name on the bus: no bus or no service to ask, or the request denied. `failed`
/// is what the program begins a line with where its request came to nothing.
pub(crate) fn is_unavailable(line: &str, failed: &str, service: &str) -> bool {
    let line = line.trim_end();
    if let Some(to) = line.strip_prefix("Failed to connect to ") {
        let bus = to.split(": ").next().unwrap_or_default();
        return bus.split(' ').any(|word| word == "bus");
    }
    let Some(why) = line.strip_prefix(failed) else {
        return false;
    };
    let denied = [
        "Access denied",
        "Permission denied",
        "Interactive authentication required",
        "Access denied as the requested operation requires interactive authentication. However, \
         interactive authentication has not been enabled by the calling program",
    ];
    denied.contains(&why.trim_end_matches('.'))
        || why == format!("The name {service} was not provided by any .service files")
        || [
            format!("Process {service} exited with status "),
            format!("Process {service} received signal "),
            format!("Could not activate remote peer '{service}': "),
            format!("Failed to activate service '{service}': "),
        ]
        .iter()
        .any(|begins| why.starts_with(begins))
}

/// Whether a program ended by itself, with an error, at `option`, which it does not know, and so
/// did nothing: only then is it asked again without. One that a signal ended, or that says so of
/// another option, is no older program.
pub(crate) fn knows_not(status: ExitStatus, complaint: &str, option: &str) -> bool {
    let unknown = |line: &str| {
        let named = line
            .split_once(": unrecognized option '")
            .and_then(|(_, named)| named.strip_suffix('\''));
        named.is_some_and(|named| named.split('=').next() == Some(option))
    };
    status.code().is_some_and(|code| code != 0) && complaint.lines().any(unknown)
}

/// The words of a system that gives nothing, and those of a request with a mistake that come close.
#[test]
fn a_mistake_is_not_taken_for_a_system_that_gives_nothing() {
    const FAILED: &str = "Failed to start transient scope unit: ";
    const SERVICE: &str = "org.freedesktop.systemd1";
    let told = |line: &str| is_unavailable(line, FAILED, SERVICE);
    for connect in [
        "bus: No medium found",
        "user scope bus via local transport: Connection refused",
        "system scope bus via local transport: No such file or directory",
    ] {
        assert!(
            told(&format!("Failed to connect to {connect}")),
            "{connect}"
        );
    }
    for why in [
        "Access denied",
        "Permission denied",
        "Interactive authentication required.",
        "Access denied as the requested operation requires interactive authentication. However, \
         interactive authentication has not been enabled by the calling program.",
        "Process org.freedesktop.systemd1 exited with status 1",
        "The name org.freedesktop.systemd1 was not provided by any .service files",
        "Could not activate remote peer 'org.freedesktop.systemd1': startup job failed",
        "Failed to activate service 'org.freedesktop.systemd1': timed out",
    ] {
        assert!(told(&format!("{FAILED}{why}")), "{why}");
        assert!(!told(why), "{why}");
    }
    for mistake in [
        "Unknown property org.freedesktop.systemd1.Scope.X",
        "Unknown interface org.freedesktop.systemd1.X or property Y.",
        "Access denied to a property named X",
        "Permission denied: X",
        "The name org.freedesktop.systemd1.X was not provided by any .service files",
        "Process org.freedesktop.systemd1.X exited with status 1",
        "Failed to connect to bus: No medium found",
        "",
    ] {
        assert!(!told(&format!("{FAILED}{mistake}")), "{mistake}");
    }
    assert!(!told("Failed to connect to a business: gone"));
}

/// Only an end by itself, with an error and that option's name, is one of a program that does not
/// know it.
#[test]
fn only_a_program_that_ends_at_an_option_does_not_know_it() {
    use std::os::unix::process::ExitStatusExt;
    let ended = |code: i32| ExitStatus::from_raw(code << 8);
    let said = "program: unrecognized option '--word=no'\nTry --help\n";
    assert!(knows_not(ended(1), said, "--word"));
    assert!(!knows_not(ended(0), said, "--word"));
    assert!(!knows_not(ExitStatus::from_raw(15), said, "--word"));
    assert!(!knows_not(ended(1), said, "--wor"));
    assert!(!knows_not(ended(1), said, "--word=no"));
    for other in [
        "",
        "program: unrecognized option '--other'",
        "program: unrecognized option '--other=--word'",
        "program: '--word' given twice",
    ] {
        assert!(!knows_not(ended(1), other, "--word"), "{other}");
    }
}
