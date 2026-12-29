//! [`crate::KeepAwake`] on Linux: a block inhibitor of sleep that logind holds for
//! `systemd-inhibit`, which holds it while `cat` copies a pipe from this process.

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

const SYSTEMD_INHIBIT: &str = "/usr/bin/systemd-inhibit";
/// Keeps `systemd-inhibit` from having the person asked for a password. It does that from systemd
/// 257 on, the first to know the option; an earlier one asks no one, and ends at the option.
const NO_PASSWORD: &str = "--no-ask-password";
/// Started by `systemd-inhibit` once logind holds the lock: it sends back the byte waiting on its
/// input, which says so, and ends at the input's end, and the lock with it. The first that exists;
/// whole paths, as `PATH` could name another program.
const CAT: [&str; 2] = ["/usr/bin/cat", "/bin/cat"];
/// How long a hold waits for logind's answer. One that is there when the wait is over counts, also
/// where the program was held up and looks later than this: the lock is held then.
const ANSWER_WITHIN: Duration = Duration::from_secs(5);

/// The lock, held while `input` stays open.
pub(crate) struct Awake {
    child: Child,
    /// The writing end of `cat`'s input: open, it keeps the lock; closed, as when this process
    /// ends however it ends, `cat` ends, then `systemd-inhibit` and the lock.
    input: Option<io::PipeWriter>,
}

impl Awake {
    pub(crate) fn new(reason: &str) -> io::Result<Self> {
        Self::by(|| Command::new(SYSTEMD_INHIBIT), reason)
    }

    /// The hold that the program `inhibit` starts takes: the system's, or one that stands in for it
    /// in a test.
    fn by(inhibit: impl Fn() -> Command, reason: &str) -> io::Result<Self> {
        let no_password = knows_no_password(&inhibit, ANSWER_WITHIN)?.then_some(NO_PASSWORD);
        let (waiting, input) = io::pipe()?;
        // A pipe takes the lowest free numbers: a standard stream the caller closed stays closed.
        let above = |end: std::os::fd::OwnedFd| crate::os::unix::above_streams(end);
        let waiting = io::PipeReader::from(above(waiting.into())?);
        let mut input = io::PipeWriter::from(above(input.into())?);
        // In the pipe before anyone reads it, so that no write meets a reader already gone.
        input.write_all(b"\n")?;
        let who = std::env::current_exe()
            .ok()
            .and_then(|path| Some(path.file_name()?.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "secret-protection-core".to_owned());
        let mut hold = inhibit();
        hold.args(no_password)
            .args(["--what=sleep", "--mode=block"])
            .arg(format!("--who={who}"))
            .arg(format!("--why={reason}"))
            .arg(
                CAT.into_iter()
                    .find(|cat| Path::new(cat).exists())
                    .unwrap_or(CAT[0]),
            )
            .stdin(waiting);
        // A refusal drops the hold, which ends the child.
        let (awake, output) = Self::start(hold, Some(input))?;
        if answered(output, ANSWER_WITHIN)? {
            Ok(awake)
        } else {
            Err(io::Error::other(
                "logind gave no inhibitor of sleep: it gives none to a process outside a login \
                 session, and none where it does not run",
            ))
        }
    }

    /// Starts `command` with no environment and gives what it says; `input` is what keeps it going.
    fn start(
        mut command: Command,
        input: Option<io::PipeWriter>,
    ) -> io::Result<(Self, ChildStdout)> {
        let child = command
            .env_clear()
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            // A group of its own: Ctrl+C and Ctrl+\ of the terminal go to this program's whole job,
            // and the hold would end with them where the program takes them and goes on.
            .process_group(0)
            .spawn()?;
        let mut started = Self { child, input };
        let output = started.child.stdout.take();
        Ok((started, output.ok_or(io::ErrorKind::BrokenPipe)?))
    }

    pub(crate) fn channel(&self) -> Option<i32> {
        self.input.as_ref().map(AsRawFd::as_raw_fd)
    }
}

impl Drop for Awake {
    fn drop(&mut self) {
        // The end of its input ends `cat`, and with it `systemd-inhibit` and the lock.
        drop(self.input.take());
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) if Instant::now() >= deadline => {
                    // logind lets the lock go when its holder ends, however it ends. Under
                    // isolation a signal to another process is refused, and then no wait.
                    if self.child.kill().is_ok() {
                        let _reaped = self.child.wait();
                    }
                    return;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}

/// Whether [`NO_PASSWORD`] is given to the program that `inhibit` starts: not where it ends at it
/// without a word. One that knows it tells its version after it. Where no answer comes `within`
/// that time, or it cannot be read, it is given too, as no one is to be asked for a password. An
/// error where the program does not start.
fn knows_no_password(inhibit: impl Fn() -> Command, within: Duration) -> io::Result<bool> {
    let mut version = inhibit();
    version
        .args([NO_PASSWORD, "--version"])
        .stdin(Stdio::null());
    // Dropped at the end, which waits for the program's.
    let (_asked, told) = Awake::start(version, None)?;
    Ok(answered(told, within).unwrap_or(true))
}

/// `left` as `poll` takes it, in whole milliseconds, rounded up, so that no wait ends before it.
fn poll_time(left: Duration) -> libc::c_int {
    libc::c_int::try_from(left.as_nanos().div_ceil(1_000_000)).unwrap_or(libc::c_int::MAX)
}

/// Whether something came through `output`, as from `cat`, which sends its byte back once logind
/// holds the lock; `systemd-inhibit` refused ends without starting it. `TimedOut` where neither has
/// come once `within` is over, at the last look, which takes what came by then.
fn answered(mut output: ChildStdout, within: Duration) -> io::Result<bool> {
    let mut entry = libc::pollfd {
        fd: output.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let deadline = Instant::now() + within;
    loop {
        let wait = poll_time(deadline.saturating_duration_since(Instant::now()));
        // SAFETY: poll reads and writes the one entry, which lives for the call.
        let ready = unsafe { libc::poll(&raw mut entry, 1, wait) };
        if ready > 0 {
            break;
        }
        if ready == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "logind did not answer the request for an inhibitor of sleep in time",
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
    let mut byte = [0_u8; 1];
    Ok(output.read(&mut byte)? == 1)
}

/// By what the test programs know a refusal of logind's too.
#[cfg(test)]
#[path = "../../../tests/support/inhibit.rs"]
mod inhibit;

#[cfg(test)]
mod tests {
    use super::*;

    /// The hold is asked for in words that the system's program knows: one from before systemd 257
    /// ends at the option that keeps a later one from having the person asked for a password, and a
    /// later one is not asked for a hold without it, nor is one that does not say in time which of
    /// them it is.
    #[test]
    fn a_hold_is_asked_for_in_words_the_program_knows() {
        if !CAT.into_iter().any(crate::there::is_there) {
            return crate::os::not_checked("the words a hold is asked for in: no cat by its path");
        }
        // As the program does, each runs the last of its words, the command, once it has the hold.
        let before_257 = r#"for word; do [ "$word" != --no-ask-password ] || exit 1; done
            exec "$word""#;
        let since_257 = r#"for word; do case $word in
                --no-ask-password) quiet=1 ;;
                --version) echo systemd 257; exit ;;
            esac; done
            [ "$quiet" ] && exec "$word""#;
        let refusing = r#"[ "$2" = --version ] && echo systemd 257; exit 1"#;
        let program = |script: &str| {
            let mut program = Command::new("/bin/sh");
            program.args(["-c", script, SYSTEMD_INHIBIT]);
            program
        };
        let by = |script| {
            let hold = Awake::by(|| program(script), "a test");
            hold.map(|hold| hold.channel().is_some())
        };
        for (script, within, knows) in [
            (before_257, ANSWER_WITHIN, false),
            (since_257, ANSWER_WITHIN, true),
            ("exec sleep 30", Duration::from_millis(50), true),
        ] {
            let told = knows_no_password(|| program(script), within);
            assert_eq!(told.unwrap(), knows, "{script}");
        }
        assert!(by(before_257).unwrap());
        assert!(by(since_257).unwrap());
        let refused = by(refusing).unwrap_err().to_string();
        assert!(refused.starts_with("logind gave no inhibitor"), "{refused}");
    }

    /// Whether logind lists an inhibitor that blocks sleep, for `reason` and no other; an error
    /// where `list` could not be run or did not end well, which says nothing about the hold.
    fn listed(list: &mut Command, reason: &str) -> io::Result<bool> {
        let listing = list.output()?;
        if !listing.status.success() {
            let said = String::from_utf8_lossy(&listing.stderr);
            return Err(io::Error::other(format!("{}: {said}", listing.status)));
        }
        Ok(String::from_utf8_lossy(&listing.stdout)
            .lines()
            .any(|line| blocks_sleep(line, reason)))
    }

    /// Whether `line` of the list, which ends with what is held back, why and how, is that of a
    /// lock that blocks sleep, alone or beside something else, for `reason`.
    fn blocks_sleep(line: &str, reason: &str) -> bool {
        line.trim_end()
            .strip_suffix("block")
            .and_then(|line| line.trim_end().strip_suffix(reason))
            .filter(|line| line.ends_with(' '))
            .and_then(|line| line.split_ascii_whitespace().next_back())
            .is_some_and(|held| held.split(':').any(|what| what == "sleep"))
    }

    fn inhibitors() -> Command {
        let mut list = Command::new(SYSTEMD_INHIBIT);
        list.args(["--list", "--no-pager", "--no-legend"]);
        list
    }

    /// What is left of a wait is rounded up to whole milliseconds, and is none only at its end.
    #[test]
    fn a_wait_is_no_shorter_than_what_is_left() {
        for (micros, wait) in [
            (0, 0),
            (1, 1),
            (900, 1),
            (1000, 1),
            (1001, 2),
            (5_000_000, 5000),
        ] {
            assert_eq!(poll_time(Duration::from_micros(micros)), wait, "{micros}");
        }
        assert_eq!(poll_time(Duration::from_nanos(1)), 1);
        assert_eq!(poll_time(Duration::MAX), libc::c_int::MAX);
    }

    /// A byte is the answer, also one that comes late but in time, or that is there at the last
    /// look, after the time; an end without one is a refusal, and silence takes the whole time.
    #[test]
    fn an_answer_counts_until_the_time_is_up() {
        let said = |script: &str, within| {
            let mut child = Command::new("/bin/sh")
                .args(["-c", script])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let start = Instant::now();
            let answer = answered(child.stdout.take().unwrap(), within);
            let took = start.elapsed();
            // Ends the script that waits on its input.
            drop(child.stdin.take());
            child.wait().unwrap();
            (answer.map_err(|error| error.kind()), took)
        };
        let long = crate::patience::COMING;
        assert_eq!(said("echo", long).0, Ok(true));
        assert_eq!(said("sleep 0.1; echo", long).0, Ok(true));
        assert_eq!(said("exit 1", long).0, Ok(false));
        let short = Duration::from_micros(20_900);
        let (answer, took) = said("read _", short);
        assert_eq!(answer, Err(io::ErrorKind::TimedOut));
        assert!(took >= short, "{took:?}");
        // The time is over before the first look, as for a program held up that long.
        assert_eq!(
            said("read _", Duration::ZERO).0,
            Err(io::ErrorKind::TimedOut)
        );
        for (answer, held) in [("echo", true), ("", false)] {
            let script = format!("{answer}\nexec >/dev/null; kill -STOP $$");
            assert_eq!(answered_late(&script).unwrap(), held, "{answer}");
        }
    }

    /// What a hold without any time left finds once `script` has said what it says and stopped.
    fn answered_late(script: &str) -> io::Result<bool> {
        let mut child = Command::new("/bin/sh")
            .args(["-c", script])
            .stdout(Stdio::piped())
            .spawn()?;
        let mut status = 0;
        let id = libc::pid_t::try_from(child.id()).unwrap();
        // SAFETY: waitpid writes the status, which lives for the call; WUNTRACED leaves the child,
        // stopped, for the wait below.
        let waited = unsafe { libc::waitpid(id, &raw mut status, libc::WUNTRACED) };
        assert_eq!(waited, id);
        assert!(libc::WIFSTOPPED(status), "{status}");
        let answer = answered(child.stdout.take().unwrap(), Duration::ZERO);
        child.kill()?;
        child.wait()?;
        answer
    }

    /// Only a listing that ended well says that a hold is there or gone, and only of one that
    /// blocks sleep: one that delays it keeps none off, nor does one of the shutdown alone.
    #[test]
    fn a_failed_listing_is_no_answer() {
        let shell = |script: &str| {
            let mut list = Command::new("/bin/sh");
            list.args(["-c", script]);
            list
        };
        let held = "echo 'program 0 root 1 program sleep why block'";
        assert!(listed(&mut shell(held), "why").unwrap());
        assert!(!listed(&mut shell(held), "other").unwrap());
        let delay = "echo 'program 0 root 1 program sleep block-why delay'";
        assert!(!listed(&mut shell(delay), "block-why").unwrap());
        for (what, blocks) in [
            ("sleep", true),
            ("shutdown:sleep", true),
            ("shutdown", false),
            ("handle-suspend-key", false),
            ("sleep an", false),
        ] {
            let line = format!("echo 'program 0 root 1 program {what} why block'");
            assert_eq!(listed(&mut shell(&line), "why").unwrap(), blocks, "{what}");
        }
        assert!(!listed(&mut shell("true"), "why").unwrap());
        assert!(listed(&mut shell("exit 1"), "why").is_err());
        assert!(listed(&mut shell(&format!("{held}; exit 1")), "why").is_err());
        assert!(listed(&mut Command::new("/nonexistent/list"), "why").is_err());
    }

    /// Where logind grants it, the hold is listed while it lives and gone after the drop; where it
    /// refuses, as to a process outside a login session on CI, the refusal says so.
    #[test]
    #[expect(clippy::print_stderr, reason = "a case that cannot run says so")]
    fn the_hold_is_listed_while_it_lives() {
        if !inhibit::is_installed() {
            eprintln!("not checked here: the hold in logind's list: no {SYSTEMD_INHIBIT}");
            return;
        }
        let reason = format!("secret-protection-core test ({})", std::process::id());
        let hold = match Awake::new(&reason) {
            // An answer that came late may come in time now.
            Err(late) if late.kind() == io::ErrorKind::TimedOut => Awake::new(&reason),
            answer => answer,
        };
        let hold = match hold {
            Ok(hold) => hold,
            Err(refused) => {
                assert!(refused.to_string().contains("logind"), "{refused}");
                // To this user, that is, and not for a wrong request: the system's own program does
                // not get the same hold either, or not in the time that this waits.
                assert!(inhibit::is_loginds(&refused), "{refused}");
                eprintln!("not checked here: the hold in logind's list: {refused}");
                return;
            }
        };
        // What would excuse a check without a hold says here that logind gives it.
        assert!(!inhibit::is_loginds(&io::Error::other("a refusal")));
        assert!(listed(&mut inhibitors(), &reason).unwrap());
        assert!(hold.channel().is_some());
        drop(hold);
        // logind drops an inhibitor once its holder's descriptor closes, which may take a moment.
        let deadline = Instant::now() + crate::patience::COMING;
        while listed(&mut inhibitors(), &reason).unwrap() {
            assert!(Instant::now() < deadline, "the hold outlived its drop");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
