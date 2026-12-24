//! [`crate::KeepAwake`] on Linux: a block inhibitor of sleep that logind holds for
//! `systemd-inhibit`, which holds it while `cat` copies a pipe from this process.

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

const SYSTEMD_INHIBIT: &str = "/usr/bin/systemd-inhibit";
/// Started by `systemd-inhibit` once logind holds the lock: it sends back the byte waiting on its
/// input, which says so, and ends at the input's end, and the lock with it. The first that exists;
/// whole paths, as `PATH` could name another program.
const CAT: [&str; 2] = ["/usr/bin/cat", "/bin/cat"];
/// How long a hold waits for logind's answer.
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
        let child = Command::new(SYSTEMD_INHIBIT)
            .args(["--no-ask-password", "--what=sleep", "--mode=block"])
            .arg(format!("--who={who}"))
            .arg(format!("--why={reason}"))
            .arg(
                CAT.into_iter()
                    .find(|cat| Path::new(cat).exists())
                    .unwrap_or(CAT[0]),
            )
            .env_clear()
            .stdin(waiting)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            // A group of its own: Ctrl+C and Ctrl+\ of the terminal go to this program's whole job,
            // and the hold would end with them where the program takes them and goes on.
            .process_group(0)
            .spawn()?;
        // A refusal drops the hold, which ends the child.
        let mut awake = Self {
            child,
            input: Some(input),
        };
        let output = awake.child.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
        if answered(output)? {
            Ok(awake)
        } else {
            Err(io::Error::other(
                "logind gave no inhibitor of sleep: it gives none to a process outside a login \
                 session, and none where it does not run",
            ))
        }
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

/// Whether `cat` sent its byte back within [`ANSWER_WITHIN`], which it does once logind holds the
/// lock; `systemd-inhibit` refused ends without starting it.
fn answered(mut output: ChildStdout) -> io::Result<bool> {
    let mut entry = libc::pollfd {
        fd: output.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let deadline = Instant::now() + ANSWER_WITHIN;
    loop {
        let left = deadline
            .saturating_duration_since(Instant::now())
            .as_millis();
        let wait = libc::c_int::try_from(left).unwrap_or(libc::c_int::MAX);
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether logind lists an inhibitor of sleep with `reason`; an error where `list` could not
    /// be run or did not end well, which says nothing about the hold.
    fn listed(list: &mut Command, reason: &str) -> io::Result<bool> {
        let listing = list.output()?;
        if !listing.status.success() {
            let said = String::from_utf8_lossy(&listing.stderr);
            return Err(io::Error::other(format!("{}: {said}", listing.status)));
        }
        Ok(String::from_utf8_lossy(&listing.stdout)
            .lines()
            .any(|line| line.contains(reason) && line.contains("block")))
    }

    fn inhibitors() -> Command {
        let mut list = Command::new(SYSTEMD_INHIBIT);
        list.args(["--list", "--no-pager", "--no-legend"]);
        list
    }

    /// Only a listing that ended well says that a hold is there or gone.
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
        if !Path::new(SYSTEMD_INHIBIT).exists() {
            eprintln!("not checked here: the hold in logind's list: no {SYSTEMD_INHIBIT}");
            return;
        }
        let reason = format!("secret-protection-core test ({})", std::process::id());
        let hold = match Awake::new(&reason) {
            Ok(hold) => hold,
            Err(refused) => {
                assert!(refused.to_string().contains("logind"), "{refused}");
                eprintln!("not checked here: the hold in logind's list: {refused}");
                return;
            }
        };
        assert!(listed(&mut inhibitors(), &reason).unwrap());
        assert!(hold.channel().is_some());
        drop(hold);
        // logind drops an inhibitor once its holder's descriptor closes, which may take a moment.
        let deadline = Instant::now() + Duration::from_secs(2);
        while listed(&mut inhibitors(), &reason).unwrap() {
            assert!(Instant::now() < deadline, "the hold outlived its drop");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
