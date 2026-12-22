//! The process's session and its controlling terminal: whether it leads the session, giving the
//! terminal up before isolation, and a program started without it.

/// Why [`give_up_terminal`] left the process with its controlling terminal.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalKept {
    /// The process leads its session, as the first program of a terminal window does: giving the
    /// terminal up would hang it up for every program of the session, so nothing was tried. A copy
    /// of the program that it starts and waits for can give it up.
    SessionLeader,
    /// The system refused, or `/dev/tty` still opens after it.
    Refused,
    /// The session or `/dev/tty` could not be looked at.
    Unknown,
    /// The system has no controlling terminal to give up here: Windows, Android, iOS and
    /// WebAssembly.
    Unsupported,
}

impl std::fmt::Display for TerminalKept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SessionLeader => {
                "the process leads its session, which keeps its controlling terminal"
            }
            Self::Refused => "the system did not let go of the controlling terminal",
            Self::Unknown => "whether the process has a controlling terminal is not known",
            Self::Unsupported => "this system has no controlling terminal to give up",
        })
    }
}

impl std::error::Error for TerminalKept {}

/// Whether the process leads its session, so that it keeps its controlling terminal
/// ([`crate::Options::leave_terminal`] then reads `Refused`): the first program of a terminal
/// window or a container does, one started from a shell's prompt does not. `None` where the system
/// does not tell, as on Windows, which has no sessions of this kind.
pub fn leads_session() -> Option<bool> {
    #[cfg(unix)]
    return crate::os::leads_session();
    #[cfg(not(unix))]
    None
}

/// Gives up the process's controlling terminal, through which code in it could type commands into
/// the terminal (TIOCSTI), and reads back that `/dev/tty` no longer opens: what
/// [`crate::Options::leave_terminal`] does at the isolation, for a program that must know before
/// its first question. The standard streams stay on the terminal and `read_hidden_line` still reads
/// there; Ctrl+C and Ctrl+Z still reach the process while its group is in the foreground. `Ok` too
/// where it had none.
pub fn give_up_terminal() -> Result<(), TerminalKept> {
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    return crate::os::give_up_terminal();
    #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
    Err(TerminalKept::Unsupported)
}

/// Has `command` start a program that has no part in this one's terminal, such as a browser: in a
/// session of its own on Unix (`setsid`), so that it has no controlling terminal and Ctrl+C does
/// not reach it, and without a console on Windows (`DETACHED_PROCESS`), its standard streams on the
/// null device. Set a stream after this call to give it another. The program runs on when this one
/// ends. On Unix the start fails with `PermissionDenied` where the command is given a process group
/// of its own (`CommandExt::process_group`), whose leader can start no session; on Windows the call
/// replaces creation flags set before it.
#[cfg(any(unix, windows))]
pub fn detach_from_terminal(command: &mut std::process::Command) -> &mut std::process::Command {
    use std::process::Stdio;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    crate::os::detach_from_terminal(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without a session to lead there is no answer, and elsewhere the answer is the ID's.
    #[test]
    fn who_leads_the_session_is_told_where_there_is_one() {
        assert_eq!(leads_session().is_some(), cfg!(unix));
        if cfg!(not(unix)) {
            assert_eq!(give_up_terminal(), Err(TerminalKept::Unsupported));
        }
    }

    /// A program started detached leads a session of its own, where it has no controlling
    /// terminal, and a stream set after the call stays as set.
    #[cfg(all(unix, not(target_os = "ios")))]
    #[test]
    #[expect(unsafe_code, reason = "getsid is a foreign function")]
    fn a_detached_program_leads_a_session_without_a_terminal() {
        use std::io::{BufRead, BufReader, Read};
        use std::process::{Command, Stdio};
        let shell = if cfg!(target_os = "android") {
            "/system/bin/sh"
        } else {
            "/bin/sh"
        };
        let mut command = Command::new(shell);
        command.args([
            "-c",
            "echo ready; (: </dev/tty) 2>/dev/null && echo terminal; read line; true",
        ]);
        // Asked twice, as by a program and a library it uses, it starts all the same.
        detach_from_terminal(detach_from_terminal(&mut command))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut said = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        said.read_line(&mut line).unwrap();
        assert_eq!(line, "ready\n");
        let id = i32::try_from(child.id()).unwrap();
        // SAFETY: getsid takes a number and only answers; the child waits for its input meanwhile.
        assert_eq!(unsafe { libc::getsid(id) }, id);
        drop(child.stdin.take());
        let mut rest = String::new();
        said.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, "", "it has a controlling terminal");
        assert!(child.wait().unwrap().success());
    }
}
