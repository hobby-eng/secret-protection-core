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

/// Whether the process leads its session, so that it keeps the controlling terminal it has: the
/// first program of a terminal window or a container does, one started from a shell's prompt does
/// not. On Linux and macOS [`crate::Options::leave_terminal`] then reads `Refused`; a leader
/// without a terminal, as after `setsid`, has none to give up, so [`give_up_terminal`] is `Ok`
/// there, and the isolation reads `Confirmed`. Android and iOS tell who leads and give up no
/// terminal, whoever it is: both answer `Unsupported`. A process in a PID namespace of Linux that
/// the session's leader is not in does not lead it. `None` where the system does not tell, as on
/// Windows, which has no sessions of this kind.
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
/// where it had none. On Linux and macOS; elsewhere always [`TerminalKept::Unsupported`].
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
/// ends. On Unix the start forks, which it must not while a protected stack is in use
/// ([`crate::run_on_protected_stack`]), and fails with `PermissionDenied` where the command is given
/// a process group of its own (`CommandExt::process_group`), whose leader can start no session; on
/// Windows the call replaces creation flags set before it.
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

    /// Without a session to lead there is no answer; elsewhere there is one, also in a PID namespace
    /// that the session's leader is not in, where the system names no session.
    #[test]
    #[cfg_attr(unix, expect(unsafe_code, reason = "getsid is a foreign function"))]
    fn who_leads_the_session_is_told_where_there_is_one() {
        #[cfg(unix)]
        // SAFETY: both take nothing but the number 0, which names this process, and cannot fail.
        let leads = Some(unsafe { libc::getsid(0) == libc::getpid() });
        #[cfg(not(unix))]
        let leads = None;
        assert_eq!(leads_session(), leads);
    }

    /// Only Linux and macOS give a terminal up. Elsewhere the answer is that they cannot, whoever
    /// leads the session: not `Ok`, though the process may have none.
    #[test]
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn a_system_that_gives_up_no_terminal_says_so() {
        assert_eq!(give_up_terminal(), Err(TerminalKept::Unsupported));
    }

    #[cfg(all(unix, not(target_os = "ios")))]
    #[test]
    fn a_detached_program_leads_a_session_without_a_terminal_in_a_process_of_its_own() {
        crate::os::alone(
            module_path!(),
            "a_detached_program_leads_a_session_without_a_terminal",
        );
    }

    /// A program started detached leads a session of its own, where it has no controlling
    /// terminal, and a stream set after the call stays as set. Apart from the check above, as its
    /// start forks.
    #[cfg(all(unix, not(target_os = "ios")))]
    #[test]
    #[ignore = "run in a process of its own by the check above"]
    #[expect(unsafe_code, reason = "getsid is a foreign function")]
    fn a_detached_program_leads_a_session_without_a_terminal() {
        use std::io::{BufRead, BufReader, Read};
        use std::process::{Command, Stdio};
        if !crate::os::is_alone() {
            return;
        }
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

    /// A program started detached has no console, whatever creation flags were set before the call,
    /// and its streams are the null device; a stream set after the call stays as set. It is this
    /// test again, which tells what it finds by its exit code.
    #[cfg(windows)]
    #[test]
    #[expect(unsafe_code, reason = "the questions to Windows are foreign functions")]
    fn a_detached_program_has_no_console() {
        use std::os::windows::io::AsRawHandle;
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_CHAR, GetFileType};
        use windows_sys::Win32::System::Console::{GetConsoleMode, GetConsoleProcessList};
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        const ASKED: &str = "SECRET_PROTECTION_CORE_TEST_DETACHED";
        /// Added to every answer, which no failure of the program gives.
        const TOLD: i32 = 64;
        const CONSOLE: i32 = 1;
        const NULL_STREAMS: [i32; 3] = [2, 4, 8];
        if std::env::var_os(ASKED).is_some() {
            let mut found = TOLD;
            let mut first = 0;
            // SAFETY: writes at most the one number there is room for.
            if unsafe { GetConsoleProcessList(&raw mut first, 1) } != 0 {
                found += CONSOLE;
            }
            let streams = [
                std::io::stdin().as_raw_handle(),
                std::io::stdout().as_raw_handle(),
                std::io::stderr().as_raw_handle(),
            ];
            for (stream, null) in streams.into_iter().zip(NULL_STREAMS) {
                let mut mode = 0;
                // SAFETY: both only ask about a handle of this process; a console has a mode, which
                // the null device, a character device too, has not.
                let is_null = unsafe {
                    GetFileType(stream) == FILE_TYPE_CHAR
                        && GetConsoleMode(stream, &raw mut mode) == 0
                };
                if is_null {
                    found += null;
                }
            }
            std::process::exit(found);
        }
        let again = || {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "session::tests::a_detached_program_has_no_console",
                ])
                .env(ASKED, "1")
                // A console of its own, without a window: what the call takes away.
                .creation_flags(CREATE_NO_WINDOW);
            command
        };
        let null: i32 = NULL_STREAMS.iter().sum();
        let mut own = again();
        own.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        assert_eq!(own.status().unwrap().code(), Some(TOLD + CONSOLE + null));
        let mut detached = again();
        // Asked twice, as by a program and a library it uses, it starts all the same.
        detach_from_terminal(detach_from_terminal(&mut detached));
        assert_eq!(detached.status().unwrap().code(), Some(TOLD + null));
        let mut heard = again();
        let output = detach_from_terminal(&mut heard)
            .stdout(Stdio::piped())
            .spawn()
            .and_then(std::process::Child::wait_with_output)
            .unwrap();
        assert_eq!(output.status.code(), Some(TOLD + null - NULL_STREAMS[1]));
        assert!(
            !output.stdout.is_empty(),
            "the pipe is the program's output"
        );
    }
}
