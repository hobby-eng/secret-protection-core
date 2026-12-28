//! Descriptors a program was started with, closed at its start: the role gets one of each kind
//! under a number of its own and closes them as `close_inherited` is asked.

use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use secret_protection_core::{self as protect, Keep};

/// The numbers the role gets its descriptors under, far above those the test holds.
const WRITTEN_FILE: i32 = 200;
const READ_FILE: i32 = 201;
const PIPE_READER: i32 = 202;
const PIPE_WRITER: i32 = 203;
const SOCKET: i32 = 204;
const FOLDER: i32 = 205;
const DEVICE: i32 = 206;

/// Those open only for reading on a pipe, a folder or a file, and the rest.
const READING: [i32; 3] = [READ_FILE, PIPE_READER, FOLDER];
const OTHERS: [i32; 4] = [WRITTEN_FILE, PIPE_WRITER, SOCKET, DEVICE];

/// Starts the `inherited` role with a descriptor of each kind and expects it to end well.
pub(crate) fn inherited_descriptors_are_closed_but_those_kept() {
    let path = std::env::temp_dir().join(format!("spc-inherited-{}", std::process::id()));
    let written = std::fs::File::create_new(&path).unwrap();
    let read = std::fs::File::open(&path).unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    let (socket, _other) = std::os::unix::net::UnixStream::pair().unwrap();
    let folder = std::fs::File::open("/").unwrap();
    let device = std::fs::File::open("/dev/null").unwrap();
    let given = [
        (written.as_raw_fd(), WRITTEN_FILE),
        (read.as_raw_fd(), READ_FILE),
        (reader.as_raw_fd(), PIPE_READER),
        (writer.as_raw_fd(), PIPE_WRITER),
        (socket.as_raw_fd(), SOCKET),
        (folder.as_raw_fd(), FOLDER),
        (device.as_raw_fd(), DEVICE),
    ];
    assert!(given.iter().all(|&(from, _)| from < WRITTEN_FILE));
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .env(crate::ROLE, "inherited")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: between fork and exec the child calls only dup2, which may be called there, on an
    // array of integers; dup2 leaves the new descriptors open across exec.
    unsafe {
        command.pre_exec(move || {
            for (from, to) in given {
                if libc::dup2(from, to) != to {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let output = command.output().unwrap();
    crate::support::role_ended("inherited", output.status, &output.stderr);
    drop((written, read));
    std::fs::remove_file(&path).unwrap();
}

/// The `inherited` role: keeps what only reads, then closes it too. A process started for this
/// role has one thread and owns no descriptor from 3 on.
pub(crate) fn inherited_role() {
    let open = |descriptor: i32| {
        // SAFETY: fcntl with F_GETFD takes integers and only reads.
        if unsafe { libc::fcntl(descriptor, libc::F_GETFD) } != -1 {
            return true;
        }
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EBADF)
        );
        false
    };
    assert!(READING.iter().chain(&OTHERS).all(|&d| open(d)));
    // SAFETY: nothing in this process owns a descriptor from 3 on (above).
    let kept = unsafe { protect::close_inherited(Keep::ReadOnly) }.unwrap();
    // A launcher such as Cargo may hand over more that only read.
    assert!(READING.iter().all(|d| kept.contains(d)), "{kept:?}");
    // Those told are still open, and only read.
    for &descriptor in &kept {
        let flags = crate::terminal::open_flags(descriptor);
        assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY, "{descriptor}");
    }
    assert!(OTHERS.iter().all(|&d| !open(d) && !kept.contains(&d)));
    // SAFETY: as above; those kept are owned by nothing either.
    let rest = unsafe { protect::close_inherited(Keep::Nothing) };
    assert_eq!(rest, Ok(Vec::new()));
    assert!(kept.iter().all(|&d| !open(d)));
    let left = protect::open_channels().unwrap();
    assert!(left.channels.iter().all(|c| c.descriptor <= 2), "{left:?}");
}
