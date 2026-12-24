//! Saves made while a standard stream is closed: a private file, a saved file and a saved folder
//! lie above standard error from the moment their caller or writer has them, so what a diagnostic
//! writes to the closed stream fails there and never goes into them, on success, on a writer's
//! failure and on its unwind alike.

use std::fs;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::Path;

use secret_protection_core::{
    PublishError, new_private_file, publish_new_file, publish_new_folder,
};

/// The roles of the check: one standard stream closed, each in turn, and all three.
pub(crate) const ROLES: [&str; 4] = [
    "closed-stream-0",
    "closed-stream-1",
    "closed-stream-2",
    "closed-streams",
];

/// What a writer's unwind throws, so that another panic fails the check.
struct Thrown;

/// The role named `role`, one of [`ROLES`]: closes its streams, then saves in a new folder.
pub(crate) fn closed_streams_role(role: &str) {
    let closed: &[i32] = match role {
        "closed-stream-0" => &[0],
        "closed-stream-1" => &[1],
        "closed-stream-2" => &[2],
        _ => &[0, 1, 2],
    };
    let folder = std::env::temp_dir().join(format!("spc-closed-streams-{}", std::process::id()));
    fs::create_dir(&folder).unwrap();
    for &stream in closed {
        // SAFETY: closes a standard stream of this process, which nothing else here uses.
        assert_eq!(unsafe { libc::close(stream) }, 0);
    }
    saves(&folder, closed);
    still_closed(closed);
    nothing_stays_without_a_descriptor(&folder.join("none left"), closed);
    fs::remove_dir_all(&folder).unwrap();
}

/// The seven ways a save goes, each with what it must leave: a private file, then a saved file and
/// a saved folder that each succeed, fail by their writer's error, and unwind with their writer's
/// own payload. Every writer is reached, holds its file above standard error, and sees the closed
/// streams closed; a failure is the writer's own error, an unwind its own payload, and neither
/// leaves anything in the folder.
fn saves(folder: &Path, closed: &[i32]) {
    let mut file = new_private_file(&folder.join("private")).unwrap();
    above_streams(&file, closed);
    file.write_all(b"public").unwrap();
    drop(file);
    let reached = std::cell::Cell::new(0_u32);
    let writer = |file: &mut std::fs::File| {
        reached.set(reached.get() + 1);
        above_streams(file, closed);
        still_closed(closed);
        file.write_all(b"public")
    };
    publish_new_file(&folder.join("published"), writer).unwrap();
    let failed = publish_new_file(&folder.join("failed"), |file| {
        writer(file)?;
        Err(io::Error::other(WRITER_FAILS))
    });
    assert!(
        matches!(&failed, Err(PublishError::Io(error)) if error.to_string() == WRITER_FAILS),
        "{failed:?}"
    );
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        publish_new_file(&folder.join("unwound"), |file| {
            writer(file)?;
            std::panic::resume_unwind(Box::new(Thrown))
        })
    }));
    assert!(unwound.is_err_and(|payload| payload.is::<Thrown>()));
    let in_folder = |staged: &secret_protection_core::StagedFolder| {
        let mut file = staged.new_file("inside")?;
        writer(&mut file)
    };
    publish_new_folder(&folder.join("folder"), in_folder).unwrap();
    let failed = publish_new_folder(&folder.join("failed-folder"), |staged| {
        in_folder(staged)?;
        Err::<(), _>(io::Error::other(WRITER_FAILS))
    });
    assert!(
        matches!(&failed, Err(PublishError::Io(error)) if error.to_string() == WRITER_FAILS),
        "{failed:?}"
    );
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        publish_new_folder::<()>(&folder.join("unwound-folder"), |staged| {
            in_folder(staged)?;
            std::panic::resume_unwind(Box::new(Thrown))
        })
    }));
    assert!(unwound.is_err_and(|payload| payload.is::<Thrown>()));
    // Every writer ran: two saved files and their failure and unwind, and three folders.
    assert_eq!(reached.get(), 6);
    // What was saved holds the writing alone, and nothing else is left in the folder.
    for saved in ["private", "published", "folder/inside"] {
        assert_eq!(fs::read(folder.join(saved)).unwrap(), b"public", "{saved}");
    }
    let mut left: Vec<String> = fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, ["folder", "private", "published"]);
    let inside: Vec<_> = fs::read_dir(folder.join("folder")).unwrap().collect();
    assert_eq!(inside.len(), 1);
}

/// With no number allowed above standard error, a new private file gets that of a closed stream and
/// cannot move from there: it is refused, and what was made of it is gone.
fn nothing_stays_without_a_descriptor(path: &Path, closed: &[i32]) {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the struct, which lives for the call.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    assert_eq!(read, 0);
    let before = limit;
    limit.rlim_cur = 3;
    // SAFETY: setrlimit reads the struct, which lives for the call.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
    let refused = new_private_file(path).map(drop);
    // SAFETY: as above.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &before) }, 0);
    let code = refused.map_err(|error| error.raw_os_error());
    // The copy is asked for from 3, which the limit no longer reaches.
    assert!(
        matches!(code, Err(Some(libc::EINVAL | libc::EMFILE))),
        "{code:?}"
    );
    assert!(!path.exists());
    still_closed(closed);
}

/// The error a failing writer gives, which the save must give back as it is.
const WRITER_FAILS: &str = "the writer fails";

/// `file` lies above standard error, and a diagnostic written to each closed stream fails there.
fn above_streams(file: &impl AsRawFd, closed: &[i32]) {
    assert!(file.as_raw_fd() > 2, "{}", file.as_raw_fd());
    for &stream in closed {
        let diagnostic = b"diagnostic";
        // SAFETY: writes from a buffer that lives for the call to a stream that is closed.
        let wrote = unsafe { libc::write(stream, diagnostic.as_ptr().cast(), diagnostic.len()) };
        let error = io::Error::last_os_error().raw_os_error();
        assert_eq!((wrote, error), (-1, Some(libc::EBADF)), "stream {stream}");
    }
}

/// Each closed stream is still closed.
fn still_closed(closed: &[i32]) {
    for &stream in closed {
        // SAFETY: fcntl takes integers and reads only the descriptor's flags.
        let flags = unsafe { libc::fcntl(stream, libc::F_GETFD) };
        let error = io::Error::last_os_error().raw_os_error();
        assert_eq!((flags, error), (-1, Some(libc::EBADF)), "stream {stream}");
    }
}
