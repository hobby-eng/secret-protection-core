//! Linux checks on private process, terminal and file resources.
#![allow(
    unsafe_code,
    reason = "Direct Linux readback in isolated probe processes"
)]

use super::{Isolation, Options, Protection, Result, Worker, spc};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

pub(super) fn wait() -> Result {
    let answer = spc::run_passing_stop_signals(
        std::process::Command::new(std::env::current_exe()?).arg("brief"),
    );
    println!("Relay result {answer:?}");
    assert!(matches!(answer, Err(ref e) if e.raw_os_error()==Some(libc::EPERM)));
    let mut status = 0;
    // SAFETY: the probe has at most one child, which exits in 300 ms. Reap it if necessary.
    let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
    let err = io::Error::last_os_error();
    println!("Was a child still waitable? {}", pid > 0);
    assert!(pid == -1 && err.raw_os_error() == Some(libc::ECHILD));
    Ok(())
}

pub(super) fn streams() -> Result {
    // Disposable role. It writes no output while the descriptors are closed.
    for fd in 0..3 {
        // SAFETY: no active stream users and no Rust owners of these inherited descriptors.
        unsafe { libc::close(fd) };
    }
    let mut w = Worker::start_within(Options::new(), &[], Duration::from_secs(4))?;
    let sockets = (0..3)
        .filter(|fd| {
            std::fs::read_link(format!("/proc/self/fd/{fd}"))
                .is_ok_and(|path| path.as_os_str().as_encoded_bytes().starts_with(b"socket:"))
        })
        .count();
    let responsive = w
        .call_within(b"public", 6, Duration::from_secs(1))?
        .as_bytes()
        == b"public";
    let ended = w.end();
    if !responsive || !ended {
        std::process::exit(80)
    }
    if sockets > 0 {
        std::process::exit(90 + i32::try_from(sockets)?)
    }
    Ok(())
}

pub(super) fn mapping() -> Result {
    let path = std::env::temp_dir()
        .canonicalize()?
        .join(format!("spc{} two  spaces", std::process::id()));
    let file = std::fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)?;
    file.set_len(4096)?;
    // SAFETY: the exclusive public fixture has 4096 bytes. Nothing dereferences the mapping.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(ptr, libc::MAP_FAILED);
    let inventory = spc::open_channels();
    // SAFETY: return just the range mapped above, which is still live.
    assert_eq!(unsafe { libc::munmap(ptr, 4096) }, 0);
    std::fs::remove_file(&path)?;
    let inventory = inventory?;
    let found = inventory
        .shared_mappings
        .iter()
        .find(|m| m.start == ptr.addr())
        .ok_or("positive mapping not found")?;
    println!(
        "Complete {}, exact path {}",
        inventory.complete,
        found.name == path.to_string_lossy()
    );
    assert!(inventory.complete);
    assert_eq!(found.name, path.to_string_lossy());
    Ok(())
}

fn terminal() -> io::Result<(OwnedFd, OwnedFd)> {
    let (mut a, mut b) = (-1, -1);
    // SAFETY: two writable outputs and no optional name or settings.
    if unsafe {
        libc::openpty(
            &mut a,
            &mut b,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openpty created both descriptors exclusively for this role.
    Ok(unsafe { (OwnedFd::from_raw_fd(a), OwnedFd::from_raw_fd(b)) })
}

fn settings(fd: i32) -> io::Result<libc::termios> {
    let mut t = std::mem::MaybeUninit::uninit();
    // SAFETY: on success tcgetattr initializes the whole structure.
    unsafe {
        if libc::tcgetattr(fd, t.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(t.assume_init())
    }
}

pub(super) fn keys() -> Result {
    let (_controller, slave) = terminal()?;
    // SAFETY: replace only this role's unused stdin, retaining both PTY ends.
    assert_eq!(unsafe { libc::dup2(slave.as_raw_fd(), 0) }, 0);
    let mut observed = Vec::new();
    for interrupt in [3, 0, 26] {
        let mut t = settings(0)?;
        t.c_cc[libc::VINTR] = interrupt;
        // SAFETY: initialized from this private terminal and live for the call.
        assert_eq!(unsafe { libc::tcsetattr(0, libc::TCSANOW, &t) }, 0);
        let hidden = spc::HiddenInput::open(spc::CtrlC::Signal)?;
        let active = settings(0)?;
        hidden.restore()?;
        assert_eq!(settings(0)?.c_cc[libc::VINTR], interrupt);
        assert_ne!(active.c_lflag & libc::ISIG, 0);
        observed.push(active.c_cc[libc::VINTR]);
    }
    println!("VINTR before [3, 0, 26], during {observed:?}, originals restored");
    assert_eq!(observed, [3, 3, 3]);
    Ok(())
}

pub(super) fn session() -> Result {
    let (_controller, slave) = terminal()?;
    // SAFETY: separate test process. Give it only its own new pseudo-terminal.
    unsafe {
        assert!(libc::setsid() > 0);
        assert_eq!(libc::ioctl(slave.as_raw_fd(), libc::TIOCSCTTY, 0), 0);
        assert_ne!(libc::signal(libc::SIGHUP, libc::SIG_IGN), libc::SIG_ERR);
    }
    let outcome = Isolation::enter_with(Options::new().leave_terminal())
        .outcome(Protection::NoControllingTerminal);
    // Read the controlling-terminal field. Isolation may forbid TIOCGPGRP.
    let stat = std::fs::read_to_string("/proc/self/stat")?;
    let tty = stat
        .rsplit_once(") ")
        .and_then(|(_, fields)| fields.split_ascii_whitespace().nth(4))
        .ok_or("missing tty_nr")?;
    let kept = tty != "0";
    println!("Leader {outcome:?}, retained terminal {kept}");
    assert!(kept && outcome != spc::Outcome::Confirmed);
    Ok(())
}

pub(super) fn limits() -> Result {
    let limit = libc::rlimit {
        rlim_cur: 256 << 20,
        rlim_max: 256 << 20,
    };
    // SAFETY: only lowers this role's limit, using a live structure.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_DATA, &limit) }, 0);
    let m = Isolation::enter_with(Options::new().limit_memory(512))
        .measures()
        .into_iter()
        .find(|m| m.protection == Protection::MemoryLimited)
        .ok_or("no memory outcome")?;
    let mut actual = limit;
    assert_eq!(
        // SAFETY: writable output lives until getrlimit returns.
        unsafe { libc::getrlimit(libc::RLIMIT_DATA, &mut actual) },
        0
    );
    println!(
        "Request 512 MiB, actual {} MiB, {m:?}",
        actual.rlim_cur >> 20
    );
    assert_eq!(actual.rlim_cur, 256 << 20);
    assert_eq!(m.outcome, spc::Outcome::Confirmed);
    assert!(!m.evidence.contains("at the size asked"));
    Ok(())
}
