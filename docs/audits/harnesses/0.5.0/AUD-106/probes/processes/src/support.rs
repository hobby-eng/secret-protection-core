//! What the probes share: a pseudo-terminal, a program started on it, and looks into /proc.

use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub struct Terminal {
    pub master: OwnedFd,
    pub slave: OwnedFd,
}

/// A pseudo-terminal of 80 by 24.
pub fn terminal() -> Terminal {
    let (mut master, mut slave) = (-1, -1);
    let size = libc::winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let made = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            &size,
        )
    };
    assert_eq!(made, 0, "openpty: {}", std::io::Error::last_os_error());
    for descriptor in [master, slave] {
        unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    unsafe {
        Terminal {
            master: OwnedFd::from_raw_fd(master),
            slave: OwnedFd::from_raw_fd(slave),
        }
    }
}

impl Terminal {
    /// Starts this program as `role` with `args`, the leader of a session whose terminal this is.
    pub fn start(&self, role: &str, args: &[&str]) -> Child {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.arg(role).args(args);
        self.start_command(command)
    }

    pub fn start_command(&self, mut command: Command) -> Child {
        let slave = self.slave.as_raw_fd();
        let end = || Stdio::from(self.slave.try_clone().unwrap());
        command.stdin(end()).stdout(end()).stderr(end());
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let _ = slave;
                Ok(())
            });
        }
        command.spawn().unwrap()
    }

    pub fn type_text(&self, text: &str) {
        let wrote = unsafe {
            libc::write(self.master.as_raw_fd(), text.as_ptr().cast(), text.len())
        };
        assert_eq!(wrote, text.len() as isize);
    }

    /// What comes within `time`, or until `word` has come.
    pub fn shown(&self, word: &str, time: Duration) -> String {
        let end = Instant::now() + time;
        let mut shown = Vec::new();
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let mut entry = libc::pollfd {
                fd: self.master.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut entry, 1, left.as_millis() as i32) };
            if ready > 0 {
                let mut part = [0; 4096];
                let read = unsafe {
                    libc::read(self.master.as_raw_fd(), part.as_mut_ptr().cast(), part.len())
                };
                if read <= 0 {
                    break;
                }
                shown.extend_from_slice(&part[..read as usize]);
                if !word.is_empty() && String::from_utf8_lossy(&shown).contains(word) {
                    break;
                }
            } else if left.is_zero() {
                break;
            }
        }
        String::from_utf8_lossy(&shown).into_owned()
    }

    pub fn echoes(&self) -> bool {
        self.modes() & libc::ECHO != 0
    }

    pub fn modes(&self) -> libc::tcflag_t {
        let mut set: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(self.slave.as_raw_fd(), &mut set) },
            0
        );
        set.c_lflag
    }

    /// The group that is in the foreground.
    pub fn foreground(&self) -> i32 {
        unsafe { libc::tcgetpgrp(self.master.as_raw_fd()) }
    }
}

/// The state letter of `process` and its parent, or `None` where it is gone.
pub fn state(process: i32) -> Option<(char, i32)> {
    let stat = std::fs::read_to_string(format!("/proc/{process}/stat")).ok()?;
    let rest = stat.rsplit_once(") ")?.1;
    let mut words = rest.split(' ');
    Some((
        words.next()?.chars().next()?,
        words.next()?.parse().ok()?,
    ))
}

/// The children of this process, with the state of each.
pub fn children() -> Vec<(i32, char)> {
    let own = std::process::id() as i32;
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(process) = entry.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
            continue;
        };
        if let Some((letter, parent)) = state(process)
            && parent == own
        {
            found.push((process, letter));
        }
    }
    found
}

/// Descriptors, threads, mappings and resident kibibytes of this process.
pub fn holds() -> (usize, usize, usize, usize) {
    let count = |path: &str| std::fs::read_dir(path).unwrap().count();
    let mut status = String::new();
    std::fs::File::open("/proc/self/status")
        .unwrap()
        .read_to_string(&mut status)
        .unwrap();
    let resident = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|line| line.trim().split(' ').next()?.parse().ok())
        .unwrap();
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    (
        count("/proc/self/fd") - 1,
        count("/proc/self/task"),
        maps.lines().count(),
        resident,
    )
}

/// Waits up to `time` for `true` of `look`.
pub fn within(time: Duration, mut look: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + time;
    loop {
        if look() {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub fn raise(signal: i32) {
    assert_eq!(unsafe { libc::raise(signal) }, 0);
}

pub fn exit_now(code: i32) -> ! {
    unsafe { libc::_exit(code) }
}
