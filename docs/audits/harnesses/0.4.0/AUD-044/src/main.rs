#![allow(
    unsafe_code,
    reason = "the probe uses pidfd, dup2 and seccomp system calls"
)]

use std::error::Error;
use std::io;
use std::process::{Child, Command};

use secret_protection_core::{Isolation, Options, Outcome, Protection};

struct Target(Child);

impl Drop for Target {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn refuse_landlock() -> io::Result<()> {
    let instruction = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let mut program = vec![instruction(0x20, 0, 0, 0)];
    for number in [
        libc::SYS_landlock_create_ruleset,
        libc::SYS_landlock_add_rule,
        libc::SYS_landlock_restrict_self,
    ] {
        program.extend([
            instruction(0x15, 0, 1, number as u32),
            instruction(0x06, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32),
        ]);
    }
    program.push(instruction(0x06, 0, 0, libc::SECCOMP_RET_ALLOW));
    let filter = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: prctl reads scalar arguments and copies the live filter instructions.
    let installed = unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
            && libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                &raw const filter,
                0,
                0,
            ) == 0
    };
    installed.then_some(()).ok_or_else(io::Error::last_os_error)
}

fn main() -> Result<(), Box<dyn Error>> {
    let target = Target(Command::new("sleep").arg("30").spawn()?);
    // SAFETY: pidfd_open reads no memory and returns a descriptor for the synthetic child.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, target.0.id(), 0_u32) };
    let pidfd = i32::try_from(pidfd)?;
    if pidfd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: getpid only reads the calling process's identity.
    let own = unsafe { libc::getpid() };
    // SAFETY: dup2 makes the target pidfd numerically equal to this process's PID.
    let duplicate = unsafe { libc::dup2(pidfd, own) };
    if duplicate < 0 {
        // SAFETY: closes the descriptor returned by pidfd_open.
        unsafe { libc::close(pidfd) };
        return Err(io::Error::last_os_error().into());
    }
    refuse_landlock()?;
    let isolation = Isolation::enter_with(Options::new().signals_to_self_only());
    if isolation.outcome(Protection::SignalsToSelfOnly) != Outcome::Confirmed {
        return Err(io::Error::other("the self-signal option was not confirmed").into());
    }
    // SAFETY: signal 0 changes no process state; null siginfo and zero flags are valid.
    let sent = unsafe { libc::syscall(libc::SYS_pidfd_send_signal, duplicate, 0, 0, 0) };
    let error = io::Error::last_os_error();
    // SAFETY: closes both descriptors opened above; no Rust value owns them.
    unsafe {
        libc::close(duplicate);
        if duplicate != pidfd {
            libc::close(pidfd);
        }
    }
    if sent == 0 {
        eprintln!("FAIL: pidfd_send_signal reached a foreign process through the filter");
        return Err(io::Error::other("a foreign signal was allowed").into());
    }
    if error.raw_os_error() != Some(libc::EACCES) {
        return Err(error.into());
    }
    println!("PASS: pidfd_send_signal was refused with EACCES");
    Ok(())
}
