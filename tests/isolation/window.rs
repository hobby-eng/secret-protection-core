//! A program with a window: the protections it keeps, each read back, and the reach it keeps for
//! its window, new sockets, new files and other programs.
#![allow(unsafe_code, reason = "the check reads a limit with the system's call")]

use secret_protection_core::{Isolation, Outcome, Protection};

/// In a child process, which keeps the protections for good.
pub(crate) fn a_program_with_a_window_keeps_its_protections_and_its_reach() {
    let output = super::child("window").wait_with_output().unwrap();
    crate::support::role_ended("window", output.status, &output.stderr);
}

/// The `window` role: with a second thread, as a program with a window has, the call applies what
/// it says and reads it back on the whole process, applies nothing else, and leaves the program
/// its sockets, files and programs.
pub(crate) fn window_role() {
    let (started, ready) = std::sync::mpsc::channel();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let sibling = std::thread::spawn(move || {
        started.send(()).unwrap();
        let _ = wait.recv();
    });
    ready.recv().unwrap();
    let isolation = Isolation::enter_for_window();
    assert!(isolation.whole_process, "{isolation:?}");
    #[cfg(any(target_vendor = "apple", target_os = "android"))]
    assert!(
        isolation.no_core_dumps && secret_protection_core::core_dumps_off(),
        "{isolation:?}"
    );
    // Linux keeps the process dumpable, as xdg-desktop-portal refuses one that is not: the core
    // limit is 0, and both measures that need the flag cleared read refused.
    #[cfg(target_os = "linux")]
    {
        for refused in [Protection::NoCoreDumps, Protection::NoMemoryReading] {
            assert_eq!(isolation.outcome(refused), Outcome::Refused, "{refused:?}");
        }
        let mut limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: getrlimit writes the struct, which lives for the call.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
        assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));
    }
    #[cfg(target_os = "macos")]
    assert_eq!(
        isolation.no_memory_reading,
        crate::support::hardened(),
        "{isolation:?}"
    );
    // Windows sets the access lists, which hold against an open of the process, but reads the
    // reading refused: a window hook of another program of the user loads its DLL all the same.
    #[cfg(windows)]
    {
        assert!(isolation.no_heap_in_reports, "{isolation:?}");
        assert_eq!(
            isolation.outcome(Protection::NoMemoryReading),
            Outcome::Refused,
            "{isolation:?}"
        );
        super::windows::own_memory_closed();
    }
    super::expect_no_administrator(isolation);
    super::expect_protected_returns(isolation);
    for left in [
        Protection::NoNewSockets,
        Protection::NoFileChanges,
        Protection::NoNewPrograms,
        Protection::FolderWrites,
        Protection::LowIntegrity,
        Protection::DesktopRestricted,
        Protection::MemoryLimited,
        Protection::NoControllingTerminal,
    ] {
        assert_eq!(isolation.outcome(left), Outcome::NotRequested, "{left:?}");
    }
    keeps_its_reach();
    release.send(()).unwrap();
    sibling.join().unwrap();
}

/// A new socket, a new file and a program started, which a window's dialogs, drops and services
/// need, all still work.
fn keeps_its_reach() {
    let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0));
    assert!(socket.is_ok(), "{socket:?}");
    let path = std::env::temp_dir().join(format!(
        "secret-protection-core-window-{}",
        std::process::id()
    ));
    std::io::Write::write_all(&mut std::fs::File::create_new(&path).unwrap(), b"public").unwrap();
    std::fs::remove_file(&path).unwrap();
    #[cfg(unix)]
    let status = std::process::Command::new("/bin/sh")
        .args(["-c", "exit 0"])
        .status();
    #[cfg(windows)]
    let status = std::process::Command::new("cmd")
        .args(["/c", "exit 0"])
        .status();
    assert!(status.is_ok_and(|status| status.success()));
}
