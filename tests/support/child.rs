//! How a child of `fork` ended, for the checks that make one. The library's unit tests take it too.

/// The code that `child` ended with, which is what `fork` answered its parent. A `fork` that made
/// no child fails the check here, before a wait for "-1", any child, could answer for one, and so
/// does a child that a signal ended.
#[track_caller]
pub(crate) fn code_of_child(child: libc::pid_t) -> i32 {
    assert!(child > 0, "fork: {}", std::io::Error::last_os_error());
    let mut status = 0;
    loop {
        // SAFETY: waits for one positive child PID and writes into a live status slot.
        let waited = unsafe { libc::waitpid(child, &raw mut status, 0) };
        if waited == child {
            break;
        }
        let error = std::io::Error::last_os_error();
        assert!(
            waited == -1 && error.kind() == std::io::ErrorKind::Interrupted,
            "waitpid: {error}"
        );
    }
    assert!(
        libc::WIFEXITED(status),
        "a signal ended the child: {status:#x}"
    );
    libc::WEXITSTATUS(status)
}
