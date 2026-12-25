//! How long a new secret waits on Linux for a `fork` that holds the gate keeping the descriptor of
//! secret memory from the child, for the whole process.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// The least a new secret waits for a `fork` that holds the gate, before it takes anonymous pages
/// instead of secret memory: a fork handler of the program's own may wait for a lock that the
/// thread making the secret holds, and only the wait's end breaks that.
pub const LEAST_FORK_PATIENCE: Duration = Duration::from_millis(100);

/// The wait in force, in milliseconds, as every target has atomics of its word; `usize::MAX`
/// waits until the fork is done.
static PATIENCE: AtomicUsize = AtomicUsize::new(100);

/// Raises how long a new secret waits on Linux for a `fork` in progress before it takes anonymous
/// pages instead of secret memory, for the whole process, and returns the wait now in force, in
/// whole milliseconds rounded up, `Duration::MAX` once it has no end. The same wait holds
/// isolation across all threads ([`crate::Options::all_threads`]) while a fork holds the gate.
/// It is never below [`LEAST_FORK_PATIENCE`] and never lowered, so that each library of a process
/// can only lengthen it, for every fork handler of the process. A wait longer than 4,294,967,294 ms
/// (about 49.7 days) on a 32-bit system, where only isolation waits, or one too long for the clock,
/// waits until the fork is done, which a fork handler waiting for a lock the waiting thread holds
/// turns into a deadlock. Elsewhere nothing waits for a fork.
pub fn raise_fork_patience(patience: Duration) -> Duration {
    raised(&PATIENCE, patience)
}

/// [`raise_fork_patience`] on `stored`.
fn raised(stored: &AtomicUsize, patience: Duration) -> Duration {
    let millis = usize::try_from(patience.as_nanos().div_ceil(1_000_000)).unwrap_or(usize::MAX);
    let now = stored.fetch_max(millis, Ordering::SeqCst).max(millis);
    wait_of(now).unwrap_or(Duration::MAX)
}

/// The wait in force, `None` where it has no end.
#[cfg(target_os = "linux")]
pub(crate) fn fork_patience() -> Option<Duration> {
    wait_of(PATIENCE.load(Ordering::SeqCst))
}

/// The wait that `millis` stands for.
fn wait_of(millis: usize) -> Option<Duration> {
    let millis = u64::try_from(millis)
        .ok()
        .filter(|_| millis != usize::MAX)?;
    Some(Duration::from_millis(millis))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wait starts at the least, is raised and never lowered, rounds up to whole
    /// milliseconds, and the longest has no end.
    #[test]
    fn the_wait_is_raised_and_never_lowered() {
        let stored = AtomicUsize::new(100);
        assert_eq!(
            wait_of(stored.load(Ordering::SeqCst)),
            Some(LEAST_FORK_PATIENCE)
        );
        assert_eq!(raised(&stored, Duration::ZERO), LEAST_FORK_PATIENCE);
        let longer = Duration::from_millis(250);
        assert_eq!(raised(&stored, longer), longer);
        assert_eq!(raised(&stored, LEAST_FORK_PATIENCE), longer);
        let part = Duration::from_micros(250_001);
        assert_eq!(raised(&stored, part), Duration::from_millis(251));
        assert_eq!(raised(&stored, Duration::MAX), Duration::MAX);
        assert_eq!(wait_of(stored.load(Ordering::SeqCst)), None);
    }
}
