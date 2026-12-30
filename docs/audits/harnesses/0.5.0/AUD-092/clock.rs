// The driver supplies the two loops. The clock never reads or changes the system time.
use std::io;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

static NOW: AtomicU64 = AtomicU64::new(0);
static GAP: AtomicU64 = AtomicU64::new(0);

fn advance(millis: u64) {
    NOW.fetch_add(millis, Relaxed);
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Instant(Duration);

impl Instant {
    fn now() -> Self {
        let current = NOW.load(Relaxed);
        // Model a pause just after the caller obtained the time it uses for its deadline.
        advance(GAP.swap(0, Relaxed));
        Self(Duration::from_millis(current))
    }

    fn checked_add(self, wait: Duration) -> Option<Self> {
        self.0.checked_add(wait).map(Self)
    }

    fn saturating_duration_since(self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }
}

fn main() -> io::Result<()> {
    for pause in [0, 19, 20, 21] {
        NOW.store(0, Relaxed);
        GAP.store(pause, Relaxed);
        let mut calls = Vec::new();
        let seen = looks_within(Duration::from_millis(20), |left| {
            calls.push(left);
            advance(40);
            Ok(calls.len() > 1)
        })?;
        println!("Unix, pause {pause} ms before the first look, calls {calls:?}, seen {seen}");
        assert_eq!(seen, pause < 20);
        assert_eq!(calls.last(), Some(&Duration::ZERO));
    }

    let mut over = 0;
    for used in [0, 4450, 4490, 4499, 4500] {
        NOW.store(used, Relaxed);
        let deadline = Instant(CLOSE_WAIT);
        wait_for_cleanup(deadline, || false);
        let finish = Instant::now();
        println!(
            "Windows model, work {used} ms, requested end {} ms",
            finish.0.as_millis()
        );
        if finish > deadline {
            over += 1;
        }
    }
    NOW.store(1000, Relaxed);
    wait_for_cleanup(Instant(CLOSE_WAIT), || true);
    assert_eq!(NOW.load(Relaxed), 1000);
    assert_eq!(over, 0, "requests extending beyond the cleanup deadline");
    Ok(())
}
