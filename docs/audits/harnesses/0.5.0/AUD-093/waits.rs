// Deterministic clocks for the wait helpers, without platform callbacks or real sleeping.
use std::cell::Cell;
use std::io;
use std::time::{Duration, Instant};

const MICROS_PER_MS: u64 = 1_000;
const LIMIT_MS: u64 = 4_500;
const STEP_MS: u64 = 50;
const UNIX_LIMIT_MS: u64 = 100;

fn cleanup(start: Instant, elapsed: u64, done: bool) -> usize {
    let cap = LIMIT_MS * MICROS_PER_MS;
    let clock = Cell::new(elapsed);
    let mut calls = 0;
    looks_for_cleanup(
        start + CLOSE_WAIT,
        || done,
        || start + Duration::from_micros(clock.get()),
        |ms| {
            let left = cap.checked_sub(clock.get()).expect("sleep beyond deadline");
            assert!(left > 0);
            let requested = u64::from(ms);
            assert_eq!(requested, (left / MICROS_PER_MS).min(STEP_MS));
            // Yielding the last fraction advances this model to the next millisecond.
            clock.set(clock.get() + requested.max(1) * MICROS_PER_MS);
            calls += 1;
            assert!(calls <= 91);
        },
    );
    if done || elapsed >= cap {
        assert_eq!(calls, 0);
    } else {
        assert!(clock.get() >= cap && calls > 0);
    }
    calls
}

fn unix_wait(start: Instant, budget: u64, pause: u64, final_answer: bool) {
    let mut first = true;
    let elapsed = Cell::new(pause);
    let mut asked = Vec::new();
    let answer = looks_within(
        || {
            if std::mem::take(&mut first) {
                start
            } else {
                start + Duration::from_millis(elapsed.get())
            }
        },
        Duration::from_millis(budget),
        |delay| {
            assert!(asked.len() < 6);
            asked.push(delay);
            elapsed.set(elapsed.get() + delay.as_millis() as u64);
            Ok(delay.is_zero() && final_answer)
        },
    )
    .unwrap();
    let left = budget.saturating_sub(pause);
    let mut expected = vec![Duration::from_millis(UNIX_LIMIT_MS); (left / UNIX_LIMIT_MS) as usize];
    if left % UNIX_LIMIT_MS != 0 {
        expected.push(Duration::from_millis(left % UNIX_LIMIT_MS));
    }
    expected.push(Duration::ZERO);
    assert_eq!(asked, expected);
    assert_eq!(final_answer, answer);
}

fn main() {
    assert_eq!(CLOSE_WAIT, Duration::from_millis(LIMIT_MS));
    let start = Instant::now();
    let mut actions = 0;
    let mut cases = 0;
    for elapsed in (0..=4_501_000).step_by(500).chain([4_499_999, 4_500_001]) {
        for done in [false, true] {
            actions += cleanup(start, elapsed, done);
            cases += 1;
        }
    }
    println!("Windows clock model {cases} schedules and {actions} sleep requests passed.");
    let mut cases = 0;
    for budget in [0, 1, 20, 99, 100, 101, 199, 200, 201, 420] {
        for pause in 0..=421 {
            for final_answer in [true, false] {
                unix_wait(start, budget, pause, final_answer);
                cases += 1;
            }
        }
    }
    println!("Unix clock model {cases} schedules passed.");
}
