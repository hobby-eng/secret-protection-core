"""Generate the Rust inputs for the focused checks on 586d9a7."""

import argparse
import runpy
from pathlib import Path

PREVIOUS = Path(__file__).resolve().parent.parent / "AUD-104-R1"
controls = runpy.run_path(str(PREVIOUS / "controls.py"))
select = controls["select"]


def changed(text, before, after):
    if text.count(before) != 1:
        raise ValueError(f"Expected one match for {before!r}")
    return text.replace(before, after)


def adapt(name, digest, ranges):
    """Keep the R1 fixture. Only the locations of the functions under test have moved."""
    make = controls[name]

    def adjusted(path, old_digest):
        lines = select(path, digest)
        return lambda *parts: lines(*(ranges[pair] for pair in parts))

    make.__globals__["select"] = adjusted
    return make()


def listing():
    text = adapt("listing", "1ef2d35338438a66560d083bb548c94f6a0760bc1a9b8cc86fc5e02ab2a1ae18", {
        (43, 89): (44, 90),
        (241, 256): (224, 239),
        (264, 273): (248, 257),
        (419, 421): (404, 406),
        (518, 524): (505, 524),
        (531, 623): (532, 635),
    })
    # R2 distinguishes uncertainty from both a match and a definite absence.
    start = text.index("    fn see(")
    return text[:start] + """
    pub fn test() {
        use Lies::*;
        for failure in [false, true] {
            FAIL.store(failure, Ordering::Relaxed);
            let seen = sample(3);
            let changed = sample(2);
            let undated = Mark { born: None, ..changed };
            let fresh = Mark { now: true, ..undated };
            let wrong_time = Mark {
                born: Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(2)),
                ..changed
            };
            let sought = [seen, changed, undated, fresh, wrong_time];
            let got = listed_of(File::open(".").unwrap(), &sought, &[]).unwrap();
            println!("volume query failed={failure}, listing={got:?}");
            assert_eq!(got, [There, There, Untold, Not, Not]);
            let warned = lists_any(File::open(".").unwrap(), &[undated], &[]).unwrap();
            println!("granted, no number or timestamp match: {warned}");
            // This records a limit of the granted folder. It is not a guarantee.
            assert!(!warned);
            assert!(lists_any(File::open(".").unwrap(), &[changed], &[]).unwrap());
        }
    }
}
fn main() { check::test() }
"""


def model():
    return adapt("model", "f49363289333f5a44bc3d545b13feeebe096f95258f3f6a1254b9bbc6dbe1a34", {
        (12, 44): (12, 44),
        (70, 143): (70, 143),
        (298, 310): (298, 310),
        (319, 421): (319, 423),
    })


def timer():
    common = select(
        "src/worker.rs",
        "c8a7f5619ffee36320be92f06738706dd53a2d0c4c541b000546ddcf7c550f99",
    )
    unix = select(
        "src/os/unix/worker.rs",
        "f1026897cc813a7da8bc01493d119916cf1db4f8eaf07cab8f9e67aecd0f7119",
    )
    select("tests/support/patience.rs",
           "ac4fad72dd8c1963503ef69ea02cdf8339aab405814b04b2e36875ef31137ce2")
    # Keep the poll, error, sampler and timing assertions. Delay only the flag setter.
    case = unix((957, 984))
    case = changed(case, "let flag = AtomicBool::new(false);", """
        let flag = AtomicBool::new(false);
        let when = std::sync::OnceLock::new();
        let mode = std::env::args().nth(1).unwrap();
        assert!(matches!(mode.as_str(), "plain" | "before" | "after"));""")
    case = changed(case, "flag.store(true, Ordering::SeqCst);", """
                    if mode == "before" { std::thread::sleep(Duration::from_secs(3)); }
                    when.set(Instant::now()).unwrap();
                    flag.store(true, Ordering::SeqCst);
                    if mode == "after" { std::thread::sleep(Duration::from_secs(3)); }""")
    case = changed(case, "let set = flag.load", """
                eprintln!("since flag publication began: {:?}", when.get().unwrap().elapsed());
                let set = flag.load""")
    return """
use std::{io, os::fd::AsRawFd, time::{Instant, Duration}};
use worker::{Until, late};
fn stop_signal() -> Option<()> { None }
fn repeated_stop_signal() -> Option<()> { None }
#[path = "tests/support/patience.rs"]
mod patience;
mod worker {
    use std::{fmt, io, sync::atomic::{AtomicBool, Ordering}, time::{Duration, Instant}};
""" + common((112, 194), (209, 228)) + """
}
""" + unix((215, 255)) + case + """
    Ok(())
}
fn main() { a_wait_ends_at_a_cancel_and_not_before().unwrap(); }
"""



def separated():
    """Check the first refused phase, then separately exercise a reachable flush."""
    old = PREVIOUS / "refusals.rs"
    select(old, "bc583baebcbebe84924eb7d0580805cc0d6f0f50b21570cf0affb341cae9dd47")
    text = changed(old.read_text(), '("both", true, true, false),',
                   '("metadata-return", true, false, true),')
    text = changed(text, '("restored", true, true, true),',
                   '("flush-return", false, true, true),')
    return changed(text, 'if meta && !part.contains("second writer") {', """
        if meta {
            assert!(!part.contains("second writer"));
            assert!(!part.lines().any(|line| line.starts_with("fsync(")));
            assert_eq!(part.matches("(INJECTED)").count(), 1);""")


def estimate():
    policy = select("tests/isolation/windows.rs",
                    "c6ed166e9ddb0470410776b2a219ece745c1e4391712912b3a2fd80446c8e064")
    select("tests/support/estimate.rs",
           "d16e770b8fefbd83b5334bc492231a6f2bacd0593c70ed94f36e21f7f0d4b611")
    # Keep the real oracle and retry policy. Supply two successive samples.
    return """
#[path="tests/support/estimate.rs"]
mod estimate;
use std::cell::Cell;
const LIMIT: u64 = 64 << 20;
const GOOD: u64 = 16 << 20;
const USED: u64 = 4 << 20;
fn samples(first: u64, usage: Option<u64>) -> (usize, Option<bool>) {
    let calls = Cell::new(0);
    let most = LIMIT - USED;
    let ask = || {
        let (told, used) = if calls.get() == 0 { (first, usage) } else { (GOOD, Some(USED)) };
        calls.set(calls.get() + 1);
        let others = Some(LIMIT);
""" + policy((392, 405)) + """
    (calls.get(), asked.0)
}
fn main() {
    assert_eq!(samples(0, Some(USED)), (2, Some(true)));
    assert_eq!(samples(GOOD, Some(USED)), (1, Some(true)));
    assert_eq!(samples(LIMIT + 1, Some(USED)), (1, None));
    let result = samples(GOOD, None);
    println!("valid positive result, missing first comparison sample: {result:?}");
    assert_eq!(result, (2, Some(true)), "the independent sample should be retried");
}
"""


def early():
    f = PREVIOUS.parent / "AUD-104" / "every_call.rs"
    select(f, "a2897f8e7d2975dfe4ad4f785a2434c52157d775f6a68c9d342ae78b966eb51c")
    return changed(f.read_text(), 'folder.new_file("alpha")?.write_all(WORDS)?;',
                   'if self.way == "granted" { return Err(ErrorKind::NotFound.into()); }\n'
                   '        folder.new_file("alpha")?.write_all(WORDS)?;')



def turn():
    policy = select("tests/worker/windows.rs",
                    "d2a1ada97518cfbd10eace4f898fe304e88d500805f848c440dc6125f311624d")
    # Feed observations into the retry decision, without calling Windows.
    return """
mod turn {
    use std::cell::Cell;
    use std::time::{Duration, Instant};
    const COMING: Duration = Duration::from_secs(30);
    struct Looks(bool, Duration);
    impl Looks {
        fn came(&self) -> bool { self.0 }
        fn unseen(&self) -> Duration { self.1 }
    }
    struct HeldTurn(Cell<usize>, Duration);
    impl HeldTurn {
        fn reached_by<T>(&self, start: impl FnOnce(&Looks) -> T) -> (T, Looks) {
            let looks = Looks(self.0.get() > 0, self.1);
            self.0.set(self.0.get() + 1);
            (start(&looks), looks)
        }
""" + policy((355, 373)) + """
    }
    pub fn trial() {
        let within = Duration::from_millis(1500);
        let check = |gap| {
            let held = HeldTurn(Cell::new(0), Duration::from_millis(gap));
            held.waited_on_by(within, || "deadline");
            assert_eq!(held.0.get(), 2);
        };
        check(800);
        let open = 1200..1500;
        let unseen = 1150..1550;
        assert!(unseen.start < open.start && open.end < unseen.end);
        println!("mutex open {open:?} ms inside a gap of {unseen:?} ms");
        check(unseen.end - unseen.start);
    }
}
fn main() { turn::trial(); }
"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    options = {"listing": listing, "model": model, "timer": timer,
               "separated": separated, "estimate": estimate, "early": early, "turn": turn}
    parser.add_argument("case", choices=options)
    request = parser.parse_args()
    print(options[request.case]())
