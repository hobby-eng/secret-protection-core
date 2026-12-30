"""Retest the three AUD-104-R2 assumptions on the AUD-106 working tree."""

import argparse
import hashlib
import runpy
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OLD = ROOT / "AUD-104-R2" / "controls.py"
HASHES = {
    "src/os/unix/worker.rs": "349b10c9448f13c3dc8dcd27a3c866d678b90c8d99137bd868270e9430a4184d",
    "tests/support/patience.rs": "5b67293445f7792110b0dc7ede9cdc33a8d32199ddfa3672dcef20e3120c30d5",
    "tests/isolation/windows.rs": "eaac46a17fa04fef116ef606b5d8be598e26559efd7ff09dea59b6372d12f9a1",
    "tests/support/estimate.rs": "f9b77634172711110be34750e21de468c15d22e71a1d15f016770513ba9b24f7",
    "tests/worker/windows.rs": "6cb076648e5b581c86f4295eef131b11068ac8a902a05a476024d2661ab09b0a",
}
if hashlib.sha256(OLD.read_bytes()).hexdigest() != "4b3186260532ba5ac5d84f385cb5904093bc9b0eddd7de20be2a0848ac4a31b0":
    raise ValueError("Review the R2 controls before reusing them")

original = runpy.run_path(str(OLD))
change = original["changed"]


def select(path, sha):
    lines = original["select"](path, HASHES.get(path, sha))
    # The two new lines record the cancellation. The third extends the retry policy.
    moved = {(957, 984): (957, 986), (392, 405): (392, 406)}
    return lambda *pairs: lines(*(moved.get(pair, pair) for pair in pairs))


def baseline(path, sha):
    commit = "586d9a7a65b769a06ff909fea0c7ea5bf85b116f"
    raw = subprocess.check_output(["git", "show", f"{commit}:{path}"])
    if hashlib.sha256(raw).hexdigest() != sha:
        raise ValueError(f"Unexpected baseline for {path}")
    lines = raw.decode().splitlines()
    return lambda *pairs: "".join("\n".join(lines[a - 1:b]) + "\n" for a, b in pairs)


def timer(before=False):
    original["timer"].__globals__["select"] = baseline if before else select
    case = original["timer"]()
    case = change(case, '"plain" | "before" | "after"', '"plain" | "before" | "after" | "slow" | "gap"')
    # Make the same late response observable with and without a pause in the setter.
    case = change(case, 'if mode == "after"', 'if matches!(mode.as_str(), "after" | "gap")')
    case = change(case, "return Err(crate::worker::cancelled());", """
            if matches!(std::env::args().nth(1).as_deref(), Some("gap" | "slow")) {
                std::thread::sleep(Duration::from_millis(2500));
            }
            return Err(crate::worker::cancelled());""")
    if before:
        sampler = baseline("tests/support/patience.rs",
                           "ac4fad72dd8c1963503ef69ea02cdf8339aab405814b04b2e36875ef31137ce2")
        return change(case, '#[path = "tests/support/patience.rs"]\nmod patience;',
                      "mod patience {\n" + sampler((1, 68)) + "}\n")
    case = change(case, "let unpaused = published.since(counted);", """
        let unpaused = published.since(counted);
        println!("counted {unpaused:?}");""")
    return case


def estimate():
    original["estimate"].__globals__["select"] = select
    text = original["estimate"]()
    text = change(text, "if calls.get() == 0", "if first == 1 || calls.get() == 0")
    return change(text, "let result = samples(GOOD, None);", """
    assert_eq!(samples(LIMIT, None), (1, None));
    assert_eq!(samples(GOOD, Some(LIMIT)), (1, None));
    assert_eq!(samples(1, None), (5, None));
    let result = samples(GOOD, None);""")


def turn():
    lines = select("tests/worker/windows.rs", "")
    return """
mod trial {
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    const COMING: Duration = Duration::from_millis(100);
    struct HeldTurn { seen_on: usize, tries: Cell<usize> }
    struct Looks(bool);
    impl Looks { fn came(&self) -> bool { self.0 } }
    fn starts_late(_: Duration) {}
    impl HeldTurn {
        fn reached_by(&self, late: impl FnOnce(&Looks)) -> ((), Looks) {
            let pass = self.tries.get() + 1;
            self.tries.set(pass);
            let looks = Looks(pass == self.seen_on);
            late(&looks);
            ((), looks)
        }
""" + lines((378, 384)) + """
    pub fn run() {
        let never = std::env::args().nth(1).as_deref() == Some("never");
        for budget in [1500, 5000] {
            for seen_on in [1, 2, 4] {
                let turn = HeldTurn { seen_on: if never { 0 } else { seen_on }, tries: Cell::new(0) };
                turn.keeps_a_start(Duration::from_millis(budget));
                assert_eq!(turn.tries.get(), seen_on);
                println!("budget {budget} ms, first observed on attempt {seen_on}");
            }
        }
    }
}
fn main() { trial::run() }
"""


choices = {"timer": timer, "prior": lambda: timer(True), "estimate": estimate, "turn": turn}
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("check", choices=choices)
print(choices[parser.parse_args().check]())
