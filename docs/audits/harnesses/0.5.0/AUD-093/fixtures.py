"""Run narrow counterexamples against unchanged test helpers."""
from pathlib import Path
import os
import runpy
import subprocess
import tempfile

take = runpy.run_path(str(Path(__file__).parent.parent / "AUD-091" / "controls.py"))["function"]
source = take("tests/secret_memory.rs", "    fn group_in(") + r'''
fn main() {
    for (record, wanted) in [("0::/app\n", "app"), ("0::/app\r\n", "app\r"),
                             ("0::/a b \n", "a b "), ("0::/foo\t\n", "foo\t")] {
        let group = group_in(record);
        println!("{record:?} expected {wanted:?}, got {group:?}, equal {}", group == Some(wanted));
    }
}
'''
with tempfile.TemporaryDirectory(dir=os.environ["CARGO_TARGET_DIR"]) as folder:
    exe = str(Path(folder) / "groups")
    subprocess.run(["rustc", "--edition=2024", "-Dwarnings", "-o", exe, "-"],
                   input=source, text=True, check=True)
    subprocess.run([exe], timeout=10, check=True)

# Two possible orderings of the pure registration/record/replay operations. No signal is sent.
for src, expected in [
    ("src/os/unix/signals.rs", ["taken_then(|| crate::signals::record(signal))",
                               "pass_to(target, number_of(signal))",
                               "COMMAND.store(id.unwrap_or(0), Ordering::SeqCst)",
                               "if let Some(signal) = crate::signals::stop_signal()",
                               "pass_on(number_of(signal))"]),
    ("src/os/unix/relay.rs", ["GENERATION.store(generation, Ordering::SeqCst)",
                             "while TAKING.load(Ordering::SeqCst) != 0"]),
]:
    code = Path(src).read_text()
    pos = 0
    for text in expected:
        pos = code.index(text, pos) + len(text)
for sequence in ["HRP", "RHP", "RPH"]:
    registered = pending = False
    forwards = []
    for step in sequence:
        if step == "R":
            registered = True
        if step == "H":
            pending = True
            if registered:
                forwards.append("handler")
        if step == "P" and pending:
            forwards.append("replay")
    print("schedule", sequence, "one event, forwarding requests", forwards)
