"""Whether the crate's panic hook still runs where the program sets a hook of its own later.

Usage: hook_order.py <repository> <new build folder>

Cuts `restore_on_abort` from src/screen.rs unchanged, puts two stand-ins that only print in place of
the cleanup it calls, builds that one file with `rustc -C panic=abort`, and panics in five orders.
"""
import pathlib
import subprocess
import sys

repository, build = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
build.mkdir(parents=True)
source = (repository / "src/screen.rs").read_text(encoding="utf-8")
start = source.index("pub(crate) fn restore_on_abort() {")
function = source[start : source.index("\n}\n", start) + 3]
program = """use std::time::{Duration, Instant};
fn abort_cleanup(_: Instant) -> std::io::Result<()> { println!("  the crate's cleanup"); Ok(()) }
fn finish_cleanup(_: Instant) -> bool { println!("  the crate's last pass"); true }
""" + function + """
fn own() { std::panic::set_hook(Box::new(|_| println!("  the program's hook"))); }
fn main() {
    match std::env::args().nth(1).as_deref() {
        // The order of examples/abort_on_panic.rs: the program's hook, then the first call.
        Some("before") => { own(); restore_on_abort(); }
        // A first call, as of `ControlSequences::enable`, the program's hook, then a private screen.
        Some("after") => { restore_on_abort(); own(); restore_on_abort(); }
        // As "after", but the program's hook calls the one it replaces.
        Some("chained") => {
            restore_on_abort();
            let replaced = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                println!("  the program's hook");
                replaced(info);
            }));
            restore_on_abort();
        }
        // Controls: the crate's hook alone, and no hook of the crate's at all.
        Some("alone") => restore_on_abort(),
        _ => own(),
    }
    panic!("on purpose");
}
"""
(build / "hook_order.rs").write_text(program, encoding="utf-8")
subprocess.run(
    ["rustc", "--edition", "2024", "-C", "panic=abort", "-o", str(build / "hook_order"), str(build / "hook_order.rs")],
    check=True,
)
for order in ("before", "after", "chained", "alone", "none"):
    ended = subprocess.run([str(build / "hook_order"), order], capture_output=True, text=True, check=False)
    print(f"{order}: ended by signal {-ended.returncode}")
    print(ended.stdout, end="")
