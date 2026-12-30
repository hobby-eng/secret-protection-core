"""Run the current waiting loops on a deterministic clock. No system clock or handler changes."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

here = Path(__file__).parent
take = runpy.run_path(str(here.parent / "AUD-091" / "controls.py"))["function"]
windows = "src/os/windows/signals.rs"
parts = [
    *(line for line in Path(windows).read_text().splitlines()
      if line.startswith(("const CLOSE_WAIT:", "const STEP_MS:"))),
    take("src/os/unix/terminal.rs", "fn looks_within("),
    take(windows, "fn wait_for_cleanup(").replace("unsafe { Sleep(STEP_MS) }",
                                                 "advance(u64::from(STEP_MS))"),
    (here / "clock.rs").read_text(),
]
with tempfile.TemporaryDirectory(dir=os.environ["CARGO_TARGET_DIR"]) as folder:
    program = Path(folder) / "clock"
    subprocess.run(["rustc", "--edition=2024", "-D", "warnings", "-o", program, "-"],
                   input="\n".join(parts), text=True, check=True)
    subprocess.run([program], timeout=5, check=True)
