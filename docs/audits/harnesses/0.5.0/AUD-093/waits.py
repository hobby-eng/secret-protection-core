"""Compile both source functions verbatim with deterministic time and test callbacks."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

here = Path(__file__).parent
function = runpy.run_path(str(here.parent / "AUD-091" / "controls.py"))["function"]
windows = "src/os/windows/signals.rs"
pieces = [line for line in Path(windows).read_text().splitlines()
          if line.startswith(("const CLOSE_WAIT:", "const STEP:"))]
pieces += [function(windows, "fn looks_for_cleanup("),
           function("src/os/unix/terminal.rs", "fn looks_within("),
           (here / "waits.rs").read_text()]
with tempfile.TemporaryDirectory(dir=os.environ["CARGO_TARGET_DIR"]) as folder:
    program = Path(folder) / "waits"
    subprocess.run(["rustc", "--edition=2024", "-D", "warnings", "-o", program, "-"],
                   input="\n".join(pieces), text=True, check=True)
    subprocess.run([program], timeout=12, check=True)
