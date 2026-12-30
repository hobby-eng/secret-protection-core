"""Compare contract examples and the measurements accepted by the integration tests."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

here = Path(__file__).parent
helpers = runpy.run_path(str(here / "controls.py"))
function = helpers["function"]
parts = helpers["source"]().removesuffix((here / "controls.rs").read_text())
checks = (here / "compare.rs").read_text()
helpers = [(name, function("src/memory.rs", name)) for name in [
    "fn linux_figures(", "fn least<", "pub(crate) fn room(", "pub(crate) fn kib_field("]]
source = "\n".join([parts, *(body for _, body in helpers), checks])
with tempfile.TemporaryDirectory(dir=os.environ["CARGO_TARGET_DIR"]) as scratch:
    program = Path(scratch) / "compare"
    subprocess.run(["rustc", "--edition=2024", "-A", "dead_code", "-o", program, "-"],
                   input=source, text=True, check=True)
    raise SystemExit(subprocess.run([program], timeout=10).returncode)
