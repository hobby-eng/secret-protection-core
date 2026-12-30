"""Run public examples through the same functions the library and its tests call."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

here = Path(__file__).parent
previous = here.parent / "AUD-091"
helpers = runpy.run_path(str(previous / "controls.py"))
take = helpers["function"]
memory = "tests/secret_memory.rs"
names = [
    "fn linux_figures(", "fn least<", "pub(crate) fn room(", "pub(crate) fn kib_field(",
]
parts = [
    helpers["source"]().removesuffix((previous / "controls.rs").read_text()),
    *(take("src/memory.rs", name) for name in names),
    *(line for line in Path(memory).read_text().splitlines()
      if line.startswith(("    const DATA:", "    const ADDRESSES:"))),
    take(memory, "    fn least_left("),
    (here / "figures.rs").read_text(),
]
with tempfile.TemporaryDirectory(dir=os.environ["CARGO_TARGET_DIR"]) as folder:
    binary = Path(folder) / "figures"
    subprocess.run(["rustc", "--edition=2024", "-A", "dead_code", "-o", binary, "-"],
                   input="\n".join(parts), text=True, check=True)
    subprocess.run([binary], timeout=12, check=True)
