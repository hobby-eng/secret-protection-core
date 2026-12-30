"""Compare the two pure selection functions with independent literal tables."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

here = Path(__file__).parent
source = runpy.run_path(str(here.parent / "AUD-091" / "controls.py"))
take = source["function"]


def array(file, name):
    lines = Path(file).read_text().splitlines()
    start, = [i for i, line in enumerate(lines) if line.lstrip().startswith("const " + name + ":")]
    return "\n".join(lines[start:next(i for i in range(start, len(lines))
                                      if lines[i].rstrip().endswith("];")) + 1])


strict = "src/protect/strict.rs"
swap = "src/swap.rs"
parts = [
    "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
    take("src/protect.rs", "pub enum Guarantee {"),
    array(strict, "ALL"),
    take(strict, "fn bit("),
    take(strict, "fn lacking("),
    array(swap, "ENCRYPTING"),
    take(swap, "    fn encrypts("),
    (here / "literals.rs").read_text(),
]
with tempfile.TemporaryDirectory(dir=os.environ["CARGO_TARGET_DIR"]) as folder:
    program = Path(folder) / "comparison"
    subprocess.run(["rustc", "--edition=2024", "-D", "warnings", "-o", program, "-"],
                   input="\n".join(parts), text=True, check=True)
    subprocess.run([program], timeout=10, check=True)
