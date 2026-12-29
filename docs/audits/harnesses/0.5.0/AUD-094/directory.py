"""Use the production loop with a deterministic parent lookup."""
from pathlib import Path
import os
import runpy
import subprocess
import tempfile

here = Path(__file__).parent
extract = runpy.run_path(str(here.parent / "AUD-091" / "controls.py"))["function"]
method = extract("src/files/options.rs", "    pub fn make_folders(")
source = (here / "directory.rs").read_text() + "\nimpl Maker {\n" + method + "\n}"
with tempfile.TemporaryDirectory(dir=os.environ["CARGO_TARGET_DIR"]) as space:
    program = Path(space).resolve() / "directories"
    subprocess.run(["rustc", "--edition=2024", "-Dwarnings", "-o", program, "-"],
                   input=source, text=True, check=True)
    subprocess.run([program], cwd=space, timeout=15, check=True)
