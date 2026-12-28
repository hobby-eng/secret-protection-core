"""Exercise two exact source excerpts with synthetic, deterministic inputs."""
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import os

here = Path(__file__).parent
take = runpy.run_path(str(here.parent / "AUD-091" / "controls.py"))["function"]
if sys.argv[1] == "directory":
    method = take("src/files/options.rs", "    pub fn make_folders(")
    source = (here / "directory.rs").read_text() + "\nimpl Maker {\n" + method + "\n}"
elif sys.argv[1] == "input":
    line, = [line for line in Path("src/os/windows/console.rs").read_text().splitlines()
             if line.strip().startswith("let milliseconds = ") and "slice.as_millis()" in line]
    source = (here / "input.rs").read_text().replace("include_conversion!();", line.strip())
else:
    raise ValueError("Specify directory or input")
with tempfile.TemporaryDirectory(dir=os.environ["CARGO_TARGET_DIR"]) as tmp:
    binary = Path(tmp).absolute() / "example"
    subprocess.run(["rustc", "--edition=2024", "-Dwarnings", "-o", binary, "-"],
                   input=source, text=True, check=True)
    sys.exit(subprocess.run([binary], cwd=tmp, timeout=15).returncode)
