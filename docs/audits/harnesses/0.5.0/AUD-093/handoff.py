"""Use the source registration routine with a synchronous counted receiver."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

here = Path(__file__).parent
take = runpy.run_path(str(here.parent / "AUD-091" / "controls.py"))["function"]
method = take("src/os/unix/signals.rs", "pub(crate) fn pass_stop_signals_to(")
source = (here / "handoff.rs").read_text().replace("include_registration!();", method)
with tempfile.TemporaryDirectory(dir=os.environ["CARGO_TARGET_DIR"]) as folder:
    exe = str(Path(folder) / "registration")
    subprocess.run(["rustc", "--edition=2024", "-Dwarnings", "-o", exe, "-"],
                   input=source, text=True, check=True)
    subprocess.run([exe], timeout=10, check=True)
