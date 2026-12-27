"""Type-check each Rust block as a separate caller. No example is run."""

import os
from pathlib import Path
import re
import subprocess
import tempfile

root = Path(os.environ["CARGO_TARGET_DIR"]).resolve() / "debug"
library = root / "libsecret_protection_core.rlib"
groups = {"default": [], "fault-injection": [], "fuzzing": []}
for file in ["README.md", "docs/API.md"]:
    text = Path(file).read_text()
    fence = chr(96) * 3
    blocks = re.finditer("^" + fence + r"rust\n(.*?)\n" + fence, text, re.M | re.S)
    for block in blocks:
        body = block[1]
        key = "fault-injection" if "fault_injection" in body else (
            "fuzzing" if "fuzzing" in body else "default"
        )
        line = text.count("\n", 0, block.start()) + 1
        groups[key].append((file, line, body))

failed = []
for mode, examples in groups.items():
    options = {
        "default": [],
        "fault-injection": ["--features", "fault-injection"],
        "fuzzing": ["--", "--cfg", "fuzzing"],
    }
    subprocess.run(["cargo", "rustc", "--lib", "--locked", *options[mode]], check=True)
    paths = [root / "deps", *sorted(root.glob("build/*/*/out"))]
    deps = [arg for path in paths for arg in ("-L", "dependency=" + str(path))]
    print(mode, len(examples), flush=True)
    with tempfile.TemporaryDirectory(dir=root) as out:
        for file, line, body in examples:
            kind = "bin" if "fn main(" in body else "lib"
            name = f"example_{line}"
            result = subprocess.run([
                "rustc", "--edition=2024", "--crate-type", kind, "--crate-name", name,
                "--emit=metadata", "--out-dir", out, *deps,
                "--extern", "secret_protection_core=" + str(library), "-",
            ], input=body, text=True)
            print(file, line, mode, kind, result.returncode, flush=True)
            if result.returncode:
                failed.append((file, line))
if failed:
    raise SystemExit(f"Failed to compile {failed}")
