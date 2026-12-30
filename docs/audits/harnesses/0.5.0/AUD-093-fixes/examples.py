"""Type-check each Rust block of the README and the guide as a caller's crate, and show that the
compiler looked into each function of it. No example is run.

It follows ../AUD-090/examples.py, which built a block with `#[test]` as a library: the compiler
leaves the whole function out there, and the block counted as checked."""

import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(os.environ["CARGO_TARGET_DIR"]).resolve() / "debug"
LIBRARY = ROOT / "libsecret_protection_core.rlib"
FENCE = chr(96) * 3
MODES = {
    "default": [],
    "fault-injection": ["--features", "fault-injection"],
    "fuzzing": ["--", "--cfg", "fuzzing"],
}


def blocks_of(file):
    text = Path(file).read_text()
    for block in re.finditer("^" + FENCE + r"rust\n(.*?)\n" + FENCE, text, re.M | re.S):
        body = block[1]
        mode = "fault-injection" if "fault_injection" in body else (
            "fuzzing" if "fuzzing" in body else "default")
        yield mode, f"{file}:{text.count(chr(10), 0, block.start()) + 1}", body


def bodies_of(source):
    """The place after the opening brace of each function that has a body, and its name."""
    for function in re.finditer(r"\bfn\s+(\w+)", source):
        depth = 0
        for at in range(function.end(), len(source)):
            depth += {"(": 1, ")": -1, "[": 1, "]": -1}.get(source[at], 0)
            if depth == 0 and source[at] in "{;":
                if source[at] == "{":
                    yield at + 1, function[1]
                break


def compiled(source, out, deps):
    kind = ["--test"] if "#[test]" in source else (
        ["--crate-type", "bin" if "fn main(" in source else "lib"])
    return subprocess.run(
        ["rustc", "--edition=2024", *kind, "--crate-name", "example", "--emit=metadata",
         "--out-dir", out, *deps, "--extern", f"secret_protection_core={LIBRARY}", "-"],
        input=source, text=True, capture_output=True)


found, bodies, failed, unseen = 0, 0, [], []
examples = [block for file in ["README.md", "docs/API.md"] for block in blocks_of(file)]
for mode, options in MODES.items():
    subprocess.run(["cargo", "rustc", "--lib", "--locked", *options], check=True)
    paths = [ROOT / "deps", *sorted(ROOT.glob("build/*/*/out"))]
    deps = [arg for path in paths for arg in ("-L", f"dependency={path}")]
    with tempfile.TemporaryDirectory(dir=ROOT) as out:
        for _, place, source in (block for block in examples if block[0] == mode):
            found += 1
            result = compiled(source, out, deps)
            if result.returncode:
                print(result.stderr)
                failed.append(place)
                continue
            # A mismatch put into a body is an error only where the compiler looks into it.
            for at, name in bodies_of(source):
                wrong = source[:at] + " let _: u32 = false; " + source[at:]
                seen = compiled(wrong, out, deps)
                if seen.returncode and "E0308" in seen.stderr:
                    bodies += 1
                else:
                    unseen.append(f"{place} {name}")
print(f"{found} blocks, {len(failed)} that do not compile: {failed}")
print(f"{bodies} function bodies checked, {len(unseen)} left out by the compiler: {unseen}")
if not found or failed or unseen:
    raise SystemExit(1)
