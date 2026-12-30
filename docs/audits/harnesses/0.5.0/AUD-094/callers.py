"""Run external public callers with a fresh directory and synthetic standard input."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

if not __debug__:
    raise RuntimeError("Assertions must be active")

profile = sys.argv[1]
assert profile in ("debug", "release")
source = Path(__file__).parent
root = Path(os.environ["CARGO_TARGET_DIR"]).resolve() / profile
paths = [root / "deps", *root.glob("build/*/*/out")]
deps = [arg for path in paths for arg in ("-L", "dependency=" + str(path))]
flags = ["-C", "panic=abort", "-C", "opt-level=3"] if profile == "release" else []
for name in ["ordinary", "observations"]:
    program = root / ("aud094-" + name)
    subprocess.run(["rustc", "--edition=2024", "-Dwarnings", *flags, *deps,
                    "--extern", "secret_protection_core=" + str(root / "libsecret_protection_core.rlib"),
                    "-o", program, source / (name + ".rs")], check=True)
    with tempfile.TemporaryDirectory(dir=root) as space:
        if name == "ordinary":
            subprocess.run([program], cwd=space, timeout=30, check=True)
            continue
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb") as pipe, os.fdopen(writer, "wb", buffering=0) as send:
            os.set_blocking(reader, False)
            assert send.write(b"abc") == 3
            with subprocess.Popen([program], cwd=space, stdin=pipe, text=True,
                                  stdout=subprocess.PIPE) as child:
                for line in child.stdout:
                    print(line, end="")
                    if line.startswith("first="):
                        assert send.write(b"d\n") == 2
                        (Path(space) / "ready").touch()
                assert child.wait(timeout=15) == 0
