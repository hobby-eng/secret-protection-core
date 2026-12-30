"""Run the exact test predicates with independent, public observations on Linux."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile


def function(path, signature):
    """Take a complete free function, using the indentation of its closing brace."""
    lines = Path(path).read_text().splitlines()
    start, = [i for i, line in enumerate(lines) if line.startswith(signature)]
    indent = signature[:len(signature) - len(signature.lstrip())]
    end = lines.index(indent + "}", start + 1)
    return "\n".join(lines[start:end + 1])


def source():
    memory = "tests/secret_memory.rs"
    limit, = [l for l in Path(memory).read_text().splitlines()
              if l.startswith("    const DATA_LIMIT:")]
    return "\n".join([
        "use std::process::Output;",
        limit,
        function(memory, "    fn room_under_the_data_limit("),
        function(memory, "    fn figure_up_to("),
        function("src/swap.rs", "    fn shows_whole("),
        function("src/os/linux.rs", "fn read_some("),
        function("src/os/linux.rs", "pub(crate) fn threads_in("),
        Path(__file__).with_name("controls.rs").read_text(),
    ])


def measure(binary):
    result = subprocess.run([binary], env={
        **os.environ, "SECRET_PROTECTION_CORE_TEST_LOCK_LIMITS": "memory-data",
    }, capture_output=True, check=True, timeout=10)
    return result.stderr.strip().decode("ascii")


def main():
    binary = Path(sys.argv[1]).resolve(strict=True)
    root = Path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(dir=root, prefix="aud090-") as scratch:
        folder = Path(scratch)
        program = folder / "controls"
        subprocess.run(["rustc", "--edition=2024", "-D", "warnings", "-o", program, "-"],
                       input=source(), text=True, check=True)
        # Both basenames are valid UTF-8. Only the second has a character across byte 15.
        values = []
        for name in ["aud090-public-a", "aud090-public-\u00e9"]:
            path = folder / name
            path.symlink_to(binary)
            values.append(measure(path))
        subprocess.run([program, *values], check=True, timeout=20)


if __name__ == "__main__":
    main()
