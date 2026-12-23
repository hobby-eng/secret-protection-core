"""Repeat one pre-existing terminal regression test, validating non-empty execution."""
import hashlib
from pathlib import Path
import subprocess
import sys

NAME = "os::unix::terminal::tests::a_handler_waits_for_a_switch_at_work"

def run(binary):
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    print(f"Unit test executable SHA-256 {digest}", flush=True)
    failures = 0
    for i in range(50):
        p = subprocess.run([str(binary), "--exact", NAME, "--test-threads=1"],
                           text=True, capture_output=True, timeout=15)
        good = p.returncode == 0 and "test result: ok. 1 passed" in p.stdout
        if not good:
            failures += 1
            print("Failure", i + 1, p.stdout, p.stderr)
    if hashlib.sha256(binary.read_bytes()).hexdigest() != digest:
        raise RuntimeError("Test executable changed")
    print(f"{50 - failures} out of 50 passed")
    if failures:
        raise SystemExit(1)

if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve(strict=True))
