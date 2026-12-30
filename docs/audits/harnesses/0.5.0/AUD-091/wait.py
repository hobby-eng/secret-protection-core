"""Compare two schedules on a fresh Linux PTY. The traced child only reads a public q."""
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import tempfile
import time


def run(binary, folder, delayed):
    trace = folder / ("late" if delayed else "normal")
    cmd = ["strace", "-ttt", "-o", trace, "-e", "trace=pselect6"]
    if delayed:
        # Deschedule the child after the first 100 ms wait returns from the kernel.
        # Keep the actual pselect result and the caller's 650 ms interval unchanged.
        cmd += ["-e", "inject=pselect6:delay_exit=900ms:when=1"]
    master, slave = pty.openpty()
    try:
        with subprocess.Popen([*cmd, binary], stdin=slave, stdout=subprocess.PIPE) as child:
            if not select.select([child.stdout], [], [], 6)[0]:
                raise TimeoutError("No ready marker")
            if child.stdout.readline() != b"ready\n":
                raise RuntimeError("No ready marker")
            time.sleep(0.250)
            if os.write(master, b"q") != 1:
                raise RuntimeError("PTY write failed")
            written = time.time()
            answer = child.communicate(timeout=8)[0].decode().strip()
            if child.returncode:
                raise RuntimeError(child.returncode)
    finally:
        os.close(master)
        os.close(slave)
    waits = [line for line in trace.read_text().splitlines() if "pselect6(" in line]
    start = next(line for line in waits if "tv_nsec=100000000" in line)
    delta = written - float(start.split()[0])
    print("delayed", delayed, "write_ms", round(1000 * delta), answer, flush=True)
    print(*waits, sep="\n", flush=True)
    if not 0.15 < delta < 0.55:
        raise RuntimeError("Timing outside fixture bounds")
    return "first=true" in answer and "queued=true" in answer


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=os.environ["CARGO_TARGET_DIR"]) as place:
        answers = [run(sys.argv[1], Path(place), late) for late in [False, True]]
    if not all(answers):
        raise SystemExit("The first wait missed an in-time key.")

