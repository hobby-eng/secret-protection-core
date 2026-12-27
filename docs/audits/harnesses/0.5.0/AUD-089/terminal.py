"""Compare a plain read with StandardInput on the same idle Linux PTY."""
import os
import pty
import subprocess
import sys
import termios
import time

master, slave = pty.openpty()
mode = termios.tcgetattr(slave)
mode[3] &= ~(termios.ICANON | termios.ECHO)
mode[6][termios.VMIN] = 0
mode[6][termios.VTIME] = 1
termios.tcsetattr(slave, termios.TCSANOW, mode)
for _ in range(3):
    start = time.monotonic()
    count = len(os.read(slave, 1))
    print(f"direct count={count} elapsed_ms={int(1000 * (time.monotonic() - start))}")
    assert count == 0
    with subprocess.Popen([sys.argv[1]], stdin=slave, stdout=subprocess.PIPE, text=True) as proc:
        assert proc.stdout.readline().strip() == "ready"
        try:
            proc.wait(timeout=0.6)
        except subprocess.TimeoutExpired:
            print("still waiting at 600 ms, sending one public byte")
            os.write(master, b"x")
        try:
            assert proc.wait(timeout=3) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
        print(proc.stdout.read().strip())
os.close(slave)
os.close(master)
