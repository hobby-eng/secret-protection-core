"""Read both public terminal answers on the two ends of a PTY."""
import os
import pty
import subprocess
import sys

master, slave = pty.openpty()
for name, stream in (("master", master), ("slave", slave)):
    result = subprocess.check_output(
        [sys.argv[1]], stderr=stream, env={**os.environ, "TERM": "xterm"}, text=True
    )
    print(name, result.strip())
os.close(slave)
os.close(master)
