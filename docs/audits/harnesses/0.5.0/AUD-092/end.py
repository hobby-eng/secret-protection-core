"""Distinguish no input, one character and a closed terminal. The child owns no real console."""
import os
import pty
import select
import subprocess
import sys


def read(executable, key):
    master, slave = pty.openpty()
    try:
        with subprocess.Popen([executable], stdin=slave, start_new_session=True,
                              stdout=subprocess.PIPE) as job:
            if not select.select([job.stdout], [], [], 5)[0] or job.stdout.readline() != b"ready\n":
                raise RuntimeError("No ready marker")
            if key:
                if os.write(master, b"q") != 1:
                    raise RuntimeError("Short write")
            else:
                os.close(master)
                master = None
            answer = job.communicate(timeout=6)[0].decode().strip()
            if job.returncode:
                raise RuntimeError(job.returncode)
            print("key" if key else "end", answer, flush=True)
            return answer
    finally:
        if master is not None:
            os.close(master)
        os.close(slave)


ordinary = read(sys.argv[1], True)
closed = read(sys.argv[1], False)
if ordinary != "wait=true zero=true char=Some('q')":
    raise SystemExit("The control character was not observed as expected.")
if closed != "wait=false zero=false char=None":
    raise SystemExit("The key indication and the character at the end of input differ.")
