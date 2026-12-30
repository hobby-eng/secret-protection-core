"""Confirm both outcomes of Unix input readiness with the public caller from AUD-092."""
import os
from pathlib import Path
import pty
import select
import subprocess
import sys


def observe(program, key):
    master, slave = pty.openpty()
    try:
        with subprocess.Popen([program], stdin=slave, start_new_session=True,
                              stdout=subprocess.PIPE) as task:
            try:
                assert select.select([task.stdout], [], [], 10)[0]
                assert task.stdout.readline() == b"ready\n"
                if key:
                    assert os.write(master, b"q") == 1
                else:
                    os.close(master)
                    master = None
                result = task.communicate(timeout=10)[0].strip()
                assert task.returncode == 0
                return result
            finally:
                if task.poll() is None:
                    task.kill()
                    task.wait()
    finally:
        if master is not None:
            os.close(master)
        os.close(slave)


if not __debug__:
    raise RuntimeError("The caller requires assertions")
program = Path(sys.argv[1])
for _ in range(4):
    assert observe(program, True) == b"wait=true zero=true char=Some('q')"
    assert observe(program, False) == b"wait=true zero=true char=None"
print("Four key and hangup pairs matched the current Unix contract.")
