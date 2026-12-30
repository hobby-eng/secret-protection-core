"""Starts a program and `sleep` as one job, a process group of their own, and says which of the two
stands still once the program has called `suspend_now`.

    python3 job_stop.py <the program> [isolated]
"""
import os
import signal
import subprocess
import sys
import time


def state(process):
    with open(f"/proc/{process.pid}/stat") as stat:
        letter = stat.read().rsplit(")", 1)[1].split()[0]
    return {"T": "stopped", "S": "waiting", "R": "running", "Z": "ended"}.get(letter, letter)


other = subprocess.Popen(["sleep", "20"], process_group=0)
program = subprocess.Popen(sys.argv[1:], process_group=other.pid)
try:
    time.sleep(1.5)
    print("the program:", state(program), "- the other program of its job:", state(other), flush=True)
    os.killpg(other.pid, signal.SIGCONT)
    print("the program ends with", program.wait(5))
finally:
    for process in (program, other):
        process.kill()
        process.wait()
