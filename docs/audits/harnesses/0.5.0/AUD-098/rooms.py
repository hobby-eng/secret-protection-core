"""rooms.py: whether what `available_memory` calls free can be had, for AUD-098-FUN006.

Needs Linux with cgroup v2, a user's systemd and swap, and a hard RLIMIT_MEMLOCK below 1 GiB.
WORK: a new folder on a disk. Exit 0 where each figure holds, 1 where one does not.
"""
import os, re, subprocess, sys
here = os.path.dirname(os.path.abspath(__file__))
program = subprocess.run(["bash", f"{here}/program.sh", "rooms", *sys.argv[1:2]], check=True,
                         stdout=subprocess.PIPE, text=True).stdout.strip()
def run(name, *command):
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print(f"{name}: exit {done.returncode}\n  " + "\n  ".join(done.stdout.strip().split("\n")))
    return done
def scope(*limits):
    return ["systemd-run", "--user", "--scope", "--quiet", "--collect", *(x for l in limits for x in ("-p", l))]
def swapped(done):
    found = re.search(r"in swap (\d+) kB", done.stdout)
    return int(found[1]) if found else None
wrong = 0
free = run("no limit", *scope(), program, "group", "40")
assert free.returncode == 0 and swapped(free) == 0, "the control"
high = run("MemoryHigh=24M", *scope("MemoryHigh=24M"), program, "group", "40")
wrong += high.returncode == 0 and (swapped(high) or 0) > 0
top = run("MemoryMax=24M", *scope("MemoryMax=24M"), program, "group", "40")
assert top.returncode == 101, "memory.max is counted: the figure does not hold 40 MiB"
plain = run("8 MiB without the option", program, "plain", "8")
assert plain.returncode == 0, "the control"
lock = run("8 MiB after lock_all_memory", program, "lock", "8")
assert "memory_locked true" in lock.stdout, "the option holds"
wrong += lock.returncode != 0 and "asked for" in lock.stdout and "the figure holds" not in lock.stdout
print(f"{wrong} figures of 2 say more than there is"); sys.exit(1 if wrong else 0)
