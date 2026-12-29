"""Temporary: names each program of the check that neither stopped nor ended for 3 s, with its threads."""
import subprocess, sys, time, re
seen = {}
last = time.time()
def out(*a): print(f"{time.time():.1f}", *a, flush=True)
while True:
    time.sleep(0.2)
    now = time.time()
    if now - last > 1.5: out("HOST late by", round(now - last - 0.2, 1), "s")
    rows = [l.split(None, 4) for l in subprocess.run(["ps", "-axo", "pid=,ppid=,etime=,stat=,comm="], capture_output=True, text=True).stdout.splitlines()]
    took = time.time() - now
    if took > 1.5: out("ps took", round(took, 1), "s")
    last = time.time()
    ours = [r for r in rows if len(r) == 5 and "isolation-" in r[4] and "simctl" not in r[4]]
    above = {r[1] for r in ours}
    for pid, ppid, etime, stat, comm in ours:
        parts = [int(x) for x in re.split("[-:]", etime)]
        age = parts[-1] + 60 * parts[-2]
        if pid in above or "T" in stat or "Z" in stat or age < 3 or seen.get(pid, 0) >= 2 or (seen.get(pid) and age < 8): continue
        seen[pid] = seen.get(pid, 0) + 1
        out("OLD", pid, ppid, etime, stat)
        print(subprocess.run("ps -Ao pcpu,etime,stat,comm -r | head -8; uptime", shell=True, capture_output=True, text=True).stdout, flush=True)
        s = subprocess.run(["sample", pid, "1", "-mayDie"], capture_output=True, text=True)
        print((s.stdout + s.stderr)[:9000], flush=True)
        last = time.time()
