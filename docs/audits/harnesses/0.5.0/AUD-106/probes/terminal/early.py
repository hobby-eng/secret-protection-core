"""Ctrl+C typed just as a hidden reading begins: how the program ends, and whether the echo is on after."""
import collections, random, sys, time
from ptylib import *
mode = sys.argv[1]
runs = int(sys.argv[2])
span = float(sys.argv[3]) if len(sys.argv) > 3 else 400e-6
rng = random.Random(3)
seen = collections.Counter()
for _ in range(runs):
    run = Run(mode, 64, controlling=True)
    os.set_blocking(run.say_r, True)
    os.read(run.say_r, 6)
    delay = rng.random() * span
    until = time.perf_counter() + delay
    while time.perf_counter() < until:
        pass
    os.write(run.master, b"\x03")
    late = time.monotonic() + 0.25
    while run.child.poll() is None and time.monotonic() < late:
        run.pump(0.002)
    waited = run.child.poll() is None
    if waited:
        os.write(run.master, b"x\r")
    code = run.end(3)
    echo = bool(termios.tcgetattr(run.slave)[3] & termios.ECHO)
    seen[(code, "echo on" if echo else "ECHO OFF", run.said.decode().strip().replace("\n", " ")[:60], "key dropped, waited on" if waited else "")] += 1
    run.close()
for k, n in seen.most_common():
    print(n, k)
