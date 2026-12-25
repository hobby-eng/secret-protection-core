"""abort-role.py PROGRAM: the case of the check that failed once in tests.sh, an abort while the
terminal's output is stopped, run by itself on 60 terminals, 6 at a time; then six more whose process is
stopped for 21 seconds, as the machine's heat guard stops a job. PROGRAM is the built isolation test.
The check gives a process 20 seconds by the wall clock. Exits with 0 where all 66 end by SIGABRT, the 60
within 5 seconds and the stopped ones after more than 20."""
import concurrent.futures, os, pty, resource, select, signal, subprocess, sys, time

# A core limit of one byte: Linux then starts no crash reporter, which would take a second for each run.
resource.setrlimit(resource.RLIMIT_CORE, (1, 1))

def one(pause):
    controller, terminal = pty.openpty()
    env = dict(os.environ, SECRET_PROTECTION_CORE_TEST_ROLE="screen-abort-stopped", TERM="xterm")
    start = time.monotonic()
    child = subprocess.Popen([sys.argv[1]], env=env, stdin=terminal, stdout=terminal, stderr=terminal)
    if pause:
        while b"abort words" not in (os.read(controller, 4096) if select.select([controller], [], [], 0.01)[0] else b""):
            assert child.poll() is None, "ended before its words"
        child.send_signal(signal.SIGSTOP); time.sleep(pause); child.send_signal(signal.SIGCONT)
    try:
        status = child.wait(40)
    except subprocess.TimeoutExpired:
        child.kill(); status = "hangs"; child.wait()
    took = time.monotonic() - start
    os.close(controller); os.close(terminal)
    return status, took

with concurrent.futures.ThreadPoolExecutor(6) as pool:
    plain, paused = list(pool.map(one, [0] * 60)), list(pool.map(one, [21] * 6))
for name, runs in (("as it is", plain), ("stopped for 21 seconds", paused)):
    times = sorted(t for _, t in runs)
    print(f"{name}: {len(runs)} runs, ended by {sorted({str(s) for s, _ in runs})}, {times[0]:.2f} to {times[-1]:.2f} seconds")
good = all(s == -signal.SIGABRT for s, _ in plain + paused) and max(t for _, t in plain) < 5 and min(t for _, t in paused) > 20
sys.exit(not good)
