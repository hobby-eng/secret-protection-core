"""AUD-083-BLD001: the worker tests with standard input at /dev/null, at a terminal and at a terminal's
controller, all three at once: streams.py PROGRAM. Exits non-zero when a check failed."""
import pty, subprocess, sys
master, slave = pty.openpty()
failed = 0
runs = [(label, subprocess.Popen([sys.argv[1]], stdin=fd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True))
        for label, fd in [("null", subprocess.DEVNULL), ("terminal", slave), ("controller", master)]]
for label, run in runs:
    out, err = run.communicate(timeout=110)
    lines = [l for l in out.splitlines() if l.startswith("test ")]
    bad = [l for l in lines if l.endswith("FAILED")]
    print(label, run.returncode, len(lines), "checks", bad, err.strip()[:300])
    failed |= run.returncode
sys.exit(failed)
