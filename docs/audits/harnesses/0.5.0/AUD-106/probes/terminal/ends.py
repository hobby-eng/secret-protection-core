"""Signals and a closed window during a hidden line, with StopHandling and without, and in tmux."""
import resource, signal, subprocess, time
from ptylib import *
for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGQUIT):
    run = Run("line-stop", 64, controlling=True)
    run.until(b"start"); run.hidden()
    os.write(run.master, b"abc")
    time.sleep(0.02)
    start = time.monotonic()
    run.child.send_signal(sig)
    code = run.end(5)
    print(sig.name, "StopHandling: exit", code, run.said, "settings same", run.before == run.after, round(time.monotonic() - start, 2), "s")
    run.close()
for mode in ("line-stop", "lines"):
    for controlling in (True, False):
        run = Run(mode, 64, controlling=controlling)
        run.until(b"start"); run.hidden()
        os.write(run.master, b"abc")
        time.sleep(0.02)
        os.close(run.slave)
        start = time.monotonic()
        os.close(run.master)
        while run.child.poll() is None and time.monotonic() - start < 3:
            if select.select([run.say_r], [], [], 0.02)[0]:
                run.said += os.read(run.say_r, 65536)
        code, took = run.child.poll(), round(time.monotonic() - start, 2)
        if code is None:
            with open(f"/proc/{run.child.pid}/stat") as f:
                ticks = sum(map(int, f.read().rsplit(")", 1)[1].split()[11:13]))
            run.child.kill(); run.child.wait()
            print("  still there, processor time in ticks of 10 ms:", ticks)
        print("closed window,", mode, "controlling" if controlling else "not controlling", ": exit", code, "after", took, "s;", len(run.said), "bytes said:", run.said[:120])
