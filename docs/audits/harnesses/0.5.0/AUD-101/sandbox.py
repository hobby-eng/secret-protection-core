#!/usr/bin/env python3
"""AUD-101-FUN004 and FUN005 at the prompt of a real shell. `sandbox.py PROGRAM`, which `sandbox.sh` builds.
A hidden line and a private screen are begun in the background and brought back by `fg` or ended by `kill`, as
they are and in a PID namespace of their own, whose first program they are or lie beneath. And a reading whose
shell is gone ends by itself. Needs bash, bwrap and unshare, no root. One line a case; exit 0 where each is right."""
import concurrent.futures, multiprocessing, os, pty, re, select, signal, sys, tempfile, termios, time

program = os.path.abspath(sys.argv[1]); room = tempfile.mkdtemp(prefix="sandbox-", dir=os.environ.get("WORK"))
BWRAP = "bwrap --bind / / --dev-bind /dev /dev --unshare-pid "
WAYS = {"plain": "{p}", "sandbox": BWRAP + "--proc /proc {p}", "its /proc": BWRAP + "{p}", "first": BWRAP + "--proc /proc --as-pid-1 {p}", "unshare": "unshare -Upf --mount-proc {p}", "script": BWRAP + "--proc /proc sh -c '{p}; true'"}

def read(fd, seconds):
    out, end = b"", time.time() + seconds
    while select.select([fd], [], [], max(0, end - time.time()))[0]:
        try: out += os.read(fd, 4096)
        except OSError: break
    return out

def beneath(pid):
    try: own = [int(one) for one in open(f"/proc/{pid}/task/{pid}/children").read().split()]
    except OSError: return []
    return own + [one for child in own for one in beneath(child)]

def runs(pid):
    """Not one that ended and that the shell has yet to collect."""
    try: return open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError: return False

def ticks(pids):
    """How long the programs ran on a processor, in hundredths of a second."""
    total = 0
    for pid in pids:
        try: total += sum(map(int, open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[11:13]))
        except OSError: pass
    return total

def run(case, way, then):
    report = os.path.join(room, f"{case}-{way}-{then}".replace(" ", "-").replace("/", "")); wrong = []
    pid, fd = pty.fork()
    if pid == 0: os.execve("/usr/bin/bash", ["bash", "--norc", "--noprofile", "-i"], {"PATH": "/usr/bin:/bin", "TERM": "xterm", "HOME": room, "PS1": "$ ", "REPORT": report})
    said = lambda: open(report).read() if os.path.exists(report) else None
    try:
        read(fd, 0.5)
        if case == "screen": os.write(fd, b"stty tostop\r"); read(fd, 0.3)
        os.write(fd, f"{WAYS[way].format(p=program + ' ' + case)} &\r".encode()); behind = read(fd, 1.2)
        jobs = beneath(pid); before = ticks(jobs); behind += read(fd, 1.5); ran = ticks(beneath(pid)) - before
        if not jobs: wrong.append(f"nothing runs: {behind[-200:]!r}")
        if ran > 20: wrong.append(f"ran {ran / 100} s of 1.5 behind")
        if b"1049h" in behind: wrong.append("the screen went up from behind")
        for key in b"echo $((40+2))\r": os.write(fd, bytes([key])); time.sleep(0.01)
        if b"42" not in (answer := read(fd, 0.5)): wrong.append(f"the shell did not get its keys: {answer!r}")
        if then == "fg":
            os.write(fd, b"fg\r"); shown = read(fd, 0.8)
            if case == "line":
                for key in b"typed\r": os.write(fd, bytes([key])); time.sleep(0.01)
            shown += read(fd, 0.8)
            if case == "line" and (said() != "typed" or b"typed" in shown): wrong.append(f"read {said()!r}, shown {shown!r}")
            if case == "screen" and (said() != "left" or b"shown words" not in shown): wrong.append(f"{said()!r}, shown {shown!r}")
        else:
            os.write(fd, b"kill %1\r"); read(fd, 1.8)
            if any(map(runs, beneath(pid))): wrong.append("kill did not end it")
        # The shell edits its line with the echo off by itself: what a program finds is asked.
        os.write(fd, b"stty -a | tr ' ' '\\n' | grep -x -e echo -e -echo\r"); state = read(fd, 0.6)
        if not re.search(rb"[\r\n]echo\r", state): wrong.append(f"the echo stays off: {state!r}")
    finally:
        for one in [*reversed(beneath(pid)), pid]:
            try: os.kill(one, signal.SIGKILL)
            except OSError: pass
        os.close(fd); os.waitpid(pid, 0)
    return f"{case}, {way}, {then}", wrong

def left():
    """A script starts the reading, and the shell above it ends: nobody brings the reading to the front again."""
    report = os.path.join(room, "left"); pid, fd = pty.fork()
    if pid == 0:
        os.environ["REPORT"] = report; signal.signal(signal.SIGTTOU, signal.SIG_IGN); signal.signal(signal.SIGHUP, signal.SIG_IGN)
        job = os.fork()
        if job == 0:
            os.setpgid(0, 0); os.tcsetpgrp(0, os.getpid()); signal.signal(signal.SIGTTOU, signal.SIG_DFL)
            if os.fork() == 0: os.execv(program, [program, "left"])
            while not os.path.exists(report): time.sleep(0.01)
            os._exit(0)
        os.waitpid(job, 0); os.tcsetpgrp(0, os.getpgrp()); time.sleep(4); os._exit(0)
    time.sleep(2.5); said = open(report).read() if os.path.exists(report) else None
    os.kill(pid, signal.SIGKILL); os.close(fd); os.waitpid(pid, 0)
    return "a reading left behind, no key typed", [] if said and "refused" in said else [f"after 2 s: {said!r}"]

with concurrent.futures.ProcessPoolExecutor(6, multiprocessing.get_context("fork")) as pool:
    # The system passes the signal of `kill` over for the first program of a PID namespace.
    cases = [(case, way, then) for case in ("line", "screen") for way in WAYS for then in ("fg", "kill") if not (then == "kill" and way in ("first", "unshare"))]
    ended = [pool.submit(run, *case) for case in cases] + [pool.submit(left)]
    failed = 0
    for name, wrong in (one.result() for one in ended):
        failed += bool(wrong); print(f"{'WRONG' if wrong else 'right'}: {name}{': ' if wrong else ''}{'; '.join(wrong)}", flush=True)
print(f"{len(ended)} cases, {failed} wrong"); sys.exit(bool(failed))
