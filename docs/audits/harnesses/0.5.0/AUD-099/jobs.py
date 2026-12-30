"""What one Ctrl+Z does as a worker or a command starts, and to a command that a terminal stops again
and again, for AUD-099-FUN001, FUN003 and FUN005, seen by a parent that does what a shell does.
WORK: a new folder on a disk. Usage: python3 -B jobs.py [CRATE] [RUNS], 25 runs of each case and the
crate around this file unless told otherwise. Exit 0 where no program hangs and none keeps a core busy.

What stands between a command's `fork` and its program is the system's, as docs/API.md says: a hang
there is shown and counts only where the crate starts the process itself, as it does a worker's."""
import collections, os, pty, random, select, signal, subprocess, sys, time

here = os.path.dirname(os.path.abspath(__file__))
PROGRAM = subprocess.run(["bash", f"{here}/program.sh", "jobs", *sys.argv[1:2]], check=True,
                         stdout=subprocess.PIPE, text=True).stdout.strip()
RUNS = int(sys.argv[2]) if len(sys.argv) > 2 else 25

def shell(words, pause):
    """In the child: leads the session, runs the job, gives it the terminal back after each stop."""
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    ready, go = os.pipe()
    job = os.fork()
    if job == 0:
        os.setpgid(0, 0); os.read(ready, 1); signal.signal(signal.SIGTTOU, signal.SIG_DFL)
        os.execv(PROGRAM, [PROGRAM, *words])
    os.setpgid(job, job); os.tcsetpgrp(0, job); os.write(go, b"x")
    while True:
        _, status = os.waitpid(job, os.WUNTRACED)
        if not os.WIFSTOPPED(status): break
        os.write(1, b"[STOPPED]"); time.sleep(pause); os.tcsetpgrp(0, job); os.kill(-job, signal.SIGCONT)
    os._exit(0)

def children(pid):
    try: return [int(p) for t in os.listdir(f"/proc/{pid}/task") for p in open(f"/proc/{pid}/task/{t}/children").read().split()]
    except OSError: return []

def descendants(pid):
    return [d for child in children(pid) for d in (child, *descendants(child))]

def fields(pid):
    try: return open(f"/proc/{pid}/stat").read().rsplit(") ", 1)[1].split()
    except OSError: return None

def end(shell_pid):
    """Ends what a hang left: the shell, its job and what that started, all of this script's making."""
    for pid in [*descendants(shell_pid)[::-1], shell_pid]:
        try: os.kill(pid, signal.SIGKILL)
        except OSError: pass

def once(words):
    child, terminal = pty.fork()
    if child == 0: shell(words, 0.05)
    said, sent, last, answer = b"", False, time.time(), None
    while answer is None:
        if select.select([terminal], [], [], 0.2)[0]:
            try: more = os.read(terminal, 65536)
            except OSError: break
            if not more: break
            said += more; last = time.time()
            if not sent and b"round 3 ok" in said:
                time.sleep(random.random() * 0.03); os.write(terminal, b"\x1a"); sent = True
        elif time.time() - last > 4:
            answer = "hangs: " + " ".join(sorted({(fields(p) or "-")[0] for p in descendants(child)}))
            end(child)
    os.waitpid(child, 0); os.close(terminal)
    return answer or ("refused" if b"refused" in said else "goes on")

def busy(words):
    """The share of a core that the job takes in the two seconds after the key."""
    child, terminal = pty.fork()
    if child == 0: shell(words, 30)
    time.sleep(1.5); os.write(terminal, b"\x1a"); time.sleep(0.8)
    took = lambda: sum(int(f[11]) + int(f[12]) for f in map(fields, descendants(child)) if f)
    before = took(); time.sleep(2); share = (took() - before) / os.sysconf("SC_CLK_TCK") / 2
    end(child); os.waitpid(child, 0); os.close(terminal)
    return share

bad = 0
for what, mode, counts in [("starts", "request", True), ("starts", "interrupt", True), ("commands", "request", False), ("commands", "none", False)]:
    got = collections.Counter(once([what, mode]) for _ in range(RUNS)); wrong = RUNS - got["goes on"]
    bad += counts and wrong > 0
    print(f"Ctrl+Z among {what}, {mode}: {dict(got)}" + ("" if counts else ", the system's own"), flush=True)
for mode in ("interrupt", "request", "unhandled"):
    share = busy(["behind", mode, "/bin/sh", "-c", 'trap "" INT; sleep 2; exec cat']); bad += share > 0.1
    print(f"a command that ignores Ctrl+C and reads from behind, {mode}: {share:.0%} of a core", flush=True)
sys.exit(1 if bad else 0)
