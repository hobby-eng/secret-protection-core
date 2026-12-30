"""How often one Ctrl+Z, or one read of the terminal from the background, stops the job of a program
that runs a command, seen by a parent that does what a shell does: it waits for the job, and continues
it after each stop. WORK: a new folder on a disk. Usage: python3 -B stops.py [CRATE] [RUNS], 20 runs of
each case and the crate around this file unless told otherwise. Exit 0 where `Suspend::AsInterrupt`
never stops the job at Ctrl+Z and no other mode stops it more than once."""
import collections, concurrent.futures as cf, os, pty, select, signal, subprocess, sys, time

here = os.path.dirname(os.path.abspath(__file__))
PROGRAM = subprocess.run(["bash", f"{here}/program.sh", "stops", *sys.argv[1:2]], check=True,
                         stdout=subprocess.PIPE, text=True).stdout.strip()
RUNS = int(sys.argv[2]) if len(sys.argv) > 2 else 20

def shell(words, front):
    """In the child: leads the session, runs the job, tells its stops."""
    signal.signal(signal.SIGTTOU, signal.SIG_IGN)
    ready, go = os.pipe()
    job = os.fork()
    if job == 0:
        os.setpgid(0, 0); os.read(ready, 1); signal.signal(signal.SIGTTOU, signal.SIG_DFL)
        os.execv(PROGRAM, [PROGRAM, *words])
    os.setpgid(job, job)
    if front: os.tcsetpgrp(0, job)
    os.write(go, b"x"); stops = 0
    while True:
        _, status = os.waitpid(job, os.WUNTRACED)
        if not os.WIFSTOPPED(status): break
        stops += 1; os.write(1, b"[STOPPED]"); time.sleep(0.05); os.tcsetpgrp(0, job); os.kill(-job, signal.SIGCONT)
    os.write(1, b"STOPS %d.\n" % stops); os._exit(0)

def once(case):
    words, front, key = case
    child, terminal = pty.fork()
    if child == 0: shell(words, front)
    said, sent = b"", False
    while select.select([terminal], [], [], 20)[0]:
        try: more = os.read(terminal, 4096)
        except OSError: break
        if not more: break
        said += more
        if b"ready" in said and not sent:
            time.sleep(0.15 if front else 0.4); os.write(terminal, key); sent = True
    os.waitpid(child, 0); os.close(terminal)
    text = said.decode(errors="replace")
    # The text of a private screen that is still up as the shell sees the stop.
    shown = "[STOPPED]" in text and "MADE UP TEXT" in text and "\x1b[?1049l" not in text.split("[STOPPED]")[0]
    return int(text.split("STOPS ")[1].split(".")[0]), shown

CASES = [(f"Ctrl+Z, {mode}", ([mode, "plain", "/bin/sleep", "0.6"], True, b"\x1a"), 0 if mode == "interrupt" else 1)
         for mode in ("none", "unhandled", "request", "hidden", "interrupt")]
CASES += [("Ctrl+Z, interrupt, a private screen up", (["interrupt", "screen", "/bin/sleep", "0.6"], True, b"\x1a"), 0)]
CASES += [(f"a read from the background, {mode}", ([mode, "plain", "/bin/cat"], False, b"\x04"), 1) for mode in ("unhandled", "request", "interrupt")]
if __name__ == "__main__":
    bad = 0
    with cf.ProcessPoolExecutor(4) as pool:
        for name, case, most in CASES:
            got = list(pool.map(once, [case] * RUNS))
            stops = collections.Counter(n for n, _ in got); wrong = sum(n > most for n, _ in got); bad += wrong > 0
            shown = sum(s for _, s in got)
            print(f"{name}: at most {most} expected; stops {dict(sorted(stops.items()))}, too many in {wrong} of {RUNS}"
                  + (f", the text still shown at the stop in {shown}" if shown else ""), flush=True)
    sys.exit(1 if bad else 0)
