"""keys.py KEYS WORK [RUNS]: how often one key at a terminal, or one signal, reaches a command that a program
runs by `run_passing_stop_signals`, and what a call of `Worker::call_cancellable_by_repeat` in it makes of it.
KEYS is the program `keys` of probes/. Every run has a pseudo-terminal of its own with an interactive bash, which
starts the program as a job in the foreground, as a person would. Prints one line for each case with the counts
of RUNS runs (20), and exits 1 where a case is not as the guide of 0.5.0 (2026-12-30) says. Of a signal to the whole
job, by `kill -- -PGID` or by `kill %1` in the shell, the guide says nothing (AUD-106-DOC006): twice as a key is."""
import collections, concurrent.futures, os, select, shutil, signal, subprocess, sys, tempfile, time

KEYS, WORK = os.path.realpath(sys.argv[1]), os.path.realpath(sys.argv[2])
RUNS = int(sys.argv[3]) if len(sys.argv) > 3 else 20
MS = 700  # how long the worker of an undisturbed call takes to answer
GAP = 0.25  # between two keys


class Terminal:
    """A pseudo-terminal, an interactive bash on it, and one command line typed there."""

    def __init__(self, line):
        self.master, slave = os.openpty()
        # Ctrl+C has its default meaning again, also where this script was itself started in the background.
        self.shell = subprocess.Popen(
            ["env", "--default-signal=INT", "--default-signal=QUIT", "setsid", "--ctty",
             "bash", "--norc", "--noprofile", "-i"],
            stdin=slave, stdout=slave, stderr=slave, env=dict(os.environ, HISTFILE="", PS1="$ ", TERM="xterm"))
        os.close(slave)
        self.type(line + "\n")

    def type(self, text):
        os.write(self.master, text.encode())

    def drain(self, wait):
        if self.master is not None and select.select([self.master], [], [], wait)[0]:
            try:
                os.read(self.master, 65536)
            except OSError:
                time.sleep(wait)

    def until(self, path, seconds=20):
        late = time.monotonic() + seconds
        while not os.path.exists(path):
            if time.monotonic() > late:
                return None
            self.drain(0.004)
        return open(path).read()

    def hang_up(self):
        """The window is closed."""
        os.close(self.master)
        self.master = None

    def end(self):
        if self.master is not None:
            self.type("exit\n")
            late = time.monotonic() + 10
            while self.shell.poll() is None and time.monotonic() < late:
                self.drain(0.01)
        if self.shell.poll() is None:
            try:
                self.shell.wait(10)
            except subprocess.TimeoutExpired:
                self.shell.kill()
                self.shell.wait()
        if self.master is not None:
            os.close(self.master)


def once(how, what, act):
    """One run: the way it is started, the command, and what is done to it. Gives what the command told."""
    folder = tempfile.mkdtemp(dir=WORK)
    command = f"foreign {folder} {MS}" if what == "foreign" else f"step {what} {folder} {MS} {how}"
    if how == "alone":
        line = f"{KEYS} {command}"
    elif how == "nested":
        os.mkdir(folder + "/outer")
        line = f"{KEYS} parent front {folder}/outer parent front {folder} {command}"
    else:
        line = f"{KEYS} parent {how} {folder} {command}"
    terminal = Terminal(line + " &" if act[0][0] == "shell" else line)
    assert terminal.until(folder + "/ready"), "the command did not start"
    parent = 0 if how == "alone" else int(open(folder + "/parent").read())
    step = int(open(folder + "/ready").read())
    time.sleep(0.05)
    acted = []
    for number, one in enumerate(act):
        if number:
            time.sleep(GAP)
        acted.append(time.monotonic())
        kind, value = one
        try:
            if kind == "key":
                terminal.type(value)
            elif kind == "shell":  # a line typed to the shell, which has the program as a job in the background
                terminal.type(value + "\n")
            elif kind == "program":  # as `kill PID` of the program that waits for the command
                os.kill(parent, value)
            elif kind == "command":  # as `kill PID` of the command itself
                os.kill(step, value)
            elif kind == "job":  # to every process of the job, as `kill -- -PGID`
                os.killpg(os.getpgid(parent or step), value)
            elif kind == "close":
                terminal.hang_up()
        except ProcessLookupError:
            pass
    told = terminal.until(folder + "/told") if terminal.master is not None else None
    late = time.monotonic() + 15
    while told is None and time.monotonic() < late:
        if os.path.exists(folder + "/told"):
            told = open(folder + "/told").read()
        time.sleep(0.01)
    terminal.end()
    shutil.rmtree(folder)
    assert told, "the command told nothing"
    outcome, _, _, second, seen = told.split("|")
    seen = [one.split("@") for one in seen.split()]
    return {
        "outcome": outcome, "second": second != "None", "count": len(seen),
        # Whether the signal that cancels the call, the second one counted, came before the second key.
        "early": len(seen) > 1 and float(seen[1][1]) < acted[-1],
        "apart": (float(seen[1][1]) - float(seen[0][1])) * 1e3 if len(seen) > 1 and what != "foreign" else None,
    }


INT, TERM, HUP = signal.SIGINT, signal.SIGTERM, signal.SIGHUP
key, two = [("key", "\x03")], [("key", "\x03")] * 2
#  the case, how the command is started, the command, what is done, and what the guide has one expect:
#  twice (one key can be counted as two: it was in at least one run), once (it never was), second or first (which
#  of two keys can end the call), or either (nothing is told of it)
CASES = [
    ("one Ctrl+C, the command in front", "front", "call", key, "twice"),
    ("the same, its standard streams on /dev/null", "front,null-streams", "call", key, "twice"),
    ("the same step started by itself", "alone", "call", key, "once"),
    ("the command in a process group of its own", "own-group", "call", key, "once"),
    ("the command in a session of its own, without a terminal", "own-session", "call", key, "once"),
    ("a program without the handlers runs it", "no-handlers", "call", key, "once"),
    ("kill -INT to the program alone", "front", "call", [("program", INT)], "once"),
    ("kill -INT to the command alone", "front", "call", [("command", INT)], "once"),
    ("kill -TERM to the program alone", "front", "call", [("program", TERM)], "once"),
    ("kill -HUP to the program alone", "front", "call", [("program", HUP)], "once"),
    ("two keys, the step by itself", "alone", "call", two, "second"),
    ("two keys, the command in a group of its own", "own-group", "call", two, "second"),
    ("two keys, the command in front", "front", "call", two, "first"),
    ("Ctrl+\\, the command in front", "front", "call", [("key", "\x1c")], "twice"),
    ("Ctrl+Z that counts as Ctrl+C in both", "front,as-interrupt", "call", [("key", "\x1a")], "twice"),
    ("a command with handlers of its own, one Ctrl+C", "front", "foreign", key, "twice"),
    ("the same, kill -INT to the program alone", "front", "foreign", [("program", INT)], "once"),
    ("a command of a command, one Ctrl+C", "nested", "call", key, "twice"),
    ("SIGTERM to the whole job, the command in front", "front", "call", [("job", TERM)], "twice"),
    ("SIGTERM to the whole job, the step by itself", "alone", "call", [("job", TERM)], "once"),
    ("`kill %1` typed in the shell, the command of a job in the background", "front", "call", [("shell", "kill %1")], "twice"),
    ("`kill %1` typed in the shell, the step by itself in the background", "alone", "call", [("shell", "kill %1")], "once"),
    ("the terminal closed, the command in front", "front", "call", [("close", 0)], "twice"),
    ("the terminal closed, the step by itself", "alone", "call", [("close", 0)], "either"),
]


def main():
    os.makedirs(WORK, exist_ok=True)
    wrong = 0
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        waiting = [(case, [pool.submit(once, *case[1:4]) for _ in range(RUNS)]) for case in CASES]
        for (name, _, what, act, want), runs in waiting:
            runs = [run.result() for run in runs]
            doubled = sum(run["second"] if what != "foreign" else run["count"] > 1 for run in runs)
            outcomes = collections.Counter(run["outcome"] for run in runs)
            counts = collections.Counter(run["count"] for run in runs)
            by_first = sum(run["outcome"] == "cancelled" and run["early"] for run in runs)
            holds = {
                "twice": doubled > 0 and (what == "foreign" or outcomes["cancelled"] == doubled),
                "once": doubled == 0 and "cancelled" not in outcomes,
                "second": by_first == 0 and outcomes["cancelled"] == RUNS,
                "first": by_first > 0 and outcomes["cancelled"] == RUNS,
                "either": True,
            }[want]
            wrong += not holds
            apart = sorted(run["apart"] for run in runs if run["apart"] is not None)
            print(f"{'as told ' if holds else 'NOT SO  '} {name}: signals counted "
                  f"{', '.join(f'{count} in {times}' for count, times in sorted(counts.items()))} of {RUNS}"
                  + (f"; the call {', '.join(f'{one} {times}' for one, times in sorted(outcomes.items()))}" if what == "call" else "")
                  + (f", {by_first} of them by the first key alone" if len(act) > 1 else "")
                  + (f"; the first two {apart[0]:.2f} to {apart[-1]:.2f} ms apart" if apart and len(act) == 1 else ""), flush=True)
    print(f"{len(CASES)} cases of {RUNS} runs, {wrong} not as told")
    return bool(wrong)


sys.exit(main())
