"""early.py KEYS WORK: how often one signal, sent to a program alone, is passed on to the command that the program
runs by `run_passing_stop_signals`, whenever it comes. KEYS is the program `keys` of probes/.

strace sends the program one SIGINT as its main thread asks for each of the system's calls between the last one
before the start of the command and the wait for its end, one run a call, and shows what is passed on
(`pidfd_send_signal`). Exit 1 where one signal went out other than once. A signal between two calls comes from
steps.py alone: this script does not see the fault that the release of 2026-12-26 had."""
import collections, concurrent.futures, os, re, shutil, subprocess, sys, tempfile

KEYS, WORK = os.path.realpath(sys.argv[1]), os.path.realpath(sys.argv[2])
LINE = re.compile(r"(\d+)\s+(\w+)\((.*)")


def run(*inject):
    """The lines of one run, as (process, call, the rest)."""
    folder = tempfile.mkdtemp(dir=WORK)
    subprocess.run(["env", "--default-signal=INT", "strace", "-f", "-qq", "-o", folder + "/trace", *inject, KEYS,
                    "parent", "front", folder, "foreign", folder, "60"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    lines = [match.groups() for line in open(folder + "/trace", errors="replace") if (match := LINE.match(line))]
    shutil.rmtree(folder)
    return lines


def passed_on(call):
    name, number = call
    return sum(one == "pidfd_send_signal" and "SIGINT" in rest
               for _, one, rest in run("-e", f"inject={name}:signal=SIGINT:when={number}"))


os.makedirs(WORK, exist_ok=True)
seen, calls, begun = collections.Counter(), [], False
lines = run()
for process, name, rest in lines:
    if process != lines[0][0]:
        continue
    seen[name] += 1
    if begun:
        calls.append((name, seen[name]))
    begun = begun or name == "rename" and rest.count("/parent") == 2
    if begun and name == "waitid" and rest.startswith("P_PID,"):
        break
with concurrent.futures.ThreadPoolExecutor(8) as pool:
    told = list(pool.map(passed_on, calls))
for times, count in sorted(collections.Counter(told).items()):
    print(f"passed on {times} time(s): the signal at {count} of {len(calls)} calls, "
          + ", ".join(dict.fromkeys(name for (name, _), one in zip(calls, told) if one == times)))
wrong = not calls or set(told) != {1}
print("exit", int(wrong))
sys.exit(wrong)
