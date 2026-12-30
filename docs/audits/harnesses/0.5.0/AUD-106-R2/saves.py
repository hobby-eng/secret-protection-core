"""saves.py SAVES WORK: what a save leaves whose program is killed, and what `remove_left` of a later process says
of it. SAVES is the program `saves` of probes/, WORK a new folder on a disk.

For each kind of save the program is ended by SIGKILL as it asks for each of the system's calls between the start
and the end of the save, one run a call (strace puts the signal in), and once by a plain `kill -9` with half of the
words written. The kinds with "no links" run as on a file system that has neither hard links nor a rename that refuses
a taken name, as some FUSE file systems: strace has these two calls refused, so that `SaveOptions::reserve_name`
takes the name first with an empty file or folder. Each different state is printed with the number of runs that left
it: what lies at the name `saved` and what lies beside it, `X` for 16 hexadecimal digits, each file with how much of
the words it holds. "one file of 2 names" is the finished file itself under its staged name too: to delete that name
is safe, to overwrite what it leads to destroys the finished file.

Held against the guide of 0.5.0 (2026-12-30), docs/API.md, `remove_left`: what lies beside the name is called
`.staging-` and 16 hexadecimal digits, a later process's `remove_left` answers an empty list and changes nothing.
Exit 1 where one of these does not hold, and where no run left the words behind."""
import collections, concurrent.futures, os, re, shutil, signal, subprocess, sys, tempfile, time

SAVES, WORK = os.path.realpath(sys.argv[1]), os.path.realpath(sys.argv[2])
NO_LINKS = ", no links"
KINDS = ["file", "folder", "file-reserve-name", "folder-reserve-name", "file-reserve-name" + NO_LINKS,
         "folder-reserve-name" + NO_LINKS, "file-beside", "folder-beside", "file-beside-reserve-name" + NO_LINKS,
         "folder-beside-reserve-name" + NO_LINKS, "file-open-volume", "folder-open-volume", "reserved-file", "fill",
         "try-folder", "make-folders"]
REFUSED = {"linkat": "EPERM", "renameat2": "EINVAL"}
HALF, WHOLE = b"first half, ", b"first half, second half"
STAGED = re.compile(r"\.staging-[0-9a-f]{16}$")
SKIPPED = {"mmap", "munmap", "brk", "getrandom", "getpriority", "rt_sigprocmask", "madvise", "mprotect"}


def lies(folder):
    """Every path below, with what a file holds."""
    found = {}
    for at, folders, files in os.walk(folder):
        for name in folders:
            found[os.path.relpath(os.path.join(at, name), folder) + "/"] = ""
        for name in files:
            path = os.path.join(at, name)
            held = open(path, "rb").read()
            names = os.stat(path).st_nlink
            found[os.path.relpath(path, folder)] = {b"": "empty", HALF: "half", WHOLE: "whole"}.get(held, repr(held)) + (
                f", one file of {names} names" if names > 1 else "")
    return found


def described(found):
    return ", ".join(re.sub(r"\.staging-[0-9a-f]{16}", ".staging-X", path) + (f" ({held})" if held else "")
                     for path, held in sorted(found.items())) or "nothing"


def fresh():
    folder = tempfile.mkdtemp(dir=WORK)
    os.chmod(folder, 0o700)
    return folder


def refusals(kind, killed_at=None):
    """What strace refuses for this kind, but the call at which it ends the program."""
    if not kind.endswith(NO_LINKS):
        return []
    return [word for name, error in REFUSED.items() if name != killed_at for word in ("-e", f"inject={name}:error={error}")]


def calls_of(kind):
    """The calls between the two marks, each with its number among all of its name."""
    folder = fresh()
    trace = folder + ".trace"
    subprocess.run(["strace", "-f", "-qq", "-o", trace, *refusals(kind), SAVES, folder, kind.removesuffix(NO_LINKS)],
                   check=True, stdout=subprocess.DEVNULL)
    seen, inside, calls = collections.Counter(), False, []
    for line in open(trace, errors="replace"):
        if not (call := re.match(r"\d+\s+(\w+)\(", line)):
            continue
        name = call.group(1)
        seen[name] += 1
        if name == "getpriority":
            inside = not inside
        elif inside and name not in SKIPPED:
            calls.append((name, seen[name]))
    os.remove(trace)
    shutil.rmtree(folder)
    return calls


def left_by(folder):
    """What lies there after the kill, and whether a later process's `remove_left` knows or changes any of it."""
    found = lies(folder)
    later = subprocess.run([SAVES, folder, "left"], capture_output=True, text=True, timeout=30).stdout.strip()
    same = lies(folder) == found
    shutil.rmtree(folder)
    return found, later == "[]" and same


def at_call(kind, name, number):
    folder = fresh()
    done = subprocess.run(["strace", "-f", "-qq", "-o", "/dev/null", "-e", f"trace={name},linkat,renameat2",
                           *refusals(kind, name), "-e", f"inject={name}:signal=SIGKILL:when={number}", SAVES, folder,
                           kind.removesuffix(NO_LINKS)],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    assert done.returncode in (-9, 137), (kind, name, number, done.returncode)
    return left_by(folder)


def half_written(kind):
    folder, at = fresh(), tempfile.mktemp(dir=WORK)
    program = subprocess.Popen([SAVES, folder, kind.removesuffix(NO_LINKS)], env=dict(os.environ, PAUSE_AT=at), stdout=subprocess.DEVNULL)
    while not os.path.exists(at):
        assert program.poll() is None
        time.sleep(0.002)
    program.send_signal(signal.SIGKILL)
    program.wait()
    os.remove(at)
    return left_by(folder)


os.mkdir(WORK)
wrong = words = 0
with concurrent.futures.ThreadPoolExecutor(8) as pool:
    for kind in KINDS:
        calls = calls_of(kind)
        states, known, odd = collections.Counter(), 0, set()
        for found, unknown in pool.map(lambda call: at_call(kind, *call), calls):
            states[described(found)] += 1
            known += not unknown
            beside = {path.split("/")[0] for path in found} - {"saved"}
            odd |= {name for name in beside if not STAGED.match(name)}
            words += any(STAGED.match(path.split("/")[0]) and held.startswith(("half", "whole")) for path, held in found.items())
        print(f"{kind}: killed at each of {len(calls)} calls")
        for state, times in states.most_common():
            print(f"  {times:3} x {state}")
        if kind not in ("try-folder", "make-folders"):
            found, unknown = half_written(kind)
            known += not unknown
            print(f"  kill -9 as half was written: {described(found)}")
        if known or odd:
            wrong += 1
            print(f"  NOT SO: {known} runs where a later remove_left knew or changed something; other names {sorted(odd)}")
print(f"{len(KINDS)} kinds, {words} kills with words in a `.staging-` entry, {wrong} kinds not as told")
sys.exit(bool(wrong) or not words)
