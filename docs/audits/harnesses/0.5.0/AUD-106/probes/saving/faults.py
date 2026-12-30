#!/usr/bin/env python3
"""faults.py PROGRAM FOLDER: each kind of save of `one`, with each of its calls of the system failing
once, failing from then on, and with the process killed at it. After each, the folder is looked at
from outside: nothing may lie at the name after an error that does not say so, all that lies there
besides must be named by the answer or by remove_left, and an Ok must be whole and private. Two kinds
of row are no fault of the library and counted apart: `one` cannot print its answer where its own
`write` fails, and a system that says "not there" (ENOENT) of an entry that is there is believed.
Exit 0 when nothing else is wrong."""
import collections, os, re, shutil, stat, subprocess, sys

program, root = sys.argv[1], sys.argv[2]
os.mkdir(root)
WORDS = b"public words"
KINDS = ["file", "folder", "failing-file", "open-file", "beside-file", "beside-folder", "try", "make",
         "granted", "reserved", "reserved-dropped"]
ERRORS = {
    "openat": ["EMFILE", "EACCES", "EIO", "ENOENT", "ENOSPC"], "mkdirat": ["ENOSPC", "EACCES", "EIO"],
    "mkdir": ["ENOSPC", "EACCES"], "linkat": ["EIO", "ENOSPC", "EPERM", "EXDEV", "ENOENT", "EEXIST"],
    "renameat2": ["EINVAL", "EIO", "ENOSPC", "EEXIST"], "unlinkat": ["EACCES", "EIO", "ENOENT", "EROFS"],
    "unlink": ["EACCES", "EIO", "ENOENT"], "fsync": ["EIO", "ENOSPC", "EDQUOT", "EINVAL"],
    "newfstatat": ["EIO", "EACCES", "ENOENT", "ESTALE"], "statx": ["EIO", "EACCES", "ENOENT", "ENOSYS"],
    "fstat": ["EIO", "ESTALE"], "fcntl": ["EMFILE"], "getdents64": ["EIO", "ENOENT"],
    "write": ["ENOSPC", "EDQUOT", "EIO"], "fstatfs": ["EIO"], "lseek": ["EIO"], "ftruncate": ["EIO"],
    "readlink": ["EIO"], "fchmod": ["EPERM"], "lstat": ["EIO"], "stat": ["EIO"],
}
number = 0
seen = collections.Counter()
wrong = collections.OrderedDict()
killed = collections.defaultdict(collections.Counter)


def folder():
    global number
    number += 1
    path = os.path.join(root, str(number))
    os.mkdir(path, 0o700)
    return path


def run(place, kind, *options):
    done = subprocess.run(["strace", "-f", "-qq", *options, program, place, kind], capture_output=True,
                          text=True, env={**os.environ, "RUST_BACKTRACE": "0"}, timeout=30)
    return done.returncode, done.stdout


def lies(place):
    """Each path beneath `place`: its kind, mode and what it holds."""
    found = {}
    for at, folders, files in os.walk(place):
        for name in folders + files:
            path = os.path.join(at, name)
            shown = os.lstat(path)
            holds = open(path, "rb").read() if stat.S_ISREG(shown.st_mode) else None
            found[os.path.relpath(path, place)] = (stat.S_IMODE(shown.st_mode), holds)
    return found


def check(place, kind, out, code):
    """What is wrong with what lies there after `out`."""
    found = lies(place)
    answer = next((line[8:] for line in out.splitlines() if line.startswith("answer: ")), None)
    if answer is None:
        return [f"no answer, exit {code}"]
    faults = []
    named = set(re.findall(r'"([^"]+)"', out))
    for path, (mode, holds) in found.items():
        top = path.split("/")[0]
        if mode & 0o077:
            faults.append(f"{path} has mode {mode:o}")
        if top != "saved" and not any(os.path.join(place, top) == name for name in named):
            faults.append(f"{re.sub('[0-9a-f]{16}', 'X', path)} is named by nothing (holds {holds!r})")
    ok = answer.startswith("Ok")
    whole = {"file": {"saved": WORDS}, "folder": {"saved": None, "saved/words": WORDS, "saved/inner": None,
             "saved/inner/words": WORDS}}
    expected = {"open-file": "file", "beside-file": "file", "reserved": "file", "beside-folder": "folder",
                "granted": "folder"}.get(kind, kind)
    at_name = {path: holds for path, (_, holds) in found.items() if path.split("/")[0] == "saved"}
    # An error that says that something was saved or may stay at the name.
    says_so = "LeftStagingLink" in answer or "Replaced" in answer or "LeftReservation" in answer
    if expected in whole:
        if (ok or "LeftStagingLink" in answer) and at_name != whole[expected]:
            faults.append(f"{answer[:40]} but at the name {at_name}")
        if not ok and not says_so and kind not in ("granted", "reserved") and at_name:
            faults.append(f"an error, but at the name {at_name}")
        if kind == "reserved" and not ok and "LeftCopy" not in answer and at_name.get("saved", b"") != b"":
            faults.append(f"not emptied: {at_name}")
        if kind == "granted" and not ok and "LeftCopy" not in answer and len(at_name) > 1:
            faults.append(f"left in the granted folder {at_name}")
    elif kind in ("try", "failing-file", "reserved-dropped") and at_name and ok:
        faults.append(f"Ok, but at the name {at_name}")
    elif kind == "make" and ok and set(at_name) != {"saved", "saved/one", "saved/one/two"}:
        faults.append(f"Ok, but {at_name}")
    return faults


for kind in KINDS:
    place = folder()
    log = os.path.join(root, "log")
    code, out = run(place, kind, "-o", log)
    faults = check(place, kind, out, code)
    print(f"{kind}: {out.splitlines()[0][:70] if out else code}; {faults or 'right'}", flush=True)
    before, within, inside = collections.Counter(), [], 0
    for line in open(log, errors="replace"):
        call = re.match(r"\d+\s+(\w+)\(", line)
        if not call:
            continue
        name = call.group(1)
        if name == "getpriority":
            inside = 1 if "0x7ead0001" in line or "2125266945" in line else 2 if inside else 0
        if inside == 2:
            break
        before[name] += 1
        if inside:
            within.append((name, before[name]))
    calls = [(name, at) for name, at in within if name in ERRORS]
    print(f"  {len(within)} calls, {len(calls)} of them to fail: "
          + ", ".join(f"{name} {count}" for name, count in collections.Counter(n for n, _ in calls).items()), flush=True)
    for name, at in calls:
        for error in ERRORS[name]:
            for when in (str(at), f"{at}+"):
                place = folder()
                try:
                    code, out = run(place, kind, "-o", "/dev/null", "-e", f"trace={name}", "-e",
                                    f"inject={name}:error={error}:when={when}")
                except subprocess.TimeoutExpired:
                    wrong[(kind, name, error, when, "HANGS")] = ""
                    continue
                seen[kind] += 1
                for fault in check(place, kind, out, code):
                    # Fails for good: remove_left cannot remove either, but has to name it.
                    wrong[(kind, name, error, when, fault)] = out.strip().replace(place, "ROOT")[:330]
                for at_, _, _ in os.walk(place):
                    os.chmod(at_, 0o700)
                shutil.rmtree(place)
    for name, at in [call for call in within if call[0] not in ("getpriority", "mmap", "munmap", "brk")]:
        place = folder()
        run(place, kind, "-o", "/dev/null", "-e", f"trace={name}", "-e", f"inject={name}:signal=KILL:when={at}")
        found = lies(place)
        copies = [path for path, (_, holds) in found.items() if holds and ".staging-" in path]
        whole = found.get("saved", (0, None))[1]
        state = ("the words in a hidden folder" if copies else "an empty hidden folder" if any(".staging-" in p for p in found)
                 else "nothing hidden") + ", " + ("the name given" if "saved" in found else "no name")
        if whole not in (None, WORDS, b""):
            state += f", PARTLY {whole!r}"
        killed[kind][state] += 1
        shutil.rmtree(place)
print()
mute = [key for key in wrong if key[1] == "write" and key[4] == "no answer, exit 101"]
lied_to = [key for key in wrong if key[1:3] == ("newfstatat", "ENOENT") and "named by nothing" in key[4]]
for key in mute + lied_to:
    print("apart", *key, "|", wrong.pop(key).replace("\n", " / "))
print(f"{sum(seen.values())} runs with a failing call: {dict(seen)}; {len(mute)} without an answer as the program's own output failed, "
      f"{len(lied_to)} where the system was made to say that nothing is there; wrong: {len(wrong)}")
for key, out in wrong.items():
    print("WRONG", *key, "|", out.replace("\n", " / "))
print()
for kind, states in killed.items():
    print("killed", kind, dict(states))
shutil.rmtree(root)
sys.exit(1 if wrong else 0)
