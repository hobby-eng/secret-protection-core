#!/usr/bin/env python3
"""One Ctrl+C to a program that runs one short program after another, for AUD-102-BLD008: how often
each shell here misses it, though its `trap` was set, and how often the program that the tests of
`isolation` use for it does. Each try sends a single SIGINT at another moment of the first 20 ms.
Exit 0 where the tests' program misses none; what a shell misses is told only. Needs Python 3 and
the toolchain. WORK: a new folder. CRATE: a copy of the library to check instead. The number of
tries can be given, 8000 without one."""
import json, os, pathlib, random, shutil, signal, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

TRIES = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
ROLE = {"SECRET_PROTECTION_CORE_TEST_ROLE": "suspend-until-ctrl-c"}
SHORT = shutil.which("true")
# What the test had a shell do: 8 once the key came, 7 where none did.
SCRIPT = (f"trap 'exit 8' INT; echo; n=0; "
          f"while [ $n -lt 300 ]; do n=$((n + 1)); {SHORT}; done; exit 7")


def isolation():
    root = subprocess.run(["git", "-C", pathlib.Path(__file__).parent, "rev-parse", "--show-toplevel"],
                          check=True, capture_output=True, text=True).stdout.strip()
    work = pathlib.Path(os.environ["WORK"]).resolve()
    built = subprocess.run(["cargo", "test", "--locked", "--test", "isolation", "--no-run",
                            "--message-format=json"], check=True, stdout=subprocess.PIPE, text=True,
                           cwd=os.environ.get("CRATE", root),
                           env=os.environ | {"CARGO_TARGET_DIR": str(work / "target")}).stdout
    said = (json.loads(line) for line in built.splitlines() if line.startswith("{"))
    return next(one["executable"] for one in said
                if one.get("executable") and one["target"]["name"] == "isolation")


def ended(program, seed):
    child = subprocess.Popen(program, stdout=subprocess.PIPE, start_new_session=True,
                             env=os.environ | ROLE)
    with child.stdout:
        ready = child.stdout.read(1)
    time.sleep(random.Random(seed).random() * 0.02)
    child.send_signal(signal.SIGINT)
    return child.wait() if ready == b"\n" else f"never ready: {child.wait()}"


def tried(name, program):
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        ends = list(pool.map(lambda seed: ended(program, seed), range(TRIES)))
    print(f"{name}: {TRIES} keys,", ", ".join(f"{ends.count(end)} ended with {end}"
                                             for end in sorted(set(ends), key=str)), flush=True)
    return ends.count(8) == TRIES


for shell in ("bash", "dash", "busybox"):
    if path := shutil.which(shell):
        names = {"bash": ["--posix"], "busybox": ["sh"]}.get(shell, [])
        tried(shell, [path, *names, "-c", SCRIPT])
sys.exit(0 if tried("the tests' program", [isolation()]) else 1)
