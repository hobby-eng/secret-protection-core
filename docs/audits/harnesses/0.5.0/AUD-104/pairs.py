"""pairs.py PROGRAM FAULTS WORK: each file call of each way to save fails with EIO, and each two.

PROGRAM is every_call, FAULTS the compiled faults.c. Every run has a folder and a process of its own.
"""

import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from shutil import rmtree

program, faults, work = (Path(argument).resolve() for argument in sys.argv[1:4])


def run(ways, fails):
    label = "-".join([*ways, *map(str, fails)])
    place = work / label
    (place / "home").mkdir(mode=0o700, parents=True)
    log, calls = place / "log", place / "calls"
    told = {"SPC_FAIL": ",".join(map(str, fails)), "SPC_LOG": log, "SPC_CALLS": calls}
    done = subprocess.run(
        [program, *ways],
        cwd=place,
        env={**os.environ, **told, "LD_PRELOAD": faults},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=60,
    )
    text = done.stdout.decode(errors="replace")
    failed = len(log.read_text().splitlines()) if log.exists() else 0
    made = len(calls.read_text().splitlines())
    rmtree(place)
    if done.returncode == 0:
        return failed, made, []
    (work / f"{label}.out").write_text(text)
    said = [line for line in text.splitlines() if line and not line.startswith("note:")]
    return failed, made, [f"{label}: {said[-1] if said else done.returncode}"]


def with_first(ways, first):
    """The runs in which the call `first` fails, alone and with each later one."""
    failed, made, wrong = run(ways, [first])
    assert failed <= 1
    counted = [failed, 0]
    # A run can make a call less than the one before it: then nothing failed, and nothing is counted.
    for second in range(first + 1, made + 1) if failed else ():
        failed, _, more = run(ways, [first, second])
        counted[1] += failed == 2
        wrong += more
    return counted, wrong


def main():
    all_ways = [
        (way, writer, after)
        for way in ["file", "folder", "file-beside", "folder-beside", "granted", "reserved"]
        for writer in ["works", "fails", "renames"]
        for after in ["back", "away"]
        # What is saved in a reserved file has no name of the save's to rename, and what lies in a
        # granted folder is the caller's.
        if (way, writer) != ("reserved", "renames")
        and (after == "back" or (writer == "renames" and way != "granted"))
    ]
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        plain = list(pool.map(lambda ways: run(ways, []), all_ways))
        for ways, (_, _, wrong) in zip(all_ways, plain):
            if wrong:
                sys.exit(f"without a failure: {wrong[0]}")
            print(*ways, "ran as planned")
        firsts = [
            (ways, first)
            for ways, (_, made, _) in zip(all_ways, plain)
            for first in range(1, made + 1)
        ]
        done = list(pool.map(lambda task: with_first(*task), firsts))
    alone, both = (sum(counted[at] for counted, _ in done) for at in (0, 1))
    wrong = sorted(line for _, lines in done for line in lines)
    print(*wrong, sep="\n")
    print(f"{len(wrong)} wrong answers after {alone} calls that failed alone and {both} pairs")
    sys.exit(1 if wrong else 0)


main()
