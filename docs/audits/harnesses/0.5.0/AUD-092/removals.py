"""Identify which unlink calls came from the crate and which came from test teardown."""
from pathlib import Path
import re
import subprocess
import sys

binary = Path(sys.argv[1])
log = Path(sys.argv[2]).read_text()
if not re.search(r"test result: ok\. 1 passed", log):
    raise ValueError("The selected test did not complete")
segments = subprocess.check_output(["readelf", "-Wl", binary], text=True).splitlines()
records = [row.split() for row in segments if row.strip().startswith("LOAD") and " R E " in row]
executable, = records
adjust = int(executable[2], 16) - int(executable[1], 16)
events = []
for line in log.splitlines():
    if " unlinkat(" in line and line.endswith(" = 0"):
        target = re.search(r', "([^"]+)", ', line)[1]
        events.append((target, []))
    elif events and binary.name in line and line.startswith(" > "):
        address = int(line.rsplit("[", 1)[1][:-1], 16)
        events[-1][1].append(hex(address + adjust))


def functions(offsets):
    symbols = subprocess.check_output(["addr2line", "-C", "-f", "-e", binary, *offsets], text=True)
    return symbols.splitlines()[::2]


if len(events) != 5:
    raise ValueError("Unexpected number of successful removals")
for (target, offsets), expected in zip(events, [
    "::removal::remove_found", "::removal::empty_out", "::removal::unstage",
    "::remove_dir_all_recursive", "::remove_dir_all_recursive",
], strict=True):
    if not offsets or not any(expected in name for name in functions(offsets)):
        raise ValueError(f"Could not confirm {expected} at {target}")
    print(Path(target).name, expected)
if [name for name, _ in events[:3]] != ["export", "part", "export"]:
    raise ValueError("The first three names differed")
