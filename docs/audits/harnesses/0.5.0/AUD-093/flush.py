"""Count scratch directory descriptors without a matching close in an isolated unit test."""
from pathlib import Path
import re
import sys

lines = Path(sys.argv[1]).read_text().splitlines()
opened = {}
hits = 0
for line in lines:
    if "spc-options-no-full-flush-" not in line:
        continue
    if "close_range(" in line:
        raise ValueError("Range close requires separate accounting")
    close = re.search(r"close\((\d+)<.*\)\s+= 0", line)
    if close:
        opened.pop(int(close[1]), None)
    create = re.search(r" = (\d+)<([^>]*spc-options-no-full-flush-[^>]*)>", line)
    if create:
        key = int(create[1])
        assert key not in opened
        opened[key] = create[2]
        hits += 1
print("Open and duplicate results", hits, "still held", len(opened))
for fd, path in sorted(opened.items()):
    print(fd, path.split("/")[-1])
