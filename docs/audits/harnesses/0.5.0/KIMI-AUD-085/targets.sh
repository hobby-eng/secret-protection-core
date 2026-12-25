#!/usr/bin/env bash
# Prints the target triples of the target matrix of docs/audits/TARGETS.md.
set -euo pipefail
python3 - <<'PY'
import pathlib, re
text = pathlib.Path("docs/audits/TARGETS.md").read_text()
section = text.split("## Target matrix", 1)[1].split("\n## ", 1)[0]
triples = re.findall(r"^\| `([^`]+)` \|", section, re.M)
assert len(triples) == 14, triples
print(" ".join(triples))
PY
