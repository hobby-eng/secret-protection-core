"""Checks that SNAPSHOT still holds exactly the tracked files of the reviewed commit, unchanged.

Usage: python3 integrity.py SNAPSHOT SOURCE_SHA256_JSON LABEL [EVIDENCE_TO_IGNORE]
Exit 0 when the file set and SHA-256 hashes match exactly, else exit 1. .git and target directories
are ignored, as is the EVIDENCE directory (fourth argument or EVIDENCE env) when it lies inside
SNAPSHOT.
"""
import hashlib
import json
import os
import pathlib
import sys

snapshot = pathlib.Path(sys.argv[1]).resolve()
expected_path = pathlib.Path(sys.argv[2]).resolve()
label = sys.argv[3]
ev_ignore = pathlib.Path(sys.argv[4] if len(sys.argv) > 4 else os.environ.get("EVIDENCE", "/nonexistent")).resolve()

expected = {e["path"]: e["sha256"] for e in json.loads(expected_path.read_text())}
found = {}
for p in snapshot.rglob("*"):
    if not p.is_file():
        continue
    rp = p.resolve()
    rel_parts = p.relative_to(snapshot).parts
    if ".git" in rel_parts or "target" in rel_parts:
        continue
    if rp == ev_ignore or str(rp).startswith(str(ev_ignore) + os.sep):
        continue
    found[p.relative_to(snapshot).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()

extra = sorted(set(found) - set(expected))
missing = sorted(set(expected) - set(found))
changed = sorted(k for k in set(found) & set(expected) if found[k] != expected[k])
result = {
    "label": label,
    "expectedFiles": len(expected),
    "foundFiles": len(found),
    "extra": extra,
    "missing": missing,
    "changed": changed,
    "ok": not (extra or missing or changed),
}
print(json.dumps(result, indent=2))
sys.exit(0 if result["ok"] else 1)
