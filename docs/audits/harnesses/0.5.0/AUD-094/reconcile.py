"""Reconcile the reviewed commit with the later record-only update, without a checkout."""
import collections
import hashlib
import json
import os
from pathlib import Path
import subprocess

if not __debug__:
    raise RuntimeError("Assertions must be active")

root = Path("docs/audits")
output = Path(os.environ["E"])
head = os.environ["H"]
after = os.environ["AFTER"]
path = root / "json/0.5.0.json"


def git(*args):
    return subprocess.check_output(["git", *args])


def text_at(revision, name):
    return git("show", f"{revision}:{name}")


def digest(data):
    return hashlib.sha256(data).hexdigest()


assert git("rev-parse", after + "^").decode().strip() == head
different = set(git("diff", "--name-only", head, after).decode().splitlines())
assert different == {str(path), str(root / "README.md"), str(root / "0.5.0.md")}
for revision, filename in [(head, "files.sha256"), (after, "after.sha256")]:
    hashes = {s[66:]: s[:64] for s in (output / filename).read_text().splitlines()}
    assert set(hashes) == set(git("ls-tree", "-r", "--name-only", revision).decode().splitlines())
    for name, checksum in hashes.items():
        data = text_at(revision, name) if name in different else Path(name).read_bytes()
        assert digest(data) == checksum, name
    print(revision, len(hashes), "manifest entries checked")

before = json.loads(text_at(head, path))
later = json.loads(text_at(after, path))
changed = {}
assert len(before["register"]) == len(later["register"])
for old, new in zip(before["register"], later["register"], strict=True):
    assert old["id"] == new["id"]
    if old == new:
        continue
    assert old["status"] == "fixed" and new["status"] == "verified"
    assert new["verificationCommit"] == head
    assert old["foundIn"] == new["foundIn"]
    changed[old["id"]] = new["fixCommits"]
for number, count in [(91, 17), (92, 16), (93, 29)]:
    key = f"AUD-{number:03}"
    prior, = [r for r in before["rounds"] if r["auditId"] == key]
    rows = {n for n in changed if n.startswith(key + "-")}
    assert len(rows) == count and rows == {f["id"] for f in prior["findings"]}
    for name, checksum in prior["harnessHashes"].items():
        assert digest((root / "harnesses" / "0.5.0" / key / name).read_bytes()) == checksum
    print(key, len(rows), "status transitions and", len(prior["harnessHashes"]), "harness hashes")
assert len(changed) == 62
for commit in {rev for refs in changed.values() for rev in refs}:
    git("merge-base", "--is-ancestor", commit, head)
counts = collections.Counter(r["status"] for r in later["register"])
print("Later register", dict(counts))
(output / "reference.json").write_text(json.dumps(changed, indent=2) + "\n")
