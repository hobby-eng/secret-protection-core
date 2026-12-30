"""Recheck the source identity and the public guide delta without checking out another tree."""

import hashlib
import re
import subprocess
from pathlib import Path

SOURCE = "923feabeae0c4419226a607c0f451b68f80313fe"
RECORD = "b674fa09cb3a3c2c4a25f1953911b00e45a6348f"
TAG = "b2abcd0d8373de7e061706266794f00471ec3678"
FINGERPRINT = "6cf820e3196424cc75bb081ef7c1538021bce296506e26f3c45503383916a33f"


def git(*args):
    return subprocess.check_output(["git", *args])


def check_files():
    changes = git("diff", "--name-only", SOURCE, RECORD).decode().splitlines()
    assert changes == ["docs/audits/0.5.0.md", "docs/audits/json/0.5.0.json"]
    assert git("rev-parse", "v0.5.0^{}").decode().strip() == TAG
    digest = hashlib.sha256()
    files = git("ls-tree", "-r", SOURCE).decode().splitlines()
    for row in files:
        metadata, name = row.split("\t")
        # The version records can include later audits. Use their exact original bytes.
        if name.startswith("docs/audits/"):
            data = git("show", SOURCE + ":" + name)
        else:
            data = Path(name).read_bytes()
        header = b"blob " + str(len(data)).encode() + b"\0"
        assert hashlib.sha1(header + data).hexdigest() == metadata.split()[2], name
        digest.update(f"{hashlib.sha256(data).hexdigest()}  {name}\n".encode())
    assert digest.hexdigest() == FINGERPRINT
    print(len(files), "files", digest.hexdigest())


def calls(text):
    rows = text.split("## Call signatures\n")[1].split("## Standard trait methods")[0]
    result = {}
    owner = None
    for line in rows.splitlines():
        if line.startswith("### "):
            owner = line[4:].split(" calls")[0].strip("`")
        if line.startswith("| `pub ") and "fn " in line:
            name = re.search(r"fn (\w+)", line)[1]
            key = f"{owner}::{name}"
            assert owner and key not in result
            result[key] = (line.split("`")[1], line.split("|")[-2].strip())
    return result


if __name__ == "__main__":
    check_files()
    old = calls(git("show", TAG + ":docs/API.md").decode())
    new = calls(Path("docs/API.md").read_text())
    assert len(old) == 288 and old.items() <= new.items()
    added = sorted(new.keys() - old.keys())
    assert added == ["Crate root::strict_active", "Crate root::with_cleared_stack_once"]
    print(len(old), "unchanged rows and two additions", added)
