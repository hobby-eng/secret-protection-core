"""Checks THIRD_PARTY_NOTICES.md versions against cargo tree, the ci.yml rule in Python stdlib.

Usage: python3 notices_check.py REPOSITORY
"""
import pathlib
import re
import subprocess
import sys

repo = pathlib.Path(sys.argv[1])
out = subprocess.run(
    [
        "cargo", "tree", "--locked", "--all-features", "--target", "all",
        "--edges", "normal,build", "--prefix", "none", "--format", "{p}",
    ],
    cwd=repo,
    capture_output=True,
    text=True,
    check=True,
).stdout
tree_lines = set()
for line in out.splitlines():
    stripped = re.sub(r" \(.*", "", line)
    if not stripped.startswith("secret-protection-core "):
        tree_lines.add(stripped)
tree = sorted(tree_lines)

text = (repo / "THIRD_PARTY_NOTICES.md").read_text()
notices = set()
for m in re.finditer(r"\*\*([a-z0-9_-]+ [0-9][^*]*)\*\*", text):
    span = m.group(1)
    first, _, rest = span.partition(" ")
    for token in rest.split():
        if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?", token):
            notices.add(f"{first} v{token}")
notices = sorted(notices)

only_tree = sorted(set(tree) - set(notices))
only_notices = sorted(set(notices) - set(tree))
print(f"tree entries: {len(tree)}; notices entries: {len(notices)}")
for item in only_tree:
    print(f"< only in tree: {item}")
for item in only_notices:
    print(f"> only in notices: {item}")
sys.exit(0 if not only_tree and not only_notices else 1)
