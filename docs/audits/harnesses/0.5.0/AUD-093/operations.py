"""Map each API table row to source, target scope and declared implementation."""
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import tomllib

if not __debug__:
    raise RuntimeError("The inventory requires assertions")
out = Path(os.environ["E"])
here = Path(__file__).parent
calls = runpy.run_path(str(here.parent / "AUD-087" / "calls.py"))
files = sorted(p.as_posix() for p in Path("src").rglob("*.rs"))
guide = calls["guide_rows"]()
declarations = calls["declarations"](files)
assert set(guide) == set(declarations)
rows = []
for n, line in enumerate(Path("docs/API.md").read_text().splitlines(), 1):
    if line.startswith("### "):
        owner = line[4:].split(" calls")[0].strip(chr(96)).split("<")[0]
    if not line.startswith("| " + chr(96) + "pub ") or "fn " not in line:
        continue
    signature = line.split(chr(96))[1]
    name = re.search(r"fn (\w+)", signature)[1]
    key = owner, name
    assert calls["normalized"](signature) == guide[key]
    rows.append(dict(owner=owner, operation=name, signature=signature, line=n,
                     platforms=line.split("|")[-2].strip(), source=[]))

assert len(rows) == len(guide)
by_name = {(r["owner"], r["operation"]): r for r in rows}
assert len(by_name) == len(guide)
indexes = defaultdict(list)
for path in files:
    text = Path(path).read_text()
    for found in calls["PUBLIC"].finditer(text):
        sig = calls["normalized"](found[2])
        indexes[path, sig].append(text.count("\n", 0, found.start()) + 1)
for key, declarations_for_key in declarations.items():
    for path, signature in declarations_for_key:
        assert signature == guide[key], key
        line = indexes[path, signature].pop(0)
        by_name[key]["source"].append(dict(path=path, line=line))
assert not any(indexes.values())
assert all(row["source"] for row in rows)
(out / "operations.json").write_text(json.dumps(rows, indent=2) + "\n")
print("Guide rows", len(rows), "source declarations", sum(len(r["source"]) for r in rows))
print("By platform", dict(Counter(r["platforms"] for r in rows)))
print("By owner", dict(Counter(r["owner"] for r in rows)))

module_table = Path("docs/TECHNICAL.md").read_text().split("\n## Source modules\n", 1)[1]
module_table = module_table.split("\n## ", 1)[0]
for file in set(files) - {"src/lib.rs", "src/os/unix/test_support.rs"}:
    assert "](../" + file + ")" in module_table, file
print("Source table", len(files) - 2, "module references in their own section.")

inventory = json.loads((out / "paths.json").read_text())
platforms = json.loads((out / "conditions.json").read_text())
frame = {}
for file, row in inventory.items():
    raw = Path(file).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == row["sha256"]
    if file.endswith(".rs") and file in platforms:
        assert platforms[file]["lines"] == len(raw.decode().splitlines())
    if file.startswith("docs/audits/"):
        continue
    frame[file] = dict(bytes=len(raw), sha256=row["sha256"], baseMatch=row["identical"],
                       declarations=sum(1 for r in rows for x in r["source"] if x["path"] == file))
for file in ["Cargo.toml", "wasm/Cargo.toml", "fuzz/Cargo.toml"]:
    manifest = tomllib.loads(Path(file).read_text())
    lock = tomllib.loads(Path(file).with_name("Cargo.lock").read_text())
    p = manifest["package"]
    assert any(r["name"] == p["name"] and r["version"] == p["version"] for r in lock["package"])
    if file == "fuzz/Cargo.toml":
        assert len(manifest["bin"]) == 16
        assert all((Path("fuzz") / b["path"]).is_file() for b in manifest["bin"])
    print(file, p["name"], p["version"], "matches its lock.")
(out / "file-map.json").write_text(json.dumps(frame, indent=2) + "\n")
print("Active files", len(frame), "unchanged", sum(x["baseMatch"] for x in frame.values()))
