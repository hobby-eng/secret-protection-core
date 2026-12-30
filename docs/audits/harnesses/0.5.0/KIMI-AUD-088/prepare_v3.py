"""Copies V3 consumer crates into scratch dirs pointing at SNAPSHOT and writes expected versions.

Standard library only. Environment: HARNESS_DIR, WORK_BASE, SNAPSHOT, EVIDENCE.
"""
import json
import os
import pathlib
import shutil
import tomllib

H = pathlib.Path(os.environ["HARNESS_DIR"])
W = pathlib.Path(os.environ["WORK_BASE"])
S = pathlib.Path(os.environ["SNAPSHOT"])
EV = pathlib.Path(os.environ["EVIDENCE"])

run_root = W / "v3-run"
if run_root.exists():
    assert run_root.resolve().parent == W.resolve() and run_root.name == "v3-run"
    shutil.rmtree(run_root)
run_root.mkdir(parents=True)

out = {}
for src_name, dst_name in [("v3-consumer", "consumer"), ("v3-alloc", "alloc")]:
    dst = run_root / dst_name
    shutil.copytree(H / src_name, dst)
    manifest = dst / "Cargo.toml"
    text = manifest.read_text().replace('path = "../../../../../.."', f'path = "{S.as_posix()}"')
    assert S.as_posix() in text
    manifest.write_text(text)

lock = tomllib.loads((S / "Cargo.lock").read_text())
want = {p["name"]: p["version"] for p in lock["package"] if p["name"] in ("zeroize", "subtle", "unicode-normalization")}
(EV / "v3-expected-dep-versions.json").write_text(json.dumps(want, indent=2) + "\n")
(EV / "v3-scratch-dirs.json").write_text(json.dumps({"consumer": str(run_root / "consumer"), "alloc": str(run_root / "alloc")}, indent=2) + "\n")
print("prepared V3 scratch crates in", run_root, "expected dep versions:", want)
