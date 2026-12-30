#!/usr/bin/env bash
# Run from the package root. WORK must point to an existing, private scratch directory.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${WORK:?Set WORK to a private directory}/spc-103.XXXXXXXX")
export CARGO_NET_OFFLINE=true
cargo build --locked --lib --all-features --message-format=json > "$work/build.jsonl"
python3 -I - "$here" "$work" <<'PY'
import json
from pathlib import Path
import subprocess
import sys

source, work = map(Path, sys.argv[1:])
args = []
libraries = {}
for line in (work / "build.jsonl").read_text().splitlines():
    item = json.loads(line)
    if item.get("reason") != "compiler-artifact":
        continue
    for filename in item["filenames"]:
        path = Path(filename)
        if path.suffix in (".rlib", ".so"):
            args.append(f"-Ldependency={path.parent}")
        if path.suffix == ".rlib":
            libraries[item["target"]["name"]] = path
for name in ("libc", "secret_protection_core"):
    args.extend(["--extern", f"{name}={libraries[name]}"])
binary = work / "contract"
subprocess.run(["rustc", "--edition=2024", source / "contract.rs", *args,
                "-o", binary], check=True)

for mode in ("wait", "delayed", "save"):
    subprocess.run([binary, mode], check=True, cwd=work)

guide = Path("docs/API.md").read_text()
fragment = "a_program_that_needs_closed_pages_notices_an_open_secret"
start = guide.rindex("```rust,no_run", 0, guide.index(fragment))
end = guide.index("```", guide.index(fragment)) + 3
real = guide[start:end]
missing = "no_call_named_aud103"
trial = real.replace("refuse_access_changes", missing)
if trial == real or "#[test]" not in trial:
    sys.exit("Example has changed. Check the control before running this test.")
for name, body in [("real", real), ("altered", trial),
                   ("without-test", trial.replace("#[test]", ""))]:
    path = work / f"{name}.md"
    path.write_text(body + "\n")
    checked = subprocess.run(
        ["rustdoc", "--edition=2024", "--test", path, *args],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    print(name, checked.returncode, flush=True)
    if checked.returncode:
        if name == "real" or missing not in checked.stdout:
            sys.exit(checked.stdout)
    elif name == "without-test" or "1 passed" not in checked.stdout:
        sys.exit(checked.stdout)
PY
