"""Prepares local input manifests for KIMI-AUD-088 harness scripts (standard library only).

Usage (after sourcing common.sh or exporting the variables):
  python3 prepare_inputs.py

Environment:
  SNAPSHOT    directory of a clean checkout or git-archive extraction of the reviewed commit
              (must contain no uncommitted edits; .git and target directories are skipped)
  EVIDENCE    fresh local evidence directory (git-ignored *-evidence/); created if missing
  WS_HOME     bip_tools workspace root (for FULL_AUDIT_GUIDE_V2.md); default parent of SNAPSHOT's parent
  REVIEWED_COMMIT  expected commit hash recorded in snapshot.json (default: git rev-parse HEAD in SNAPSHOT, else "unknown")

Writes into EVIDENCE: source-sha256.json, plan.json, targets.json, procedure-hashes.json, snapshot.json.
Refuses to overwrite an existing source-sha256.json with a different file set unless FORCE=1.
"""
import hashlib
import json
import os
import pathlib
import re
import subprocess

snap = pathlib.Path(os.environ["SNAPSHOT"]).resolve()
ev = pathlib.Path(os.environ["EVIDENCE"]).resolve()
ws = pathlib.Path(os.environ.get("WS_HOME", str(snap.parent.parent))).resolve()
ev.mkdir(parents=True, exist_ok=True)

files = {}
for p in sorted(snap.rglob("*")):
    if not p.is_file():
        continue
    rel = p.relative_to(snap).parts
    if ".git" in rel or "target" in rel:
        continue
    if p.resolve() == ev or str(p.resolve()).startswith(str(ev) + os.sep):
        continue
    rel_posix = p.relative_to(snap).as_posix()
    files[rel_posix] = hashlib.sha256(p.read_bytes()).hexdigest()

manifest = [{"path": k, "sha256": files[k]} for k in sorted(files)]
src_out = ev / "source-sha256.json"
if src_out.exists() and os.environ.get("FORCE") != "1":
    old = {e["path"]: e["sha256"] for e in json.loads(src_out.read_text())}
    if old != files:
        raise SystemExit(f"refusing to overwrite differing {src_out} (set FORCE=1 or use a fresh EVIDENCE dir)")
else:
    src_out.write_text(json.dumps(manifest, indent=2) + "\n")

v2_path = ws / ".github/audits/FULL_AUDIT_GUIDE_V2.md"
if not v2_path.is_file():
    raise SystemExit(f"missing guide at {v2_path}; export WS_HOME to the bip_tools workspace root")
v2_text = v2_path.read_text()
checks = re.findall(r"^### (CHECK-[A-Z]+-[0-9]+) — (.+)$", v2_text, re.M)
if len(checks) != 40:
    raise SystemExit(f"expected 40 CHECK IDs in V2 guide, found {len(checks)}")
(ev / "plan.json").write_text(json.dumps([{"checkId": c, "title": t} for c, t in checks], indent=2) + "\n")

tmd_path = snap / "docs/audits/TARGETS.md"
tmd_text = tmd_path.read_text()
tsec = tmd_text.split("## Target matrix", 1)[1].split("\n## ", 1)[0]
targets = re.findall(r"^\| `([^`]+)` \|", tsec, re.M)
if len(targets) != 14:
    raise SystemExit(f"expected 14 target rows in TARGETS.md, found {len(targets)}")
(ev / "targets.json").write_text(json.dumps(targets, indent=2) + "\n")

proc = {
    "FULL_AUDIT_GUIDE_V2.md": v2_path,
    "AUDIT_STANDARD.md": ws / ".github/audits/AUDIT_STANDARD.md",
    "AUDIT_TEMPLATE.md": ws / ".github/audits/AUDIT_TEMPLATE.md",
    "audit-report.schema.json": ws / ".github/audits/audit-report.schema.json",
    "audit-version.schema.json": ws / ".github/audits/audit-version.schema.json",
    "audit-report-rust.schema.json": ws / ".github/audits/audit-report-rust.schema.json",
    "TARGETS.md": tmd_path,
    "AGENTS.md": snap / "AGENTS.md",
}
(ev / "procedure-hashes.json").write_text(
    json.dumps({k: hashlib.sha256(p.read_bytes()).hexdigest() for k, p in proc.items() if p.is_file()}, indent=2) + "\n"
)

commit = os.environ.get("REVIEWED_COMMIT")
if not commit:
    r = subprocess.run(["git", "-C", str(snap), "rev-parse", "HEAD"], capture_output=True, text=True)
    commit = r.stdout.strip() if r.returncode == 0 else "unknown"

tree_files_hash = hashlib.sha256(
    "".join(f"{k} {files[k]}\n" for k in sorted(files)).encode()
).hexdigest()
(ev / "snapshot.json").write_text(
    json.dumps({"commit": commit, "fileCount": len(files), "sha256OfSortedPathHashLines": tree_files_hash}, indent=2) + "\n"
)
print(f"prepared {len(files)} file hashes, {len(checks)} checks and {len(targets)} targets in {ev}")
