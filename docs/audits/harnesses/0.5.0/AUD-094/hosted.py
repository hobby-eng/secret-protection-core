"""Count exact-commit job logs. Repeated runs count again and skips stay visible."""
import hashlib
import json
import os
from pathlib import Path
import re

if not __debug__:
    raise RuntimeError("Assertions must be active")
root = Path(os.environ["E"])
source = json.loads((root / "hosted-input.json").read_text())
head = source["commit"]
run, = [r for r in source["workflow_runs"] if r["name"] == "CI"]
assert run["status"] == "completed" and run["conclusion"] == "success"
jobs = []
assert len({j["id"] for j in source["jobs"]}) == len(source["jobs"]) == 12
for job in source["jobs"]:
    assert job["run_id"] == run["id"] and job["conclusion"] == "success"
    path = root / f"ci-{job['id']}.log"
    data = path.read_bytes()
    raw = data.decode().splitlines()
    text = [re.sub(r"\x1b\[[0-9;]*m", "", line.partition("Z ")[2]) for line in raw]
    assert any(head in line for line in text)
    assert any("Cleaning up orphan processes" in line for line in text)
    results = [s for s in text if s.startswith("test ") and " ... " in s]
    passed = [s for s in results if re.search(r" \.\.\. ok($|,)", s)]
    ignored = [s for s in results if " ... ignored" in s]
    assert not any(" ... FAILED" in s or s.startswith("test result: FAILED") for s in text)
    totals = [tuple(map(int, m.groups())) for s in text
              if (m := re.fullmatch(r".*?(\d+) of (\d+) checks passed", s))]
    if job["name"] == "wasm":
        assert len(totals) == 9 and all(n == m for n, m in totals)
    else:
        assert passed
    notes = [s for s in text if "not checked here:" in s]
    summary = dict(id=job["id"], name=job["name"], conclusion=job["conclusion"],
                   start=raw[0].split()[0], finish=raw[-1].split()[0],
                   log=path.name, logSha256=hashlib.sha256(data).hexdigest(),
                   okLines=len(passed), ignoredLines=len(ignored), partialLines=len(notes),
                   wasmChecks=sum(n for n, _ in totals), partial=notes,
                   ignored=sorted(set(ignored)), skippedSteps=[
                       step["name"] for step in job["steps"] if step["conclusion"] == "skipped"])
    print(job["id"], job["name"], len(passed), len(ignored), len(notes), summary["wasmChecks"])
    jobs.append(summary)
report = dict(commit=head, run=run["id"], conclusion=run["conclusion"], jobs=jobs)
(root / "hosted.json").write_text(json.dumps(report, indent=2) + "\n")
