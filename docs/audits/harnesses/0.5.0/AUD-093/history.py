"""Check AUD-091 and AUD-092 against the register and the retained evidence on this machine."""
import hashlib
import json
import os
from pathlib import Path

if not __debug__:
    raise RuntimeError("Assertions must be active")
root = Path("docs/audits")
out = Path(os.environ["E"])
record = json.loads((root / "json/0.5.0.json").read_text())
rounds = {r["auditId"]: r for r in record["rounds"]}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_prior(key, count):
    old = rounds[key]
    items = {f["id"] for f in old["findings"]}
    listed = [x for x in record["register"] if x["id"].startswith(key + "-")]
    assert len(items) == len(listed) == count
    assert {x["id"] for x in listed} == items
    assert all(x["status"] == "fixed" and x["verificationCommit"] is None for x in listed)
    for name, expected in old["harnessHashes"].items():
        assert sha(root / "harnesses" / "0.5.0" / key / name) == expected
    print(key, count, "fixed,", len(old["harnessHashes"]), "unchanged harness files")


check_prior("AUD-091", 17)
check_prior("AUD-092", 16)
prior = rounds["AUD-091"]
rows = prior["targetMatrix"]
supplement = prior["targetMatrixSupplement"]["rows"]
matches = {i + 1 for i, row in enumerate(rows)
           if row["required"] and row["clippy"] == "not-applicable"}
assert len(matches) == len(supplement) == 23
assert matches == {s["row"] for s in supplement}
total = local = gap = 0
for extra in supplement:
    entry = rows[extra["row"] - 1]
    for field in ("profile", "target", "environment"):
        assert extra[field] == entry[field]
    assert extra["source"] == prior["snapshot"]["commit"]
    assert extra["clippy"]
    gap += bool(extra.get("gap"))
    for check in extra["clippy"]:
        total += 1
        assert check["result"] == "passed"
        if "localCommand" in check:
            local += 1
            log = prior["localCommands"][check["localCommand"]]
            assert check["command"] in log["command"]
            assert log["exitCode"] == 0 and log["logSha256"] == check["logSha256"]
            assert sha(Path(log["log"])) == log["logSha256"]
        else:
            ci = prior["hostedChecks"][extra["source"]]
            assert ci["run"] == check["run"]
            assert any(row["id"] == check["job"] and row["conclusion"] == "success"
                       for row in ci["jobs"])
            job = root / "AUD-091-evidence" / f"job-{check['job']}.json"
            assert sha(job) == check["parsedEvidenceSha256"]
            assert json.loads(job.read_text())["id"] == check["job"]
assert gap == 10
print(f"23 lint rows, {gap} caller gaps, {local} local and {total - local} hosted references.")
text = (root / "0.5.0.md").read_text()
assert "\0" not in text and "\0" not in str(record)
assert "strictly checks boundary after " + chr(96) + r"\0" + chr(96) in text
assert r"\u0000" not in (root / "json/0.5.0.json").read_text()
print("Historical note is printable and contains backslash and zero.")
paths = json.loads((out / "paths.json").read_text())
for name, meta in paths.items():
    assert sha(Path(name)) == meta["sha256"], name
for name, url, valid in json.loads((out / "links.json").read_text()):
    if not valid:
        assert name.endswith("KIMI-AUD-085/build_report.py") and (root / url).is_file()
print(len(paths), "input hashes checked.")
