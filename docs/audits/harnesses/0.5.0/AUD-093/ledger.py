"""Identify exactly which historical target rows lack explicit lint attribution."""
from pathlib import Path
import os
import json

audit = Path("docs/audits")
here = Path(os.environ["E"])
guide = "FULL_AUDIT_GUIDE_V2.md"
wanted = json.loads((here / "procedure-hashes.json").read_text())[guide]
missing = {}
for path in sorted((audit / "json").glob("[0-9]*.json")):
    for old in json.loads(path.read_text())["rounds"]:
        versions = [v for k, v in old.get("procedureHashes", {}).items() if k.endswith(guide)]
        if versions != [wanted]:
            continue
        supplement = {item["row"] for item in old.get("targetMatrixSupplement", {}).get("rows", [])}
        for i, row in enumerate(old.get("targetMatrix", []), start=1):
            if (i not in supplement and row["required"] and row["clippy"] == "not-applicable"
                    and row["link"] == "passed"):
                missing.setdefault(old["auditId"], []).append(i)
for key, rows in missing.items():
    print(key, len(rows), rows)
print("Historical rows with no source lint attributed", sum(map(len, missing.values())))
text = (audit / "0.5.0.md").read_text().splitlines()
for number in range(90, 93):
    i = text.index(f'<a id="aud-{number:03}"></a>')
    j = next(n for n in range(i + 1, len(text)) if text[n])
    print("anchor", i + 1, "leads to", j + 1, text[j][:95])
    print("heading", next(n + 1 for n, line in enumerate(text) if line.startswith(f"## AUD-{number:03} ")))
