#!/usr/bin/env python3
"""The findings register of docs/audits/0.5.0.md against docs/audits/json/0.5.0.json, and the index.

Asks that both hold the same findings of the audits with the same severity, title and status, that the
findings of the development reviews R3 to R6 agree in the same way, and that every audit has its row in
both tables of audits. The rows of R1, R2 and of the first runs on GitHub have no entry of their own in
the JSON and are counted alone. Run from the repository's root: python3 -B docs/audits/harnesses/0.5.0/AUD-106/runs/register.py
Exits 1 where they differ."""
import collections, json, re, sys

text = open("docs/audits/0.5.0.md").read(); index = open("docs/audits/README.md").read()
data = json.load(open("docs/audits/json/0.5.0.json"))
cells = lambda row: [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", row)[1:-1]]
start = text.index("| Finding ID | Severity | Title | Found in | Status |"); rows = {}
for line in text[start:].splitlines()[2:]:
    if not line.startswith("| "): break
    row = cells(line)
    if row[0] in rows: sys.exit(f"{row[0]} has two rows")
    rows[row[0]] = row
wrong = []
entries = {e["id"]: e for e in data["register"]}
for review in data["developmentReviews"]: entries |= {e["id"]: e for e in review["findings"]}
alone = {name for name in rows if re.match(r"(R[12]|GH[0-9])-", name)}
for name in (rows.keys() - alone) ^ entries.keys(): wrong.append(f"{name}: in one of the two alone")
for name in rows.keys() & entries.keys():
    row, entry = rows[name], entries[name]
    if row[1] != entry["severity"]: wrong.append(f"{name}: severity {row[1]} and {entry['severity']}")
    if row[2].replace("`", "") != entry["title"].replace("`", ""): wrong.append(f"{name}: two titles")
    if row[4] != entry["status"]: wrong.append(f"{name}: status {row[4]} and {entry['status']}")
audits = [r["auditId"] for r in data["rounds"]] + [c["id"] for r in data["rounds"] for c in r.get("fixChecks") or []]
for name in audits:
    anchor = name.lower()
    if f"{name}](#{anchor}) |" not in text: wrong.append(f"{name}: no row in the record")
    if f"(0.5.0.md#{anchor})" not in index: wrong.append(f"{name}: no row in the index")
    if text.count(f'<a id="{anchor}"></a>') != 1: wrong.append(f"{name}: {text.count(anchor)} anchors")
print(f"{len(rows)} rows, {len(entries)} entries, {len(alone)} rows without one, {len(audits)} audits and checks of fixes")
print(", ".join(f"{n} {s}" for s, n in collections.Counter(e["status"] for e in entries.values()).most_common()))
print("\n".join(sorted(wrong)[:40])); print("differences:", len(wrong)); sys.exit(1 if wrong else 0)
