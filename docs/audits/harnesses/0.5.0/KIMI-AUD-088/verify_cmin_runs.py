#!/usr/bin/env python3
"""Verify one clean corpus-minimization result per fuzz target from receipts and logs.

Usage: verify_cmin_runs.py EVIDENCE_DIR WORK_BASE OUT_JSON
For each of the 15 manifest targets picks fuzz-cmin-<t> when its log shows MERGE-OUTER success and no
failure, else fuzz-cmin2-<t> (the post-TMPDIR-fix rerun). Checks receipt exitCode 0, wallSeconds <= 30.5,
MERGE-OUTER success, no failure/ASan strings and non-empty minimized corpus directory. Exits 0 on all clean.
"""
import json
import pathlib
import sys


def main():
    E = pathlib.Path(sys.argv[1])
    W = pathlib.Path(sys.argv[2])
    out_path = pathlib.Path(sys.argv[3])
    targets = "setting report keystrokes frames roster editor lines cgroup display reader nfkd terminal_filter uid_map page_files mappings".split()
    rows = []
    bad = []
    for t in targets:
        chosen = f"fuzz-cmin-{t}"
        logp = E / f"{chosen}.log"
        txt = logp.read_text(errors="replace") if logp.exists() else ""
        ok_orig = "MERGE-OUTER: successful in" in txt and "Failed to minimize" not in txt
        if not ok_orig and (E / f"fuzz-cmin2-{t}.command.json").exists():
            chosen = f"fuzz-cmin2-{t}"
            logp = E / f"{chosen}.log"
            txt = logp.read_text(errors="replace") if logp.exists() else ""
        recp = E / f"{chosen}.command.json"
        dur = code = None
        mdir = W / ("cmin-in2" if chosen.startswith("fuzz-cmin2-") else "cmin-in") / t
        mcount = sum(1 for p in mdir.rglob("*") if p.is_file()) if mdir.exists() else 0
        ok = False
        if recp.exists() and logp.exists():
            r = json.loads(recp.read_text())
            dur = r["durationSeconds"]
            code = r["exitCode"]
            ok = (code == 0 and dur <= 30.5 and "MERGE-OUTER: successful in" in txt
                  and "Failed to minimize" not in txt and "MERGE-OUTER: failed" not in txt
                  and "ERROR: AddressSanitizer" not in txt and "Test unit written to" not in txt
                  and mcount > 0)
        grown = sum(1 for p in (W / "corpus" / t).rglob("*") if p.is_file())
        rows.append({"target": t, "receipt": chosen, "exitCode": code, "wallSeconds": dur, "minimizedFiles": mcount, "grownCorpusFiles": grown, "clean": ok})
        if not ok:
            bad.append(t)
    out = {"allClean": not bad and len(rows) == 15, "badTargets": bad, "perTarget": rows}
    out_path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))
    return 0 if out["allClean"] else 1


if __name__ == "__main__":
    sys.exit(main())
