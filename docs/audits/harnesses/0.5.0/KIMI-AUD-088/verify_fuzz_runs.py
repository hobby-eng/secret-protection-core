#!/usr/bin/env python3
"""Verify the 15 ordinary fuzz run receipts, logs, lockfiles and snapshot integrity.

Usage: verify_fuzz_runs.py EVIDENCE_DIR SNAPSHOT WORK_BASE REPO_ROOT COMMIT OUT_JSON
Exits 0 only when all 15 manifest [[bin]] targets have clean exit-0 receipts <= 30.5 s wall,
non-zero executed units, no sanitizer/crash text in logs, .clean markers 'yes', unchanged lockfile
git blobs vs COMMIT, integrity-post-fuzz ok and zero crash artifact files. Writes OUT_JSON summary.
"""
import json
import pathlib
import re
import subprocess
import sys


def main():
    E = pathlib.Path(sys.argv[1])
    S = pathlib.Path(sys.argv[2])
    W = pathlib.Path(sys.argv[3])
    REPO = pathlib.Path(sys.argv[4])
    commit = sys.argv[5]
    out_path = pathlib.Path(sys.argv[6])

    manifest = (S / "fuzz/Cargo.toml").read_text()
    names = re.findall(r'^\[\[bin\]\]\nname = "([^"]+)"', manifest, re.M)
    assert len(names) == 15, names
    rows = []
    errors = []
    for t in names:
        r = json.loads((E / f"fuzz-{t}.command.json").read_text())
        txt = (E / f"fuzz-{t}.log").read_text(errors="replace")
        runs_m = re.findall(r"stat::number_of_executed_units:\s*(\d+)", txt) or re.findall(r"Done (\d+) runs", txt)
        runs = int(runs_m[-1]) if runs_m else 0
        lfs_m = re.findall(r"Done \d+ runs in (\d+) second", txt)
        lfs_s = int(lfs_m[-1]) if lfs_m else None
        cov_m = re.findall(r"#\d+\s+DONE\s+cov:\s*(\d+)", txt) or re.findall(r"cov:\s*(\d+)\s+ft:", txt)
        ft_m = re.findall(r"cov:\s*\d+\s+ft:\s*(\d+)", txt)
        after = sum(1 for p in (W / "corpus" / t).rglob("*") if p.is_file())
        orig_dir = S / "fuzz/corpus" / t
        before = sum(1 for p in orig_dir.rglob("*") if p.is_file()) if orig_dir.is_dir() else 0
        clean_marker = (E / f"fuzz-{t}.clean").read_text().strip()
        asan = bool(re.search(r"ERROR: AddressSanitizer|SUMMARY: AddressSanitizer|Test unit written to|libFuzzer: deadly signal", txt))
        ok = (r["exitCode"] == 0 and r["durationSeconds"] <= 30.5 and runs > 0 and not asan and clean_marker == "yes")
        if not ok:
            errors.append(t)
        rows.append({"target": t, "exitCode": r["exitCode"], "wallSeconds": r["durationSeconds"], "libfuzzerReportedSeconds": lfs_s, "runs": runs, "cov": int(cov_m[-1]) if cov_m else None, "ft": int(ft_m[-1]) if ft_m else None, "corpusBefore": before, "corpusAfter": after, "asanOrCrashInLog": asan, "cleanMarker": clean_marker, "receipt": f"fuzz-{t}", "logSha256": r["logSha256"], "clean": ok})

    lock_checks = {}
    for rel in ("Cargo.lock", "fuzz/Cargo.lock", "wasm/Cargo.lock"):
        blob_expected = subprocess.run(["git", "-C", str(REPO), "rev-parse", f"{commit}:{rel}"], capture_output=True, text=True, check=True).stdout.strip()
        hash_now = subprocess.run(["git", "-C", str(S), "hash-object", rel], capture_output=True, text=True, check=True).stdout.strip()
        lock_checks[rel] = {"gitBlobAtCommit": blob_expected, "gitBlobNow": hash_now, "unchanged": blob_expected == hash_now}
        if blob_expected != hash_now:
            errors.append(f"lockfile changed: {rel}")
    integrity = json.loads((E / "integrity-post-fuzz.json").read_text())
    artifacts = [p.name for p in (E / "fuzz-artifacts").rglob("*") if p.is_file()]
    if not integrity.get("ok"):
        errors.append("integrity-post-fuzz not ok")
    if artifacts:
        errors.append(f"unexpected fuzz crash artifacts: {artifacts}")

    out = {
        "allClean": not errors and len(rows) == 15,
        "errors": errors,
        "totalRuns": sum(r["runs"] for r in rows),
        "wallMinSeconds": min(r["wallSeconds"] for r in rows),
        "wallMaxSeconds": max(r["wallSeconds"] for r in rows),
        "allUnder30Seconds": all(r["wallSeconds"] < 30.0 for r in rows),
        "lockfileGitBlobChecks": lock_checks,
        "integrityPostFuzz": integrity,
        "crashArtifactFiles": artifacts,
        "perTarget": rows,
    }
    out_path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps({k: v for k, v in out.items() if k != "perTarget"}, indent=2))
    return 0 if out["allClean"] else 1


if __name__ == "__main__":
    sys.exit(main())
