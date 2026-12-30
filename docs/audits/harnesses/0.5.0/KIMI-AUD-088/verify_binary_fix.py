#!/usr/bin/env python3
"""Verify recovered binary-path test runs (fix-*) from the first tests.sh BINS stdin parser bug.

Usage: verify_binary_fix.py EVIDENCE_DIR OUT_JSON
Non-gated, non-verifier checks require exitCode 0, zero FAILED lines, zero libtest failed counts
and at least one executed passing test line/summary count (never a vacuous pass on empty output).
Role runs (fix-gated-*) execute a fork-gate helper role that prints nothing on full success:
exitCode 0 with zero FAILED lines and no 'not checked here' line is a full role pass; a
'not checked here' line is recorded as a partial role pass and allowed only when the limit has
at least one full role pass and the stock parent test in test-debug.log passed with no partial mark.
Verifier receipts (-verify) must exit 0 and print an explicit successful check marker.
Writes OUT_JSON with per-receipt counts and exits 0 only when all checks pass.
"""
import json
import os
import pathlib
import re
import sys


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "--named-lock-check":
        E2 = pathlib.Path(sys.argv[2])
        r = json.loads((E2 / "fix-named-lock.command.json").read_text())
        txt = (E2 / "fix-named-lock.log").read_text(errors="replace")
        has_reason = "not checked here: a lock of all memory that took" in txt
        has_fail = "FAILED" in txt
        ok = r["exitCode"] == 0 and has_reason and not has_fail
        print(f"named lock check: exit={r['exitCode']} has_reason={has_reason} has_fail={has_fail} ok={ok}")
        return 0 if ok else 1

    E = pathlib.Path(sys.argv[1])
    out_path = pathlib.Path(sys.argv[2])

    nlv = "fix-named-lock-verify-2" if (E / "fix-named-lock-verify-2.command.json").exists() else "fix-named-lock-verify"
    expected = ["fix-named-user", "fix-named-user-verify", "fix-named-lock", nlv]
    for lim in (0, 4096, 8192, 12288, 16384, 32768, 65536):
        expected += [f"fix-memory-limit-{lim}", f"fix-kept-limit-{lim}", f"fix-kept-child-limit-{lim}"]
    for lim in (8192, 12288):
        for ph in ("quiet", "shared", "again"):
            expected.append(f"fix-gated-{lim}-{ph}")
    expected += [f"fix-non-utf8-{s}" for s in ("lb", "sm", "wk", "is")]

    parent_proof = [
        l for l in (E / "test-debug.log").read_text(errors="replace").splitlines()
        if l.startswith("test a secret made under a lock that a fork handler")
    ]
    parent_clean = any("... ok" in l and "not checked here" not in l for l in parent_proof)

    rows = []
    bad = []
    full_by_limit = {8192: 0, 12288: 0}
    for name in expected:
        rp = E / f"{name}.command.json"
        lp = E / f"{name}.log"
        if not rp.exists() or not lp.exists():
            bad.append(f"{name}: missing receipt or log")
            rows.append({"receipt": name, "present": False, "ok": False})
            continue
        r = json.loads(rp.read_text())
        raw = lp.read_bytes()
        txt = raw.decode("utf-8", errors="replace")
        failed_lines = len(re.findall(r"^test .* \.\.\. FAILED$", txt, re.M))
        bad_lib_fail = sum(int(x) for x in re.findall(r"test result: \w+\. \d+ passed; (\d+) failed", txt))
        ok_lines = len(re.findall(r"^test .+ \.\.\. ok", txt, re.M))
        passed_sum = sum(int(x) for x in re.findall(r"test result: ok\. (\d+) passed", txt))
        not_checked_lines = [l for l in txt.splitlines() if l.startswith("not checked here:")]
        counts = ok_lines + passed_sum
        role_full = False

        if name.endswith("-verify"):
            marker_ok = ("content check ok: True" in txt) or ("named lock check:" in txt and "ok=True" in txt)
            ok = r["exitCode"] == 0 and failed_lines == 0 and len(raw) > 20 and marker_ok
        elif name.startswith("fix-gated-"):
            base_ok = r["exitCode"] == 0 and failed_lines == 0
            role_full = base_ok and len(not_checked_lines) == 0
            ok = role_full or (base_ok and parent_clean)
            m_lim = re.match(r"fix-gated-(\d+)-", name)
            if role_full and m_lim:
                full_by_limit[int(m_lim.group(1))] += 1
        else:
            ok = r["exitCode"] == 0 and failed_lines == 0 and bad_lib_fail == 0 and counts > 0
            if name == "fix-named-user":
                ok = ok and (len(not_checked_lines) == 0)

        if not ok:
            bad.append(f"{name}: exit={r['exitCode']} failedLines={failed_lines} libFailed={bad_lib_fail} okCount={counts} notChecked={len(not_checked_lines)}")
        rows.append({
            "receipt": name, "present": True, "exitCode": r["exitCode"], "durationSeconds": r["durationSeconds"],
            "failedLines": failed_lines, "libFailed": bad_lib_fail, "okLinesOrPassedSum": counts,
            "notCheckedLines": not_checked_lines, "roleFullPass": role_full, "logBytes": len(raw),
            "logSha256": r["logSha256"], "ok": ok,
        })

    limits_have_full = all(full_by_limit[l] >= 1 for l in (8192, 12288))
    all_clean = (not bad) and limits_have_full and parent_clean
    if not limits_have_full:
        bad.append(f"limits missing a full role pass: {full_by_limit}")
    if not parent_clean:
        bad.append("stock parent fork-handler test in test-debug.log was not a clean ok")

    out = {
        "expectedCount": len(expected), "allClean": all_clean, "bad": bad,
        "fullRolePassCountByLimit": full_by_limit,
        "parentForkGateTestLines": parent_proof, "parentForkGateClean": parent_clean,
        "rows": rows,
    }
    tmp = out_path.with_name(out_path.name + ".tmp")
    tmp.write_text(json.dumps(out, indent=2) + "\n")
    os.replace(tmp, out_path)
    print(f"binary fix verification: expected={len(expected)} allClean={out['allClean']} bad={len(bad)} partialRoles={sum(1 for r in rows if r.get('notCheckedLines'))}")
    for b in bad[:20]:
        print("  BAD:", b)
    return 0 if out["allClean"] else 1


if __name__ == "__main__":
    sys.exit(main())
