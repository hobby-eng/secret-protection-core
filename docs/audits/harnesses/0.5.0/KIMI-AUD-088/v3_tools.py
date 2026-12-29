"""Small standard-library helpers used by v3-extras.sh (verify positive controls, summarize logs).

Usage:
  python3 v3_tools.py choose-cpu OUT_FILE
  python3 v3_tools.py check-lock-versions SCRATCH_LOCK EXPECTED_JSON
  python3 v3_tools.py timing-verify CONTROL_LOG CASE_LOG... SUMMARY_JSON
  python3 v3_tools.py memcheck-verify CONTROL_RECORD EQ_RECORD EQUAL_RECORD SUMMARY_JSON
  python3 v3_tools.py summarize-panics PANICS_MD OUT_JSON
  python3 v3_tools.py summarize-panic-abort LOG OUT_JSON
  python3 v3_tools.py summarize-alloc LOG OUT_JSON
  python3 v3_tools.py summarize-machine-code MD_FILE OUT_JSON
"""
import json
import pathlib
import re
import sys
import time
import tomllib


def cpu_times():
    out = {}
    for line in pathlib.Path("/proc/stat").read_text().splitlines():
        if line.startswith("cpu") and not line.startswith("cpu "):
            parts = line.split()
            name = parts[0]
            nums = [int(x) for x in parts[1:8]]
            idle = nums[3] + nums[4]
            total = sum(nums)
            out[name] = (total, idle)
    return out


def choose_cpu(out_path):
    t1 = cpu_times()
    time.sleep(0.5)
    t2 = cpu_times()
    best = None
    for name, (tot2, idle2) in t2.items():
        tot1, idle1 = t1[name]
        dtot = max(1, tot2 - tot1)
        busy = 1.0 - (idle2 - idle1) / dtot
        score = (busy, int(name[3:]) == 0)
        if best is None or score < best[0]:
            best = (score, name)
    cpu_name = best[1]
    cpu = cpu_name[3:] if cpu_name.startswith("cpu") and cpu_name[3:].isdigit() else cpu_name
    load = pathlib.Path("/proc/loadavg").read_text().strip()
    pathlib.Path(out_path).write_text(cpu + "\n")
    print(f"chosen CPU {cpu} ({cpu_name}; numeric taskset CPU id) sampled over 0.5 s; loadavg {load}")


def check_lock_versions(scratch_lock, expected_json):
    lock = tomllib.loads(pathlib.Path(scratch_lock).read_text())
    want = json.loads(pathlib.Path(expected_json).read_text())
    got = {p["name"]: p["version"] for p in lock["package"] if p["name"] in want}
    print("expected:", want, "got:", got)
    sys.exit(0 if got == want else 1)


def timing_verify(control_log, case_logs, summary_path):
    ctl_text = pathlib.Path(control_log).read_text(errors="replace")
    m = re.findall(r"max_abs_t=([0-9.]+).*expected_above_4_5=(true|false)", ctl_text)
    if not m:
        print("timing control produced no t result")
        sys.exit(1)
    ctl_t, ctl_above = float(m[-1][0]), m[-1][1] == "true"
    cases = []
    for p in case_logs:
        txt = pathlib.Path(p).read_text(errors="replace")
        for mm in re.finditer(r"timing (len=\d+ kind=\d+) samples_batches=(\d+) batch_calls=(\d+) fixed_batches=(\d+) random_batches=(\d+) max_abs_t=([0-9.]+)", txt):
            cases.append({
                "log": p,
                "case": mm.group(1),
                "samplesBatches": int(mm.group(2)),
                "batchCalls": int(mm.group(3)),
                "fixedBatches": int(mm.group(4)),
                "randomBatches": int(mm.group(5)),
                "maxAbsT": float(mm.group(6)),
            })
    summary = {
        "control": {"maxAbsT": ctl_t, "expectedAbove4_5": ctl_above, "ok": ctl_above and ctl_t > 4.5},
        "cases": cases,
        "anyCaseAbove4_5": any(c["maxAbsT"] > 4.5 for c in cases),
        "allCasesAtLeast1e6Samples": all(c["samplesBatches"] >= 1_000_000 for c in cases) and bool(cases),
    }
    pathlib.Path(summary_path).write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    ok = summary["control"]["ok"] and summary["allCasesAtLeast1e6Samples"]
    sys.exit(0 if ok else 1)


def memcheck_verify(control_rec_p, eq_rec_p, equal_rec_p, summary_path):
    def load(rp):
        rec = json.loads(pathlib.Path(rp).read_text())
        lp = pathlib.Path(rec["log"])
        if not lp.is_absolute():
            cand = pathlib.Path.cwd() / lp
            lp = cand if cand.exists() else pathlib.Path(rp).parent / lp.name
        return rec, lp.read_text(errors="replace")

    ctl_r, ctl = load(control_rec_p)
    eq_r, eq = load(eq_rec_p)
    eqb_r, eqb = load(equal_rec_p)

    def summary_line(text):
        m = re.findall(r"ERROR SUMMARY:\s*(\d+) errors", text)
        return int(m[-1]) if m else None

    ctl_cond = len(re.findall(r"Conditional jump or move depends on uninitialised value", ctl))
    eq_cond = len(re.findall(r"Conditional jump or move depends on uninitialised value", eq))
    eqb_cond = len(re.findall(r"Conditional jump or move depends on uninitialised value", eqb))
    # Extract frames naming first-party functions for triage of each case
    def frames(text):
        lines = text.splitlines()
        out = []
        for i, l in enumerate(lines):
            if "depends on uninitialised value" in l:
                block = "\n".join(lines[i : i + 12])
                out.append(block[:1200])
            if len(out) >= 6:
                break
        return out

    summary = {
        "control": {"exitCode": ctl_r["exitCode"], "memcheckErrors": summary_line(ctl), "conditionalJumps": ctl_cond, "sampleFrames": frames(ctl)},
        "eqOperator": {"exitCode": eq_r["exitCode"], "memcheckErrors": summary_line(eq), "conditionalJumps": eq_cond, "sampleFrames": frames(eq)},
        "equalBytes": {"exitCode": eqb_r["exitCode"], "memcheckErrors": summary_line(eqb), "conditionalJumps": eqb_cond, "sampleFrames": frames(eqb)},
    }
    # Positive control MUST exit 99 and report secret-dependent jumps; equal_bytes MUST exit 0 and report 0 errors.
    summary["positiveControlReports"] = ctl_r["exitCode"] == 99 and ctl_cond > 0
    summary["equalBytesCleanUnderMarks"] = eqb_r["exitCode"] == 0 and summary_line(eqb) == 0 and eqb_cond == 0
    summary["equalBytesSecretDependentReportsNotDefectIfZero"] = summary["equalBytesCleanUnderMarks"]
    pathlib.Path(summary_path).write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    ok = summary["positiveControlReports"] and summary["equalBytesCleanUnderMarks"]
    sys.exit(0 if ok else 1)


def summarize_panics(md_path, out_json):
    text = pathlib.Path(md_path).read_text(errors="replace")
    header = re.findall(r"(\d+) functions of .* read; (\d+) can panic or end", text)
    rows = [l for l in text.splitlines() if l.startswith("| `")]
    out = {"header": header[-1] if header else None, "tableRows": len(rows), "functions": []}
    for r in rows:
        cells = [c.strip() for c in r.strip("|").split("|")]
        out["functions"].append({"function": cells[0], "calls": cells[1], "traps": cells[2]})
    pathlib.Path(out_json).write_text(json.dumps(out, indent=2) + "\n")
    print("panics report:", out["header"], "rows:", len(rows))


def summarize_panic_abort(log_path, out_json):
    text = pathlib.Path(log_path).read_text(errors="replace")
    failed = re.findall(r"^test (\S+) \.\.\. FAILED", text, re.M)
    results = re.findall(r"test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored", text)
    sigabrt = len(re.findall(r"signal: 6, SIGABRT", text))
    out = {"failedTests": failed, "testResults": results, "sigabrtMentions": sigabrt}
    pathlib.Path(out_json).write_text(json.dumps(out, indent=2) + "\n")
    print("panic-abort summary:", json.dumps(out)[:1000])


def summarize_alloc(log_path, out_json):
    text = pathlib.Path(log_path).read_text(errors="replace")
    ops = re.findall(r"^(.+): (\d+) allocations$", text, re.M)
    disallowed = re.findall(r"^  allocation (\d+) fails: (.+?)  <- not allowed$", text, re.M)
    returned_n = len(re.findall(r"^  allocation \d+ fails: Returned$", text, re.M))
    aborted_n = len(re.findall(r"^  allocation \d+ fails: Aborted$", text, re.M))
    panicked_n = len(re.findall(r"^  allocation \d+ fails: Panicked$", text, re.M))
    out = {
        "operationsAndAllocationCounts": [{"operation": o[0], "allocations": int(o[1])} for o in ops],
        "disallowedEndings": disallowed,
        "endingsCount": {"Returned": returned_n, "Aborted": aborted_n, "Panicked": panicked_n},
    }
    pathlib.Path(out_json).write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2))


def summarize_machine_code(md_path, out_json):
    text = pathlib.Path(md_path).read_text(errors="replace")
    m = re.search(r"(\d+) functions read", text)
    not_emitted = re.findall(r"\| `([^`]+)` \| not emitted \|", text)
    rows = [l for l in text.splitlines() if l.startswith("| `") and "| not emitted |" not in l]
    out = {"summaryCount": m.group(1) if m else None, "emittedRows": len(rows), "notEmittedPaths": not_emitted, "table": [r[:300] for r in rows]}
    pathlib.Path(out_json).write_text(json.dumps(out, indent=2) + "\n")
    print("machine-code summary:", m.group(0) if m else None, "emitted rows:", len(rows), "not emitted:", not_emitted)


def main():
    cmd = sys.argv[1]
    if cmd == "choose-cpu":
        choose_cpu(sys.argv[2])
    elif cmd == "check-lock-versions":
        check_lock_versions(sys.argv[2], sys.argv[3])
    elif cmd == "timing-verify":
        timing_verify(sys.argv[2], sys.argv[3:-1], sys.argv[-1])
    elif cmd == "memcheck-verify":
        memcheck_verify(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
    elif cmd == "summarize-panics":
        summarize_panics(sys.argv[2], sys.argv[3])
    elif cmd == "summarize-panic-abort":
        summarize_panic_abort(sys.argv[2], sys.argv[3])
    elif cmd == "summarize-alloc":
        summarize_alloc(sys.argv[2], sys.argv[3])
    elif cmd == "summarize-machine-code":
        summarize_machine_code(sys.argv[2], sys.argv[3])
    else:
        raise SystemExit(f"unknown helper {cmd}")


if __name__ == "__main__":
    main()
