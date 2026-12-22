"""AUD-071: per CI job, what each test program ran in the job's first run of the suite: libtest's
`test result:` totals, and for the programs with a main of their own (isolation, secret_memory,
worker) their `test … ok / ignored / FAILED` lines, the partly checked ones counted apart.
Reads docs/audits/AUD-071-evidence/ci-job-*.log (gh run view --log)."""
import pathlib, re, subprocess, collections

root = pathlib.Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
evidence = root / "docs/audits/AUD-071-evidence"
own = ("isolation", "secret_memory", "worker")
for log in sorted(evidence.glob("ci-job-*.log")):
    job, program, passes = None, None, 0
    counts = collections.defaultdict(collections.Counter)
    for raw in log.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = raw.split("\t", 2)
        if len(parts) < 3:
            continue
        job = parts[0]
        line = re.sub(r"^\d{4}-\d\d-\d\dT[\d:.]+Z ?", "", parts[2])
        running = re.search(r"Running (?:unittests )?(\S+)", line)
        if running and "Running" in line and ("tests" in line or "unittests" in line or "src" in line):
            if "unittests" in line:
                passes += 1
            path = running.group(1).replace("\\", "/")
            program = "lib" if "unittests" in line else path.split("/")[1].removesuffix(".rs")
            continue
        if "Doc-tests" in line:
            program = "doc"
            continue
        if passes != 1 or program is None:
            continue
        result = re.search(r"test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored", line)
        if result and program not in own:
            counts[program]["passed"] += int(result.group(1))
            counts[program]["failed"] += int(result.group(2))
            counts[program]["ignored"] += int(result.group(3))
            continue
        check = re.match(r"^test (.+?) \.\.\. (ok|ignored|FAILED)(.*)$", line)
        if check and program in own:
            kind = {"ok": "passed", "ignored": "ignored", "FAILED": "failed"}[check.group(2)]
            counts[program][kind + (" partly" if "not checked" in check.group(3) else "")] += 1
    print(f"== {job}")
    for name in ("lib", "api_description", "isolation", "secret_memory", "worker", "doc"):
        if name in counts:
            print(f"   {name}: " + ", ".join(f"{k} {v}" for k, v in sorted(counts[name].items())))
