"""AUD-075: what each CI job really ran, from its log.

Usage: ci-counts.py EVIDENCE_FOLDER, which holds ci-jobs.tsv and ci-job-<id>.log (ci-logs.sh).
Prints for each job the runner image, the `test result` lines of the programs with libtest, the
checks of the programs with a main of their own, and each line that says something failed, was
ignored or was not checked. Exits 1 when a job failed, ran no test although it should, or shows a
failed check.
"""
import collections
import pathlib
import re
import sys

folder = pathlib.Path(sys.argv[1])
bad = 0
for row in (folder / "ci-jobs.tsv").read_text().splitlines():
    number, name, conclusion, *_ = row.split("\t")
    text = (folder / f"ci-job-{number}.log").read_text(errors="replace")
    lines = [re.sub(r"\x1b\[[0-9;]*m", "", line[29:]).rstrip() for line in text.splitlines()]
    image = next((l.split(": ", 1)[1] for l in lines if l.startswith("Image: ")), "?")
    # The first `Version:` line is the provisioner's: the image's stands after its name.
    after = lines[next((n for n, l in enumerate(lines) if l.startswith("Image: ")), 0):]
    version = next((l.split(": ", 1)[1] for l in after if l.startswith("Version: ")), "?")
    results = [l for l in lines if l.startswith("test result: ")]
    passed = sum(int(m[1]) for l in results if (m := re.search(r"(\d+) passed", l)))
    failed = sum(int(m[1]) for l in results if (m := re.search(r"(\d+) failed", l)))
    ignored = sum(int(m[1]) for l in results if (m := re.search(r"(\d+) ignored", l)))
    ok = [l for l in lines if re.match(r"test .* \.\.\. ok$", l)]
    wrong = [l for l in lines if re.match(r"test .* \.\.\. FAILED", l)]
    left = collections.Counter(
        l for l in lines
        if re.search(r"\.\.\. ignored|not checked here|^\s*skipped|left out", l) and "##[" not in l
    )
    print(f"== {name} [{number}] {conclusion}; {image} {version}")
    print(f"   libtest: {len(results)} programs, {passed} passed, {failed} failed, {ignored} ignored;"
          f" lines ending in ok: {len(ok)}, distinct {len(set(ok))}; FAILED: {len(wrong)}")
    for line, times in sorted(left.items()):
        print(f"   {times}x {line[:260]}")
    expects_tests = name != "wasm"
    if conclusion != "success" or failed or wrong or (expects_tests and not ok):
        bad += 1
print("jobs with a problem:", bad)
sys.exit(bad > 0)
