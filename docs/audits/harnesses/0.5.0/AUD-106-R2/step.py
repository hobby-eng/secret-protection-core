"""step.py WORKFLOW [before]: what the step "Save on FAT32 and exFAT volumes (macOS)" of ci.yml makes of a failure.
WORKFLOW is .github/workflows/ci.yml. No Mac is needed: the step's own script, taken from the file, runs as the
runner runs it (`bash -e`), with stand-ins for `hdiutil`, `cargo`, `sleep` and `sync` that note each call and fail as a
case says. So this tells what the script does with an answer, and nothing of what macOS answers. Needs PyYAML.

Each case names which calls fail and says whether the step must pass. A call that fails now and then must not end the
step, one that keeps failing must, and so must a failed test at once. Exit 1 where one does not hold. With `before`,
for the file as it was in e459ab9, the busy calls that ended the step there are expected to end it."""
import collections, os, subprocess, sys, tempfile

import yaml

STAND_IN = r'''#!/usr/bin/env python3
import os, sys
name, at = os.path.basename(sys.argv[0]), os.environ["CASE"]
verb = name if name != "hdiutil" else sys.argv[1]
with open(at + "/calls", "a") as calls:
    calls.write(verb + "\n")
number = open(at + "/calls").read().split("\n").count(verb)
fails = eval(os.environ["FAILS"]).get(verb, [])
image = os.environ["RUNNER_TEMP"] + "/open.dmg"
if name == "hdiutil" and verb == "create":
    assert sys.argv[-1] == image, sys.argv
    if os.path.exists(image) and "-ov" not in sys.argv:
        sys.exit("hdiutil: create failed - File exists")
    open(image, "w").write("half")  # also where it then fails: the worst case for the next try
if fails == "all" or number in fails:
    if name == "hdiutil":
        print(f"hdiutil: {verb} failed - Resource busy", file=sys.stderr)
    sys.exit(1)
if verb == "attach":
    assert os.path.exists(image)
    open(at + "/attached", "w").write(f"/dev/disk{number}")
    print(f"/dev/disk{number}\tFDisk_partition_scheme\n/dev/disk{number}s1\tDOS_FAT_32\t{sys.argv[3]}")
if verb == "detach" and sys.argv[-1] != open(at + "/attached").read():
    sys.exit("hdiutil: detach failed - No such file or directory")
if verb == "cargo":  # the tests: the volume is taken away and brought back by the programs that the step names
    for program in ("GOES", "RETURNS"):
        if os.spawnv(os.P_WAIT, os.environ["SECRET_PROTECTION_CORE_DRIVE_" + program], [program]):
            sys.exit(101)
'''
CASES = [  # what fails (the numbers of the calls, or all), whether the step must pass, and whether it did before
    ("nothing", {}, True, True),
    ("`create` busy at the first image", {"create": [1]}, True, False),
    ("`create` busy twice at the second image", {"create": [2, 3]}, True, False),
    ("`create` busy nine times", {"create": range(1, 10)}, True, False),
    ("`create` always", {"create": "all"}, False, False),
    ("`attach` busy as the step begins", {"attach": [1, 2]}, True, False),
    ("`attach` busy as the volume returns in a test", {"attach": [2]}, True, False),
    ("`attach` always", {"attach": "all"}, False, False),
    ("`attach` for good as the volume returns in a test", {"attach": range(2, 99)}, False, False),
    ("`detach` busy three times in a test", {"detach": [1, 2, 3]}, True, True),
    ("`detach` for good in a test", {"detach": "all"}, False, False),
    ("`detach` for good after the tests", {"detach": range(2, 99)}, False, False),
    ("the tests on the first volume", {"cargo": [1]}, False, False),
    ("the tests on the second volume", {"cargo": [2]}, False, False),
]
steps = [step for job in yaml.safe_load(open(sys.argv[1]))["jobs"].values() for step in job.get("steps", [])
         if step.get("name") == "Save on FAT32 and exFAT volumes (macOS)"]
assert len(steps) == 1 and "continue-on-error" not in steps[0]
wrong, before = 0, sys.argv[2:] == ["before"]
for name, fails, now, then in CASES:
    with tempfile.TemporaryDirectory() as at:
        os.mkdir(at + "/bin")
        os.mkdir(at + "/temp")
        for program in ("hdiutil", "cargo", "sleep", "sync"):
            open(f"{at}/bin/{program}", "w").write(STAND_IN)
            os.chmod(f"{at}/bin/{program}", 0o755)
        open(at + "/step", "w").write(steps[0]["run"])
        done = subprocess.run(["bash", "-e", at + "/step"], capture_output=True, text=True, cwd=at, timeout=120, env={
            "PATH": f"{at}/bin:{os.environ['PATH']}", "RUNNER_TEMP": at + "/temp", "CASE": at,
            "FAILS": repr({verb: which if which == "all" else list(which) for verb, which in fails.items()})})
        calls = collections.Counter(open(at + "/calls").read().split())
    passed, must = done.returncode == 0, then if before else now
    assert "Traceback" not in done.stderr, done.stderr
    wrong += passed != must
    told = done.stderr.count("Resource busy")
    print(f"{'as it must' if passed == must else 'NOT SO    '} {name}{' fails' if fails else ' fails at all'}: the step {'passes' if passed else 'fails'}; "
          + ", ".join(f"{verb} {calls[verb]}" for verb in ("create", "attach", "detach", "cargo", "sleep"))
          + f"; {told} failures in its log")
print(f"{len(CASES)} cases, {wrong} otherwise")
sys.exit(bool(wrong))
