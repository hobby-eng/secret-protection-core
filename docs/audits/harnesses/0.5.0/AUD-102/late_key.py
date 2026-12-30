#!/usr/bin/env python3
"""A Ctrl+Z that counts as Ctrl+C and whose handler runs late, for AUD-102-FUN007: the check of
`isolation` that sends one 200 ms late, against a copy of the library that waits 50 ms for it, as
before, and against the library as it is. Exit 0 where that check alone fails on the copy, for the
lost key, and is a plain `ok` on the library, with no other failed. With `--examples` it tries only
how it reads results, on made-up ones. Needs Linux or macOS, Python 3, git and the toolchain. WORK: a
new folder. CRATE: a copy of the library to check instead."""
import os, pathlib, re, shutil, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
CHECK = "one Ctrl+Z during a command stops the job once at most"
NOW, BEFORE = "const KEY_STEPS: u32 = 100;", "const KEY_STEPS: u32 = 5;"


def root():
    if crate := os.environ.get("CRATE"):
        return pathlib.Path(crate).resolve()
    top = subprocess.run(["git", "-C", HERE, "rev-parse", "--show-toplevel"], check=True,
                         capture_output=True, text=True).stdout.strip()
    return pathlib.Path(top)


def copied(crate, to):
    for part in ("src", "tests", "benches", "examples", "wasm", "fuzz"):
        if (crate / part).is_dir():
            shutil.copytree(crate / part, to / part, ignore=shutil.ignore_patterns("target"))
    for one in crate.iterdir():
        if one.is_file():
            shutil.copy2(one, to / one.name)
    signals = to / "src/os/unix/signals.rs"
    text = signals.read_text()
    assert text.count(NOW) == 1, "the library waits otherwise by now"
    signals.write_text(text.replace(NOW, BEFORE))
    return to


def results(text):
    return dict(re.findall(r"^test (.+?) \.\.\. (.*)$", text, re.M))


def loses_the_key(code, text):
    """The check alone failed, in the part with the late handler, and because no Ctrl+C was told."""
    failed = [name for name, result in results(text).items() if result == "FAILED"]
    # What that part says of it: others of the same check compare the same answers.
    late = r"the key seen late, \d+: CommandEnd.*\n\s*left: None\n\s*right: Some\(Interrupt\)"
    return code != 0 and failed == [CHECK] and re.search(late, text) is not None


def keeps_the_key(code, text):
    """The check ran whole, and nothing failed."""
    told = results(text)
    return code == 0 and told.get(CHECK) == "ok" and "FAILED" not in told.values()


def examples():
    other = "another check"
    answers = "CommandEnd { code: 7 }\n  left: None\n right: Some(Interrupt)\n"
    results = f"test {CHECK} ... FAILED\ntest {other} ... ok\n"
    lost = f"failed: the key seen late, 0: {answers}{results}"
    kept = f"test {CHECK} ... ok\ntest {other} ... ignored, a reason\n"
    assert loses_the_key(101, lost) and keeps_the_key(0, kept)
    for code, text in [
        (101, f"test {CHECK} ... ok\ntest {other} ... FAILED\n"),
        (101, f"{lost}test a third check ... FAILED\n"),
        (101, f"no command\ntest {CHECK} ... FAILED\n"),
        # A key whose handler ran at once was lost, or the late one in another way.
        (101, f"failed: AsInterrupt, 0: {answers}{results}"),
        (101, f"failed: the key seen late, 0: {answers.replace('None', 'Some(Quit)')}{results}"),
        (0, lost), (101, f"test {CHECK} ... ignored, a reason\n"), (101, ""),
    ]:
        assert not loses_the_key(code, text), text
    for code, text in [
        (0, f"test {CHECK} ... ignored, a reason\n"),
        (0, f"test {CHECK} ... ok, but not checked here: a part\n"),
        (101, f"test {CHECK} ... ok\ntest {other} ... FAILED\n"), (101, kept), (0, ""),
    ]:
        assert not keeps_the_key(code, text), text


def ran(name, crate, target):
    # A target folder of its own: cargo takes two copies of one crate for the same.
    ran = subprocess.run(["cargo", "test", "--locked", "--test", "isolation"], cwd=crate, text=True,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env=os.environ | {"CARGO_TARGET_DIR": str(WORK / target)})
    (WORK / f"{target}.log").write_text(ran.stdout)
    told = [line for line in ran.stdout.splitlines()
            if line.startswith(f"test {CHECK} ...") or line.endswith("... FAILED")
            or line.lstrip().startswith(("left:", "right:")) or "CommandEnd" in line]
    print(f"{name}: exit {ran.returncode}", *told, sep="\n  ", flush=True)
    return ran.returncode, ran.stdout


examples()
if sys.argv[1:] == ["--examples"]:
    sys.exit()
WORK = pathlib.Path(os.environ["WORK"]).resolve()
crate = root()
before = ran("waiting 50 ms", copied(crate, WORK / "waits-50-ms"), "before")
now = ran("as it is", crate, "now")
sys.exit(0 if loses_the_key(*before) and keeps_the_key(*now) else 1)
