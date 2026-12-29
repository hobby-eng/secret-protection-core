#!/usr/bin/env python3
"""A Ctrl+Z that counts as Ctrl+C and whose handler runs late, for AUD-102-FUN007: the check of
`isolation` that sends one 200 ms late, against a copy of the library that waits 50 ms for it, as
before, and against the library as it is. Exit 0 where the check fails on the copy and passes on the
library. Needs Linux or macOS, Python 3, git and the toolchain. WORK: a new folder. CRATE: a copy of
the library to check instead."""
import os, pathlib, shutil, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
WORK = pathlib.Path(os.environ["WORK"]).resolve()
CHECK = "test one Ctrl+Z during a command stops the job once at most ... "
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


def passes(name, crate, target):
    # A target folder of its own: cargo takes two copies of one crate for the same.
    ran = subprocess.run(["cargo", "test", "--locked", "--test", "isolation"], cwd=crate, text=True,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env=os.environ | {"CARGO_TARGET_DIR": str(WORK / target)})
    told = [line for line in ran.stdout.splitlines()
            if CHECK in line or line.lstrip().startswith(("left:", "right:")) or "CommandEnd" in line]
    print(f"{name}: exit {ran.returncode}", *told, sep="\n  ", flush=True)
    assert any(CHECK in line for line in told), ran.stdout
    return ran.returncode == 0


crate = root()
late = copied(crate, WORK / "waits-50-ms")
before, now = passes("waiting 50 ms", late, "before"), passes("as it is", crate, "now")
sys.exit(0 if now and not before else 1)
