#!/usr/bin/env python3
"""Runs the bounded proofs of this folder with Kani, then shows that each fails on a planted fault.

    python3 run.py CRATE WORK [ROUND ...]

CRATE is the folder of the crate, which is only read; WORK a new folder for copies of it and the
builds. A ROUND is `clean` (the source as it is: every proof must hold) or `fault` (for each proof
one fault, alone, in the function it is about: the proof must fail, on the claim the fault breaks);
without one both run.
TIME (seconds, 180) bounds each proof. Ends with 1 when any of them comes out otherwise.
"""

import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TIME = int(os.environ.get("TIME", "180"))

# The module a file of proofs is put at the end of.
MODULES = {
    "compare.rs": "src/compare.rs",
    "word.rs": "src/os/word.rs",
    "strict.rs": "src/protect/strict.rs",
    "terminal.rs": "src/os/unix/terminal.rs",
    "input.rs": "src/input.rs",
    "options.rs": "src/protect/options.rs",
    "worker.rs": "src/worker.rs",
}

# What the copy needs beside the proofs. The keys that Android and Apple's systems use are built for
# the unit tests alone on Linux, so Kani's build is let in beside those; and the private function
# that turns a kept word into a key gets a second name, by which a proof can call it.
NEEDED = [
    (
        "src/os/word.rs",
        "    all(test, any(unix, windows))\n))]\nmod keys {",
        "    kani,\n    all(test, any(unix, windows))\n))]\nmod keys {",
    ),
    (
        "src/os/word.rs",
        "    #[cfg(unix)]\n    mod system {",
        "    #[cfg(unix)]\n    pub(super) mod system {",
    ),
    (
        "src/os/word.rs",
        "        const fn known(key: usize) -> libc::pthread_key_t {",
        "        #[cfg(kani)]\n"
        "        pub(in crate::os::word) fn known_as(key: usize) -> libc::pthread_key_t {\n"
        "            known(key)\n"
        "        }\n\n"
        "        const fn known(key: usize) -> libc::pthread_key_t {",
    ),
]

# Each proof, the fault planted for it (file, the text there, the text put in its place) and the
# claim of the proof that this fault breaks.
PROOFS = {
    "equal_bytes_is_equality": (
        "src/compare.rs",
        "    a.ct_eq(b).into()\n",
        "    let _ = a.ct_eq(b);\n"
        "    a.len() == b.len() && a.iter().zip(b).skip(1).all(|(a, b)| a == b)\n",
        "equal exactly when lengths and bytes are",
    ),
    "a_key_comes_back_from_its_word": (
        "src/os/word.rs",
        "key as u32 as libc::pthread_key_t",
        "key as u16 as libc::pthread_key_t",
        "the key comes back",
    ),
    "a_word_comes_back_under_every_key": (
        "src/os/word.rs",
        "key => system::get(key - 1),",
        "key => system::get(key),",
        "the system hears the key it gave",
    ),
    "strict_work_comes_back_from_its_word": (
        "src/protect/strict.rs",
        "usize::from(refused) << 8)",
        "usize::from(refused) << 7)",
        "the work comes back as it was",
    ),
    "one_node_for_six_halves": (
        "src/os/unix/terminal.rs",
        "let [c, d] = wide(node.1.wide());",
        "let [c, d] = wide(node.0.wide());",
        "the same halves for the same node alone",
    ),
    "a_keystroke_comes_back_from_its_bytes": (
        "src/input.rs",
        "                bytes[0] = 3;\n",
        "                bytes[0] = 2;\n",
        "the keystroke comes back",
    ),
    "only_the_bytes_sent_are_taken": (
        "src/input.rs",
        "characters.next().is_none().then_some(Self::Char(character))",
        "Some(Self::Char(character))",
        "bytes that are taken are the ones sent",
    ),
    "options_come_back_from_their_bits": (
        "src/protect/options.rs",
        "const MEMORY_SHIFT: u32 = 16;",
        "const MEMORY_SHIFT: u32 = 7;",
        "the options come back",
    ),
    "unknown_bits_do_not_come_back": (
        "src/protect/options.rs",
        "const MEMORY_SHIFT: u32 = 16;",
        "const MEMORY_SHIFT: u32 = 7;",
        "exactly the known bits come back",
    ),
    "a_report_is_one_text": (
        "src/protect.rs",
        "(bytes.iter().all(|&byte| byte < 16))",
        "(bytes.iter().all(|&byte| byte < 32))",
        "exactly what a worker sends is taken",
    ),
    "a_setting_is_one_text": (
        "src/worker.rs",
        "if digits.len() > 1 && digits.starts_with('0') || !digits",
        "if !digits",
        "exactly what a parent writes is taken",
    ),
    "a_roster_ends_where_its_count_says": (
        "src/worker.rs",
        "        if id <= previous {\n",
        "        if id < previous {\n",
        "exactly a whole roster is taken",
    ),
}


def replaced(crate, name, old, new):
    """Puts `new` in the place of `old`, which must be in the file once."""
    path = crate / name
    text = path.read_text()
    if text.count(old) != 1:
        sys.exit(f"{name}: the text to replace is there {text.count(old)} times: {old!r}")
    path.write_text(text.replace(old, new))


def copy_of(crate, folder):
    """A copy of the crate with the proofs in it."""
    if folder.exists():
        sys.exit(f"{folder} is there already: name a new folder for the work")
    folder.mkdir(parents=True)
    for name in ("Cargo.toml", "Cargo.lock", "README.md", "clippy.toml"):
        shutil.copy(crate / name, folder / name)
    for name in ("src", "tests", "examples"):
        shutil.copytree(crate / name, folder / name)
    # The crate's own documentation takes these pages in.
    shutil.copytree(crate / "docs", folder / "docs", ignore=shutil.ignore_patterns("audits"))
    # The copy is changed below, also where the source is kept read-only.
    for path in [folder, *folder.rglob("*")]:
        path.chmod(path.stat().st_mode | 0o200)
    for change in NEEDED:
        replaced(folder, *change)
    for name, module in MODULES.items():
        with open(folder / module, "a") as end:
            end.write((HERE / "proofs" / name).read_text())
    return folder


def proof(folder, build, name):
    """Runs one proof; returns what Kani printed and how long it took."""
    environment = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "RUSTUP_TOOLCHAIN")}
    environment["CARGO_TARGET_DIR"] = str(build)
    command = ["cargo", "kani", "-Z", "stubbing", "--harness", name]
    start = time.monotonic()
    running = subprocess.Popen(
        command, cwd=folder, env=environment, text=True, start_new_session=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    try:
        text, _ = running.communicate(timeout=TIME)
    except subprocess.TimeoutExpired:
        os.killpg(running.pid, 9)
        text = running.communicate()[0] + f"\nNOT FINISHED within {TIME} s\n"
    return text, time.monotonic() - start


def judged(text, claim):
    """What came out: `holds`, `fails` (on `claim`), or in words what else happened."""
    if "VERIFICATION:- SUCCESSFUL" in text and "1 successfully verified harnesses, 0 failures" in text:
        reached = re.search(r"\*\* (\d+) of (\d+) cover properties satisfied", text)
        if reached and reached[1] != reached[2]:
            return f"holds, but only {reached[1]} of {reached[2]} cases it is about were reached"
        return "holds"
    if "run out of memory" in text:
        return "no verdict: out of memory"
    failed = re.findall(r"^Failed Checks: (.*)$", text, re.M)
    if "VERIFICATION:- FAILED" in text:
        return "fails" if any(claim in check for check in failed) else f"fails elsewhere: {failed[:4]}"
    return "no verdict"


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    crate, work = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    rounds = sys.argv[3:] or ["clean", "fault"]
    only = os.environ.get("ONLY", "").split()
    wrong = 0
    for kind in rounds:
        wanted = {"clean": "holds", "fault": "fails"}[kind]
        folder = copy_of(crate, work / kind)
        for name, (module, old, new, claim) in PROOFS.items():
            if only and name not in only:
                continue
            before = (folder / module).read_text()
            if kind == "fault":
                replaced(folder, module, old, new)
            text, took = proof(folder, work / "build", name)
            (folder / module).write_text(before)
            (work / f"{kind}-{name}.log").write_text(text)
            came = judged(text, claim)
            checks = re.search(r"\*\* (\d+ of \d+) failed", text)
            solved = re.search(r"Verification Time: ([\d.]+)s", text)
            wrong += came != wanted
            print(
                f"{'ok ' if came == wanted else 'BAD'} {kind} {name}: {came};"
                f" checks failed {checks[1] if checks else '-'};"
                f" verified in {float(solved[1]) if solved else 0:.1f} s, {took:.0f} s with the build",
                flush=True,
            )
    print(f"{wrong} came out otherwise than they must")
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
