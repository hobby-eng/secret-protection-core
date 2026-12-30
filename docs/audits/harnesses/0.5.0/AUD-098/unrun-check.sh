#!/usr/bin/env bash
# Puts one fault into a copy of the library, an empty normalized text that counts an unlocked buffer,
# and runs what CI and AGENTS.md run for the feature `nfkd`, then the test that names the fault.
# WORK: a new folder on a disk. Exit 0 where the commands of CI pass with the fault and only the
# test that no job runs with the feature fails: the gap of AUD-098-BLD002; 1 where that is closed.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(git -C "$HERE" rev-parse --show-toplevel); WORK=$(realpath -m "${WORK:?}")
mkdir -p "$WORK/unrun"; tar -C "$ROOT" --exclude=./target --exclude=./.git --exclude=./docs/audits -cf - . | tar -C "$WORK/unrun" -xf -
cd "$WORK/unrun"; export CARGO_TARGET_DIR=$WORK/unrun-target
python3 -B - <<'P' || exit 2
p = "src/nfkd.rs"; t = open(p).read(); old = "        let mut written = Secret::try_zeroed(self.bytes)?;\n"
assert t.count(old) == 1
open(p, "w").write(t.replace(old, old + "        if self.bytes == 0 {\n            crate::memory::count_unlocked(crate::memory::Unlocked::Buffer);\n        }\n"))
P
said() { local name=$1; shift; "$@" > "$WORK/unrun-$name.log" 2>&1; local code=$?; echo "$name: exit $code, $(grep -aE '^test result|panicked at' "$WORK/unrun-$name.log" | head -2 | tr '\n' ' ')" >&2; return $code; }
said library cargo test --offline --locked --features nfkd --lib nfkd::; a=$?
said memory cargo test --offline --locked --test secret_memory; b=$?
said memory-with-nfkd cargo test --offline --locked --features nfkd --test secret_memory; c=$?
[ $a = 0 ] && [ $b = 0 ] && [ $c != 0 ]
