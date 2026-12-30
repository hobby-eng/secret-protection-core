#!/usr/bin/env bash
# The tests of the clearing of stacks and registers for 32-bit Linux in the release profile, as CI's job
# linux-32 runs them: what the optimizer leaves of a clearing is another question on each processor.
# TREE: the source. WORK: where the build lies. Needs cargo-zigbuild and Zig (ZIG: its folder) in place
# of the 32-bit C library's own files for linking, and that library to run. Exits non-zero where a test
# fails or none runs.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tree=$(realpath "${TREE:-$here/../../../../../..}"); work=$(realpath -m "${WORK:?a folder on a disk}")
mkdir -p "$work" && cd "$tree" || exit 2
export CARGO_TARGET_DIR=$work/linux-32 CARGO_ZIGBUILD_CACHE_DIR=$work/linux-32-zig PATH=${ZIG:+$ZIG:}$PATH
program=$(cargo zigbuild --locked --release --lib --tests --target i686-unknown-linux-gnu --message-format=json-render-diagnostics \
  | python3 -c 'import json, sys
for one in map(json.loads, sys.stdin):
    if one.get("executable") and one["target"]["name"] == "secret_protection_core": print(one["executable"])' | tail -n 1)
[ -x "$program" ] || { echo "no program was built"; exit 1; }
"$program" --nocapture stack:: os::registers >"$work/linux-32.log" 2>&1; e=$?
command grep -E '^test |^test result|not checked here' "$work/linux-32.log" | sed 's/^\(.\{200\}\).*/\1/'
ok=$(command grep -c '\.\.\. ok$' "$work/linux-32.log"); echo "exit $e, $ok ok"
[ "$e" = 0 ] && [ "$ok" -gt 0 ]
