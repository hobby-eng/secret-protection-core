#!/usr/bin/env bash
# AUD-081: the machine code of the release library for x86-64, i686 and ARM64, and what asm-read.py
# reads in it: that every wipe still writes and that `equal_bytes` has no branch on what it compares.
# One record per target (run-command.sh); the assembly itself goes to the workspace's
# tmp/spc-aud081/asm. Exits non-zero when a build failed or a reading did not find what it names.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
here=docs/audits/harnesses/0.5.0/AUD-081
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
out=$PWD/../tmp/spc-aud081/asm
mkdir -p "$out"
failed=0
for target in x86_64-unknown-linux-gnu i686-unknown-linux-gnu aarch64-unknown-linux-gnu; do
  "$here/run-command.sh" "asm-$target" cargo rustc --locked --release --lib --all-features --target "$target" \
    -- --emit "asm=$out/$target.s" -C lto=off || failed=$((failed + 1))
  "$here/run-command.sh" "asm-read-$target" python3 -I "$here/asm-read.py" "$out/$target.s" || failed=$((failed + 1))
done
echo "failed commands: $failed"
exit "$failed"
