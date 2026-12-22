#!/usr/bin/env bash
# AUD-071: every fuzz target of fuzz/Cargo.toml for 30 seconds of wall time, as AGENTS.md runs them,
# with the release workflow's pinned nightly, after the fuzz lockfile was fetched with --locked; then
# a copy of each target's corpus minimized in the audit's own folder. One record per command
# (run-command.sh). Only exit 0 counts as a clean run. Exits non-zero when any run was not clean.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
run=docs/audits/harnesses/0.5.0/AUD-071/run-command.sh
toolchain=nightly-2026-12-19
fuzz="--fuzz-dir fuzz --target x86_64-unknown-linux-gnu"
copies=${CORPUS_COPIES:-$PWD/../tmp/spc-aud071/corpus}
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
failed=0
"$run" fuzz-fetch cargo "+$toolchain" fetch --locked --manifest-path fuzz/Cargo.toml || failed=$((failed + 1))
"$run" fuzz-build cargo "+$toolchain" fuzz build $fuzz || exit 1
targets=$(sed -n '/^\[\[bin\]\]$/,/^path/ s/^name = "\(.*\)"$/\1/p' fuzz/Cargo.toml)
for target in $targets; do
  before=$(ls "fuzz/corpus/$target" 2>/dev/null | wc -l)
  "$run" "fuzz-$target" timeout -k 1 -s INT 29 cargo "+$toolchain" fuzz run $fuzz "$target" -- -max_total_time=27 \
    || failed=$((failed + 1))
  echo "fuzz-$target corpus before $before after $(ls "fuzz/corpus/$target" | wc -l)" >> docs/audits/AUD-071-evidence/fuzz-corpus.txt
done
rm -rf "$copies"; mkdir -p "$copies"
for target in $targets; do
  cp -r "fuzz/corpus/$target" "$copies/$target"
  "$run" "fuzz-cmin-$target" cargo "+$toolchain" fuzz cmin $fuzz "$target" "$copies/$target" || failed=$((failed + 1))
  echo "cmin-$target $(ls "$copies/$target" | wc -l)" >> docs/audits/AUD-071-evidence/fuzz-corpus.txt
done
git diff --quiet -- fuzz/Cargo.lock Cargo.lock || { echo "a lockfile changed"; failed=$((failed + 1)); }
echo "runs not clean: $failed"
exit "$failed"
