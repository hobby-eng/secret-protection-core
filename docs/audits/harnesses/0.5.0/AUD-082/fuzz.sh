#!/usr/bin/env bash
# AUD-082: every fuzz target fuzz/Cargo.toml names, under AddressSanitizer with the pinned nightly,
# for the 30 seconds docs/audits/TARGETS.md sets for an ordinary audit; one record per target
# (run-command.sh). It runs on a copy of the corpus, so that the checkout's own stays as it was, and
# checks afterwards that no lockfile changed. Exits non-zero when a target crashed or found nothing
# to run.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
run=docs/audits/harnesses/0.5.0/AUD-082/run-command.sh
evidence=${EVIDENCE:-docs/audits/AUD-082-evidence}
seconds=${SECONDS_EACH:-30}
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
corpus=$PWD/../tmp/spc-aud082/corpus
fuzz=(--fuzz-dir fuzz --target x86_64-unknown-linux-gnu)
failed=0
sha256sum Cargo.lock fuzz/Cargo.lock > "$evidence/locks-before.txt"
cargo +nightly-2026-12-19 fetch --locked --manifest-path fuzz/Cargo.toml || exit 1
"$run" fuzz-build cargo +nightly-2026-12-19 fuzz build "${fuzz[@]}" || exit 1
mkdir -p "$corpus"
one() {
  target=$1
  mkdir -p "$corpus/$target"
  [ -d "fuzz/corpus/$target" ] && cp -n "fuzz/corpus/$target/"* "$corpus/$target/" 2>/dev/null
  before=$(find "$corpus/$target" -type f | wc -l)
  "$run" "fuzz-$target" cargo +nightly-2026-12-19 fuzz run --fuzz-dir fuzz --target x86_64-unknown-linux-gnu \
    "$target" "$corpus/$target" -- -max_total_time="$seconds" -print_final_stats=1
  status=$?
  runs=$(sed -n 's/^stat::number_of_executed_units: *//p' "$evidence/fuzz-$target.log")
  echo "$target: ${runs:-0} runs, inputs $before to $(find "$corpus/$target" -type f | wc -l)"
  [ "$status" = 0 ] && [ "${runs:-0}" -gt 0 ] || echo "$target" >> "$evidence/fuzz-failed.txt"
}
export -f one
export run evidence seconds corpus
: > "$evidence/fuzz-failed.txt"
# Two at a time: each is one thread with a core of its own for its whole time.
sed -n '/^\[\[bin\]\]$/,/^path/ s/^name = "\(.*\)"$/\1/p' fuzz/Cargo.toml |
  xargs -P "${PARALLEL:-2}" -I{} bash -c 'one {}'
failed=$((failed + $(wc -l < "$evidence/fuzz-failed.txt")))
sha256sum --check --quiet "$evidence/locks-before.txt" || failed=$((failed + 1))
echo "failed targets: $failed"
exit "$failed"
