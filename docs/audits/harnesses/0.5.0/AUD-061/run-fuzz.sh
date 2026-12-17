#!/usr/bin/env bash
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
cd "$repo"
expected=2a53fdc847438683c724fe79c25c8b3f0effd321
test "$(git rev-parse HEAD)" = "$expected"

export CARGO_HOME=${CARGO_HOME:-$HOME/Documents/bip_tools/workingspace/cargo}
export RUSTUP_HOME=${RUSTUP_HOME:-$HOME/Documents/bip_tools/workingspace/rustup}
export PATH="$CARGO_HOME/bin:$PATH"
export CARGO_BUILD_JOBS=1
export CARGO_INCREMENTAL=0
nightly=nightly-2026-12-06
runner="$repo/docs/audits/harnesses/0.5.0/AUD-061/run-command.sh"
evidence="$repo/docs/audits/AUD-061-evidence"
capped=()
if command -v run-capped >/dev/null 2>&1; then
  capped=(run-capped)
fi
failed=0
run() {
  local name=$1
  shift
  "$runner" "$name" "${capped[@]}" "$@" || failed=1
}

run fuzz-fetch cargo "+$nightly" fetch --locked --manifest-path fuzz/Cargo.toml
run fuzz-build cargo "+$nightly" fuzz build --fuzz-dir fuzz --target x86_64-unknown-linux-gnu
while read -r target; do
  test -n "$target"
  run "fuzz-$target" cargo "+$nightly" fuzz run --fuzz-dir fuzz --target x86_64-unknown-linux-gnu "$target" -- -max_total_time=90
  if [[ -d "fuzz/corpus/$target" ]]; then
    rm -rf "${evidence:?}/corpus-$target"
    cp -a "fuzz/corpus/$target" "$evidence/corpus-$target"
    run "cmin-$target" timeout -k 1 -s INT 120 cargo "+$nightly" fuzz cmin --fuzz-dir fuzz "$target" "$evidence/corpus-$target"
  fi
done < <(sed -n '/^\[\[bin\]\]$/,/^path/ s/^name = "\(.*\)"$/\1/p' fuzz/Cargo.toml)
run fuzz-lockfile git diff --exit-code -- fuzz/Cargo.lock

exit "$failed"
