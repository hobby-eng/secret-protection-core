#!/usr/bin/env bash
# AUD-082: type-checks every Rust example of README.md and the guides, which no test of the crate does,
# with warnings denied, for each target the crate names a runner or a check for; the example of a fuzz
# build for x86-64 Linux alone, with the cfg that cargo-fuzz sets. Nothing is run. Where the guide says
# that a target does not have what an example uses, the example must fail for that and nothing else.
# One record per command (run-command.sh). Exits non-zero where an example fails, or passes, against that.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
here=docs/audits/harnesses/0.5.0/AUD-082; run=$here/run-command.sh; failed=0
export EVIDENCE=${EVIDENCE:-docs/audits/AUD-082-evidence} CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
crate=$PWD/../tmp/spc-aud082/guide
"$run" guide-extract python3 -I "$here/guide-examples.py" . "$crate" || exit 1
# The examples, by file and line, that use what a target does not have: one is for Unix alone; WebAssembly
# has no terminal, no granted folder, no standard input of the crate and no faults for tests.
lacks() {
  case $1 in
    x86_64-pc-windows-gnu) echo "api_404" ;;
    wasm32-unknown-unknown) echo "api_1041 api_1066 api_1231 api_404 api_904 api_935 api_959 api_977 api_98" ;;
  esac
}
check() { # NAME KIND TARGET FLAGS WHAT...
  local log="$EVIDENCE/guide-$1.log" fail other
  "$run" "guide-$1" env RUSTFLAGS="$4" CARGO_TARGET_DIR="$crate/target" LC_ALL=C \
    cargo check --offline --keep-going --manifest-path "$crate/$2/Cargo.toml" "${@:5}" --target "$3"
  fail=$(sed -n 's/^error: could not compile `guide-examples-[a-z]*` ([a-z]* "\([^"]*\)".*/\1/p' "$log" | LC_ALL=C sort -u | tr '\n' ' ')
  # An import or a function that is not there; any other error is the example's own.
  other=$(grep '^error\[' "$log" | grep -vc 'E0432\|E0599')
  if [ "${fail% }" = "$(lacks "$1")" ] && [ "$other" = 0 ]; then
    echo "$1: as the guide says${fail:+, without $(wc -w <<<"$fail") examples for what it does not have}"
  else
    echo "$1: against the guide: $fail; $other other errors"; failed=$((failed + 1))
  fi
}
for target in x86_64-unknown-linux-gnu i686-unknown-linux-gnu x86_64-pc-windows-gnu aarch64-apple-darwin \
  aarch64-linux-android aarch64-apple-ios wasm32-unknown-unknown; do
  check "$target" all "$target" "-D warnings" --bins --test '*'
done
check fuzz-build fuzzing x86_64-unknown-linux-gnu "-D warnings --cfg fuzzing" --bins
echo "failed checks: $failed"
exit "$failed"
