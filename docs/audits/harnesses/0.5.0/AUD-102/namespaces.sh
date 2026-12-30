#!/usr/bin/env bash
# The tests that need user namespaces, for AUD-102-BLD002: what they leave out here, as a program that
# AppArmor confines like any other, where that can be asked, and as one of this shell. They are those
# that the step of the same name in .github/workflows/ci.yml runs, and the second run says as that one
# does that namespaces are given; namespaces.py reads how each of them ended. Exit 0 where this shell's
# run made them all whole. WORK: a new folder. CRATE: a copy of the library to check instead.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(git -C "$HERE" rev-parse --show-toplevel)
WORK=$(realpath -m "${WORK:?a new folder}"); mkdir -p "$WORK"; cd "${CRATE:-$ROOT}" || exit 2
python3 "$HERE/namespaces.py" --examples || { echo "the reading of the results is wrong"; exit 2; }
export CARGO_TARGET_DIR=$WORK/target CI=true
built=$(cargo test --locked --lib --test isolation --no-run 2>&1) || { echo "$built" | tail -20; exit 2; }
program() { sed -nE "s/^ *Executable .*$1[^(]*\((.*)\)$/\1/p" <<< "$built" | tail -1; }
library=$(program unittests); isolation=$(program isolation)
left_out() { # COMMAND BEFORE...
  local logs whole=0; logs=$(mktemp -d "$WORK/logs-XXXX")
  "$@" "$library" --nocapture in_a_process_of_its_own > "$logs/library" 2>&1 || whole=1
  "$@" "$isolation" > "$logs/isolation" 2>&1 || whole=1
  python3 "$HERE/namespaces.py" "$logs/library" "$logs/isolation" || whole=1
  [ $whole = 0 ] || echo "  what the tests wrote: $logs"
  return $whole
}
if aa-exec -p unconfined -- true 2> /dev/null; then
  echo "== as AppArmor confines any program"; left_out aa-exec -p unconfined --
fi
echo "== as a program of this shell"; left_out env SECRET_PROTECTION_CORE_NAMESPACES_GIVEN=1
