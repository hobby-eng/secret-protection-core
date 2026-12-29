#!/usr/bin/env bash
# The tests that need user namespaces, for AUD-102-BLD002: what they leave out here, as a program of
# this shell and as one that AppArmor confines like any other, where that can be asked. Exit 0 where
# this shell's run leaves nothing out that one namespace in another is needed for.
# WORK: a new folder. CRATE: a copy of the library to check instead.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(git -C "$HERE" rev-parse --show-toplevel)
WORK=$(realpath -m "${WORK:?a new folder}"); mkdir -p "$WORK"; cd "${CRATE:-$ROOT}" || exit 2
export CARGO_TARGET_DIR=$WORK/target CI=true
built=$(cargo test --locked --lib --test isolation --no-run 2>&1) || { echo "$built" | tail -20; exit 2; }
program() { sed -nE "s/^ *Executable .*$1[^(]*\((.*)\)$/\1/p" <<< "$built" | tail -1; }
library=$(program unittests); isolation=$(program isolation)
left_out() { # COMMAND BEFORE...
  local log code=0; log=$(mktemp "$WORK/log-XXXX")
  { "$@" "$library" --nocapture root:: && "$@" "$isolation"; } > "$log" 2>&1 || code=1
  grep -oE 'not checked here:.*(namespace|nobody|maps? to).*' "$log" | cut -c1-150 | sort -u && code=1
  [ $code = 0 ] || grep -E 'FAILED|panicked' "$log"
  return $code
}
if aa-exec -p unconfined -- true 2> /dev/null; then
  echo "== as AppArmor confines any program"; left_out aa-exec -p unconfined --
fi
echo "== as a program of this shell"; left_out env
