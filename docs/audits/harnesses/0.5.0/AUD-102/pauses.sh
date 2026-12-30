#!/usr/bin/env bash
# The test programs on a machine that stands still, for AUD-102-BLD007: each runs in a scope of its
# own, which is frozen for 11 seconds up to nine times, after every 3, 5, 8 or 11 seconds of its
# running. Exit 0 where no check fails. Needs systemd with a session of the user's, cgroup v2 and
# about four minutes with the build. WORK: a new folder. CRATE: a copy of the library to check
# instead.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(git -C "$HERE" rev-parse --show-toplevel)
WORK=$(realpath -m "${WORK:?a new folder}"); mkdir -p "$WORK/logs"; cd "${CRATE:-$ROOT}" || exit 2
export CARGO_TARGET_DIR=$WORK/target
built=$(cargo test --locked --lib --test isolation --test worker --no-run 2>&1) || { echo "$built" | tail -20; exit 2; }
program() { sed -nE "s/^ *Executable .*$1[^(]*\((.*)\)$/\1/p" <<< "$built" | tail -1; }
frozen() { # NAME EVERY PROGRAM [ARGS]
  local name=$1 every=$2 unit=spc-pauses-$$-$1-$2 group run pauses=0; shift 2
  systemd-run --user --scope --quiet --unit="$unit" "$@" > "$WORK/logs/$name-$every.log" 2>&1 & run=$!
  sleep 0.5
  group=/sys/fs/cgroup$(systemctl --user show -p ControlGroup --value "$unit.scope")
  for _ in {1..9}; do
    sleep "$every"
    { echo 1 > "$group/cgroup.freeze"; } 2> /dev/null || break
    sleep 11; echo 0 > "$group/cgroup.freeze"; pauses=$((pauses + 1))
  done
  wait "$run"; local code=$?
  echo "$name every $every s: $pauses pauses, exit $code"
  grep -aE '\.\.\. FAILED$' "$WORK/logs/$name-$every.log" | sort -u
  [ $code = 0 ] && [ $pauses -gt 0 ]
}
runs=()
for every in 3 5 8 11; do
  frozen isolation $every "$(program isolation)" & runs+=($!)
  frozen worker $every "$(program worker)" & runs+=($!)
  frozen library $every "$(program unittests)" --test-threads=2 & runs+=($!)
done
wrong=0; for run in "${runs[@]}"; do wait "$run" || wrong=1; done
exit $wrong
