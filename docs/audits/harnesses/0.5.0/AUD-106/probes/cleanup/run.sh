#!/usr/bin/env bash
# run.sh WORK [faults|longer]: how well the crate's own tests watch over the cleanup after a failed save.
#   faults  puts the 19 faults of faults.py into a copy of the crate, each switched on by SPC_FAULT, and runs
#           the tests of the cleanup with each: every fault has to be named by a test, none without a fault
#   longer  the searches over sequences of steps without a fault, with three more kinds of volume and one more step
# WORK is a new folder on a disk; TREE another crate than this repository's. Exit 0 when all is as it should be.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(realpath -m "${1:?a new folder on a disk}"); part=${2:-faults}
tree=$(realpath "${TREE:-$here/../../../../../../..}")
mkdir "$work" || exit 2
mkdir "$work/crate" "$work/files" "$work/out"
(cd "$tree" && cp -r Cargo.toml Cargo.lock src tests examples docs README.md CHANGELOG.md "$work/crate/" 2>/dev/null; cp -r benches build.rs "$work/crate/" 2>/dev/null)
chmod -R u+w "$work/crate"
(cd "$work/crate" && patch -s -p1 <"$here/longer-searches.patch" && python3 "$here/faults.py" .) || exit 2
cd "$work/crate" || exit 2
export CARGO_TARGET_DIR=$work/target TMPDIR=$work/files
tests=$(cargo test --offline --lib --no-run --message-format=json 2>"$work/out/build.log" \
  | python3 -c 'import json, sys; [print(one["executable"]) for one in map(json.loads, sys.stdin) if one.get("executable")]' | tail -n 1)
[ -x "$tests" ] || { tail -n 20 "$work/out/build.log"; exit 2; }
failed=0
if [ "$part" = longer ]; then
  SPC_DEPTH=3 SPC_DIRS=1 "$tests" --show-output sequences:: --skip a_search_counts >"$work/out/longer.log" 2>&1; e=$?
  sed 's/[,}]//g' "$work/out/longer.log" | awk '/Counts \{/ {n++; for (i = 1; i < NF; i++) {if ($i == "tried:") t += $(i+1); if ($i == "impossible:") p += $(i+1)} if ($(NF-1) != 0) w++}
    END {print n " searches, " t " sequences, " p " of them impossible, " w + 0 " with a wrong answer"}'
  echo "exit $e"; exit $e
fi
one() { # FAULT FILTER...: the tests that name it
  local fault=$1; shift
  SPC_DEPTH=2 SPC_FAULT=$fault timeout 300 "$tests" --test-threads=2 "$@" --skip a_search_counts >"$work/out/$fault.log" 2>&1
}
export -f one; export work tests
quick="under_another_name os::files::mark os::files::removal os::files::drive"
seq 0 19 | xargs -P "${LANES:-4}" -I{} bash -c "one {} $quick"
for fault in $(seq 0 19); do
  # What the quick tests don't name, the others about files may.
  if [ "$fault" != 0 ] && ! command grep -q '^test .* FAILED$' "$work/out/$fault.log"; then one "$fault" files:: --skip states::; fi
  ok=$(command grep -c '^test .* ok$' "$work/out/$fault.log"); bad=$(command grep '^test .* FAILED$' "$work/out/$fault.log" | sed 's/^test //; s/ \.\.\. FAILED//; s/.*:://' | sort -u)
  if [ "$fault" = 0 ]; then
    echo "no fault: $ok tests passed, failed: ${bad:-none}"; { [ -z "$bad" ] && [ "$ok" -gt 100 ]; } || failed=1
  else
    echo "fault $fault: named by $(command grep -c '^test .* FAILED$' "$work/out/$fault.log") tests, such as $(echo "$bad" | awk '{print length, $0}' | sort -rn | head -n 1 | cut -d' ' -f2-)"
    [ -n "$bad" ] || failed=1
  fi
done
echo "exit $failed"; exit $failed
