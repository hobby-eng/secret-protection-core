#!/usr/bin/env bash
# The test suite under AddressSanitizer, by the very command that docs/audits/TARGETS.md gives, which
# is read from that file. TREE: the source, WORK: where builds and logs lie, RUN: a wrapper for each
# command (a memory limit), empty by default. PART=build or PART=run does one half. Exits non-zero
# where a program fails, reports a fault or runs no test.
set -uo pipefail
TREE=$(cd "${TREE:-$(git rev-parse --show-toplevel)}" && pwd) WORK=${WORK:?}; O=$WORK/asan; mkdir -p "$O"; O=$(cd "$O" && pwd)
cd "$TREE" || exit 2
python3 - > "$O/words" <<'P'
import shlex
text = open("docs/audits/TARGETS.md").read(); command = text[text.index("ASAN_OPTIONS=detect_leaks=0"):]
words = shlex.split(command[:command.index("```")].replace("\\\n", " "))
print("\n".join(words))
P
mapfile -t words < "$O/words"
at=0; while [ "${words[$at]}" != cargo ]; do export "${words[$at]?}"; at=$((at + 1)); done
split=$at; while [ "${words[$split]}" != -- ]; do split=$((split + 1)); done
command=("${words[@]:$at:$((split - at))}"); skips=("${words[@]:$((split + 1))}")
export CARGO_TARGET_DIR=$O/target TMPDIR=$O/tmp; mkdir -p "$TMPDIR"
if [ "${PART:-build}" = build ]; then
  ${RUN:-} "${command[@]}" --no-run --message-format short > "$O/build.log" 2>&1 || { tail -n 5 "$O/build.log"; exit 1; }
  echo "built $(grep -c Executable "$O/build.log") programs, $(grep -c -- --skip "$O/words") skips"
fi
[ "${PART:-run}" = run ] || exit 0
bad=0
for n in lib isolation worker secret_memory api_description drive_taken_out network_folder open_volume cleanup_beside_saves; do
  source=$([ $n = lib ] && echo 'src\/lib.rs' || echo "tests\/$n[.\/]")
  exe=$(sed -n "s/^ *Executable .*$source.*(\(.*\))$/\1/p" "$O/build.log" | tail -n 1)
  [ -x "$exe" ] || { echo "$n: no program"; bad=1; continue; }
  ${RUN:-} "$exe" "${skips[@]}" > "$O/$n.log" 2>&1; code=$?
  ok=$(grep -caE '^test .* ok($|,)|^.* ok$' "$O/$n.log")
  echo "$n: exit $code, $ok ok, $(grep -aE '^test result' "$O/$n.log")"
  grep -aE 'FAILED|panicked|not checked here|ERROR: AddressSanitizer|SUMMARY' "$O/$n.log" | sort -u | cut -c1-260
  [ $code = 0 ] && [ "$ok" -gt 0 ] && ! grep -qa 'ERROR: AddressSanitizer' "$O/$n.log" || bad=1
done
exit $bad
