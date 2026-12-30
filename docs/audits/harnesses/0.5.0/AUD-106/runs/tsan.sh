#!/usr/bin/env bash
# The library's own tests, saves beside a cleanup and the workers under ThreadSanitizer, which
# reports two threads that use the same memory with nothing between them, locks taken in turned order
# and calls that a signal handler may not make. Linux x86-64, the pinned nightly.
# TREE: the source. WORK: where builds and logs lie. Skipped are the tests that AddressSanitizer
# leaves out too (TARGETS.md), for the same reasons: its `mlock` locks nothing, and its own code runs
# between the steps of the checks of cleared stacks and registers. Exits non-zero where a program
# fails, reports anything or runs no test.
set -uo pipefail
TREE=$(cd "${TREE:-$(git rev-parse --show-toplevel)}" && pwd) O=${WORK:?}/tsan; mkdir -p "$O/tmp"; O=$(cd "$O" && pwd); cd "$TREE" || exit 2
python3 - > "$O/words" <<'P'
import shlex
text = open("docs/audits/TARGETS.md").read(); command = text[text.index("ASAN_OPTIONS=detect_leaks=0"):]
words = shlex.split(command[:command.index("```")].replace("\\\n", " "))
print("\n".join(words[words.index("--") + 1:]))
P
mapfile -t skips < "$O/words"
export RUSTFLAGS=-Zsanitizer=thread CARGO_TARGET_DIR=$O/target TMPDIR=$O/tmp TSAN_OPTIONS="halt_on_error=0 exitcode=66 report_signal_unsafe=1"
if [ "${PART:-build}" = build ]; then
  cargo +nightly-2026-12-19 test -Zbuild-std --target x86_64-unknown-linux-gnu --locked --all-features --no-run \
    --lib --test cleanup_beside_saves --test worker --message-format short > "$O/build.log" 2>&1 || { tail -n 5 "$O/build.log"; exit 1; }
  echo "built $(grep -c Executable "$O/build.log") programs"
fi
[ "${PART:-run}" = run ] || exit 0
bad=0
for n in lib cleanup_beside_saves worker; do
  source=$([ $n = lib ] && echo 'src\/lib.rs' || echo "tests\/$n[.\/]")
  exe=$(sed -n "s/^ *Executable .*$source.*(\(.*\))$/\1/p" "$O/build.log" | tail -n 1)
  [ -x "$exe" ] || { echo "$n: no program"; bad=1; continue; }
  timeout 600 "$exe" "${skips[@]}" > "$O/$n.log" 2>&1; code=$?
  ok=$(grep -caE '^test .* ok($|,)' "$O/$n.log")
  echo "$n: exit $code, $ok ok, $(grep -aE '^test result' "$O/$n.log"), reports $(grep -ca 'WARNING: ThreadSanitizer' "$O/$n.log")"
  grep -aE '^test .*FAILED|WARNING: ThreadSanitizer|SUMMARY' "$O/$n.log" | sort | uniq -c | sort -rn | head -n 12 | cut -c1-240
  [ $code = 0 ] && [ "$ok" -gt 0 ] && ! grep -qa 'WARNING: ThreadSanitizer' "$O/$n.log" || bad=1
done
exit $bad
