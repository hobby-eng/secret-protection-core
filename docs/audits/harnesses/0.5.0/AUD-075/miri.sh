#!/usr/bin/env bash
# AUD-075: every unit test of the library under Miri, with strict provenance on x86-64, i686 and
# s390x and with tree borrows on x86-64. On the first form each test runs in a process of its own, so
# that a test which meets a call Miri does not model, or needs more than LIMIT seconds of processor
# time (300), is told apart from one that fails; the other forms leave those two kinds and the
# ignored ones out and run the rest 25 to a process, each alone again where such a process did not
# pass whole. With RESUME=1 a
# run goes on after the tests the results name. Results in miri-results.tsv in
# docs/audits/AUD-075-evidence/, or in the folder EVIDENCE names. Exits non-zero for undefined
# behaviour, a failed test or no passed test.
set -uo pipefail
export LC_ALL=C
cd "$(git rev-parse --show-toplevel)"
export TOOLCHAIN=nightly-2026-12-19 CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
export OUT=$PWD/${EVIDENCE:-docs/audits/AUD-075-evidence}/miri LIMIT=${LIMIT:-300}
mkdir -p "$OUT"
one() {
  config=$1 target=$2 test=$3
  log=$OUT/$config-$(printf '%s' "$test" | tr -c 'A-Za-z0-9_.-' '_').log
  # The limit counts processor time and ends the interpreter itself, whoever started it.
  (ulimit -t "$LIMIT"; exec cargo "+$TOOLCHAIN" miri test --locked --all-features --lib \
    --target "$target" -- --exact "$test" --test-threads=1) >"$log" 2>&1
  code=$?
  if grep -q 'Undefined Behavior' "$log"; then class=ub
  elif grep -qE 'SIGXCPU|signal: 9' "$log"; then class=timeout
  elif grep -q 'test result: ok. 1 passed' "$log"; then class=pass
  elif grep -q 'memory leaked' "$log"; then class=leak
  elif grep -q 'unsupported operation' "$log"; then class=unsupported
  elif grep -q 'due to isolation' "$log"; then class=isolation
  elif grep -q '0 passed; 0 failed; 1 ignored' "$log"; then class=ignored
  else class=fail
  fi
  printf '%s\t%s\t%s\t%s\n' "$config" "$test" "$class" "$code"
}
many() {
  config=$1 target=$2
  shift 2
  log=$OUT/$config-many-$$.log
  (ulimit -t $((LIMIT * 6)); exec cargo "+$TOOLCHAIN" miri test --locked --all-features --lib \
    --target "$target" -- --exact "$@" --test-threads=1) >"$log" 2>&1
  if grep -q "test result: ok. $# passed; 0 failed; 0 ignored" "$log"; then
    for test in "$@"; do printf '%s\t%s\tpass\t0\n' "$config" "$test"; done
  else
    for test in "$@"; do one "$config" "$target" "$test"; done
  fi
}
export -f one many
results=$OUT/../miri-results.tsv
[ -n "${RESUME:-}" ] || : >"$results"
for config in x86_64-strict:x86_64-unknown-linux-gnu x86_64-tree:x86_64-unknown-linux-gnu \
  i686-strict:i686-unknown-linux-gnu s390x-strict:s390x-unknown-linux-gnu; do
  name=${config%%:*} target=${config#*:}
  MIRIFLAGS=-Zmiri-strict-provenance
  [ "$name" = x86_64-tree ] && MIRIFLAGS="$MIRIFLAGS -Zmiri-tree-borrows"
  export MIRIFLAGS
  cargo "+$TOOLCHAIN" miri test --locked --all-features --lib --target "$target" -- --list --format terse \
    2>"$OUT/$name.list.err" | sed -n 's/: test$//p' | sort >"$OUT/$name.all"
  grep -P '^x86_64-strict\t.*\t(unsupported|timeout|ignored)\t' "$results" | cut -f2 | sort >"$OUT/left-out"
  [ "$name" = x86_64-strict ] && : >"$OUT/left-out"
  grep -P "^$name\t" "$results" | cut -f2 | sort >"$OUT/done"
  comm -23 "$OUT/$name.all" "$OUT/left-out" | comm -23 - "$OUT/done" >"$OUT/$name.tests"
  if [ "$name" = x86_64-strict ]; then
    xargs -a "$OUT/$name.tests" -P "${PARALLEL:-2}" -d '\n' -I{} bash -c 'one "$@"' _ "$name" "$target" {} \
      >>"$results"
  else
    xargs -a "$OUT/$name.tests" -P "${PARALLEL:-2}" -d '\n' -n 25 bash -c 'many "$@"' _ "$name" "$target" \
      >>"$results"
  fi
done
cut -f1,3 "$results" | sort | uniq -c
! grep -P '\t(ub|fail|leak)\t' "$results" && grep -qP '\tpass\t' "$results"
