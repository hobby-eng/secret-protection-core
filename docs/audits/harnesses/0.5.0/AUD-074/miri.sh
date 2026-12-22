#!/usr/bin/env bash
# AUD-074: the unit tests of the modules the 0.5.0 line changed after AUD-071's whole sweep, and of
# the secret comparison, under Miri, one test per process, with strict provenance on x86-64, i686
# and s390x and with tree borrows on x86-64. A test that meets a call Miri does not model is told
# apart from one that fails; the forms after the first leave such tests out, as they meet the same
# call. With RESUME=1 a run goes on after the tests the results name. Results in miri-results.tsv in
# docs/audits/AUD-074-evidence/, or in the folder EVIDENCE names. Exits
# non-zero for undefined behaviour, a failed test or no passed test.
set -uo pipefail
export LC_ALL=C
cd "$(git rev-parse --show-toplevel)"
export TOOLCHAIN=nightly-2026-12-19 CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
export OUT=$PWD/${EVIDENCE:-docs/audits/AUD-074-evidence}/miri LIMIT=${LIMIT:-300}
modules='^(channels|command|compare|files|input|memory|nfkd|os::files|os::kept|os::unix|protect::strict|protect::vec|screen|signals|swap|window|worker)::'
mkdir -p "$OUT"
one() {
  config=$1 target=$2 test=$3
  log=$OUT/$config-$(printf '%s' "$test" | tr -c 'A-Za-z0-9_.-' '_').log
  timeout --signal=KILL "$LIMIT" cargo "+$TOOLCHAIN" miri test --locked --all-features --lib \
    --target "$target" -- --exact "$test" --test-threads=1 >"$log" 2>&1
  code=$?
  if grep -q 'Undefined Behavior' "$log"; then class=ub
  elif [ "$code" = 137 ]; then class=timeout
  elif grep -q 'test result: ok. 1 passed' "$log"; then class=pass
  elif grep -q 'memory leaked' "$log"; then class=leak
  elif grep -q 'unsupported operation' "$log"; then class=unsupported
  elif grep -q 'due to isolation' "$log"; then class=isolation
  elif grep -q '0 passed; 0 failed; 1 ignored' "$log"; then class=ignored
  else class=fail
  fi
  printf '%s\t%s\t%s\t%s\n' "$config" "$test" "$class" "$code"
}
export -f one
results=$OUT/../miri-results.tsv
[ -n "${RESUME:-}" ] || : >"$results"
for config in x86_64-strict:x86_64-unknown-linux-gnu x86_64-tree:x86_64-unknown-linux-gnu \
  i686-strict:i686-unknown-linux-gnu s390x-strict:s390x-unknown-linux-gnu; do
  name=${config%%:*} target=${config#*:}
  MIRIFLAGS=-Zmiri-strict-provenance
  [ "$name" = x86_64-tree ] && MIRIFLAGS="$MIRIFLAGS -Zmiri-tree-borrows"
  export MIRIFLAGS
  cargo "+$TOOLCHAIN" miri test --locked --all-features --lib --target "$target" -- --list --format terse \
    2>"$OUT/$name.list.err" | sed -n 's/: test$//p' | grep -E "$modules" | sort >"$OUT/$name.all"
  grep -P '^x86_64-strict\t.*\tunsupported\t' "$results" | cut -f2 | sort >"$OUT/unmodelled"
  [ "$name" = x86_64-strict ] && : >"$OUT/unmodelled"
  grep -P "^$name\t" "$results" | cut -f2 | sort >"$OUT/done"
  comm -23 "$OUT/$name.all" "$OUT/unmodelled" | comm -23 - "$OUT/done" >"$OUT/$name.tests"
  xargs -a "$OUT/$name.tests" -P "${PARALLEL:-4}" -d '\n' -I{} bash -c 'one "$@"' _ "$name" "$target" {} \
    >>"$results"
done
cut -f1,3 "$results" | sort | uniq -c
! grep -P '\t(ub|fail|leak)\t' "$results" && grep -qP '\tpass\t' "$results"
