#!/usr/bin/env bash
# Miri with strict provenance on the host, on 32-bit x86 and on big-endian s390x, and with tree
# borrows on the host: the unit tests that need no system call Miri does not know (TARGETS.md).
# WORK: where builds lie. PART: memory (those tests on the four machines), pure (code without a system
# call, each test by itself for EACH seconds, 120, as some go through more texts than Miri gets done),
# both by default. Fails where a run fails, finds undefined behaviour or runs no test; a test of the
# pure code that did not end, or that calls what Miri does not know, is named and counts neither way.
set -uo pipefail
WORK=${WORK:?}; NIGHTLY=nightly-2026-12-19; O=$WORK/miri-out; mkdir -p "$O"; PART=${PART:-both}; bad=0
filters=(memory::tests::a_limit memory::tests::a_proc memory::tests::the_lock worker::tests::a_setting
  worker::tests::a_report_of_other worker::tests::whole_process worker::tests::a_required_thread
  protect::options os::tests::a_reservation os::tests::unwritten_bytes input::tests::utf8
  input::tests::utf16 input::tests::the_count input::tests::keystrokes_cross os::allocator
  swap::cgroup::tests::a_group_is_read swap::cgroup::tests::a_group_lies
  swap::cgroup::tests::a_limit_of_the_memory swap::tests::page_files swap::tests::a_write_after
  swap::tests::mac_swap os::unix::screen::tests::a_lent_text protect::vec::heap)
# Pure code without a system call; the tests over every byte pair or code point take Miri hours and run natively.
pure=(display::tests nfkd::tests os::word terminal_filter::tests --skip every_code_point --skip random_sequences
  --skip long_runs --skip what_passes_the_filter_passes_it_again)
run() {
  local name=$1 target=$2 flags=$3; shift 3
  MIRIFLAGS="-Zmiri-strict-provenance $flags" CARGO_TARGET_DIR=$WORK/target-miri-$name timeout 600 \
    cargo +$NIGHTLY miri test --locked --offline --all-features --lib --target "$target" -- "$@" > "$O/$name.log" 2>&1
  echo $? > "$O/$name.exit"
}
if [ "$PART" != pure ]; then
  # Two beside one another: each takes about a gigabyte.
  run x86_64 x86_64-unknown-linux-gnu "" "${filters[@]}" & run i686 i686-unknown-linux-gnu "" "${filters[@]}" & wait
  run s390x s390x-unknown-linux-gnu "" "${filters[@]}" & run tree x86_64-unknown-linux-gnu -Zmiri-tree-borrows "${filters[@]}" & wait
  for n in x86_64 i686 s390x tree; do
    line=$(grep "^test result" "$O/$n.log" | head -1); code=$(cat "$O/$n.exit")
    echo "$n: exit $code, $line"; grep -a "Undefined Behavior\|FAILED\|panicked" "$O/$n.log" | sort -u | head -5
    [ "$code" = 0 ] && [[ "$line" =~ ok.\ [1-9] ]] && ! grep -qa "Undefined Behavior" "$O/$n.log" || bad=$((bad + 1))
  done
fi
if [ "$PART" != memory ]; then
  export MIRIFLAGS=-Zmiri-strict-provenance CARGO_TARGET_DIR=$WORK/target-miri-pure NIGHTLY O
  miri() { cargo +$NIGHTLY miri test --locked --offline --all-features --lib --target x86_64-unknown-linux-gnu -- "$@"; }
  one() { # TEST: its own process, with a limit of time
    local name=${1//::/.}; timeout "$2" cargo +$NIGHTLY miri test --locked --offline --all-features --lib --target x86_64-unknown-linux-gnu -- --exact "$1" >"$O/pure-$name.log" 2>&1
    local e=$?; grep -qa "Undefined Behavior" "$O/pure-$name.log" && e=UB
    [ "$e" = 1 ] && grep -qa "error: unsupported operation: can't call foreign function" "$O/pure-$name.log" && e=unknown
    if [ "$e" = 0 ] && ! grep -q "^test result: ok. 1 passed" "$O/pure-$name.log"; then e="0 and no test"; fi
    case $e in 0) echo "ended    $1";; 124) echo "too long $1";; unknown) echo "unknown  $1: calls $(grep -aom1 'foreign function `[a-z_]*`' "$O/pure-$name.log")";; *) echo "FAILED   $1: exit $e";; esac
  }
  export -f one
  mapfile -t tests < <(miri --list "${pure[@]}" 2>"$O/pure-list.log" | sed -n 's/: test$//p')
  [ "${#tests[@]}" -gt 0 ] || { echo "no test of the pure code"; bad=$((bad + 1)); }
  printf '%s\n' "${tests[@]}" | xargs -P "${LANES:-3}" -I{} bash -c 'one "$1" "$2"' _ {} "${EACH:-120}" | sort >"$O/pure.txt"
  cat "$O/pure.txt"; ended=$(grep -c "^ended" "$O/pure.txt"); echo "pure: $ended of ${#tests[@]} ended without a fault"
  [ "$ended" -gt 0 ] && ! grep -q "^FAILED" "$O/pure.txt" || bad=$((bad + 1))
fi
echo "failed: $bad"; [ $bad = 0 ]
