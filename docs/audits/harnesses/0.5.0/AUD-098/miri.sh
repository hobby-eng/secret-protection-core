#!/usr/bin/env bash
# Miri with strict provenance on the host, on 32-bit x86 and on big-endian s390x, and with tree
# borrows on the host: the unit tests that need no system call Miri does not know (TARGETS.md).
# WORK: where builds lie. Fails where a run fails, finds undefined behaviour or runs no test.
set -uo pipefail
WORK=${WORK:?}; NIGHTLY=nightly-2026-12-19; O=$WORK/miri-out; mkdir -p "$O"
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
  MIRIFLAGS="-Zmiri-strict-provenance $flags" CARGO_TARGET_DIR=$WORK/target-miri-$name timeout 240 \
    cargo +$NIGHTLY miri test --locked --offline --all-features --lib --target "$target" -- "$@" > "$O/$name.log" 2>&1
  echo $? > "$O/$name.exit"
}
run x86_64 x86_64-unknown-linux-gnu "" "${filters[@]}" & run i686 i686-unknown-linux-gnu "" "${filters[@]}" &
run s390x s390x-unknown-linux-gnu "" "${filters[@]}" & run tree x86_64-unknown-linux-gnu -Zmiri-tree-borrows "${filters[@]}" & wait
run pure x86_64-unknown-linux-gnu "" "${pure[@]}"
bad=0
for n in x86_64 i686 s390x tree pure; do
  line=$(grep "^test result" "$O/$n.log" | head -1); code=$(cat "$O/$n.exit")
  echo "$n: exit $code, $line"; grep -a "Undefined Behavior\|FAILED\|panicked" "$O/$n.log" | sort -u | head -5
  [ "$code" = 0 ] && [[ "$line" =~ ok.\ [1-9] ]] && ! grep -qa "Undefined Behavior" "$O/$n.log" || bad=$((bad + 1))
done
echo "failed: $bad"; [ $bad = 0 ]
