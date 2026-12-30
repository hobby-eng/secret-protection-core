#!/usr/bin/env bash
# KIMI-AUD-088: Miri with strict provenance on host x86_64, i686 and s390x (big-endian), and with
# strict provenance + tree borrows on host x86_64, plus an extra host batch of pure comparison and
# display unit tests. Filters avoid Secret/SecretVec guard-page buffers, processes and syscalls
# Miri does not model (TARGETS.md); non-zero executed test counts are asserted per run and zero
# undefined behavior or failures required. Exits non-zero on any failure or zero-test run.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/common.sh"
set +e
cd "$SNAPSHOT"
failed=0
export CARGO_TARGET_DIR="$WORK_BASE/target-miri"

FILTERS=(
  "memory::tests::a_limit"
  "memory::tests::a_proc"
  "memory::tests::the_lock"
  "worker::tests::a_setting"
  "worker::tests::a_report_of_other"
  "worker::tests::whole_process"
  "worker::tests::a_required_thread"
  "protect::options"
  "os::tests::a_reservation"
  "os::tests::unwritten_bytes"
  "input::tests::utf8"
  "input::tests::utf16"
  "input::tests::the_count"
  "input::tests::keystrokes_cross"
  "os::allocator"
  "swap::cgroup::tests::a_group_is_read"
  "swap::cgroup::tests::a_group_lies"
  "swap::cgroup::tests::a_limit_of_the_memory"
  "swap::tests::page_files"
  "swap::tests::a_write_after"
  "swap::tests::mac_swap"
  "os::unix::screen::tests::a_lent_text"
  "protect::vec::heap"
)

run_miri() {
  local name="$1" target="$2" flags="$3"
  shift 3
  rec --name "$name" --timeout 2400 --mem 6G --min-mem-gb 3.5 \
    --env CARGO_TARGET_DIR="$CARGO_TARGET_DIR" --env CARGO_BUILD_JOBS=2 \
    --env MIRIFLAGS="$flags" --env RUST_TEST_THREADS=1 -- \
    cargo "+$NIGHTLY" miri test --locked --offline --all-features --lib --target "$target" -- \
    --test-threads=1 "$@"
  local status
  status=$?
  if [ "$status" != 0 ]; then failed=$((failed + 1)); return; fi
  python3 - "$name" "$EVIDENCE/$name.log" <<'PY'
import pathlib, re, sys
name, p = sys.argv[1], pathlib.Path(sys.argv[2])
text = p.read_text(errors="replace")
passed = sum(int(x) for x in re.findall(r"test result: ok\. (\d+) passed;", text))
if "Undefined Behavior" in text or passed == 0:
    print(f"{name}: PASSED_COUNT={passed} UB={('Undefined Behavior' in text)}")
    sys.exit(1)
print(f"{name}: PASSED_COUNT={passed}")
PY
  [ $? = 0 ] || failed=$((failed + 1))
}

run_miri miri-x86_64-strict x86_64-unknown-linux-gnu "-Zmiri-strict-provenance" "${FILTERS[@]}"
run_miri miri-x86_64-tree x86_64-unknown-linux-gnu "-Zmiri-strict-provenance -Zmiri-tree-borrows" "${FILTERS[@]}"
run_miri miri-i686-strict i686-unknown-linux-gnu "-Zmiri-strict-provenance" "${FILTERS[@]}"
run_miri miri-s390x-strict s390x-unknown-linux-gnu "-Zmiri-strict-provenance" "${FILTERS[@]}"
run_miri miri-x86_64-extra-strict x86_64-unknown-linux-gnu "-Zmiri-strict-provenance" "compare::tests" "display::tests"

echo "miri failures: $failed" | tee "$EVIDENCE/miri-summary.txt"
exit "$failed"
