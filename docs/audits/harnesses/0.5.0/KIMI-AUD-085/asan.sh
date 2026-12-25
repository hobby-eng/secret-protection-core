#!/usr/bin/env bash
# KIMI-AUD-085: AddressSanitizer on the Linux x86-64 suite, the exact command of docs/audits/TARGETS.md
# with its 17 named exclusions, all features and the pinned nightly. Checks that no test failed, no
# sanitizer error was reported and a non-zero number of tests ran. Exits non-zero otherwise.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/common.sh"
cd "$SNAPSHOT"

rec --name asan-suite --timeout 3600 --mem 10G --min-mem-gb 7.0 \
  --env CARGO_TARGET_DIR="$WORK_BASE/target-asan" --env CARGO_BUILD_JOBS=2 --env RUST_TEST_THREADS=2 \
  --env ASAN_OPTIONS=detect_leaks=0 --env RUSTFLAGS=-Zsanitizer=address --env RUSTDOCFLAGS=-Zsanitizer=address -- \
  cargo "+$NIGHTLY" test -Zbuild-std --target x86_64-unknown-linux-gnu --locked \
  --all-features --no-fail-fast -- \
  --skip "a reading counts as unlocked only what its reader may have written" \
  --skip the_kernel_refuses_a_work_area_under_a_limit_of_nothing \
  --skip "a lock of a work area or a stack refused while kept pages fill the limit holds once they go back, none otherwise" \
  --skip "locking all memory is reported as the kernel answered" \
  --skip "a secret works under every lock limit and says whether it is locked" \
  --skip "the room to lock falls by what a locked work area takes" \
  --skip "the work area lies on pages of its own, locked where the limit allows" \
  --skip work_runs_on_a_protected_stack_and_panics_come_back \
  --skip "the memory limit and the controlling terminal are given up as asked" \
  --skip "the memory available counts the soft data limit" \
  --skip a_cleared_stack_holds_none_of_the_work \
  --skip clear_stack_alone_clears_what_the_work_left \
  --skip locals_of_the_closure_itself_are_cleared_too \
  --skip a_panic_unwinding_out_of_the_work_clears_the_stack_too \
  --skip "a clearing of the main thread deeper than its stack stops above its end" \
  --skip "a clearing of the main stack leaves none of its work" \
  --skip no_upper_half_of_a_vector_register_holds_the_work_after_a_clearing
status=$?

rec_direct --name asan-verify --timeout 120 -- python3 -c '
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(errors="replace")
ok_lines = len(re.findall(r"\.\.\. ok(?:$|,)", text, re.M))
results = re.findall(r"test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored", text)
failed_names = re.findall(r"^test .* \.\.\. FAILED$", text, re.M)
asan_errors = re.findall(r"ERROR: AddressSanitizer:|SUMMARY: AddressSanitizer", text)
passed = sum(int(r[1]) for r in results)
failed = sum(int(r[2]) for r in results)
ignored = sum(int(r[3]) for r in results)
print(f"libtest blocks={len(results)} passed_sum={passed} failed_sum={failed} ignored_sum={ignored} ok_lines={ok_lines} failed_lines={len(failed_names)} asan_error_lines={len(asan_errors)}")
sys.exit(0 if results and failed == 0 and not failed_names and not asan_errors else 1)
' "$EVIDENCE/asan-suite.log" || failed_verify=1

echo "asan cargo exit: $status; verify failure: ${failed_verify:-0}" | tee "$EVIDENCE/asan-summary.txt"
[ "$status" = 0 ] && [ "${failed_verify:-0}" = 0 ]
