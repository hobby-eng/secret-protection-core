#!/usr/bin/env bash
# KIMI-AUD-088: AddressSanitizer on the Linux x86-64 suite, the exact command of docs/audits/TARGETS.md
# with its 17 named exclusions, all features and the pinned nightly. Checks that no test failed, no
# sanitizer error was reported and a non-zero number of tests ran. Exits non-zero otherwise.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/common.sh"
set +e
cd "$SNAPSHOT"

rec --name asan-suite --timeout 3600 --mem 10G --min-mem-gb 3.5 \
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

# ThreadSanitizer (std built with -Zbuild-std) on pure in-process unit tests, 4 harness threads.
# Process-spawning, seccomp/dumpable and custom-stack-switch tests are excluded because TSan
# interceptors do not compose with those mechanisms.
TSAN_FILTERS=(
  "memory::tests::a_limit" "memory::tests::a_proc" "memory::tests::the_lock"
  "memory::tests::the_figure_is_the_least" "worker::tests::a_setting"
  "worker::tests::a_report_of_other" "worker::tests::whole_process" "worker::tests::a_required_thread"
  "protect::options" "input::tests::utf8" "input::tests::utf16" "input::tests::the_count"
  "input::tests::keystrokes_cross" "os::allocator" "swap::cgroup::tests::a_group_is_read"
  "swap::cgroup::tests::a_group_lies" "swap::cgroup::tests::a_limit_of_the_memory"
  "swap::tests::page_files" "swap::tests::a_write_after" "swap::tests::mac_swap"
  "compare::tests" "display::tests"
)
rec --name tsan-suite --timeout 2400 --mem 8G --min-mem-gb 3.0   --env CARGO_TARGET_DIR="$WORK_BASE/target-tsan" --env CARGO_BUILD_JOBS=2   --env RUSTFLAGS="-Zsanitizer=thread" --env RUSTDOCFLAGS="-Zsanitizer=thread"   --env TSAN_OPTIONS="halt_on_error=1" --   cargo "+$NIGHTLY" test -Zbuild-std --target x86_64-unknown-linux-gnu --locked --all-features --lib --   --test-threads=4 "${TSAN_FILTERS[@]}"
tsan_status=$?
rec_direct --name tsan-verify --timeout 120 -- python3 -c '
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(errors="replace")
results = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed", text)
passed = sum(int(r[0]) for r in results)
failed = sum(int(r[1]) for r in results)
tsan_errors = len(re.findall(r"WARNING: ThreadSanitizer|SUMMARY: ThreadSanitizer", text))
print(f"tsan passed={passed} failed={failed} tsan_error_lines={tsan_errors} cargo_exit={sys.argv[2]}")
sys.exit(0 if results and passed > 0 and failed == 0 and tsan_errors == 0 and sys.argv[2] == "0" else 1)
' "$EVIDENCE/tsan-suite.log" "$tsan_status" || tsan_verify_failed=1
echo "tsan cargo exit: $tsan_status; verify failure: ${tsan_verify_failed:-0}" | tee "$EVIDENCE/tsan-summary.txt"

# cargo -Z careful (std rebuilt with debug assertions) on pure data/encoding unit tests.
rec --name careful-lib-tests --timeout 2400 --mem 8G --min-mem-gb 3.0   --env CARGO_TARGET_DIR="$WORK_BASE/target-careful" --env CARGO_BUILD_JOBS=2   --env RUST_TEST_THREADS=2 --   cargo "+$NIGHTLY" test -Z careful --locked --all-features --lib --target x86_64-unknown-linux-gnu --   compare:: display:: input:: memory:: swap:: --test-threads=2
careful_status=$?
rec_direct --name careful-verify --timeout 120 -- python3 -c '
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(errors="replace")
results = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed", text)
passed = sum(int(r[0]) for r in results)
failed = sum(int(r[1]) for r in results)
rebuilt = bool(re.search(r"Compiling (core|std) v0\.0\.0", text))
print(f"careful passed={passed} failed={failed} std_rebuilt_from_src={rebuilt} cargo_exit={sys.argv[2]}")
sys.exit(0 if results and passed > 0 and failed == 0 and rebuilt and sys.argv[2] == "0" else 1)
' "$EVIDENCE/careful-lib-tests.log" "$careful_status" || careful_verify_failed=1
echo "careful cargo exit: $careful_status; verify failure: ${careful_verify_failed:-0}" | tee "$EVIDENCE/careful-summary.txt"

[ "$status" = 0 ] && [ "${failed_verify:-0}" = 0 ] && [ "${tsan_verify_failed:-0}" = 0 ] && [ "${careful_verify_failed:-0}" = 0 ]
