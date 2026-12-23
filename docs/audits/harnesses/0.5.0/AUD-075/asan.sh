#!/usr/bin/env bash
# AUD-075: AddressSanitizer on the Linux x86-64 suite, the command of docs/audits/TARGETS.md with its
# 17 exclusions, all features and the pinned nightly (record `asan`). At f80b51f it fails on one check,
# whose data limit of 1 TiB lies below what the sanitizer itself maps, so the program with that check
# runs once more without it (record `asan-isolation`). Exits non-zero when any other check failed,
# when a report of the sanitizer's shows a fault of memory, or when the second run failed.
# ONLY=isolation runs the second alone.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2} RUST_TEST_THREADS=${RUST_TEST_THREADS:-2}
evidence=${EVIDENCE:-docs/audits/AUD-075-evidence}
run=docs/audits/harnesses/0.5.0/AUD-075/run-command.sh
test=(env ASAN_OPTIONS=detect_leaks=0 RUSTFLAGS=-Zsanitizer=address RUSTDOCFLAGS=-Zsanitizer=address
  cargo +nightly-2026-12-19 test -Zbuild-std --target x86_64-unknown-linux-gnu --locked
  --all-features --no-fail-fast)
skips=(
  --skip "a reading counts as unlocked only what its reader may have written"
  --skip the_kernel_refuses_a_work_area_under_a_limit_of_nothing
  --skip "a lock of a work area or a stack refused while kept pages fill the limit holds once they go back, none otherwise"
  --skip "locking all memory is reported as the kernel answered"
  --skip "a secret works under every lock limit and says whether it is locked"
  --skip "the room to lock falls by what a locked work area takes"
  --skip "the work area lies on pages of its own, locked where the limit allows"
  --skip work_runs_on_a_protected_stack_and_panics_come_back
  --skip "the memory limit and the controlling terminal are given up as asked"
  --skip "the memory available counts the soft data limit"
  --skip a_cleared_stack_holds_none_of_the_work
  --skip clear_stack_alone_clears_what_the_work_left
  --skip locals_of_the_closure_itself_are_cleared_too
  --skip a_panic_unwinding_out_of_the_work_clears_the_stack_too
  --skip "a clearing of the main thread deeper than its stack stops above its end"
  --skip "a clearing of the main stack leaves none of its work"
  --skip no_upper_half_of_a_vector_register_holds_the_work_after_a_clearing
)
limit="a memory limit past 64 GiB reaches the system whole"
failed=0
if [ "${ONLY:-}" != isolation ]; then
  "$run" asan "${test[@]}" -- "${skips[@]}"
  grep -E '\.\.\. FAILED' "$evidence/asan.log" | grep -vF "$limit" && failed=1
  grep -E 'ERROR: AddressSanitizer: |SUMMARY: AddressSanitizer' "$evidence/asan.log" && failed=1
fi
"$run" asan-isolation "${test[@]}" --test isolation -- "${skips[@]}" --skip "$limit" || failed=1
exit "$failed"
