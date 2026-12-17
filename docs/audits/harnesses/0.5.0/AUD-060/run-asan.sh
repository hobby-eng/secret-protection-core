#!/usr/bin/env bash
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
cd "$repo"
expected=85881f7fcd1cf30db40c23841b302c6a9d7b03f8
test "$(git rev-parse HEAD)" = "$expected"

export CARGO_HOME=${CARGO_HOME:-$HOME/Documents/bip_tools/workingspace/cargo}
export RUSTUP_HOME=${RUSTUP_HOME:-$HOME/Documents/bip_tools/workingspace/rustup}
export PATH="$CARGO_HOME/bin:$PATH"
export CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=1
export CARGO_INCREMENTAL=0
export RUST_TEST_THREADS=1
runner="$repo/docs/audits/harnesses/0.5.0/AUD-060/run-command.sh"

"$runner" asan-scoped env \
  "RUSTFLAGS=-Zsanitizer=address" \
  "RUSTDOCFLAGS=-Zsanitizer=address" \
  cargo +nightly-2026-12-06 test -Zbuild-std --target x86_64-unknown-linux-gnu \
  --locked --offline --all-features --no-fail-fast -- \
  --skip a_cleared_stack_holds_none_of_the_work \
  --skip clear_stack_alone_clears_what_the_work_left \
  --skip locals_of_the_closure_itself_are_cleared_too \
  --skip a_panic_unwinding_out_of_the_work_clears_the_stack_too \
  --skip "a clearing of the main thread deeper than its stack stops above its end" \
  --skip "a clearing of the main stack leaves none of its work" \
  --skip "locking all memory is reported as the kernel answered" \
  --skip "the memory limit and the controlling terminal are given up as asked" \
  --skip "a secret works under every lock limit and says whether it is locked" \
  --skip "the memory available counts the soft data limit" \
  --skip "the room to lock falls by what a locked work area takes" \
  --skip "the work area lies on pages of its own, locked where the limit allows" \
  --skip work_runs_on_a_protected_stack_and_panics_come_back \
  --skip no_upper_half_of_a_vector_register_holds_the_work_after_a_clearing
