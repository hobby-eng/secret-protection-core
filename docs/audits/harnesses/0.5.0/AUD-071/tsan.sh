#!/usr/bin/env bash
# AUD-071, beyond version 2's ordinary audit: ThreadSanitizer on the library's unit tests, all
# features, the pinned nightly, one record (run-command.sh). Data races and signal-unsafe calls in
# signal handlers are its reports. Exits with the test run's status.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2} RUST_TEST_THREADS=${RUST_TEST_THREADS:-2}
docs/audits/harnesses/0.5.0/AUD-071/run-command.sh tsan env TSAN_OPTIONS="second_deadlock_stack=1" \
  RUSTFLAGS=-Zsanitizer=thread RUSTDOCFLAGS=-Zsanitizer=thread \
  cargo +nightly-2026-12-19 test -Zbuild-std --target x86_64-unknown-linux-gnu --locked \
  --all-features --lib --no-fail-fast
