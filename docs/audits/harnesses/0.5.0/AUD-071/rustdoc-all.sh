#!/usr/bin/env bash
# AUD-071: rustdoc with warnings denied for each target the crate is built for that static.sh left
# out; one record per target (run-command.sh). Exits non-zero when any target's docs fail.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
failed=0
for target in aarch64-unknown-linux-gnu i686-unknown-linux-gnu armv5te-unknown-linux-gnueabi \
  aarch64-linux-android x86_64-linux-android x86_64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim \
  aarch64-pc-windows-msvc x86_64-pc-windows-gnu; do
  docs/audits/harnesses/0.5.0/AUD-071/run-command.sh "rustdoc-$target" env RUSTDOCFLAGS="-D warnings" \
    cargo doc --locked --no-deps --all-features --target "$target" || failed=$((failed + 1))
done
echo "failed targets: $failed"
exit "$failed"
