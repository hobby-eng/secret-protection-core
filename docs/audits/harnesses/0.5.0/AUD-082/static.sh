#!/usr/bin/env bash
# AUD-082: the formatting, the lints and the documentation of every target, the declared minimum
# Rust, each feature alone and the lints beyond the gate. One record per command in
# docs/audits/AUD-082-evidence/ (run-command.sh). Exits non-zero when any command failed, but for
# the lints beyond the gate, which are counted, not enforced.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
run=docs/audits/harnesses/0.5.0/AUD-082/run-command.sh
dprint=${DPRINT:-dprint}
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
failed=0
step() { "$run" "$@" || failed=$((failed + 1)); }

step fmt cargo fmt --check
step fmt-fuzz cargo fmt --manifest-path fuzz/Cargo.toml --check
step fmt-wasm cargo fmt --manifest-path wasm/Cargo.toml --check
step dprint "$dprint" check
step clippy-host-default cargo clippy --locked --all-targets -- -D warnings
step clippy-host-all-features cargo clippy --locked --all-targets --all-features -- -D warnings
targets="i686-unknown-linux-gnu aarch64-unknown-linux-gnu armv5te-unknown-linux-gnueabi
  aarch64-linux-android x86_64-linux-android aarch64-apple-darwin x86_64-apple-darwin
  aarch64-apple-ios aarch64-apple-ios-sim x86_64-pc-windows-msvc aarch64-pc-windows-msvc
  x86_64-pc-windows-gnu wasm32-unknown-unknown"
for target in $targets; do
  step "clippy-$target" cargo clippy --locked --all-targets --all-features --target "$target" -- -D warnings
done
step clippy-fuzz env RUSTFLAGS="--cfg fuzzing" cargo clippy --locked --manifest-path fuzz/Cargo.toml --bins -- -D warnings
step clippy-wasm-harness cargo clippy --locked --manifest-path wasm/Cargo.toml --target wasm32-unknown-unknown -- -D warnings
for target in x86_64-unknown-linux-gnu $targets; do
  step "rustdoc-$target" env RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features --target "$target"
done
step msrv-1.100.0 cargo +1.100.0 check --locked --all-targets --all-features
step features-none cargo check --locked --lib
step features-nfkd cargo check --locked --lib --features nfkd
step features-fault-injection cargo check --locked --lib --features fault-injection
# Counted and triaged, not enforced: their exit status does not count.
for target in x86_64-unknown-linux-gnu x86_64-pc-windows-msvc aarch64-apple-darwin i686-unknown-linux-gnu; do
  "$run" "lints-beyond-$target" cargo clippy --locked --lib --all-features --target "$target" -- \
    -W clippy::arithmetic_side_effects -W clippy::cast_possible_truncation -W clippy::cast_sign_loss \
    -W clippy::cast_possible_wrap -W clippy::indexing_slicing -W clippy::string_slice \
    -W clippy::mem_forget -W clippy::multiple_unsafe_ops_per_block -W unsafe_op_in_unsafe_fn || true
done
echo "failed commands: $failed"
exit "$failed"
