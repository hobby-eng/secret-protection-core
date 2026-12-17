#!/usr/bin/env bash
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
cd "$repo"
expected=85881f7fcd1cf30db40c23841b302c6a9d7b03f8
test "$(git rev-parse HEAD)" = "$expected"

export CARGO_HOME=${CARGO_HOME:-$HOME/Documents/bip_tools/workingspace/cargo}
export RUSTUP_HOME=${RUSTUP_HOME:-$HOME/Documents/bip_tools/workingspace/rustup}
export DPRINT_CACHE_DIR=${DPRINT_CACHE_DIR:-$HOME/Documents/bip_tools/workingspace/dprint/cache}
export PATH="$HOME/.local/bin:$HOME/Documents/bip_tools/workingspace/dprint/0.63.0:$CARGO_HOME/bin:$PATH"
export CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=1
export CARGO_INCREMENTAL=0
export RUST_TEST_THREADS=1

runner="$repo/docs/audits/harnesses/0.5.0/AUD-060/run-command.sh"
capped=()
if command -v run-capped >/dev/null 2>&1; then
  capped=(run-capped)
fi
failed=0
run() {
  local name=$1
  shift
  "$runner" "$name" "${capped[@]}" "$@" || failed=1
}

run fmt-root cargo fmt --check
run fmt-fuzz cargo fmt --manifest-path fuzz/Cargo.toml --check
run fmt-wasm cargo fmt --manifest-path wasm/Cargo.toml --check
run fmt-docs dprint check
run metadata cargo metadata --locked --offline --all-features --format-version 1
run clippy-host cargo clippy --locked --all-targets -- -D warnings
run clippy-host-all-features cargo clippy --locked --all-targets --all-features -- -D warnings
run clippy-fuzz env "RUSTFLAGS=--cfg fuzzing" cargo clippy --locked --manifest-path fuzz/Cargo.toml --bins -- -D warnings
run clippy-wasm cargo clippy --locked --manifest-path wasm/Cargo.toml --target wasm32-unknown-unknown -- -D warnings
while read -r target; do
  test -n "$target"
  run "clippy-$target" cargo clippy --locked --all-targets --all-features --target "$target" -- -D warnings
done < <(sed -n 's/^  "\(.*\)",$/\1/p' rust-toolchain.toml)
run test-debug cargo test --locked --offline --no-fail-fast
run test-fault-doc cargo test --locked --offline --features fault-injection --doc fault_injection
run test-nfkd cargo test --locked --offline --features nfkd --lib nfkd::
run test-release cargo test --locked --offline --release --no-fail-fast
run test-cgroup cargo test --locked --offline --lib limits_come_only_from_the_process_own_folder -- --nocapture
run abort-build cargo build --locked --offline --release --example abort_on_panic
run abort-isolation env SECRET_PROTECTION_CORE_ABORT_EXAMPLE="$repo/target/release/examples/abort_on_panic" cargo test --locked --offline --test isolation
run test-release-stack cargo test --locked --offline --release --lib -- --nocapture stack:: os::registers
run build-wasm cargo build --locked --offline --release --manifest-path wasm/Cargo.toml --target wasm32-unknown-unknown
run test-wasm node wasm/run.mjs wasm/target/wasm32-unknown-unknown/release/secret_protection_core_wasm_checks.wasm
run audit-root cargo audit --no-fetch --file Cargo.lock
run audit-fuzz cargo audit --no-fetch --file fuzz/Cargo.lock
run audit-wasm cargo audit --no-fetch --file wasm/Cargo.lock
run semver cargo semver-checks check-release --baseline-version 0.4.1
run msrv cargo +1.100.0 check --locked --offline --all-features
run package-list cargo package --locked --list
run package cargo package --locked --offline

exit "$failed"
