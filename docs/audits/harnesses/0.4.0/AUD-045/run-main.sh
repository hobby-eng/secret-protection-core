#!/usr/bin/env bash
set -euo pipefail

repo=$(git rev-parse --show-toplevel)
cd "$repo"
expected=496095606e0bfdc63bee58294b24b17982407a67
test "$(git rev-parse HEAD)" = "$expected"

evidence=docs/audits/AUD-045-evidence
mkdir -p "$evidence"
export CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=1
export CARGO_INCREMENTAL=0
export RUST_TEST_THREADS=1

run() {
  local name=$1
  shift
  "$@" >"$evidence/AUD-045-harness-$name.log" 2>&1
}

run fmt-root cargo fmt --check
run fmt-fuzz cargo fmt --manifest-path fuzz/Cargo.toml --check
run fmt-wasm cargo fmt --manifest-path wasm/Cargo.toml --check
run fmt-docs dprint check
run metadata cargo metadata --locked --offline --all-features --format-version 1
run audit-root cargo audit --no-fetch --file Cargo.lock
run audit-fuzz cargo audit --no-fetch --file fuzz/Cargo.lock
run audit-wasm cargo audit --no-fetch --file wasm/Cargo.lock
run deny-root cargo deny --manifest-path Cargo.toml --locked --offline check advisories bans sources
run deny-fuzz cargo deny --manifest-path fuzz/Cargo.toml --locked --offline check advisories bans sources
run deny-wasm cargo deny --manifest-path wasm/Cargo.toml --locked --offline check advisories bans sources
run test-debug cargo test --locked --offline --no-fail-fast
run test-fault-doc cargo test --locked --offline --features fault-injection --doc fault_injection
run test-nfkd cargo test --locked --offline --features nfkd --lib nfkd::
run test-release cargo test --locked --offline --release --no-fail-fast
run abort-build cargo build --locked --offline --release --example abort_on_panic
SECRET_PROTECTION_CORE_ABORT_EXAMPLE="$PWD/target/release/examples/abort_on_panic" \
  run abort-isolation cargo test --locked --offline --test isolation
