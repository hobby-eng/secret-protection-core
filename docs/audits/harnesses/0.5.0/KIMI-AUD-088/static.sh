#!/usr/bin/env bash
# KIMI-AUD-088 (AUD-085): formatting, third-party notices, action pins, Clippy on every row of the
# target matrix (default and all features for rust-toolchain.toml targets, all features for every
# TARGETS.md target), rustdoc for every TARGETS.md target, fuzz and wasm lints, declared MSRV,
# feature combinations and lints beyond the gate (counted and triaged, not enforced).
# Runs in SNAPSHOT (the extracted reviewed tree); keeps build output in STATIC_TARGET outside it.
# Exits non-zero when a gate command fails or any rustdoc/clippy/fmt/dprint check fails.
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/common.sh"
set +e
cd "$SNAPSHOT"
export CARGO_BUILD_JOBS=2
failed=0
step() { rec --evidence "$EVIDENCE" --name "$1" --cwd "$SNAPSHOT" --timeout 1800 --mem 8G --env CARGO_TARGET_DIR="$STATIC_TARGET" --env CARGO_BUILD_JOBS=2 -- "${@:2}" || failed=$((failed + 1)); }

step rustc-version rustc -vV
step fmt cargo fmt --check
step fmt-fuzz cargo fmt --manifest-path fuzz/Cargo.toml --check
step fmt-wasm cargo fmt --manifest-path wasm/Cargo.toml --check
step dprint-0.67.1 env DPRINT_CACHE_DIR="$DPRINT_CACHE_DIR" "$DPRINT_BIN" check
step dprint-0.63.0 env DPRINT_CACHE_DIR="$DPRINT_CACHE_DIR" "$WS_HOME/workingspace/dprint/0.63.0/dprint" check

step notices python3 "$HARNESS_DIR/notices_check.py" "$SNAPSHOT"

step action-pins node "$WS_HOME/.github/scripts/verify-action-pins.mjs" "$SNAPSHOT"

mapfile -t ALL_TARGETS < <("$HARNESS_DIR/targets.sh" | tr ' ' '\n')
HOST=x86_64-unknown-linux-gnu

step clippy-host-default cargo clippy --locked --all-targets -- -D warnings
step clippy-host-all-features cargo clippy --locked --all-targets --all-features -- -D warnings

# Default features for rust-toolchain.toml targets, as the repository AGENTS.md lists them.
TOOLCHAIN_TARGETS=$(sed -n 's/^  "\(.*\)",$/\1/p' rust-toolchain.toml)
for target in $TOOLCHAIN_TARGETS; do
  [ "$target" = "$HOST" ] && continue
  step "clippy-default-$target" cargo clippy --locked --all-targets --target "$target" -- -D warnings
done

for target in "${ALL_TARGETS[@]}"; do
  [ "$target" = "$HOST" ] && continue
  step "clippy-all-$target" cargo clippy --locked --all-targets --all-features --target "$target" -- -D warnings
done
# Targets CI lints on their own native runners though they are not in rust-toolchain.toml: already
# in ALL_TARGETS (aarch64-unknown-linux-gnu, aarch64-pc-windows-msvc, x86_64-pc-windows-msvc).

step clippy-fuzz env RUSTFLAGS="--cfg fuzzing" cargo clippy --locked --manifest-path fuzz/Cargo.toml --bins --target-dir "$STATIC_TARGET/fuzz-clippy" -- -D warnings
step clippy-wasm cargo clippy --locked --manifest-path wasm/Cargo.toml --target wasm32-unknown-unknown --target-dir "$STATIC_TARGET/wasm-clippy" -- -D warnings

step rustdoc-host env RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features
for target in "${ALL_TARGETS[@]}"; do
  [ "$target" = "$HOST" ] && continue
  step "rustdoc-$target" env RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features --target "$target"
done

step msrv-1.100.0 cargo +1.100.0 check --locked --all-targets --all-features
for target in "$HOST" i686-unknown-linux-gnu wasm32-unknown-unknown; do
  suffix=""; [ "$target" = "$HOST" ] || suffix="-$target"
  args=(); [ "$target" = "$HOST" ] || args=(--target "$target")
  step "features-none$suffix" cargo check --locked --lib --no-default-features "${args[@]}"
  step "features-nfkd$suffix" cargo check --locked --lib --no-default-features --features nfkd "${args[@]}"
  step "features-fault-injection$suffix" cargo check --locked --lib --no-default-features --features fault-injection "${args[@]}"
done

for target in x86_64-unknown-linux-gnu x86_64-pc-windows-msvc aarch64-apple-darwin i686-unknown-linux-gnu; do
  rec --evidence "$EVIDENCE" --name "lints-beyond-$target" --cwd "$SNAPSHOT" --timeout 1800 --mem 8G \
    --env CARGO_TARGET_DIR="$STATIC_TARGET/beyond" --env CARGO_BUILD_JOBS=2 -- \
    cargo clippy --locked --lib --all-features --target "$target" -- \
    -W clippy::arithmetic_side_effects -W clippy::cast_possible_truncation -W clippy::cast_sign_loss \
    -W clippy::cast_possible_wrap -W clippy::indexing_slicing -W clippy::string_slice \
    -W clippy::mem_forget -W clippy::multiple_unsafe_ops_per_block -W unsafe_op_in_unsafe_fn || true
done

echo "static gate commands failed: $failed" | tee "$EVIDENCE/static-summary.txt"
exit "$failed"
