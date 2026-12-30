#!/usr/bin/env bash
# Clippy with the default features, warnings as errors, for this machine and for every other target that
# the project builds for: those of rust-toolchain.toml and the three that CI builds on runners of their
# own; then each feature alone, the fuzz targets and the WebAssembly checks. TREE: the source. WORK: where
# builds lie. PART: targets or rest, both by default. Exits non-zero where one of them has a warning.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tree=$(realpath "${TREE:-$here/../../../../../..}"); work=$(realpath -m "${WORK:?a folder on a disk}")
mkdir -p "$work" && cd "$tree" || exit 2
export CARGO_TARGET_DIR=$work/lint
mapfile -t targets < <(sed -n 's/^  "\(.*\)",$/\1/p' rust-toolchain.toml)
[ "${#targets[@]}" -ge 10 ] || { echo "rust-toolchain.toml names only ${#targets[@]} targets"; exit 2; }
targets+=(aarch64-unknown-linux-gnu x86_64-pc-windows-msvc aarch64-pc-windows-msvc)
failed=0
one() { # NAME ARGUMENTS...
  local name=$1; shift
  cargo clippy --locked "$@" -- -D warnings; local e=$?
  echo "== $name: exit $e"; [ "$e" = 0 ] || failed=$((failed + 1))
}
if [ "${PART:-targets}" = targets ]; then
  one "this machine" --all-targets
  for target in "${targets[@]}"; do one "$target" --all-targets --target "$target"; done
fi
if [ "${PART:-rest}" = rest ]; then
  for feature in nfkd fault-injection; do one "$feature alone" --all-targets --features "$feature"; done
  one "the WebAssembly checks" --manifest-path wasm/Cargo.toml --target wasm32-unknown-unknown
  RUSTFLAGS="--cfg fuzzing" one "the fuzz targets" --manifest-path fuzz/Cargo.toml --bins
fi
echo "failed: $failed"; [ "$failed" = 0 ]
