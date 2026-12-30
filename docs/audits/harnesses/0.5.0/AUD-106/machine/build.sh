#!/usr/bin/env bash
# Builds the consumer's archive for each target named, or for the three that were read, and lists the
# branches, divisions, selects and calls of every path with `deep-checks machine-code`. From the
# repository's root: build.sh OUT DEEP_CHECKS [TARGET...]
# MORE holds further names, separated by `|`: without LTO the library's functions stay apart.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$1 tool=$2
shift 2
[ $# -gt 0 ] || set -- x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu wasm32-unknown-unknown
mkdir -p "$out"
archives=()
for target in "$@"; do
  cargo rustc --locked --offline --release --lib --crate-type staticlib --target "$target" \
    --manifest-path "$here/consumer/Cargo.toml" --target-dir "$out/target"
  mkdir -p "$out/$target"
  # `machine_consumer.lib` for MSVC, `libmachine_consumer.a` for the others.
  for archive in "$out/target/$target/release/"{lib,}machine_consumer.{a,lib}; do
    if [ -f "$archive" ]; then cp "$archive" "$out/$target/$target.a"; fi
  done
  archives+=(--artifact "$out/$target/$target.a")
done
# The tool ends with 1 where a name is in no function of an archive. `zeroize::` and
# `os::registers` are not asked for, as they are inlined into the functions below on some targets.
names=()
IFS='|' read -ra more <<<"${MORE:-}"
for name in "${more[@]}"; do names+=(--function "$name"); done
"$tool" machine-code "${archives[@]}" --out "$out/extracts" "${names[@]}" \
  --function secret_path_ --function control_ --function subtle:: \
  --function secret_protection_core::stack::
