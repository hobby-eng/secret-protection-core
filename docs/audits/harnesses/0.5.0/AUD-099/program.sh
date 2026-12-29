#!/usr/bin/env bash
# program.sh NAME [CRATE]: builds NAME.rs of this folder against the repository, or the copy of it at
# CRATE, and prints the program's path. WORK: a new folder on a disk. DEPENDS: one more dependency, a
# line of Cargo.toml. TARGET: another target than the host's, built with cargo-zigbuild.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(git -C "$HERE" rev-parse --show-toplevel); CRATE=$(realpath "${2:-$ROOT}")
at=$(realpath -m "${WORK:?}")/$1-$(sha256sum <<< "$CRATE" | cut -c1-8); mkdir -p "$at/src"
cp "$HERE/$1.rs" "$at/src/main.rs"; cp "$ROOT/Cargo.lock" "$ROOT/rust-toolchain.toml" "$at/"
printf '[package]\nname = "%s"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n[workspace]\n[dependencies]\nsecret-protection-core = { path = "%s" }\n%s\n' "$1" "$CRATE" "${DEPENDS:-}" > "$at/Cargo.toml"
cd "$at"; export CARGO_TARGET_DIR=$at/target CARGO_NET_OFFLINE=true
if [ -n "${TARGET:-}" ]; then cargo zigbuild --quiet --target "$TARGET" >&2; echo "$at/target/$TARGET/debug/$1.exe"; else cargo build --quiet >&2; echo "$at/target/debug/$1"; fi
