#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${CARGO_TARGET_DIR:?set a dedicated target directory}"
cargo rustc --locked --lib -- --cfg fuzzing
root="$CARGO_TARGET_DIR/debug"
paths=(-L "dependency=$root/deps")
for dir in "$root"/build/*/*/out; do
    if [[ -d "$dir" ]]; then
        paths+=(-L "dependency=$dir")
    fi
done
rustc --edition=2024 -D warnings "${paths[@]}" \
    --extern "secret_protection_core=$root/libsecret_protection_core.rlib" \
    "$here/clients.rs" -o "$root/aud091-clients"
(cd "$root" && ./aud091-clients)
