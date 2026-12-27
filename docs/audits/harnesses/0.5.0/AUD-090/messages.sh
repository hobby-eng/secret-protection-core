#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${CARGO_TARGET_DIR:?set a dedicated target directory}"
cargo build --locked --lib
root="$CARGO_TARGET_DIR/debug"
paths=(-L "dependency=$root/deps")
for dir in "$root"/build/*/*/out; do
    if [[ -d "$dir" ]]; then
        paths+=(-L "dependency=$dir")
    fi
done
rustc --edition=2024 -D warnings "${paths[@]}" \
    --extern "secret_protection_core=$root/libsecret_protection_core.rlib" \
    "$here/messages.rs" -o "$root/aud090-messages"
"$root/aud090-messages"
