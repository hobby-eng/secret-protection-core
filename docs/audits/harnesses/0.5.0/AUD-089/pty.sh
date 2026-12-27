#!/usr/bin/env bash
# Compare native Linux terminal reads and both public control sequence queries.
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
for case in terminal screen; do
    rustc --edition=2024 -D warnings "${paths[@]}" \
        --extern "secret_protection_core=$root/libsecret_protection_core.rlib" \
        "$here/$case.rs" -o "$root/aud089-$case"
    python3 -IB "$here/$case.py" "$root/aud089-$case"
done
