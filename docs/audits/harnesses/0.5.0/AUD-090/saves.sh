#!/usr/bin/env bash
# Call from the project root under run-capped, using a dedicated Cargo target.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${CARGO_TARGET_DIR:?set a dedicated target directory}"
for profile in debug release; do
    flags=()
    options=()
    if [[ "$profile" = release ]]; then
        flags=(--release)
        options=(-C opt-level=3 -C panic=abort)
    fi
    cargo build --locked --lib "${flags[@]}"
    root="$CARGO_TARGET_DIR/$profile"
    paths=(-L "dependency=$root/deps")
    for dir in "$root"/build/*/*/out; do
        if [[ -d "$dir" ]]; then
            paths+=(-L "dependency=$dir")
        fi
    done
    rustc --edition=2024 -D warnings "${options[@]}" "${paths[@]}" \
        --extern "secret_protection_core=$root/libsecret_protection_core.rlib" \
        "$here/saves.rs" -o "$root/aud090-saves"
    (cd "$root" && ./aud090-saves)
done
