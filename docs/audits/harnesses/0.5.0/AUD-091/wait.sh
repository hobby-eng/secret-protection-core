#!/usr/bin/env bash
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
root=${CARGO_TARGET_DIR:?use a dedicated target directory}/debug
paths=(-L "dependency=$root/deps")
for sub in "$root"/build/*/*/out;do
    [[ ! -d "$sub" ]] || paths+=(-L "dependency=$sub")
done
rustc --edition=2024 -D warnings "${paths[@]}" --extern "secret_protection_core=$1" \
    "$dir/wait.rs" -o "$root/aud091-wait"
python3 -IB "$dir/wait.py" "$root/aud091-wait"
