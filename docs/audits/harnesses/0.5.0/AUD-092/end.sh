#!/usr/bin/env bash
set -euo pipefail
dir=$(cd "$(dirname "$0")" && pwd)
profile=${2:-debug}
root=${CARGO_TARGET_DIR:?use a dedicated target directory}/$profile
paths=(-L "dependency=$root/deps")
for sub in "$root"/build/*/*/out; do
    [[ ! -d "$sub" ]] || paths+=(-L "dependency=$sub")
done
flags=()
case "$profile" in
    debug) ;;
    release) flags=(-C opt-level=3 -C panic=abort -C lto) ;;
    *) exit 2 ;;
esac
rustc --edition=2024 -D warnings "${flags[@]}" "${paths[@]}" \
    --extern "secret_protection_core=$1" "$dir/end.rs" -o "$root/aud092-end"
python3 -IB "$dir/end.py" "$root/aud092-end"
