#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${CARGO_TARGET_DIR:?set a dedicated target directory}"
profile=$1
target="$CARGO_TARGET_DIR/$profile"
paths=(-L "dependency=$target/deps")
for path in "$target"/build/*/*/out; do
    if [[ -d "$path" ]]; then paths+=(-L "dependency=$path"); fi
done
flags=(-C opt-level=2)
if [[ "$profile" == release ]]; then
    flags=(-C opt-level=3 -C panic=abort -C lto)
elif [[ "$profile" != debug ]]; then
    exit 2
fi
build93() {
    rustc --edition=2024 -Dwarnings "${flags[@]}" "${paths[@]}" \
        --extern "secret_protection_core=$target/libsecret_protection_core.rlib" \
        "$1" -o "$2"
    sha256sum "$2"
}
build93 "$here/../AUD-092/end.rs" "$target/aud093-pty"
python3 -IB "$here/pty_check.py" "$target/aud093-pty"
python3 -IB "$here/ucd.py" /usr/share/unicode "$target/aud093-ucd"
build93 "$here/sequence.rs" "$target/aud093-sequence"
"$target/aud093-sequence" "$target/aud093-ucd"
