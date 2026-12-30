#!/usr/bin/env bash
set -euo pipefail
folder=$(cd "$(dirname "$0")" && pwd)
target=wasm32-unknown-unknown
root=$CARGO_TARGET_DIR/$target/debug
cargo build --locked --target "$target" --lib --features nfkd
paths=(-L "dependency=$root/deps")
for sub in "$root"/build/*/*/out; do
    [[ ! -d "$sub" ]] || paths+=(-L "dependency=$sub")
done
rustc --target "$target" --edition=2024 -Dwarnings --crate-type=cdylib \
    "${paths[@]}" --extern "secret_protection_core=$root/libsecret_protection_core.rlib" \
    "$folder/portable.rs" -o "$root/aud092.wasm"
sha256sum "$root/aud092.wasm"
node -e '
const source = require("node:fs").readFileSync(process.argv[1]);
const instance = new WebAssembly.Instance(new WebAssembly.Module(source));
for (let i = 0; i < 2; i += 1) {
  if (instance.exports.audit_092_portable() !== 42) throw new Error("Unexpected result");
}
console.log("Two calls on the same instance passed, including four NFKD inputs per call.");
' "$root/aud092.wasm"
