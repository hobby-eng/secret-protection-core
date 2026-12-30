#!/usr/bin/env bash
# Rebuild the R1 public probe and the source-level controls on Linux.
set -euo pipefail
: "${WORK:?export an absolute path to an empty private scratch directory}"
here=$(dirname "$(realpath "$0")")
cargo build --offline --locked --lib --message-format=json > "$WORK/library.jsonl"
jq -r 'select(.reason == "compiler-artifact") | .target.name as $name | .filenames[] |
       select(endswith(".rlib") or endswith(".so")) | [$name,.] | @tsv' \
    "$WORK/library.jsonl" > "$WORK/libraries"
args=()
while IFS=$'\t' read -r name path; do
    args+=("-Ldependency=${path%/*}")
    if [[ $name == secret_protection_core || $name == libc ]]; then
        sha256sum "$path"
        args+=(--extern "$name=$path")
    fi
done < "$WORK/libraries"
rustc --edition=2024 "${args[@]}" "$here/../AUD-104-R1/refusals.rs" -o "$WORK/refusals"
for check in listing model timer separated estimate early turn; do
    python3 -IB "$here/controls.py" "$check" |
        rustc --edition=2024 -Adead_code -Aunused_imports -Aunused_mut -Aunused_variables \
            "${args[@]}" - -o "$WORK/$check"
done
