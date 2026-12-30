#!/usr/bin/env bash
# Use the current default-feature library, including the paths Cargo chose for its dependencies.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
out=$(mktemp -d "${WORK:?private scratch folder}/files.XXXXXXXX")
cargo build --offline --locked --lib --message-format=json > "$out/libraries.jsonl"
jq -r 'select(.reason == "compiler-artifact") | .target.name as $name |
    .filenames[] | select(endswith(".rlib") or endswith(".so")) | [$name,.] | @tsv' \
    "$out/libraries.jsonl" > "$out/libraries"
args=()
while IFS=$'\t' read -r name path; do
    args+=("-Ldependency=${path%/*}")
    if [[ $name = secret_protection_core ]]; then
        sha256sum "$path"
        args+=(--extern "$name=$path")
    fi
done < "$out/libraries"
rustc --edition=2024 "$here/leftover.rs" "${args[@]}" -o "$out/leftover"
bash "$here/io.sh" "$out/leftover"
