#!/usr/bin/env bash
# every.sh [pairs]: builds the default library and every_call.rs with it, as files.sh does, and runs
# every-call.sh, or pairs.py with faults.c.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
out=$(mktemp -d "${WORK:?private scratch folder}/build.XXXXXXXX")
cargo build --offline --locked --lib --message-format=json > "$out/libraries.jsonl"
jq -r 'select(.reason == "compiler-artifact") | .target.name as $name |
    .filenames[] | select(endswith(".rlib") or endswith(".so")) | [$name,.] | @tsv' \
    "$out/libraries.jsonl" > "$out/libraries"
args=()
while IFS=$'\t' read -r name path; do
    args+=("-Ldependency=${path%/*}")
    if [[ $name = secret_protection_core ]]; then
        args+=(--extern "$name=$path")
    fi
done < "$out/libraries"
rustc --edition=2024 "$here/every_call.rs" "${args[@]}" -o "$out/every_call"
if [[ ${1:-} = pairs ]]; then
    gcc -O2 -Wall -Wextra -Wno-nonnull-compare -fPIC -shared -o "$out/faults.so" "$here/faults.c"
    python3 -IB "$here/pairs.py" "$out/every_call" "$out/faults.so" "$out/pairs"
else
    bash "$here/every-call.sh" "$out/every_call"
fi
