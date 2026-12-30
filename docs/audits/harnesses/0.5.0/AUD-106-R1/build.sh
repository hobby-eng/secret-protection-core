#!/usr/bin/env bash
# Linux source-level tests. Only the timer needs the Unix libc binding.
set -euo pipefail
: "${WORK:?set WORK to an empty private scratch directory}"
here=$(dirname "$(realpath "$0")")
cargo build --offline --locked --lib --message-format=json > "$WORK/build.jsonl"
libc=$(jq -r 'select(.reason == "compiler-artifact" and .target.name == "libc") |
    .filenames[] | select(endswith(".rlib"))' "$WORK/build.jsonl")
test -f "$libc"
for check in timer prior estimate turn; do
    python3 -IB "$here/recheck.py" "$check" |
        rustc --edition=2024 -Adead_code -Aunused_imports -Aunused_mut -Aunused_variables \
            --extern "libc=$libc" - -o "$WORK/$check"
done
