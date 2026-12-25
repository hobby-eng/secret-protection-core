#!/usr/bin/env bash
# Compile the test helpers with a small caller in memory. Keep the checkout unchanged.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
debug="${CARGO_TARGET_DIR:?Build the tests in a dedicated target directory first}/debug"
shopt -s nullglob
search=()
for dir in "$debug"/build/*/*/out "$debug"/deps; do
    search+=(-L "dependency=$dir")
done
libs=("$debug"/build/secret-protection-core/*/out/libsecret_protection_core-*.rlib
      "$debug"/deps/libsecret_protection_core-*.rlib)
if (( ${#libs[@]} == 0 )); then
    echo "Build the tests before running this check." >&2
    exit 2
fi
export CARGO_MANIFEST_DIR="$PWD"
# Leave out the crate-level attribute that restricts the test to desktop systems.
{
    sed -n '/^use std::collections/,$p' tests/api_description.rs
    cat "$here/guide.rs"
} | rustc --edition=2024 -Adead_code "${search[@]}" \
    --extern "secret_protection_core=${libs[0]}" - -o "$debug/guide-aud087"
printf x | "$debug/guide-aud087"
