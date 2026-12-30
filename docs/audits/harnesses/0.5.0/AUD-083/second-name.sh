#!/usr/bin/env bash
# AUD-083-FUN001 on a real mount: second_name.rs on the FUSE server of AUD-082 with two patches, one
# number for each name of a file and a second name that is not removed while a file says so; as a
# volume that keeps access rights and as one that keeps none. No root rights: fusermount3 mounts it.
# LIBRARY names the checkout to test, this one by default. Exits non-zero when a check failed.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
here=$PWD/docs/audits/harnesses/0.5.0/AUD-083; before=$here/../AUD-082
library=$(realpath "${LIBRARY:-.}"); work=$(mktemp -d "${TMPDIR:-/tmp}/spc-aud083.XXXXXX"); failed=0
trap 'fusermount3 -q -u "$work/mount" || true; rm -r "$work"' EXIT
mkdir -p "$work/client/src" "$work/mount"; mkdir -m 700 "$work/shown"
printf '[package]\nname = "second-name"\nversion = "0.0.0"\nedition = "2024"\n[dependencies]\nsecret-protection-core = { path = "%s" }\n[workspace]\n' "$library" > "$work/client/Cargo.toml"
cp "$here/second_name.rs" "$work/client/src/main.rs"; cp "$library/Cargo.lock" "$work/client/"
cp "$before/path_fuse.py" "$work/"
patch -s "$work/path_fuse.py" "$before/probes/own_numbers.patch"
patch -s "$work/path_fuse.py" "$here/deny_second_name.patch"
cargo build --quiet --offline --manifest-path "$work/client/Cargo.toml" --target-dir "$work/target"
for open in "" open; do
  python3 "$work/path_fuse.py" "$work/shown" "$work/mount" numbers $open
  timeout 60 "$work/target/debug/second-name" "$work/mount" "$work/shown.deny" $open || failed=$((failed + 1))
  fusermount3 -u "$work/mount"
done
echo "failed runs: $failed"
exit "$failed"
