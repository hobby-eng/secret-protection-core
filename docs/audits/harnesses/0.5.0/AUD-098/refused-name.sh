#!/usr/bin/env bash
# Saves under a name that the file system refuses with another error than "too long", on two file
# systems mounted without root rights. WORK: a new folder on a disk. Exit 0 where nothing stays of
# the refused saves on either, 1 where something does, 2 where a file system could not be mounted.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(git -C "$HERE" rev-parse --show-toplevel); WORK=$(realpath -m "${WORK:?}")
mkdir -p "$WORK/probe/src" "$WORK/mount"
cp "$HERE/refused-name.rs" "$WORK/probe/src/main.rs"; cp "$ROOT/Cargo.lock" "$ROOT/rust-toolchain.toml" "$WORK/probe/"
cat > "$WORK/probe/Cargo.toml" <<T
[package]
name = "refused-name"
version = "0.0.0"
edition = "2024"
publish = false
[workspace]
[dependencies]
secret-protection-core = { path = "$ROOT" }
T
(cd "$WORK/probe" && CARGO_TARGET_DIR="$WORK/target" cargo build --offline --quiet) || exit 2
probe=$WORK/target/debug/refused-name; bad=0
echo "== tmpfs, a folder that takes names in UTF-8 alone (casefold, strict_encoding)"
unshare -Urm bash -c 'mount -t tmpfs -o casefold,strict_encoding none "$1/mount" && python3 -B "$2/casefold.py" "$1/mount/folder" || exit 2
  "$3" "$1/mount/folder" ff' - "$WORK" "$HERE" "$probe"; code=$?; echo "exit $code"; [ $code -gt $bad ] && bad=$code
echo "== NTFS through ntfs-3g"
truncate -s 16M "$WORK/image"
if PATH=$PATH:/usr/sbin mkntfs -q -F "$WORK/image" > /dev/null 2>&1 && ntfs-3g "$WORK/image" "$WORK/mount" && mkdir "$WORK/mount/folder"; then
  "$probe" "$WORK/mount/folder" ff; code=$?; fusermount3 -u "$WORK/mount"
else code=2; fi
echo "exit $code"; [ $code -gt $bad ] && bad=$code
exit $bad
