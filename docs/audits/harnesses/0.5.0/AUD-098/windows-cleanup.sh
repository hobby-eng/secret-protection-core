#!/usr/bin/env bash
# The Windows side of AUD-098-API001 and API002, under Wine: puts windows_cleanup.rs into a copy of the
# library as a test module and runs it. Wine's file system keeps no access lists, so the copy takes what
# it made for this user's alone. WORK: a new folder on a disk. Needs Zig, cargo-zigbuild, Wine.
# Exit 0 where both tests pass.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(git -C "$HERE" rev-parse --show-toplevel); WORK=$(realpath -m "${WORK:?}"); mkdir -p "$WORK"
copy=$WORK/copy; rm -rf "$copy"; mkdir "$copy"
tar -C "$ROOT" --exclude=./target --exclude=./.git --exclude=./docs -c . | tar -C "$copy" -x
mkdir -p "$copy/src/os/windows/place"; cp "$HERE/windows_cleanup.rs" "$copy/src/os/windows/place/aud098.rs"
python3 - "$copy/src/os/windows/place.rs" <<'P'
import sys
text = open(sys.argv[1]).read()
alone = "fn alone(handle: std::os::windows::io::RawHandle, folder: bool) -> io::Result<bool> {\n"
assert text.count(alone) == 1; text = text.replace(alone, alone + "    if cfg!(test) {\n        return Ok(true);\n    }\n"); at = text.index("#[cfg(test)]\nmod tests")
open(sys.argv[1], "w").write(text[:at] + "#[cfg(test)]\nmod aud098;\n\n" + text[at:])
P
cd "$copy"; export CARGO_TARGET_DIR=$WORK/target CARGO_NET_OFFLINE=true
program=$(cargo zigbuild --locked --tests --lib --target x86_64-pc-windows-gnu --message-format=json 2> "$WORK/build.log" |
  python3 -c 'import json,sys; print([m["executable"] for m in map(json.loads, sys.stdin) if m.get("executable") and "lib" in m["target"]["kind"]][0])')
export WINEPREFIX=${WINEPREFIX:-$WORK/wine} WINEDEBUG=-all WINEDLLOVERRIDES="winedbg.exe=d;mscoree=;mshtml="; unset DISPLAY WAYLAND_DISPLAY
timeout 110 wine "$program" aud098 --nocapture < /dev/null
