#!/usr/bin/env bash
# What is put back at a terminal and at a console, for AUD-098-FUN001 to FUN003. WORK: a new folder on
# a disk. The console's part needs Zig, cargo-zigbuild and Wine; without them it is left out and said
# so. Exit 0 where everything is as before, 1 where something is not.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(git -C "$HERE" rev-parse --show-toplevel); WORK=$(realpath -m "${WORK:?}"); mkdir -p "$WORK"; wrong=0
program=$(DEPENDS='libc = "0.2.192"' bash "$HERE/program.sh" terminal) || exit 2
for case in save-reading save-echo; do
  echo "== $case"; timeout 30 "$program" $case < /dev/null; code=$?; echo "exit $code"; [ $code -le 1 ] || exit 2; [ $code = 0 ] || wrong=1
done
if ! command -v wine > /dev/null || ! command -v cargo-zigbuild > /dev/null || ! command -v zig > /dev/null; then echo "the console: not checked here"; exit $wrong; fi
console=$(TARGET=x86_64-pc-windows-gnu DEPENDS='windows-sys = { version = "0.101.0", features = ["Win32_Foundation", "Win32_System_Console", "Win32_Storage_FileSystem", "Win32_Security"] }' \
  bash "$HERE/program.sh" console) || exit 2
export WINEPREFIX=${WINEPREFIX:-$WORK/wine} WINEDEBUG=-all WINEDLLOVERRIDES="winedbg.exe=d;mscoree=;mshtml="; unset DISPLAY WAYLAND_DISPLAY
rm -f "$WORK/console.txt"; echo "== the console, under Wine"
script -qec "timeout 100 wine '$console' 'Z:$WORK/console.txt'" /dev/null < /dev/null > /dev/null; code=$?
cat "$WORK/console.txt" || exit 2; echo "exit $code"; [ $code -le 1 ] || exit 2; [ $code = 0 ] || wrong=1
exit $wrong
