#!/usr/bin/env bash
# AUD-082: saves on real volumes. On Linux an NTFS image that this user mounts with ntfs-3g: the seven
# tests of tests/open_volume.rs, then tests/drive_taken_out.rs, five saves on a volume that goes away
# while they run and comes back, here as the program that serves it is killed and started again. Under
# Wine the second alone, on a drive X: that it shows as FAT32, whose link is taken away and put back. No
# root rights. The FAT32 and exFAT drives of the workflow need root and run on the hosted systems alone.
# One record per command (run-command.sh). WINE names the command, WINEPREFIX its folder, which must
# have no drive X:. Exits non-zero when a check failed or anything stayed that should not.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
run=$PWD/docs/audits/harnesses/0.5.0/AUD-082/run-command.sh
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2} EVIDENCE=${EVIDENCE:-docs/audits/AUD-082-evidence}
work=$PWD/../tmp/spc-aud082/drive; rm -rf "$work"; mkdir -p "$work/mount" "$work/x"; failed=0
program() { python3 -c '
import json, sys
print([m["executable"] for l in open(sys.argv[1]) if l.startswith("{") for m in [json.loads(l)] if m.get("executable") and m["target"]["name"] == sys.argv[2]][-1])' "$1" "${2:-drive_taken_out}"; }

"$run" drive-build cargo test --locked --test drive_taken_out --test open_volume --no-run --message-format=json || exit 1
truncate -s 64M "$work/image"; mkntfs -q -F "$work/image" > /dev/null || exit 1
serve="ntfs-3g $work/image $work/mount"
printf '#!/bin/sh\nsync -f %s\nexec pkill -KILL -x -f "%s"\n' "$work/mount" "$serve" > "$work/goes"
printf '#!/bin/sh\nfusermount -u -z %s && exec %s\n' "$work/mount" "$serve" > "$work/returns"
chmod +x "$work/goes" "$work/returns"
$serve || exit 1
"$run" volume-linux env SECRET_PROTECTION_CORE_OPEN_VOLUME="$work/mount" "$(program "$EVIDENCE/drive-build.log" open_volume)" --ignored --nocapture || failed=$((failed + 1))
grep -q "^test result: ok. 7 passed; 0 failed; 0 ignored" "$EVIDENCE/volume-linux.log" || failed=$((failed + 1))
"$run" drive-linux env SECRET_PROTECTION_CORE_OPEN_VOLUME="$work/mount" SECRET_PROTECTION_CORE_DRIVE_GOES="$work/goes" \
  SECRET_PROTECTION_CORE_DRIVE_RETURNS="$work/returns" "$(program "$EVIDENCE/drive-build.log")" --ignored --nocapture || failed=$((failed + 1))
fusermount -u "$work/mount" || fusermount -u -z "$work/mount"

"$run" drive-wine-build cargo zigbuild --locked --test drive_taken_out --profile test --target x86_64-pc-windows-gnu --message-format=json-render-diagnostics || exit 1
drives=${WINEPREFIX:?names the folder Wine works in}/dosdevices
[ -e "$drives/x:" ] && { echo "X: is taken"; exit 1; }
trap 'rm -f "$drives/x:" "$drives/x::"' EXIT
mkfs.vfat -F 32 -C "$work/fat" 65536 > /dev/null || exit 1
ln -s "$work/fat" "$drives/x::"; ln -s "$work/x" "$drives/x:"
printf '#!/bin/sh\nrm "%s/x:"\n' "$drives" > "$work/goes.sh"; printf '#!/bin/sh\nln -s "%s/x" "%s/x:"\n' "$work" "$drives" > "$work/returns.sh"; chmod +x "$work"/*.sh
printf '@start /wait /unix %s/goes.sh\r\n:again\r\n@if exist X:\\nul goto again\r\n@exit /b 0\r\n' "$work" > "$work/goes.cmd"
printf '@start /wait /unix %s/returns.sh\r\n:again\r\n@if not exist X:\\nul goto again\r\n@exit /b 0\r\n' "$work" > "$work/returns.cmd"
windows() { printf 'Z:%s' "${1//\//\\}"; }
"$run" drive-wine env SECRET_PROTECTION_CORE_OPEN_VOLUME='X:\' SECRET_PROTECTION_CORE_DRIVE_GOES="$(windows "$work/goes.cmd")" \
  SECRET_PROTECTION_CORE_DRIVE_RETURNS="$(windows "$work/returns.cmd")" timeout 120 ${WINE:-wine} "$(program "$EVIDENCE/drive-wine-build.log")" --ignored --nocapture || failed=$((failed + 1))
left=$(find "$work/x" -mindepth 1); [ -z "$left" ] || { echo "left on the drive under Wine: $left"; failed=$((failed + 1)); }
echo "failed: $failed"
exit "$failed"
