#!/usr/bin/env bash
# AUD-082: saves on a FUSE file system that goes by paths (path_fuse.py), as EncFS, gocryptfs and
# mergerfs do. First the library's own tests of the saves, with their folders on it. It no longer finds
# a folder that someone removed, and keeps a file that is open under another name, so that seven tests,
# named below, cannot see what they wait for: they must be the only ones that fail. Then, as a volume
# without access rights, the seven tests of tests/open_volume.rs, and tests/drive_taken_out.rs: the
# folder it shows is moved away while five saves run, after which it finds nothing at all, and is
# brought back under a new mount. No root rights: fusermount3 mounts it.
# One record per command (run-command.sh). Exits non-zero when a check failed or anything stayed.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
here=$PWD/docs/audits/harnesses/0.5.0/AUD-082; run=$here/run-command.sh
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2} EVIDENCE=${EVIDENCE:-docs/audits/AUD-082-evidence}
work=$PWD/../tmp/spc-aud082/path-fuse; rm -rf "$work"; mkdir -p "$work/shown" "$work/mount"; failed=0
program() { python3 -c '
import json, sys
print([m["executable"] for l in open(sys.argv[1]) if l.startswith("{") for m in [json.loads(l)] if m.get("executable") and m["profile"]["test"] and m["target"]["name"] == sys.argv[2]][-1])' "$EVIDENCE/path-fuse-build.log" "$1"; }
unmount() { fusermount3 -u "$work/mount" || fusermount3 -u -z "$work/mount"; }

"$run" path-fuse-build cargo test --locked --lib --test open_volume --test drive_taken_out --no-run --message-format=json || exit 1
python3 "$here/path_fuse.py" "$work/shown" "$work/mount" || exit 1
"$run" path-fuse-saves env TMPDIR="$work/mount" timeout 120 "$(program secret_protection_core)" files:: --test-threads=1
diff <(sed -n 's/^test \(.*\) \.\.\. FAILED$/\1/p' "$EVIDENCE/path-fuse-saves.log") - <<'NAMES' || { echo "other tests failed than the seven known"; failed=$((failed + 1)); }
files::filling::tests::a_folder_removed_as_the_drive_went_is_said_to_keep_something
files::opened::tests::an_ordinary_file_opens_and_a_folder_does_not
files::options::tests::a_name_is_reserved_where_nothing_else_refuses_a_taken_one
files::options::tests::a_private_folder_removed_as_the_drive_went_is_said_to_stay
files::options::tests::a_reservation_that_no_look_can_tell_is_said_to_stay
files::reserved::tests::a_reserved_file_that_lies_elsewhere_is_not_said_to_be_gone
files::reserved::tests::a_reserved_file_whose_name_is_taken_holds_nothing
NAMES
unmount; rm -r "$work/shown"; mkdir "$work/shown"

serve="python3 $here/path_fuse.py $work/shown $work/mount open"
printf '#!/bin/sh\nexec mv %s %s\n' "$work/shown" "$work/gone" > "$work/goes"
# The server that lost the folder is killed first: it would find it again for what is still held open.
printf '#!/bin/sh\npkill -KILL -x -f "%s"\nfusermount3 -u -z %s && mv %s %s && exec %s\n' "$serve" "$work/mount" "$work/gone" "$work/shown" "$serve" > "$work/returns"
chmod +x "$work/goes" "$work/returns"
$serve || exit 1
"$run" path-fuse-volume env SECRET_PROTECTION_CORE_OPEN_VOLUME="$work/mount" timeout 120 "$(program open_volume)" --ignored --nocapture || failed=$((failed + 1))
grep -q "^test result: ok. 7 passed; 0 failed; 0 ignored" "$EVIDENCE/path-fuse-volume.log" || failed=$((failed + 1))
"$run" path-fuse-drive env SECRET_PROTECTION_CORE_OPEN_VOLUME="$work/mount" SECRET_PROTECTION_CORE_DRIVE_GOES="$work/goes" \
  SECRET_PROTECTION_CORE_DRIVE_RETURNS="$work/returns" timeout 120 "$(program drive_taken_out)" --ignored --nocapture || failed=$((failed + 1))
grep -q "^test result: ok. 1 passed; 0 failed; 0 ignored" "$EVIDENCE/path-fuse-drive.log" || failed=$((failed + 1))
unmount
left=$(find "$work/shown" -mindepth 1); [ -z "$left" ] || { echo "left on the volume: $left"; failed=$((failed + 1)); }
echo "failed: $failed"
exit "$failed"
