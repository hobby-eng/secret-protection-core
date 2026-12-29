#!/usr/bin/env bash
# What the cleanup tells of copies that stay, for AUD-098-API002 and API003. WORK: a new folder on a
# disk. Needs ntfs-3g, mkntfs and fusermount3, no root. Exit 0 where nothing is forgotten, 1 where
# something is. CRATE: a changed copy of the library, instead of the repository.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); WORK=$(realpath -m "${WORK:?}"); mkdir -p "$WORK"; wrong=0
program=$(WORK=$WORK bash "$HERE/program.sh" cleanup ${CRATE:+"$CRATE"}) || exit 2
run() { echo "== $1"; shift; "$@"; local code=$?; echo "exit $code"; [ $code = 0 ] || wrong=1; [ $code -le 1 ] || exit 2; }
plain=$(mktemp -d "$WORK/plain-XXXX"); run "a handle kept open, the disk of this folder" "$program" kept "$plain"
volume=$(mktemp -d "$WORK/ntfs-XXXX"); truncate -s 16M "$volume.image"; PATH=$PATH:/usr/sbin
mkntfs -q -F "$volume.image" > /dev/null 2>&1 && ntfs-3g "$volume.image" "$volume" || exit 2
mkdir "$volume/folder"; run "a handle kept open, NTFS through ntfs-3g" "$program" kept "$volume/folder"
# An indexer or a file manager can look into a volume just mounted for a moment.
for _ in 1 2 3 4 5 6; do fusermount3 -u "$volume" 2> /dev/null && break; sleep 1; done
if mountpoint -q "$volume"; then echo "$volume stays mounted" >&2; exit 2; fi; rm "$volume.image"
two=$(mktemp -d "$WORK/pairs-XXXX"); run "two calls at the same time" "$program" pairs "$two" 300
exit $wrong
