#!/usr/bin/env bash
# What stays after saves and is not told, and how many descriptors a cleanup takes, for AUD-099-API001,
# FUN002, FUN004 and FUN007. WORK: a new folder on a disk. Needs ntfs-3g, mkntfs and fusermount3, no root.
# Exit 0 where every answer is right, 1 where one is not. CRATE: a copy of the library.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); WORK=$(realpath -m "${WORK:?}"); mkdir -p "$WORK"; wrong=0
program=$(WORK=$WORK bash "$HERE/program.sh" saving ${CRATE:+"$CRATE"}) || exit 2
run() { echo "== $1"; shift; "$@"; local code=$?; echo "exit $code"; [ $code = 0 ] || wrong=1; [ $code -le 1 ] || exit 2; }
fewer() { (ulimit -n 256; "$program" "$@"); }
for kind in starved many renamed; do run "$kind, the disk of this folder" fewer $kind "$(mktemp -d "$WORK/$kind-XXXX")"; done
run "a file still open, the disk of this folder" "$program" open "$(mktemp -d "$WORK/open-XXXX")"
volume=$(mktemp -d "$WORK/ntfs-XXXX"); truncate -s 16M "$volume.image"; PATH=$PATH:/usr/sbin
mkntfs -q -F "$volume.image" > /dev/null 2>&1 && ntfs-3g "$volume.image" "$volume" || exit 2
mkdir "$volume/folder"; run "a file still open, NTFS through ntfs-3g" "$program" open "$volume/folder"
# An indexer or a file manager can look into a volume just mounted for a moment.
for _ in 1 2 3 4 5 6; do fusermount3 -u "$volume" 2> /dev/null && break; sleep 1; done
if mountpoint -q "$volume"; then echo "$volume stays mounted" >&2; exit 2; fi; rm "$volume.image"
exit $wrong
