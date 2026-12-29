#!/usr/bin/env bash
# What saves and cleanups answer of a folder that others use too, for AUD-100-FUN001, FUN002, FUN003, FUN004
# and API001. WORK: a new folder on a disk with ext4, which gives the number of a removed file to the next one.
# Needs ntfs-3g, lowntfs-3g, mkntfs, fusermount3 and a user namespace with a range of users (newuidmap), no root. CRATE: a copy of the library.
# Exit 0 where every answer is right, 1 where one is not.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); WORK=$(realpath -m "${WORK:?}"); mkdir -p "$WORK"; wrong=0; PATH=$PATH:/usr/sbin
program=$(WORK=$WORK bash "$HERE/program.sh" leftovers ${CRATE:+"$CRATE"}) || exit 2
run() { timeout -s KILL 20 "$program" "$@"; local code=$?; [ $code = 0 ] || wrong=1; [ $code -le 1 ] || echo "WRONG: $1: exit $code (124 or 137: no answer in 20 s)"; }
for case in threads number cost; do run $case "$(mktemp -d "$WORK/$case-XXXX")"; done
# volume FOLDER: a new NTFS volume there through ntfs-3g, whose process number goes to `server`.
volume() { truncate -s 16M "$1.image"; mkntfs -q -F "$1.image" > /dev/null 2>&1 && ntfs-3g "$1.image" "$1" || exit 2; server=$(pgrep -n -f "^ntfs-3g $1.image $1\$") || exit 2; }
gone() { for _ in 1 2 3 4 5 6; do fusermount3 -u "$1" 2> /dev/null && break; sleep 1; done; if mountpoint -q "$1"; then echo "$1 stays mounted" >&2; exit 2; fi; rm -f "$1.image"; }
# The two drivers give a file that is removed while it is open names of their own.
cases() { mkdir "$1"/{renamed,moved,kept,filled,number,copied}; for case in renamed moved kept filled number copied; do run $case "$1/$case"; done; }
at=$(mktemp -d "$WORK/ntfs-XXXX"); volume "$at"; echo "through ntfs-3g:"; cases "$at"; gone "$at"
# lowntfs-3g mounts for root alone: for that of a user namespace, in one.
at=$(mktemp -d "$WORK/low-XXXX"); truncate -s 16M "$at.image"; mkntfs -q -F "$at.image" > /dev/null 2>&1; echo "through lowntfs-3g:"
export program wrong; export -f run cases
unshare --user --mount --map-root-user --map-auto bash -c 'lowntfs-3g "$1.image" "$1" || exit 2; cases "$1"; umount "$1"; exit $wrong' - "$at"
case $? in 0) ;; 1) wrong=1 ;; *) exit 2 ;; esac; rm -f "$at.image"
# The mount of a server that is gone, and of one that answers no more, in the folder saved to.
folder=$(mktemp -d "$WORK/dead-XXXX"); mkdir "$folder/server"; volume "$folder/server"; kill -KILL "$server"; sleep 0.5
echo "with the mount of a dead server beside it:"; run entry "$folder"; gone "$folder/server"
folder=$(mktemp -d "$WORK/hung-XXXX"); mkdir "$folder/server"; volume "$folder/server"; kill -STOP "$server"; sleep 1.5
echo "with the mount of a server that stands still beside it:"; run entry "$folder"; kill -CONT "$server"; gone "$folder/server"
exit $wrong
