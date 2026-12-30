#!/usr/bin/env bash
# Failed saves whose copy is gone, for AUD-102-FUN001, on tmpfs, on overlay and on NTFS as both
# drivers of ntfs-3g mount it, each in a user namespace, and in FOLDER where that is named, as on a
# FAT32 volume mounted with `uid=`. WORK: a new folder. CRATE: a copy of the library to check instead.
# Exit 0 where no answer names a copy that is gone, 1 where one does or a save did not run as it
# should, 2 where a volume could not be made. Where a volume gives no later file the number of the
# copy, a line says that the case of it was not shown there.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(git -C "$HERE" rev-parse --show-toplevel)
WORK=$(realpath -m "${WORK:?a new folder}"); mkdir -p "$WORK"; wrong=0; export PATH=$PATH:/usr/sbin
program=$(WORK=$WORK bash "$HERE/program.sh" gone "${CRATE:-$ROOT}") || exit 2
cases() { # FOLDER
  local case folder code wrong=0
  for case in failed later threads; do
    folder=$(mktemp -d "$1/$case-XXXX") || return 2
    timeout -s KILL 100 "$program" $case "$folder"; code=$?
    case $code in
      0) ;;
      3) echo "  not shown here: a later file with the number of the copy" ;;
      *) wrong=1 ;;
    esac
  done
  return $wrong
}
mounted() { # KIND
  local at; at=$(mktemp -d "$WORK/$1-XXXX"); mkdir "$at"/{mount,low,up,work}
  case $1 in
    tmpfs) mount -t tmpfs tmpfs "$at/mount" ;;
    overlay) mount -t overlay overlay -o "lowerdir=$at/low,upperdir=$at/up,workdir=$at/work,userxattr" "$at/mount" ;;
    *) truncate -s 64M "$at/image" && mkntfs -q -F "$at/image" > /dev/null 2>&1 && "$1" "$at/image" "$at/mount" ;;
  esac || return 2
  cases "$at/mount"; local code=$?
  umount "$at/mount"
  return $code
}
export -f cases mounted; export WORK program
for kind in tmpfs overlay ntfs-3g lowntfs-3g; do
  echo "== $kind"
  unshare --user --mount --map-root-user --map-auto bash -c 'mounted "$1"' _ "$kind"; code=$?
  [ $code != 2 ] || { echo "$kind could not be mounted"; exit 2; }
  [ $code = 0 ] || wrong=1
done
if [ -n "${FOLDER:-}" ]; then echo "== $FOLDER"; cases "$(realpath "$FOLDER")" || wrong=1; fi
exit $wrong
