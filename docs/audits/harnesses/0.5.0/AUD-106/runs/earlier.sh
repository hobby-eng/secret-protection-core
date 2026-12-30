#!/usr/bin/env bash
# The scripts with which AUD-095 to AUD-102 showed their release blockers and what lay beside them, run on
# today's library: none of those faults may show again. Each ends with 0 where the library does what its
# texts promise. Run from the repository's root. WORK: a new folder on a disk with ext4. LANES: how many at
# once (3). Needs strace, ntfs-3g with mkntfs, bubblewrap and `unshare`. Exits non-zero where one fails.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd); export old=$here/../.. WORK=$(realpath -m "${WORK:?a new folder on a disk}")
mkdir "$WORK" || exit 2
export CARGO_NET_OFFLINE=true
one() { # AUDIT SCRIPT WHAT
  local own=$WORK/$1-${2%.*} e; mkdir "$own"
  if [ "$1" = AUD-095 ] || [ "$1" = AUD-096 ]; then # these want a build of the library beside their programs
    export E=$own CARGO_TARGET_DIR=$own/target; cp "$old/$1"/*.rs "$own/"
    cargo build --locked --lib --message-format=json >"$own/build.jsonl" 2>"$own.log"
  fi
  local with="bash"; [ "${2##*.}" = py ] && with="python3 -B"
  # A job in the background ignores Ctrl+C, which the programs at a terminal must not.
  WORK=$own timeout 900 env --default-signal $with "$old/$1/$2" >>"$own.log" 2>&1; e=$?
  echo "$1/$2: exit $e, $3"; [ "$e" = 0 ]
}
export -f one
printf '%s\n' \
  "AUD-095|trial.py|AUD-095-API001: an empty folder of a drive that was exchanged" \
  "AUD-095|public-volume.py|AUD-095-API001: an empty file or folder of a refused save" \
  "AUD-096|strict-volume.py|AUD-096-API001: the same in a stricter form, on Unix" \
  "AUD-098|cleanup.sh|AUD-098-API002: a copy in a private folder is not forgotten" \
  "AUD-098|flush.sh|AUD-098-FUN007: two saves that fail together while the drive refuses a flush" \
  "AUD-098|stops.py|AUD-098-FUN004: one Ctrl+Z that counts as Ctrl+C while a command runs" \
  "AUD-099|saving.sh|AUD-099-API001: a removed copy that something has open" \
  "AUD-099|typed.py|AUD-099-API002: keypad digits and encoded keys" \
  "AUD-099|jobs.py|AUD-099-FUN001: Ctrl+Z while a worker starts" \
  "AUD-100|leftovers.sh|AUD-100-FUN001, AUD-100-FUN002: a later file with the same number, a dead server" \
  "AUD-100|namespace.sh|AUD-100-SEC001: who is root in a user namespace inside another" \
  "AUD-101|nobody.sh|AUD-101-SEC001: a user who shows as nobody" \
  "AUD-101|coarse-times.sh|AUD-101-FUN006: a drive that keeps whole seconds" \
  "AUD-102|volumes.sh|AUD-102-FUN001: a copy that is gone, on tmpfs, overlay and NTFS" \
  | xargs -P "${LANES:-3}" -d '\n' -I{} bash -c 'IFS="|" read -r audit script what <<<"$1"; one "$audit" "$script" "$what"' _ {}
e=$?; echo "$([ $e = 0 ] && echo "all as they should be" || echo "one of them failed")"; exit $e
