#!/usr/bin/env bash
# Whether a user who shows as 65534 in a user namespace, as `nobody` of a container does, counts as root, and
# what is said again once the isolation gave up the namespace's own map, for AUD-101-SEC001 and SEC002. WORK: a new
# folder on a disk. Needs bubblewrap and unshare, no root, and a user who is not root. CRATE: a copy of the library.
# Exit 0 where the answer is `Confirmed` each time: no root.
set -uo pipefail
: "${WORK:?a new folder}"
HERE=$(cd "$(dirname "$0")" && pwd); wrong=0
program=$(bash "$HERE/program.sh" nobody ${CRATE:+"$CRATE"}) || exit 2
none=$(cat /proc/sys/kernel/overflowuid)
run() { local map said; map=$("${@:2}" cat /proc/self/uid_map | xargs) || exit 2; said=$("${@:2}" "$program" | xargs) || exit 2
  [ "$said" = "Confirmed Confirmed" ] && echo "right: $1 (map $map): $said" || { echo "WRONG: $1 (map $map): $said"; wrong=1; }; }
run "no namespace" env
run "the user as themself" unshare --user --map-user="$(id -u)" --map-group="$(id -g)"
run "the user as 0" unshare --user --map-root-user
run "the user as $none" unshare --user --map-user="$none" --map-group="$none"
run "the user as 0, and that one as $none" unshare --user --map-root-user unshare --user --map-user="$none" --map-group="$none"
run "bubblewrap, the user as $none" bwrap --bind / / --proc /proc --unshare-user --uid "$none" --gid "$none"
run "bubblewrap with a /dev of its own, the user as $none" bwrap --bind / / --dev /dev --proc /proc --unshare-user --uid "$none" --gid "$none"
exit $wrong
